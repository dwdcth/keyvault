//! 系统指纹 / 生物识别解锁：macOS Touch ID / Windows Hello / Linux fprintd。
//!
//! 安全模型（与 Bitwarden / KeePassXC Touch ID 同构）：
//! 1. 主密码仅在用户显式启用时写入系统密钥环（复用 [`crate::keyring_unlock`]）；
//! 2. 每次解锁必须**先**通过操作系统原生生物识别校验，成功后才从密钥环取出密码解密；
//! 3. `cfg.biometric_unlock == true` 时，启动阶段**跳过**静默密钥环自动解锁，避免绕过指纹；
//! 4. 所有验证均在 [`UiBus::spawn`] 后台线程执行，UI 线程永不阻塞。
//!
//! 跨平台零额外 C 依赖：
//! - macOS：`LocalAuthentication.framework`（`LAPolicyDeviceOwnerAuthenticationWithBiometrics`），
//!   复用 `Cargo.lock` 已有的 `objc2 0.6` / `block2 0.6` / `objc2-foundation 0.3`；
//! - Windows：`UserConsentVerifier`（Windows Hello），复用 `windows 0.62`；
//! - Linux：调用 `fprintd-list` / `fprintd-verify` 子进程（零 `libdbus` 动态库依赖）。

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, UiBus};
use crate::keyring_unlock;

/// 生物识别验证用途。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BioPurpose {
    /// 锁定页解锁保险库。
    Unlock,
    /// 设置页启用指纹解锁前的一次性校验。
    Enable,
    /// 设置页自检验证。
    Test,
}

/// 模块级运行时状态（避免往已近 800 行的 `app.rs` 添加字段）。
#[derive(Default)]
struct BioState {
    /// 当前是否正在等待系统生物识别弹窗结果。
    busy: bool,
    /// 可用性探测缓存（`None` = 尚未探测）。
    available: Option<bool>,
    /// 系统密钥环是否存有凭据的缓存（按路径记录，避免锁定页每帧读 Keychain）。
    stored_cache: Option<(std::path::PathBuf, bool)>,
    /// 后台缓存刷新在途的路径（防缓存未命中期间每帧重复开线程）。
    refresh_pending: Option<PathBuf>,
}

static STATE: Mutex<BioState> = Mutex::new(BioState {
    busy: false,
    available: None,
    stored_cache: None,
    refresh_pending: None,
});

/// 缓存未命中异步刷新用的总线（`set_bus` 在 `App::update` 总线就绪后登记；
/// `None` 时退化为同步查询——例如无 UI 的测试环境）。
static BUS: Mutex<Option<UiBus>> = Mutex::new(None);

fn lock_state() -> std::sync::MutexGuard<'static, BioState> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// 登记消息总线（app_run.rs 在 UiBus 初始化后调用一次）。
pub fn set_bus(bus: &UiBus) {
    *BUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(bus.clone());
}

/// 当前平台的生物识别方式名称（用于 UI 文案与 Toast）。
pub const fn provider_name() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Touch ID"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows Hello"
    }
    #[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
    {
        "系统指纹"
    }
}

/// 当前是否正在等待指纹验证。
pub fn is_busy() -> bool {
    lock_state().busy
}

/// 返回最近一次可用性探测结果（`None` = 探测中 / 尚未探测）。
pub fn available_state() -> Option<bool> {
    lock_state().available
}

/// 更新可用性缓存（`AppMsg::BiometricAvailability` 消费时调用）。
pub fn set_availability(available: bool) {
    lock_state().available = Some(available);
}

/// 在后台线程探测一次系统生物识别是否可用，完成后经 `UiBus` 回报 UI。
pub fn probe_availability_async(bus: &UiBus) {
    if lock_state().available.is_some() {
        return;
    }
    bus.spawn(|bus| {
        let avail = platform_is_available();
        bus.send(AppMsg::BiometricAvailability(avail));
    });
}

/// 重新探测可用性（设置页点击「重新检测」时使用）。
pub fn reprobe_availability_async(bus: &UiBus) {
    lock_state().available = None;
    probe_availability_async(bus);
}

/// 带路径缓存的凭据存在性查询（锁定页避免每帧查询 OS Keychain）。
///
/// Wave 8：缓存未命中**立即返回 `false`**（绝不在 UI 线程同步做 D-Bus /
/// Keychain IO），同时经登记的 UiBus 起后台线程刷新缓存——结果写回
/// `stored_cache` 后，用户下一次输入 / 交互触发的重绘帧自然看到新值。
pub fn has_stored_cached(vault_path: &Path) -> bool {
    {
        let st = lock_state();
        if let Some((cached_path, stored)) = &st.stored_cache
            && cached_path == vault_path
        {
            return *stored;
        }
    }
    // 未命中：异步刷新（在途去重；无总线时退化为同步查询）。
    let bus = BUS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    match bus {
        Some(bus) => {
            let path = vault_path.to_path_buf();
            let already = {
                let mut st = lock_state();
                if st.refresh_pending.as_ref() == Some(&path) {
                    true
                } else {
                    st.refresh_pending = Some(path.clone());
                    false
                }
            };
            if !already {
                bus.spawn(move |_bus| {
                    let stored = keyring_unlock::has_stored(&path);
                    let mut st = lock_state();
                    st.stored_cache = Some((path.clone(), stored));
                    if st.refresh_pending.as_ref() == Some(&path) {
                        st.refresh_pending = None;
                    }
                });
            }
            false
        }
        None => refresh_stored_cache(vault_path),
    }
}

/// 强制刷新凭据存在性缓存（启用 / 禁用 / 清除 / 切库时调用；
/// 顺带清掉同路径的后台刷新在途标志）。
pub fn refresh_stored_cache(vault_path: &Path) -> bool {
    let stored = keyring_unlock::has_stored(vault_path);
    let mut st = lock_state();
    st.stored_cache = Some((vault_path.to_path_buf(), stored));
    if st.refresh_pending.as_ref().is_some_and(|p| p == vault_path) {
        st.refresh_pending = None;
    }
    stored
}

/// 在后台线程发起系统生物识别验证（已有验证进行中时直接忽略防重入）。
pub fn start_verify(bus: &UiBus, purpose: BioPurpose, reason: &str) {
    {
        let mut st = lock_state();
        if st.busy {
            return;
        }
        st.busy = true;
    }
    let reason = reason.to_owned();
    bus.spawn(move |bus| {
        let result = platform_verify(&reason);
        lock_state().busy = false;
        bus.send(AppMsg::BiometricDone { purpose, result });
    });
}

/// 在 UI 线程处理生物识别结果（`App::update` 消费 `AppMsg::BiometricDone` 调用）。
pub fn on_done(app: &mut KeyVaultApp, purpose: BioPurpose, result: Result<(), String>) {
    let provider = provider_name();
    match (purpose, result) {
        (BioPurpose::Unlock, Ok(())) => {
            let Some(password) = keyring_unlock::load(&app.vault_path) else {
                refresh_stored_cache(&app.vault_path);
                app.lock_error = Some(
                    "系统密钥环中未找到已保存凭据，请用主密码解锁并在设置中重新启用".to_owned(),
                );
                return;
            };
            match app.try_unlock(password.as_str()) {
                Ok(()) => {
                    app.lock_error = None;
                    app.lock_password.clear();
                    app.lock_confirm.clear();
                    app.toast_ok(
                        format!("已通过 {provider} 解锁"),
                        "生物识别验证通过",
                    );
                }
                Err(_) => {
                    // 保险库主密码已变更：清理陈旧凭据并回退手动输密码。
                    let _ = keyring_unlock::clear(&app.vault_path);
                    refresh_stored_cache(&app.vault_path);
                    app.lock_error = Some(
                        "验证已通过，但已保存凭据无法解锁当前保险库（已清理，请用主密码解锁）"
                            .to_owned(),
                    );
                }
            }
        }
        (BioPurpose::Unlock, Err(msg)) => {
            app.lock_error = Some(format!("{provider} 验证未通过：{msg}"));
        }
        (BioPurpose::Enable, Ok(())) => {
            // 口令经 `SecretString` 承载（ZeroizeOnDrop，等价 `Zeroizing`
            // 的擦除语义；app crate 不能直接依赖 zeroize，见 Cargo.toml 边界）
            // ——不再落到裸 `String`。
            let Some(password) = app.master_password.clone() else {
                app.toast_err("启用失败", "主密码不可用（请先解锁保险库）");
                return;
            };
            match keyring_unlock::store(&app.vault_path, password.as_str()) {
                Ok(()) => {
                    app.cfg.biometric_unlock = true;
                    app.save_cfg();
                    refresh_stored_cache(&app.vault_path);
                    app.toast_ok(
                        format!("{provider} 解锁已启用"),
                        "下次打开或锁定后可通过指纹验证解锁（启动时不再静默免密）",
                    );
                }
                Err(e) => app.toast_err("启用失败", format!("系统密钥环不可用：{e}")),
            }
        }
        (BioPurpose::Enable, Err(msg)) => {
            app.toast_err("未启用", format!("{provider} 验证未通过：{msg}"));
        }
        (BioPurpose::Test, Ok(())) => {
            app.toast_ok(format!("{provider} 验证通过"), "系统生物识别工作正常");
        }
        (BioPurpose::Test, Err(msg)) => {
            app.push_toast(
                ToastTone::Warning,
                format!("{provider} 验证未通过"),
                msg,
            );
        }
    }
}

/// 禁用指纹解锁：关闭开关、保存配置并清理系统密钥环凭据。
pub fn disable(app: &mut KeyVaultApp) {
    app.cfg.biometric_unlock = false;
    app.save_cfg();
    let clear_res = keyring_unlock::clear(&app.vault_path);
    refresh_stored_cache(&app.vault_path);
    match clear_res {
        Ok(()) => app.toast_ok(
            format!("已禁用 {} 解锁", provider_name()),
            "已清理系统密钥环中保存的主密码",
        ),
        Err(e) => app.push_toast(
            ToastTone::Warning,
            format!("已禁用 {} 解锁", provider_name()),
            format!("开关已关闭，但清理凭据失败：{e}"),
        ),
    }
}

// ===== 平台实现 =====

#[cfg(target_os = "macos")]
fn platform_is_available() -> bool {
    macos::is_available()
}

#[cfg(target_os = "macos")]
fn platform_verify(reason: &str) -> Result<(), String> {
    macos::verify(reason)
}

#[cfg(target_os = "windows")]
fn platform_is_available() -> bool {
    windows_impl::is_available()
}

#[cfg(target_os = "windows")]
fn platform_verify(reason: &str) -> Result<(), String> {
    windows_impl::verify(reason)
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn platform_is_available() -> bool {
    linux_impl::is_available()
}

#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
fn platform_verify(reason: &str) -> Result<(), String> {
    linux_impl::verify(reason)
}

// ----- macOS：LocalAuthentication.framework (Touch ID / Face ID) -----
#[cfg(target_os = "macos")]
mod macos {
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    use block2::RcBlock;
    use objc2::msg_send;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, Bool};
    use objc2_foundation::{NSError, NSString};

    #[link(name = "LocalAuthentication", kind = "framework")]
    unsafe extern "C" {
        /// `LAContext` 的 Objective-C 类符号（链接器为类对象生成的导出）。
        ///
        /// Wave 8 链接修复：**直接引用**该符号（而非空 extern 块 + 运行时
        /// `AnyClass::get` 查找）——空块没有任何符号引用时，`-Wl,-dead_strip_dylibs`
        /// 会剔除 `LocalAuthentication.framework` 的 `LC_LOAD_DYLIB` 条目，
        /// 导致运行时类查找失败、Touch ID 静默不可用。引用 `OBJC_CLASS_$_…`
        /// 后该 framework 因提供此符号而被保留。
        ///
        /// 注：`AnyClass` 为 `#[repr(C)]` 不透明类型，extern static 声明
        /// 与 `objc` crate 的 `Class` 惯用法同构；本机为 Linux，此代码
        /// 仅经源码审阅验证（无法本地编译 macOS 目标）。
        #[link_name = "OBJC_CLASS_$_LAContext"]
        static LA_CONTEXT_CLASS: objc2::runtime::AnyClass;
    }

    /// `LAPolicyDeviceOwnerAuthenticationWithBiometrics`（仅生物识别）。
    const POLICY_BIOMETRICS: isize = 1;

    fn new_la_context() -> Option<Retained<AnyObject>> {
        // SAFETY: LAContext 类符号由已链接的 LocalAuthentication.framework
        // 直接提供；`+new` 返回持有引用的新实例（失败为 null → None）。
        let ctx: Option<Retained<AnyObject>> = unsafe { msg_send![&LA_CONTEXT_CLASS, new] };
        ctx
    }

    pub fn is_available() -> bool {
        let Some(ctx) = new_la_context() else {
            return false;
        };
        let mut err: *mut NSError = std::ptr::null_mut();
        // SAFETY: `canEvaluatePolicy:error:` writes `err` only on failure and takes a valid LAPolicy.
        let ok: Bool = unsafe {
            msg_send![&*ctx, canEvaluatePolicy: POLICY_BIOMETRICS, error: &mut err]
        };
        ok.as_bool()
    }

    pub fn verify(reason: &str) -> Result<(), String> {
        let ctx = new_la_context()
            .ok_or_else(|| "无法加载 macOS LocalAuthentication 框架".to_owned())?;
        let mut err: *mut NSError = std::ptr::null_mut();
        // SAFETY: 检查设备是否配置了生物识别（未配置时给出明确错误而非静默弹窗）。
        let can_eval: Bool = unsafe {
            msg_send![&*ctx, canEvaluatePolicy: POLICY_BIOMETRICS, error: &mut err]
        };
        if !can_eval.as_bool() {
            let msg = if !err.is_null() {
                // SAFETY: `err` was populated by `canEvaluatePolicy:error:` on failure.
                unsafe { (&*err).localizedDescription().to_string() }
            } else {
                "当前 Mac 未配置或不支持 Touch ID".to_owned()
            };
            return Err(msg);
        }

        let (tx, rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let shared = Arc::new(Mutex::new(Some(tx)));
        let ns_reason = NSString::from_str(reason);

        let block = RcBlock::new(move |success: Bool, reply_err: *mut NSError| {
            let outcome = if success.as_bool() {
                Ok(())
            } else if !reply_err.is_null() {
                // SAFETY: `reply_err` is valid for the duration of the reply block.
                Err(unsafe { (&*reply_err).localizedDescription().to_string() })
            } else {
                Err("已取消验证".to_owned())
            };
            if let Some(sender) = shared.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = sender.send(outcome);
            }
        });

        // SAFETY: `evaluatePolicy:localizedReason:reply:` retains `block` until it invokes it.
        let _: () = unsafe {
            msg_send![
                &*ctx,
                evaluatePolicy: POLICY_BIOMETRICS,
                localizedReason: &*ns_reason,
                reply: &*block
            ]
        };

        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(res) => res,
            Err(_) => {
                // SAFETY: 超时主动使 LAContext 失效以关闭系统弹窗。
                let _: () = unsafe { msg_send![&*ctx, invalidate] };
                Err("验证超时，请重试".to_owned())
            }
        }
    }
}

// ----- Windows：Windows Hello (UserConsentVerifier) -----
#[cfg(target_os = "windows")]
mod windows_impl {
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
    use windows::core::HSTRING;

    fn ensure_com() {
        // SAFETY: MTA 初始化失败（如 RPC_E_CHANGED_MODE）说明当前线程已有 COM 套间，可继续使用。
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    }

    pub fn is_available() -> bool {
        ensure_com();
        UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.join())
            .is_ok_and(|avail| avail == UserConsentVerifierAvailability::Available)
    }

    pub fn verify(reason: &str) -> Result<(), String> {
        ensure_com();
        let avail = UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.join())
            .map_err(|e| format!("无法检测 Windows Hello：{e}"))?;
        if avail != UserConsentVerifierAvailability::Available {
            return Err(match avail {
                UserConsentVerifierAvailability::DeviceNotPresent => {
                    "未检测到生物识别硬件".to_owned()
                }
                UserConsentVerifierAvailability::NotConfiguredForUser => {
                    "尚未在系统设置中配置 Windows Hello".to_owned()
                }
                UserConsentVerifierAvailability::DisabledByPolicy => {
                    "Windows Hello 已被系统策略禁用".to_owned()
                }
                UserConsentVerifierAvailability::DeviceBusy => "生物识别设备正忙".to_owned(),
                _ => "Windows Hello 当前不可用".to_owned(),
            });
        }

        let res = UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(reason))
            .and_then(|op| op.join())
            .map_err(|e| format!("Windows Hello 验证调用失败：{e}"))?;
        match res {
            UserConsentVerificationResult::Verified => Ok(()),
            UserConsentVerificationResult::Canceled => Err("已取消验证".to_owned()),
            UserConsentVerificationResult::DeviceBusy => Err("生物识别设备正忙".to_owned()),
            UserConsentVerificationResult::RetriesExhausted => {
                Err("重试次数过多，请稍后再试或使用主密码".to_owned())
            }
            UserConsentVerificationResult::NotConfiguredForUser => {
                Err("尚未配置 Windows Hello".to_owned())
            }
            UserConsentVerificationResult::DisabledByPolicy => {
                Err("Windows Hello 已被策略禁用".to_owned())
            }
            UserConsentVerificationResult::DeviceNotPresent => {
                Err("未检测到生物识别硬件".to_owned())
            }
            _ => Err("验证未通过".to_owned()),
        }
    }
}

// ----- Linux：fprintd-list / fprintd-verify 子进程（零 libdbus 依赖） -----
#[cfg(all(not(target_os = "macos"), not(target_os = "windows")))]
mod linux_impl {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use crate::platform;

    pub fn is_available() -> bool {
        let Some(list_bin) = platform::probe_tool(&["fprintd-list"]) else {
            return false;
        };
        if platform::probe_tool(&["fprintd-verify"]).is_none() {
            return false;
        }
        let user = std::env::var("USER").unwrap_or_default();
        if user.is_empty() {
            return false;
        }
        // LC_ALL=C：输出解析（"Finger" / "no fingers enrolled"）依赖英文
        // 文案，本地化环境下会误判（Wave 8 P2）。
        let Ok(out) = Command::new(list_bin)
            .arg(&user)
            .env("LC_ALL", "C")
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        !text.contains("no fingers enrolled") && text.contains("Finger")
    }

    pub fn verify(_reason: &str) -> Result<(), String> {
        let Some(verify_bin) = platform::probe_tool(&["fprintd-verify"]) else {
            return Err("未找到 fprintd-verify（请安装 fprintd 并录入指纹）".to_owned());
        };
        if !is_available() {
            return Err("未检测到已录入的指纹（请先运行 fprintd-enroll）".to_owned());
        }

        let mut child = Command::new(verify_bin)
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("启动 fprintd-verify 失败：{e}"))?;

        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    let out = child
                        .wait_with_output()
                        .map_err(|e| format!("读取指纹验证结果失败：{e}"))?;
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    if out.status.success() && stdout.contains("verify-match") {
                        return Ok(());
                    }
                    let detail = stdout.trim();
                    if detail.is_empty() {
                        return Err("指纹未匹配或已取消".to_owned());
                    }
                    return Err(detail.lines().last().unwrap_or(detail).to_owned());
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("指纹验证超时，请重试".to_owned());
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(format!("等待指纹验证失败：{e}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Tab;
    use crate::visual_tests::make_demo_app;

    #[test]
    fn on_done_unlock_err_keeps_app_locked_and_sets_error() {
        let mut app = make_demo_app(Tab::Vault, false);
        app.locked = true;
        on_done(&mut app, BioPurpose::Unlock, Err("用户取消".to_owned()));
        assert!(app.locked);
        assert!(
            app.lock_error
                .as_deref()
                .is_some_and(|s| s.contains("用户取消"))
        );
    }

    #[test]
    fn on_done_enable_err_does_not_enable_flag() {
        let mut app = make_demo_app(Tab::Settings, false);
        app.cfg.biometric_unlock = false;
        on_done(&mut app, BioPurpose::Enable, Err("未匹配".to_owned()));
        assert!(!app.cfg.biometric_unlock);
        assert_eq!(app.toasts.back().map(|t| t.tone), Some(ToastTone::Error));
    }

    #[test]
    fn availability_state_roundtrip() {
        set_availability(true);
        assert_eq!(available_state(), Some(true));
        set_availability(false);
        assert_eq!(available_state(), Some(false));
    }

    /// 缓存命中路径直接返回缓存值（不触发任何 keyring IO）。
    #[test]
    fn stored_cache_hit_returns_cached_value() {
        let path = std::path::PathBuf::from("/tmp/keyvault-bio-test-cache.kvlt");
        lock_state().stored_cache = Some((path.clone(), true));
        assert!(has_stored_cached(&path));
        lock_state().stored_cache = Some((path.clone(), false));
        assert!(!has_stored_cached(&path));
        // 清场，避免污染其它并行测试。
        lock_state().stored_cache = None;
        lock_state().refresh_pending = None;
    }
}

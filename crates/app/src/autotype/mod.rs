//! 跨平台自动输入（Auto-Type）引擎与安全护栏中枢。
//!
//! 吸收三端核心安全护栏：
//! 1. **等待物理修饰键全松开**（上限 1.5s）后才开始注入，避免热键残留误触快捷键；
//! 2. **逐块/逐键实时校验前台窗口未切换**，切窗立刻中止，绝不把密码打入别处；
//! 3. **原子 `CANCEL_EPOCH` 可中断取消**（含 `{DELAY}` 分段睡眠与锁库立即中止）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use keyvault_core::model::VaultItem;

use crate::app::{KeyVaultApp, ToastTone};

pub mod sequence;
pub mod window;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub mod wayland;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

pub use sequence::{MAX_DELAY_MS, TypeStep, default_sequence, parse_sequence, resolve_steps};

/// 取消纪元：锁库 / 新触发 / 手动取消均递增，后台输入线程实时检查。
static CANCEL_EPOCH: AtomicU64 = AtomicU64::new(0);
/// 触发后（无法精确恢复聚焦时）等待目标窗口重新聚焦的延时（毫秒）。
pub(crate) const SETTLE_DELAY_MS: u64 = 350;
/// 等待物理修饰键松开的上限（毫秒）。
#[allow(dead_code)]
pub(crate) const MODIFIER_WAIT_TIMEOUT_MS: u64 = 1_500;
/// 等待目标窗口恢复前台聚焦的上限（毫秒）。
#[allow(dead_code)]
pub(crate) const FOCUS_WAIT_TIMEOUT_MS: u64 = 500;

/// 递增取消纪元，立刻中断任何进行中的 Auto-Type 后台任务，并返回新纪元。
pub fn cancel_active() -> u64 {
    CANCEL_EPOCH.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
}

/// 当前任务是否已被取消（纪元不匹配）。
#[allow(dead_code)]
pub(crate) fn is_cancelled(expected_epoch: u64) -> bool {
    CANCEL_EPOCH.load(Ordering::SeqCst) != expected_epoch
}

/// 可中断的分段睡眠（每 20ms 检查一次取消状态与前台窗口聚焦）。
#[allow(dead_code)]
pub(crate) fn sleep_interruptible(
    ms: u64,
    expected_epoch: u64,
    still_focused: impl Fn() -> bool,
) -> bool {
    sleep_interruptible_with(ms, &CANCEL_EPOCH, expected_epoch, still_focused)
}

fn sleep_interruptible_with(
    ms: u64,
    epoch_src: &AtomicU64,
    expected_epoch: u64,
    still_focused: impl Fn() -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_millis(ms.min(MAX_DELAY_MS));
    loop {
        if epoch_src.load(Ordering::SeqCst) != expected_epoch || !still_focused() {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let step = (deadline - now).min(Duration::from_millis(20));
        std::thread::sleep(step);
    }
}

/// 条目生效序列（委托 `autotype_ui::effective_sequence`）。
pub fn sequence_for_item(item: &VaultItem) -> String {
    crate::autotype_ui::effective_sequence(item)
}

/// 探测当前平台的 Auto-Type 后端名称（供设置页展示）。
pub fn probe_backend() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        macos::probe_backend()
    }
    #[cfg(windows)]
    {
        "Win32 SendInput"
    }
    #[cfg(target_os = "linux")]
    {
        linux::probe_backend()
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        "不可用"
    }
}

/// 启动前探测后端是否可用。
pub fn preflight_backend() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        macos::preflight()
    }
    #[cfg(windows)]
    {
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        linux::preflight()
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        Err("当前平台暂不支持自动输入".to_owned())
    }
}

/// macOS 辅助功能（Accessibility）权限状态；其余平台恒返回 `true`。
#[allow(dead_code)]
pub fn is_accessibility_trusted() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos::is_accessibility_trusted()
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// 当前是否为 Linux Wayland 会话。
#[allow(dead_code)]
pub fn is_wayland_session() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// 请求 macOS 辅助功能权限弹窗并在未授权时打开系统设置页；其余平台返回 `Ok(true)`。
pub fn request_accessibility_permission() -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        macos::request_accessibility_permission()
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(true)
    }
}

/// 以条目默认/匹配关联序列触发自动输入。
pub fn trigger(app: &mut KeyVaultApp, item_id: &str) {
    trigger_with_sequence(app, item_id, None);
}

/// 以可选显式序列覆盖触发自动输入（确认弹窗或窗口关联规则命中时使用）。
pub fn trigger_with_sequence(
    app: &mut KeyVaultApp,
    item_id: &str,
    sequence_override: Option<&str>,
) {
    let lock_epoch = app.lock_epoch;
    let target = window::take_last_target(lock_epoch);
    let Some(vault) = app.vault.as_ref() else {
        app.toast_err("无法自动输入", "保险库未解锁");
        return;
    };
    let Some(item) = vault.item(item_id) else {
        app.toast_err("无法自动输入", "未找到指定条目");
        return;
    };
    if item.deleted {
        app.toast_err("无法自动输入", "回收站中的条目不支持自动输入");
        return;
    }
    if !keyvault_core::autotype_meta::is_enabled(item) {
        app.toast_err("自动输入已禁用", "该条目已关闭自动输入");
        return;
    }
    if vault
        .accounts
        .iter()
        .any(|acc| acc.id == item.account_id && acc.locked)
    {
        app.toast_err("账户已锁定", "请先解锁该条目所属账户后再自动输入");
        return;
    }
    if let Err(msg) = preflight_backend() {
        app.toast_err("自动输入不可用", msg);
        return;
    }
    let resolved_seq = sequence_override
        .map(str::to_owned)
        .unwrap_or_else(|| window::resolve_sequence_for_target(item, target.as_ref()).0);
    let tokens = match parse_sequence(&resolved_seq) {
        Ok(tokens) => tokens,
        Err(err) => {
            app.toast_err("自动输入序列错误", err);
            return;
        }
    };
    let steps = match resolve_steps(&tokens, item) {
        Ok(steps) => steps,
        Err(err) => {
            app.toast_err("自动输入序列错误", err);
            return;
        }
    };
    if !steps
        .iter()
        .any(|s| matches!(s, TypeStep::Text(t) if !t.is_empty()))
    {
        app.toast_err("无可用内容", "该条目没有可自动输入的用户名、密码或字段");
        return;
    }
    let name = item.name.clone();
    let body = if target.is_some() {
        format!("正在切回目标窗口并自动输入「{name}」")
    } else {
        format!("将在 {SETTLE_DELAY_MS}ms 后自动输入「{name}」，请切换至目标输入框")
    };
    app.push_toast(ToastTone::Info, "即将自动输入", body);
    let epoch = cancel_active();
    std::thread::spawn(move || {
        if let Err(err) = execute_with_guards(&steps, target.as_ref(), epoch) {
            eprintln!("[keyvault] 自动输入中止：{err}");
        }
    });
}

#[cfg(target_os = "macos")]
fn execute_with_guards(
    steps: &[TypeStep],
    target: Option<&window::WindowTarget>,
    epoch: u64,
) -> Result<(), String> {
    macos::execute_with_guards(steps, target, epoch)
}

#[cfg(windows)]
fn execute_with_guards(
    steps: &[TypeStep],
    target: Option<&window::WindowTarget>,
    epoch: u64,
) -> Result<(), String> {
    windows::execute_with_guards(steps, target, epoch)
}

#[cfg(target_os = "linux")]
fn execute_with_guards(
    steps: &[TypeStep],
    target: Option<&window::WindowTarget>,
    epoch: u64,
) -> Result<(), String> {
    linux::execute_with_guards(steps, target, epoch)
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
fn execute_with_guards(
    _steps: &[TypeStep],
    _target: Option<&window::WindowTarget>,
    _epoch: u64,
) -> Result<(), String> {
    Err("当前平台暂不支持自动输入".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_epoch_stops_interruptible_sleep() {
        let local = AtomicU64::new(1);
        assert!(sleep_interruptible_with(15, &local, 1, || true));
        local.fetch_add(1, Ordering::SeqCst);
        assert!(!sleep_interruptible_with(100, &local, 1, || true));
        let e1 = cancel_active();
        let e2 = cancel_active();
        assert!(e2 > e1 && is_cancelled(e1));
    }

    #[test]
    fn focus_loss_stops_interruptible_sleep() {
        let local = AtomicU64::new(1);
        assert!(!sleep_interruptible_with(100, &local, 1, || false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn xdotool_script_handles_special_chars_and_new_keys() {
        let tokens = parse_sequence("{USERNAME}{TAB}p'\\-s{DEL}{ESC}{UP}{CLEARFIELD}{ENTER}").unwrap();
        let mut item = keyvault_core::model::VaultItem {
            id: "1".into(),
            account_id: "a".into(),
            name: "n".into(),
            username: "u".into(),
            password: keyvault_core::model::SecretString::new("p"),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: keyvault_core::model::ItemKind::Note,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: vec![],
            uri_match_modes: Default::default(),
            custom_icon: None,
        };
        let steps = resolve_steps(&tokens, &item).unwrap();
        let script = linux::build_xdotool_script(&steps);
        assert!(script.contains("key --clearmodifiers apostrophe"));
        assert!(script.contains("key --clearmodifiers backslash"));
        assert!(script.contains("key --clearmodifiers Delete"));
        assert!(script.contains("key --clearmodifiers Escape"));
        assert!(script.contains("key --clearmodifiers Up"));
        assert!(script.contains("ctrl+a BackSpace"));
        item.password = keyvault_core::model::SecretString::new("cleared");
    }
}

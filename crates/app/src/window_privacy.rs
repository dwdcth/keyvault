//! 窗口隐私保护（Wave 10 Track C / P1-17）：按 `cfg.allow_screenshots`
//! 控制主窗口是否可被截图 / 录屏捕获（默认禁止）。
//!
//! - **Windows**：`SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`
//!   （0x11）。经 `extern "system"` 直声明调用——app 的 `windows` crate
//!   依赖未启用 `Win32_Graphics_Gdi` feature 且本轮禁改 Cargo.toml，
//!   user32.dll 系统符号直连零新增依赖；
//! - **macOS**：`NSWindow.sharingType = NSWindowSharingNone`（0；恢复 =
//!   `NSWindowSharingReadOnly` 1）。经 `objc2` 运行时反射调用
//!   `NSApplication.sharedApplication` → `keyWindow` → `setSharingType:`
//!   （照 `biometric.rs` 的 msg_send 先例，无需 objc2-app-kit）；
//! - **Linux**：X11 / Wayland 无统一的"排除捕获"窗口属性，返回明确
//!   「窗口协议限制不支持」说明。
//!
//! 句柄来源：`ui.window_handle()`（cpui 重导出 winit raw-window-handle；
//! AppKit 形态给 `ns_view`，Win32 形态给 `hwnd`）。
//!
//! **接线说明（主控）**：本文件为纯模块——`main.rs` 的 `mod window_privacy;`
//! 声明由主控收口统一添加（Track C 无权改 main.rs）。建议在根视图每帧
//! 调用 `window_privacy::apply(ui, cfg.allow_screenshots)`（幂等；设置页
//! `settings_privacy.rs` 的开关已即时调用一次）。

use std::sync::atomic::{AtomicI8, AtomicUsize, Ordering};

use cpui::Ui;
use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};

/// `apply` 结果（设置页展示与测试断言用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyOutcome {
    /// 已阻止截图 / 录屏捕获。
    Blocked,
    /// 已允许捕获（WDA_NONE / SharingReadOnly）。
    Allowed,
    /// 当前平台 / 协议不支持（Linux 窗口协议限制）。
    #[allow(dead_code)]
    Unsupported(&'static str),
    /// 平台句柄暂不可用（无窗口期）——下一帧重试，非错误。
    NoWindow,
    /// 平台调用失败（错误文本；当前平台路径均返回成功态或 NoWindow，
    /// 保留变体供 macOS/Windows 真实失败路径使用）。
    #[allow(dead_code)]
    Failed(&'static str),
}

impl PrivacyOutcome {
    /// 人读说明（UI 徽章文案）。
    pub fn describe(self) -> &'static str {
        match self {
            Self::Blocked => "已阻止窗口被截图 / 录屏捕获",
            Self::Allowed => "已允许窗口被截图 / 录屏捕获",
            Self::Unsupported(_) => "Linux 窗口协议限制：X11 / Wayland 无统一的防截图窗口属性，请依赖系统锁屏与会话隐私控制",
            Self::NoWindow => "窗口句柄暂不可用，稍后自动重试",
            Self::Failed(_) => "平台防截图调用失败",
        }
    }
}

/// 最近一次生效的目标态（-1 = 未应用；0 = 禁止捕获；1 = 允许捕获）。
/// `apply` 幂等：目标态未变化时跳过平台调用。
static LAST_TARGET: AtomicI8 = AtomicI8::new(-1);
/// 最近一次生效的窗口句柄键（P0-1：最小化到托盘重开 / 窗口重建后句柄变化
/// → 即使目标态相同也必须重新应用，否则新窗口失去防截图保护）。
static LAST_HANDLE_KEY: AtomicUsize = AtomicUsize::new(0);

/// 窗口句柄的稳定键（Win32 用 `hwnd`、AppKit 用 `ns_view` 指针；Linux 等
/// 不支持平台恒 0——`Unsupported` 结果不依赖句柄）。
#[cfg_attr(not(any(windows, target_os = "macos")), allow(unused_variables))]
fn handle_key(raw: &RawWindowHandle) -> usize {
    #[cfg(windows)]
    if let RawWindowHandle::Win32(win32) = raw {
        return win32.hwnd.get() as usize;
    }
    #[cfg(target_os = "macos")]
    if let RawWindowHandle::AppKit(appkit) = raw {
        return appkit.ns_view.as_ptr() as usize;
    }
    0
}

/// 按配置应用窗口防截图（幂等，可每帧调用）。
///
/// P0-1：缓存 `(handle_key, target)` 二元组——目标态**或窗口句柄**任一变化
/// 才重新调用平台 API。失败结果同样入缓存（同句柄同目标不再逐帧重试，
/// 兼容旧版 Win10 不支持 `WDA_EXCLUDEFROMCAPTURE` 时的反复失败）；句柄
/// 重建（`NoWindow` 期后新窗口）或用户切换开关时自然重试。
pub fn apply(ui: &mut Ui<'_>, allow_screenshots: bool) -> PrivacyOutcome {
    let target: i8 = if allow_screenshots { 1 } else { 0 };
    let Ok(handle) = ui.window_handle() else {
        return PrivacyOutcome::NoWindow;
    };
    let raw = handle.as_raw();
    let key = handle_key(&raw);
    if LAST_TARGET.load(Ordering::Relaxed) == target
        && LAST_HANDLE_KEY.load(Ordering::Relaxed) == key
    {
        // 已在同一窗口上生效：返回既成状态（无平台往返）。
        return if allow_screenshots {
            PrivacyOutcome::Allowed
        } else {
            PrivacyOutcome::Blocked
        };
    }
    let outcome = apply_platform(&raw, allow_screenshots);
    if !matches!(outcome, PrivacyOutcome::NoWindow) {
        // NoWindow = 句柄尚不可用（下一帧重试）；其余结果（含 Failed /
        // Unsupported）都入缓存，避免同句柄同目标逐帧重打平台调用。
        LAST_TARGET.store(target, Ordering::Relaxed);
        LAST_HANDLE_KEY.store(key, Ordering::Relaxed);
    }
    outcome
}

/// 平台实现分发（句柄形态 → 平台调用）。
fn apply_platform(raw: &RawWindowHandle, allow: bool) -> PrivacyOutcome {
    #[cfg(windows)]
    if let RawWindowHandle::Win32(win32) = raw {
        let hwnd = win32.hwnd.get() as isize;
        let affinity = if allow { WDA_NONE } else { WDA_EXCLUDEFROMCAPTURE };
        return if unsafe { SetWindowDisplayAffinity(hwnd, affinity) } != 0 {
            if allow {
                PrivacyOutcome::Allowed
            } else {
                PrivacyOutcome::Blocked
            }
        } else {
            PrivacyOutcome::Failed("SetWindowDisplayAffinity 调用失败")
        };
    }
    #[cfg(target_os = "macos")]
    if let RawWindowHandle::AppKit(appkit) = raw {
        return set_macos_sharing_type(appkit.ns_view.as_ptr(), u64::from(allow) as usize);
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (raw, allow);
        PrivacyOutcome::Unsupported("linux")
    }
    // Windows / macOS 上句柄非预期形态（理论上不出现）：视作暂无窗口，
    // 下一帧重试。
    #[cfg(any(windows, target_os = "macos"))]
    {
        PrivacyOutcome::NoWindow
    }
}

// ============================ Windows ============================

#[cfg(windows)]
mod win {
    /// `WDA_NONE`：不排除（允许捕获）。
    pub const WDA_NONE: u32 = 0x0;
    /// `WDA_EXCLUDEFROMCAPTURE`：窗口对截图 / 录屏工具不可见（Win10 2004+）。
    pub const WDA_EXCLUDEFROMCAPTURE: u32 = 0x11;

    #[link(name = "user32")]
    unsafe extern "system" {
        /// user32.dll `SetWindowDisplayAffinity`（BOOL 返回，非 0 = 成功）。
        pub fn SetWindowDisplayAffinity(hwnd: isize, dw_affinity: u32) -> i32;
    }
}
#[cfg(windows)]
use win::{WDA_EXCLUDEFROMCAPTURE, WDA_NONE, SetWindowDisplayAffinity};

// ============================ macOS ============================

/// 经 objc2 运行时消息设置 keyWindow 的 `sharingType`。
///
/// `sharing`: `NSWindowSharingNone = 0`（禁止）/ `NSWindowSharingReadOnly = 1`
/// （允许，屏幕共享与录屏可读）。`ns_view` 为 raw-window-handle 的 AppKit
/// 视图指针；空指针 / 无窗口 → [`PrivacyOutcome::NoWindow`]。
#[cfg(target_os = "macos")]
fn set_macos_sharing_type(ns_view: *mut core::ffi::c_void, sharing: usize) -> PrivacyOutcome {
    use objc2::msg_send;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::AnyObject;
    if ns_view.is_null() {
        return PrivacyOutcome::NoWindow;
    }
    // 照 biometric.rs 先例：autoreleasepool 包裹 + 对象经
    // Option<Retained<AnyObject>> 承载（objc2 0.6 msg_send! 返回 Retained）。
    autoreleasepool(|_| unsafe {
        let view: &AnyObject = &*(ns_view as *const AnyObject);
        let window: Option<Retained<AnyObject>> = msg_send![view, window];
        let Some(window) = window else {
            return PrivacyOutcome::NoWindow;
        };
        let _: () = msg_send![&*window, setSharingType: sharing];
        if sharing == 0 {
            PrivacyOutcome::Blocked
        } else {
            PrivacyOutcome::Allowed
        }
    })
}

/// 平台能力说明（设置页静态文案，不触发调用）。
pub fn platform_note() -> &'static str {
    if cfg!(windows) {
        "Windows：SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)，截图 / 录屏工具将看不到本窗口"
    } else if cfg!(target_os = "macos") {
        "macOS：NSWindow.sharingType = None，屏幕共享与录屏不采集本窗口"
    } else {
        "Linux：X11 / Wayland 无统一防截图窗口属性（窗口协议限制），本开关在此平台仅作记录"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux 构建上：无窗口句柄的环境（离屏测试）返回 NoWindow /
    /// Unsupported 语义，且 describe 有中文说明（不 panic、不触平台调用）。
    #[test]
    fn outcome_descriptions_are_set() {
        assert!(PrivacyOutcome::Blocked.describe().contains("阻止"));
        assert!(PrivacyOutcome::Unsupported("").describe().contains("协议限制"));
        assert!(PrivacyOutcome::NoWindow.describe().contains("重试"));
    }

    #[test]
    fn platform_note_matches_build() {
        let note = platform_note();
        if cfg!(target_os = "linux") {
            assert!(note.contains("Linux"));
        } else if cfg!(windows) {
            assert!(note.contains("Windows"));
        } else {
            assert!(note.contains("macOS"));
        }
    }

    /// P0-1 回归：句柄键在 Linux（不支持平台）恒 0——缓存键不依赖具体
    /// 平台形态；`apply` 的幂等缓存按 `(handle_key, target)` 二元组判定。
    #[test]
    #[cfg(not(any(windows, target_os = "macos")))]
    fn handle_key_is_stable_zero_on_unsupported_platforms() {
        let raw = cpui::raw_window_handle::RawWindowHandle::Web(
            cpui::raw_window_handle::WebWindowHandle::new(42),
        );
        assert_eq!(handle_key(&raw), 0);
        assert_eq!(handle_key(&raw), 0, "同句柄键稳定（幂等缓存前提）");
    }
}

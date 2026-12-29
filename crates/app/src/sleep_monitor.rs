//! 休眠 / 系统锁屏检测器（Wave C P2-12；零新增依赖）。
//!
//! 两条互补路径均按边沿触发，每次休眠恢复或系统锁屏仅返回一次 `true`：
//! 1. **跨平台休眠 / 挂起检测**：比对 `(Instant, SystemTime)` 单调时钟与挂钟差值；
//!    `wall_elapsed.saturating_sub(mono_elapsed) > 15s` 视为发生系统休眠或挂起；
//! 2. **平台锁屏检测**：
//!    - Linux：懒启动单个后台守护线程，每 5 秒调用 `loginctl show-session` 查询
//!      `LockedHint`（无 `loginctl` 时静默退出，零 UI 线程阻塞）；
//!    - macOS：直连 `CoreGraphics::CGSessionCopyCurrentDictionary` 读取
//!      `CGSSessionScreenIsLocked`（2 秒节流）；
//!    - Windows：调用 `OpenInputDesktop(0, false, DESKTOP_SWITCHDESKTOP)` 探测交互桌面
//!      是否可达（失败表示锁屏 / 安全桌面 / UAC；2 秒节流）。
//!
//! **接线说明（主控）**：
//! - `main.rs` 添加 `mod sleep_monitor;`
//! - `app_run_poll.rs::tick` 无条件调用 `crate::sleep_monitor::poll_lock_needed()`
//!   （使快照与锁屏边沿始终保持最新），返回 `true` 且 `app.cfg.lock_on_sleep && !app.locked`
//!   时执行 `app.lock_now()`。

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

/// 挂钟相对单调时钟超前阈值（超过视为发生休眠 / 挂起）。
const SLEEP_JUMP_THRESHOLD: Duration = Duration::from_secs(15);

/// 轻量原生锁屏轮询节流间隔（macOS / Windows）。
#[cfg(any(target_os = "macos", windows))]
const PLATFORM_PROBE_INTERVAL: Duration = Duration::from_secs(2);

/// Linux `loginctl` 后台探测间隔。
#[cfg(target_os = "linux")]
const LINUX_PROBE_INTERVAL: Duration = Duration::from_secs(5);

struct MonitorState {
    last_clock: Option<(Instant, SystemTime)>,
    #[cfg(any(target_os = "macos", windows))]
    was_screen_locked: bool,
    #[cfg(any(target_os = "macos", windows))]
    last_lock_probe: Option<Instant>,
}

impl MonitorState {
    const fn new() -> Self {
        Self {
            last_clock: None,
            #[cfg(any(target_os = "macos", windows))]
            was_screen_locked: false,
            #[cfg(any(target_os = "macos", windows))]
            last_lock_probe: None,
        }
    }
}

static STATE: Mutex<MonitorState> = Mutex::new(MonitorState::new());

/// 纯函数：判断挂钟与单调时钟差值是否越过休眠阈值。
pub fn is_sleep_jump(mono_elapsed: Duration, wall_elapsed: Duration) -> bool {
    wall_elapsed.saturating_sub(mono_elapsed) > SLEEP_JUMP_THRESHOLD
}

/// 纯函数：锁屏状态从「未锁」跃迁至「已锁」的边沿判定（每次锁屏仅触发一次）。
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows, test)),
    allow(dead_code)
)]
fn update_lock_edge(prev_locked: bool, curr_locked: bool) -> bool {
    !prev_locked && curr_locked
}

/// 解析 `loginctl show-session <id> -p LockedHint --value` 输出。
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_loginctl_locked_hint(stdout: &str) -> bool {
    stdout.trim().eq_ignore_ascii_case("yes")
}

/// 轮询是否检测到新的系统休眠恢复或锁屏边沿（返回一次 `true` 后自动复位）。
pub fn poll_lock_needed() -> bool {
    let now_mono = Instant::now();
    let now_wall = SystemTime::now();
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());

    let sleep_edge = match state.last_clock {
        Some((prev_mono, prev_wall)) => {
            let mono_elapsed = now_mono.saturating_duration_since(prev_mono);
            let wall_elapsed = now_wall.duration_since(prev_wall).unwrap_or(Duration::ZERO);
            is_sleep_jump(mono_elapsed, wall_elapsed)
        }
        None => false,
    };
    state.last_clock = Some((now_mono, now_wall));

    let screen_edge = poll_platform_lock_edge(&mut state, now_mono);
    sleep_edge || screen_edge
}

#[cfg(target_os = "linux")]
fn poll_platform_lock_edge(_state: &mut MonitorState, _now_mono: Instant) -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Once;

    static START_ONCE: Once = Once::new();
    static LOCK_EDGE_PENDING: AtomicBool = AtomicBool::new(false);

    START_ONCE.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("kv-sleep-monitor".to_owned())
            .spawn(|| {
                let session = std::env::var("XDG_SESSION_ID")
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "auto".to_owned());
                let mut prev_locked = false;
                loop {
                    let output = std::process::Command::new("loginctl")
                        .args(["show-session", &session, "-p", "LockedHint", "--value"])
                        .stdin(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .output();
                    match output {
                        Ok(out) if out.status.success() => {
                            let curr =
                                parse_loginctl_locked_hint(&String::from_utf8_lossy(&out.stdout));
                            if update_lock_edge(prev_locked, curr) {
                                LOCK_EDGE_PENDING.store(true, Ordering::Release);
                            }
                            prev_locked = curr;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                        _ => {}
                    }
                    std::thread::sleep(LINUX_PROBE_INTERVAL);
                }
            });
    });

    LOCK_EDGE_PENDING.swap(false, Ordering::AcqRel)
}

#[cfg(any(target_os = "macos", windows))]
fn poll_platform_lock_edge(state: &mut MonitorState, now_mono: Instant) -> bool {
    let due = state
        .last_lock_probe
        .is_none_or(|t| now_mono.saturating_duration_since(t) >= PLATFORM_PROBE_INTERVAL);
    if !due {
        return false;
    }
    state.last_lock_probe = Some(now_mono);
    let curr = is_screen_locked();
    let edge = update_lock_edge(state.was_screen_locked, curr);
    state.was_screen_locked = curr;
    edge
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn poll_platform_lock_edge(_state: &mut MonitorState, _now_mono: Instant) -> bool {
    false
}

#[cfg(target_os = "macos")]
fn is_screen_locked() -> bool {
    use core::ffi::{c_char, c_void};

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> *const c_void;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(
            alloc: *const c_void,
            c_str: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
        fn CFBooleanGetValue(boolean: *const c_void) -> u8;
        fn CFGetTypeID(cf: *const c_void) -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFRelease(cf: *const c_void);
    }

    // SAFETY: CoreGraphics / CoreFoundation C 接口；按 Copy/Create 规则成对 CFRelease。
    unsafe {
        let dict = CGSessionCopyCurrentDictionary();
        if dict.is_null() {
            return false;
        }
        let key = CFStringCreateWithCString(
            core::ptr::null(),
            c"CGSSessionScreenIsLocked".as_ptr(),
            K_CF_STRING_ENCODING_UTF8,
        );
        let locked = if key.is_null() {
            false
        } else {
            let val = CFDictionaryGetValue(dict, key);
            let res = !val.is_null()
                && CFGetTypeID(val) == CFBooleanGetTypeID()
                && CFBooleanGetValue(val) != 0;
            CFRelease(key);
            res
        };
        CFRelease(dict);
        locked
    }
}

#[cfg(windows)]
fn is_screen_locked() -> bool {
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_SWITCHDESKTOP,
    };

    // SAFETY: 探测当前交互式输入桌面可达性；失败表示锁屏、Winlogon 安全桌面或 UAC。
    unsafe {
        match OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_SWITCHDESKTOP) {
            Ok(hdesk) => {
                let _ = CloseDesktop(hdesk);
                false
            }
            Err(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_sleep_jump_respects_threshold_and_backward_clock() {
        assert!(!is_sleep_jump(Duration::from_secs(1), Duration::from_secs(1)));
        assert!(!is_sleep_jump(Duration::from_secs(1), Duration::from_secs(16)));
        assert!(is_sleep_jump(Duration::from_secs(1), Duration::from_secs(17)));
        assert!(!is_sleep_jump(Duration::from_secs(10), Duration::ZERO));
        assert!(is_sleep_jump(Duration::from_secs(2), Duration::from_secs(3600)));
    }

    #[test]
    fn lock_edge_triggers_once_per_transition() {
        assert!(!update_lock_edge(false, false));
        assert!(update_lock_edge(false, true));
        assert!(!update_lock_edge(true, true));
        assert!(!update_lock_edge(true, false));
    }

    #[test]
    fn parse_loginctl_locked_hint_accepts_yes_only() {
        assert!(parse_loginctl_locked_hint("yes\n"));
        assert!(parse_loginctl_locked_hint("YES"));
        assert!(!parse_loginctl_locked_hint("no\n"));
        assert!(!parse_loginctl_locked_hint(""));
    }
}

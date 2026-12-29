//! Auto-Type 活动窗口捕获、恢复聚焦与窗口标题匹配（P1-26，挂载为 `autotype::window`）。
//!
//! 隐私红线：窗口标题仅在内存用于匹配与排序，**严禁写入日志、错误输出或遥测**。

use std::collections::HashSet;
use std::sync::Mutex;

use keyvault_core::model::{ItemKind, Vault, VaultItem};

use crate::app::KeyVaultApp;

/// 待恢复聚焦的活动窗口快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowTarget {
    /// 窗口标题（仅内存使用，禁止记录到日志）。
    pub title: String,
    /// 平台原生句柄/标识（X11 窗口 ID / macOS PID / Windows HWND）。
    pub native_id: String,
}

/// 最近一次全局热键捕获的活动窗口（解锁后 / 快搜选定后一次性消费）。
static LAST_TARGET: Mutex<Option<WindowTarget>> = Mutex::new(None);

fn lock_target() -> std::sync::MutexGuard<'static, Option<WindowTarget>> {
    LAST_TARGET.lock().unwrap_or_else(|e| e.into_inner())
}

/// 写入最近捕获的活动窗口。
pub fn set_last_target(target: WindowTarget) {
    *lock_target() = Some(target);
}

/// 取出并清空最近捕获的活动窗口。
pub fn take_last_target() -> Option<WindowTarget> {
    lock_target().take()
}

/// 清空最近捕获的活动窗口（取消搜索 / 锁定时调用）。
pub fn clear_last_target() {
    *lock_target() = None;
}

/// 只读窥视最近捕获的非空窗口标题（用于 Quick Search 排序）。
pub fn peek_last_title() -> Option<String> {
    lock_target()
        .as_ref()
        .map(|t| t.title.clone())
        .filter(|s| !s.trim().is_empty())
}

/// 捕获当前前台活动窗口（必须在唤起 KeyVault 主窗之前调用）。
pub fn capture_foreground() -> Option<WindowTarget> {
    capture_platform()
}

/// 将焦点切回此前捕获的目标窗口（失败时调用方回退延时等待）。
pub fn refocus(target: &WindowTarget) -> bool {
    if target.native_id.trim().is_empty() {
        return false;
    }
    refocus_platform(target)
}

/// 全局 Auto-Type 热键处理入口：
/// 1. 唤起主窗前先捕获前台窗口；
/// 2. 开启 `auto_type_direct_match` 且已解锁时，若存在唯一非 reprompt 匹配项则直接输入；
/// 3. 否则暂存目标窗口、唤起主窗并进入 Quick Search 的 Auto-Type 模式。
pub fn handle_auto_type_hotkey(app: &mut KeyVaultApp) {
    let target = capture_foreground();
    let direct_match_id = if app.cfg.auto_type_direct_match && !app.locked {
        target
            .as_ref()
            .zip(app.vault.as_ref())
            .and_then(|(t, vault)| unique_direct_match(vault, &t.title))
            .map(|i| i.id.clone())
    } else {
        None
    };
    if let (Some(t), Some(item_id)) = (target.as_ref(), direct_match_id) {
        set_last_target(t.clone());
        super::trigger(app, &item_id);
        return;
    }
    match target {
        Some(t) => set_last_target(t),
        None => clear_last_target(),
    }
    app.request_open_main(None);
    crate::views::quick_search::trigger_auto_type();
}

/// 按活动窗口标题匹配条目（大小写不敏感；跳过已删除与已锁定账户条目）。
#[cfg(test)]
pub fn match_item_for_window<'a>(vault: &'a Vault, title: &str) -> Option<&'a VaultItem> {
    let title_lower = title.trim().to_lowercase();
    if title_lower.is_empty() {
        return None;
    }
    let locked_accounts = locked_account_ids(vault);
    vault
        .items
        .iter()
        .filter(|item| !item.deleted && !locked_accounts.contains(item.account_id.as_str()))
        .filter_map(|item| {
            let (tier, match_len) = window_match_score(item, &title_lower)?;
            let is_login = matches!(item.kind, ItemKind::Login(_));
            Some(((tier, match_len, is_login, !item.username.is_empty(), item.updated_at), item))
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, item)| item)
}

/// 唯一直接匹配：仅当最高分 `(tier, match_len)` 唯一且非 reprompt 且可自动输入时返回。
pub fn unique_direct_match<'a>(vault: &'a Vault, title: &str) -> Option<&'a VaultItem> {
    let title_lower = title.trim().to_lowercase();
    if title_lower.is_empty() {
        return None;
    }
    let locked_accounts = locked_account_ids(vault);
    let mut best: Option<((u8, usize), &'a VaultItem, usize)> = None;
    for item in &vault.items {
        if item.deleted || locked_accounts.contains(item.account_id.as_str()) {
            continue;
        }
        let Some(score) = window_match_score(item, &title_lower) else {
            continue;
        };
        match &mut best {
            Some((best_score, best_item, count)) if score > *best_score => {
                *best_score = score;
                *best_item = item;
                *count = 1;
            }
            Some((best_score, _, count)) if score == *best_score => {
                *count += 1;
            }
            None => best = Some((score, item, 1)),
            _ => {}
        }
    }
    let (_, item, count) = best?;
    let autotypable = matches!(item.kind, ItemKind::Login(_)) || !item.password.is_empty();
    (count == 1 && !item.reprompt && autotypable).then_some(item)
}

/// 供 Quick Search 排序使用的匹配分（`(tier, match_len)`；不匹配返回 `(0, 0)`）。
pub fn match_score_key(item: &VaultItem, title: &str) -> (u8, usize) {
    let title_lower = title.trim().to_lowercase();
    if title_lower.is_empty() {
        return (0, 0);
    }
    window_match_score(item, &title_lower).unwrap_or((0, 0))
}

fn locked_account_ids(vault: &Vault) -> HashSet<&str> {
    vault
        .accounts
        .iter()
        .filter(|acc| acc.locked)
        .map(|acc| acc.id.as_str())
        .collect()
}

fn window_match_score(item: &VaultItem, title_lower: &str) -> Option<(u8, usize)> {
    let mut best: Option<(u8, usize)> = None;
    let name = item.name.trim().to_lowercase();
    if !name.is_empty() {
        if title_lower == name {
            best = best.max(Some((3, name.len())));
        } else if title_lower.contains(&name) {
            best = best.max(Some((2, name.len())));
        }
    }
    for raw_url in &item.urls {
        if let Some(host) = extract_host_lower(raw_url) {
            if title_lower.contains(&host) {
                best = best.max(Some((2, host.len())));
            }
            if let Some(stripped) = host.strip_prefix("www.")
                && stripped.contains('.')
                && title_lower.contains(stripped)
            {
                best = best.max(Some((2, stripped.len())));
            }
        }
    }
    best
}

fn extract_host_lower(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok().or_else(|| {
        if !trimmed.contains("://") && !trimmed.contains(' ') && trimmed.contains('.') {
            url::Url::parse(&format!("https://{trimmed}")).ok()
        } else {
            None
        }
    })?;
    parsed.host_str().filter(|h| !h.is_empty()).map(|h| h.to_ascii_lowercase())
}

// ===== 平台实现 =====

#[cfg(target_os = "linux")]
fn is_wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

#[cfg(target_os = "linux")]
fn run_xdotool_timeout(bin: &str, args: &[&str], timeout: std::time::Duration) -> Option<String> {
    use std::io::Read as _;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return None;
                }
                let mut out = String::new();
                child.stdout.take()?.read_to_string(&mut out).ok()?;
                return Some(out);
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn capture_platform() -> Option<WindowTarget> {
    if is_wayland_session() {
        return None;
    }
    let bin = crate::platform::probe_tool(&["xdotool"])?;
    let timeout = std::time::Duration::from_millis(800);
    let raw_id = run_xdotool_timeout(&bin, &["getactivewindow"], timeout)?;
    let id = raw_id.trim();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let title = run_xdotool_timeout(&bin, &["getwindowname", id], timeout)
        .map(|s| s.trim_end_matches(['\r', '\n']).to_owned())
        .unwrap_or_default();
    Some(WindowTarget { title, native_id: id.to_owned() })
}

#[cfg(target_os = "linux")]
fn refocus_platform(target: &WindowTarget) -> bool {
    if is_wayland_session() {
        return false;
    }
    let id = target.native_id.trim();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(bin) = crate::platform::probe_tool(&["xdotool"]) else {
        return false;
    };
    run_xdotool_timeout(
        &bin,
        &["windowactivate", "--sync", id],
        std::time::Duration::from_millis(800),
    )
    .is_some()
}

#[cfg(target_os = "macos")]
fn capture_platform() -> Option<WindowTarget> {
    use objc2::msg_send;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2_foundation::NSString;

    // SAFETY: 调用公开 AppKit NSWorkspace / NSRunningApplication 只读接口。
    autoreleasepool(|_| unsafe {
        let ws_cls = AnyClass::get(c"NSWorkspace")?;
        let ws: Option<Retained<AnyObject>> = msg_send![ws_cls, sharedWorkspace];
        let ws = ws?;
        let app: Option<Retained<AnyObject>> = msg_send![&*ws, frontmostApplication];
        let app = app?;
        let pid: i32 = msg_send![&*app, processIdentifier];
        if pid <= 0 || pid == std::process::id() as i32 {
            return None;
        }
        let name: Option<Retained<NSString>> = msg_send![&*app, localizedName];
        let title = name.map(|s| s.to_string()).unwrap_or_default();
        Some(WindowTarget { title, native_id: pid.to_string() })
    })
}

#[cfg(target_os = "macos")]
fn refocus_platform(target: &WindowTarget) -> bool {
    use objc2::msg_send;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::{AnyClass, AnyObject, Bool};

    let Ok(pid) = target.native_id.trim().parse::<i32>() else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: 调用公开 AppKit NSRunningApplication 激活接口（AllWindows | IgnoringOtherApps = 3）。
    autoreleasepool(|_| unsafe {
        let Some(cls) = AnyClass::get(c"NSRunningApplication") else {
            return false;
        };
        let app: Option<Retained<AnyObject>> =
            msg_send![cls, runningApplicationWithProcessIdentifier: pid];
        let Some(app) = app else {
            return false;
        };
        let ok: Bool = msg_send![&*app, activateWithOptions: 3_usize];
        ok.as_bool()
    })
}

#[cfg(windows)]
fn capture_platform() -> Option<WindowTarget> {
    use windows::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    };

    // SAFETY: 标准 Win32 前台窗口只读查询 API；缓冲长度按返回值 + 1 分配。
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == std::process::id() {
            return None;
        }
        let len = GetWindowTextLengthW(hwnd);
        let title = if len > 0 {
            let mut buf = vec![0u16; (len as usize) + 1];
            let copied = GetWindowTextW(hwnd, &mut buf);
            if copied > 0 {
                String::from_utf16_lossy(&buf[..copied as usize])
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        Some(WindowTarget { title, native_id: (hwnd.0 as isize).to_string() })
    }
}

#[cfg(windows)]
fn refocus_platform(target: &WindowTarget) -> bool {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{IsWindow, SetForegroundWindow};

    let Ok(raw) = target.native_id.trim().parse::<isize>() else {
        return false;
    };
    if raw == 0 {
        return false;
    }
    let hwnd = HWND(raw as *mut core::ffi::c_void);
    // SAFETY: 先校验 HWND 仍然有效，再请求恢复前台焦点。
    unsafe { IsWindow(Some(hwnd)).as_bool() && SetForegroundWindow(hwnd).as_bool() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn capture_platform() -> Option<WindowTarget> {
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn refocus_platform(_target: &WindowTarget) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use keyvault_core::model::{Account, AccountKind, LoginData, SecretString};

    fn make_item(id: &str, account_id: &str, name: &str, urls: Vec<&str>, ts: i64) -> VaultItem {
        let at = DateTime::from_timestamp(ts, 0).expect("timestamp");
        VaultItem {
            id: id.to_owned(),
            account_id: account_id.to_owned(),
            name: name.to_owned(),
            username: "alice".to_owned(),
            password: SecretString::new("s3cr3t"),
            urls: urls.into_iter().map(str::to_owned).collect(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: at,
            updated_at: at,
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    fn make_account(id: &str, locked: bool) -> Account {
        let at = Utc::now();
        Account {
            id: id.to_owned(),
            label: id.to_owned(),
            kind: AccountKind::Local,
            color_seed: 0,
            locked,
            created_at: at,
            updated_at: at,
            last_sync_at: None,
        }
    }

    #[test]
    fn window_matching_skips_deleted_and_locked_and_prefers_best() {
        let mut deleted = make_item("del", "open", "GitHub", vec!["https://github.com"], 999);
        deleted.deleted = true;
        let locked_item = make_item("lck", "locked", "GitHub", vec!["https://github.com"], 999);
        let short_item = make_item("git", "open", "Git", vec![], 100);
        let exact_host = make_item("gh", "open", "Code Host", vec!["https://www.github.com/login"], 200);
        let vault = Vault {
            accounts: vec![make_account("open", false), make_account("locked", true)],
            items: vec![deleted, locked_item, short_item, exact_host],
            ..Vault::default()
        };
        assert!(match_item_for_window(&vault, "   ").is_none());
        assert_eq!(match_item_for_window(&vault, "Sign in · github.com - Firefox").expect("host").id, "gh");
        assert_eq!(match_item_for_window(&vault, "CODE HOST Console").expect("name").id, "gh");
    }

    #[test]
    fn unique_direct_match_rejects_ambiguous_and_reprompt() {
        let gh1 = make_item("gh1", "open", "GitHub Work", vec!["https://github.com"], 100);
        let gh2 = make_item("gh2", "open", "GitHub Personal", vec!["https://github.com"], 200);
        let mut rp = make_item("rp", "open", "Vault Admin", vec!["https://admin.example.com"], 300);
        rp.reprompt = true;
        let vault = Vault {
            accounts: vec![make_account("open", false)],
            items: vec![gh1, gh2, rp],
            ..Vault::default()
        };
        assert!(unique_direct_match(&vault, "github.com - Browser").is_none(), "并列匹配不得直接输入");
        assert!(unique_direct_match(&vault, "Vault Admin").is_none(), "reprompt 条目不得直接输入");
        assert_eq!(unique_direct_match(&vault, "GitHub Work").expect("唯一精确").id, "gh1");
    }

    #[test]
    fn last_target_slot_roundtrip_and_clear() {
        clear_last_target();
        assert!(peek_last_title().is_none());
        set_last_target(WindowTarget { title: "Example".to_owned(), native_id: "42".to_owned() });
        assert_eq!(peek_last_title().as_deref(), Some("Example"));
        let taken = take_last_target().expect("target");
        assert_eq!(taken.native_id, "42");
        assert!(peek_last_title().is_none());
    }
}

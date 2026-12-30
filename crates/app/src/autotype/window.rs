//! Auto-Type 活动窗口捕获、TTL 纪元绑定的会话管理与通配符关联规则匹配。
//!
//! 隐私红线：窗口标题、app_id 与 app_name 仅在内存用于匹配与排序，**严禁写入日志**。

use std::collections::HashSet;
use std::sync::Mutex;

use keyvault_core::autotype_meta;
use keyvault_core::model::{ItemKind, Vault, VaultItem};

use crate::app::KeyVaultApp;

/// 捕获的窗口快照有效 TTL（60 秒后自动失效，防跨时段误输入到无关窗口）。
pub const SESSION_TTL_MS: u64 = 60_000;

/// 待恢复聚焦的活动窗口快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowTarget {
    /// 窗口标题（仅内存使用，禁止记录到日志）。
    pub title: String,
    /// 应用标识（macOS Bundle ID / Linux WM_CLASS / Windows 进程文件名）。
    pub app_id: String,
    /// 应用可读名称（macOS localizedName / Linux WM_CLASS 类名 / Windows 进程主干）。
    pub app_name: String,
    /// 平台原生句柄/标识（X11 Window ID / macOS PID / Windows HWND）。
    pub native_id: String,
    /// macOS `AXUIElement` 窗口绑定令牌（0 表示无子窗口绑定）。
    pub binding_token: u64,
    /// 捕获时间戳（Unix 毫秒）。
    pub captured_at_ms: u64,
    /// 捕获时的锁定纪元（锁库后旧快照自动失效）。
    pub lock_epoch: u64,
}

static LAST_TARGET: Mutex<Option<WindowTarget>> = Mutex::new(None);

fn lock_target() -> std::sync::MutexGuard<'static, Option<WindowTarget>> {
    LAST_TARGET.lock().unwrap_or_else(|e| e.into_inner())
}

/// 当前 Unix 毫秒时间戳。
pub fn now_ms() -> u64 {
    chrono::Utc::now().timestamp_millis().max(0) as u64
}

fn is_valid_for(target: &WindowTarget, current_epoch: u64, now: u64) -> bool {
    if target.lock_epoch != current_epoch {
        return false;
    }
    if target.captured_at_ms == 0 {
        return true;
    }
    now >= target.captured_at_ms && now.saturating_sub(target.captured_at_ms) <= SESSION_TTL_MS
}

/// 写入最近捕获的活动窗口。
pub fn set_last_target(target: WindowTarget) {
    *lock_target() = Some(target);
}

/// 取出并清空最近捕获的活动窗口（若已过期或纪元不符则丢弃并返回 `None`）。
pub fn take_last_target(current_epoch: u64) -> Option<WindowTarget> {
    let target = lock_target().take()?;
    is_valid_for(&target, current_epoch, now_ms()).then_some(target)
}

/// 只读窥视当前有效的活动窗口快照（失效时自动清空）。
pub fn peek_last_target(current_epoch: u64) -> Option<WindowTarget> {
    let mut guard = lock_target();
    let valid = guard
        .as_ref()
        .is_some_and(|t| is_valid_for(t, current_epoch, now_ms()));
    if !valid {
        *guard = None;
        return None;
    }
    guard.clone()
}

/// 只读窥视最近捕获的非空窗口标题。
pub fn peek_last_title() -> Option<String> {
    lock_target()
        .as_ref()
        .map(|t| {
            if !t.title.trim().is_empty() {
                t.title.clone()
            } else {
                t.app_name.clone()
            }
        })
        .filter(|s| !s.trim().is_empty())
}

/// 清空最近捕获的活动窗口（取消搜索 / 锁定时调用）。
pub fn clear_last_target() {
    *lock_target() = None;
    #[cfg(target_os = "macos")]
    super::macos::clear_window_bindings();
}

/// 捕获当前前台活动窗口并绑定当前锁定纪元。
pub fn capture_foreground(lock_epoch: u64) -> Option<WindowTarget> {
    let mut target = capture_platform()?;
    target.captured_at_ms = now_ms();
    target.lock_epoch = lock_epoch;
    Some(target)
}

/// 全局 Auto-Type 热键处理入口：
/// 1. 唤起主窗前捕获前台窗口（过滤 KeyVault 自身）；
/// 2. 开启 `auto_type_direct_match` 且已解锁时，若存在唯一非 reprompt 匹配项：
///    - 开启 `auto_type_always_confirm` 则打开未展开模板确认弹窗；
///    - 否则直接执行匹配序列；
/// 3. 否则进入 Quick Search 的 Auto-Type 模式。
pub fn handle_auto_type_hotkey(app: &mut KeyVaultApp) {
    let target = capture_foreground(app.lock_epoch);
    let direct = if app.cfg.auto_type_direct_match && !app.locked {
        target
            .as_ref()
            .zip(app.vault.as_ref())
            .and_then(|(t, vault)| {
                let item = unique_direct_match_target(vault, t)?;
                let (seq, matched_pat) = resolve_sequence_for_target(item, Some(t));
                Some((
                    item.id.clone(),
                    item.name.clone(),
                    item.username.clone(),
                    seq,
                    matched_pat,
                ))
            })
    } else {
        None
    };

    match target {
        Some(ref t) => set_last_target(t.clone()),
        None => clear_last_target(),
    }

    if let Some((item_id, name, username, seq, matched_pat)) = direct {
        if app.cfg.auto_type_always_confirm {
            app.request_open_main(None);
            crate::autotype_confirm::open(
                item_id,
                name,
                username,
                seq,
                matched_pat,
                target,
                app.lock_epoch,
            );
        } else {
            super::trigger_with_sequence(app, &item_id, Some(&seq));
        }
        return;
    }

    app.request_open_main(None);
    crate::views::quick_search::trigger_auto_type();
}

/// 解析目标窗口下的生效序列及命中的关联规则（无命中则回退条目默认序列）。
pub fn resolve_sequence_for_target(
    item: &VaultItem,
    target: Option<&WindowTarget>,
) -> (String, Option<String>) {
    if let Some(t) = target
        && let Some(assoc) =
            autotype_meta::matching_association(item, &t.title, &t.app_id, &t.app_name)
    {
        let seq = if assoc.sequence.trim().is_empty() {
            super::sequence_for_item(item)
        } else {
            assoc.sequence
        };
        return (seq, Some(assoc.window));
    }
    (super::sequence_for_item(item), None)
}

/// 唯一直接匹配（支持通配符关联规则优先，跳过禁用 / 删除 / 锁定账户 / reprompt 条目）。
pub fn unique_direct_match_target<'a>(
    vault: &'a Vault,
    target: &WindowTarget,
) -> Option<&'a VaultItem> {
    let locked = locked_account_ids(vault);
    let mut best: Option<((u8, usize), &'a VaultItem, usize)> = None;
    for item in &vault.items {
        if item.deleted
            || locked.contains(item.account_id.as_str())
            || !autotype_meta::is_enabled(item)
        {
            continue;
        }
        let score = match_score_for_target(item, target);
        if score.0 == 0 {
            continue;
        }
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

/// 供 Quick Search 排序使用的综合匹配分（tier 4 = 通配符关联命中，3..=1 = 标题/域名/名称）。
pub fn match_score_for_target(item: &VaultItem, target: &WindowTarget) -> (u8, usize) {
    if !autotype_meta::is_enabled(item) {
        return (0, 0);
    }
    if let Some(assoc) =
        autotype_meta::matching_association(item, &target.title, &target.app_id, &target.app_name)
    {
        let specificity = assoc
            .window
            .chars()
            .filter(|c| *c != '*' && *c != '?')
            .count();
        return (4, specificity);
    }
    let title_score = match_score_key(item, &target.title);
    if title_score.0 > 0 {
        return title_score;
    }
    if !target.app_name.trim().is_empty() {
        return match_score_key(item, &target.app_name);
    }
    (0, 0)
}

/// 仅基于标题字符串的匹配分（tier 3 = URL 完整主机，2 = 条目名，1 = 域名主干）。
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
    let mut consider = |tier: u8, len: usize| {
        if best.is_none_or(|b| (tier, len) > b) {
            best = Some((tier, len));
        }
    };
    let name = item.name.trim().to_lowercase();
    if name.chars().count() >= 2 && title_lower.contains(&name) {
        consider(2, name.len());
    }
    for raw_url in &item.urls {
        let Some(host) = extract_host(raw_url) else {
            continue;
        };
        if host.len() >= 3 && title_lower.contains(&host) {
            consider(3, host.len());
            continue;
        }
        if let Some(stem) = host
            .strip_prefix("www.")
            .unwrap_or(&host)
            .split('.')
            .next()
            .filter(|s| s.len() >= 3)
            && title_lower.contains(stem)
        {
            consider(1, stem.len());
        }
    }
    best
}

fn extract_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok().or_else(|| {
        if trimmed.contains("://") {
            None
        } else {
            url::Url::parse(&format!("https://{trimmed}")).ok()
        }
    })?;
    parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .map(|h| h.to_ascii_lowercase())
}

#[cfg(target_os = "macos")]
fn capture_platform() -> Option<WindowTarget> {
    super::macos::capture_foreground()
}

#[cfg(windows)]
fn capture_platform() -> Option<WindowTarget> {
    super::windows::capture_foreground()
}

#[cfg(target_os = "linux")]
fn capture_platform() -> Option<WindowTarget> {
    super::linux::capture_foreground()
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
fn capture_platform() -> Option<WindowTarget> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::autotype_meta::{AutoTypeAssociation, set_associations, set_enabled};
    use keyvault_core::model::{LoginData, SecretString};

    fn make_item(id: &str, name: &str, url: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "a".into(),
            name: name.into(),
            username: "u".into(),
            password: SecretString::new("pw"),
            urls: if url.is_empty() { vec![] } else { vec![url.into()] },
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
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
        }
    }

    #[test]
    fn association_beats_title_and_skips_disabled() {
        let mut vault = Vault::default();
        let mut a = make_item("1", "Corp SSO", "https://sso.example.com");
        set_associations(
            &mut a,
            &[AutoTypeAssociation {
                window: "*Internal Portal*".into(),
                sequence: "{PASSWORD}{ENTER}".into(),
            }],
        );
        let mut b = make_item("2", "Internal Portal", "");
        set_enabled(&mut b, false);
        vault.items.push(a);
        vault.items.push(b);

        let target = WindowTarget {
            title: "Internal Portal - Chrome".into(),
            ..Default::default()
        };
        let hit = unique_direct_match_target(&vault, &target).expect("应命中 a");
        assert_eq!(hit.id, "1");
        let (seq, pat) = resolve_sequence_for_target(hit, Some(&target));
        assert_eq!(seq, "{PASSWORD}{ENTER}");
        assert_eq!(pat.as_deref(), Some("*Internal Portal*"));
    }

    #[test]
    fn target_ttl_and_epoch_invalidation() {
        let fresh = WindowTarget {
            title: "ok".into(),
            captured_at_ms: now_ms(),
            lock_epoch: 5,
            ..Default::default()
        };
        assert!(is_valid_for(&fresh, 5, fresh.captured_at_ms + 1_000));
        assert!(!is_valid_for(&fresh, 6, fresh.captured_at_ms + 1_000));
        assert!(!is_valid_for(&fresh, 5, fresh.captured_at_ms + SESSION_TTL_MS + 1));
    }
}

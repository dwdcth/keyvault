//! 全局键盘交互中枢：平台键位提示、弹窗打开守卫、页内搜索聚焦桥、
//! 壳层快捷键分发与密码库跨页上下选中纯函数。

use std::sync::atomic::{AtomicBool, Ordering};

use cpui::{Shortcut, Ui};

use crate::app::{KeyVaultApp, Tab};
use crate::edit::{AddAccountDraft, AddAccountKind};

/// 全部弹窗与抽屉键名（任一打开时禁用全局/列表级单键快捷键，防串扰）。
const ALL_MODAL_KEYS: &[&str] = &[
    "edit_item",
    "add_account",
    "confirm_delete",
    "hotkey_help",
    "quick_search",
    "reprompt_verify",
    "browser_pair",
    "ssh_sign_approval",
    "bw_sync_pw",
    "bw_2fa",
    "bw_auth_requests",
    "sync_conflict",
    "kdbx_export",
    "kdbx_sync",
    "export_backup",
    "confirm_delete_account",
    "edit_account",
    "folders_manage",
    "preset_manage",
    "vault_bulk_purge_confirm",
    "passkey_delete_confirm",
    "sends_delete_confirm",
    "cloud_send_delete_confirm",
    "cloud_send_edit",
    "rules_restore_confirm",
];

/// 密码库页内搜索框的一次性聚焦触发槽（跨 shell 与 vault 作用域）。
static FOCUS_VAULT_SEARCH: AtomicBool = AtomicBool::new(false);

/// 平台感知的 Command 快捷键文案（macOS 显示 `⌘K`，其余显示 `Ctrl+K`）。
pub(crate) fn key_hint(key: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("⌘{key}")
    } else {
        format!("Ctrl+{key}")
    }
}

/// 平台感知的 Command+Shift 快捷键文案（macOS 显示 `⌘⇧C`，其余显示 `Ctrl+Shift+C`）。
pub(crate) fn shift_key_hint(key: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("⌘⇧{key}")
    } else {
        format!("Ctrl+Shift+{key}")
    }
}

/// 当前是否有任意弹窗或抽屉处于打开态。
pub(crate) fn any_modal_open(ui: &Ui<'_>) -> bool {
    ALL_MODAL_KEYS.iter().any(|k| ui.is_dialog_open(*k))
}

/// 弹窗打开或待打开（消除一次性触发标志置位后的单帧未门控窗口）。
fn any_modal_pending_or_open(app: &KeyVaultApp, ui: &Ui<'_>) -> bool {
    app.modal_edit_open
        || app.modal_add_account.is_some()
        || app.modal_confirm_delete.is_some()
        || app.modal_hotkeys_open
        || app.modal_export_open
        || app.bw_sync_target.is_some()
        || app.sync_conflicts.open
        || app.quick_search_trigger
        || any_modal_open(ui)
}

/// 请求下一帧/同帧聚焦密码库页内搜索框。
pub(crate) fn queue_focus_vault_search() {
    FOCUS_VAULT_SEARCH.store(true, Ordering::Relaxed);
}

/// 消费密码库搜索框聚焦请求（一次性语义）。
pub(crate) fn take_focus_vault_search() -> bool {
    FOCUS_VAULT_SEARCH.swap(false, Ordering::Relaxed)
}

/// 处理解锁态壳层全局快捷键（任一弹窗打开时直接跳过）。
pub(crate) fn handle_shell_shortcuts(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if app.locked || any_modal_pending_or_open(app, ui) {
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('k')) {
        app.quick_search_trigger = true;
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('f')) {
        if app.tab == Tab::Vault {
            queue_focus_vault_search();
        } else {
            app.quick_search_trigger = true;
        }
        return;
    }
    if app.tab == Tab::Vault && ui.shortcut_pressed(Shortcut::new('/')) {
        queue_focus_vault_search();
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('/'))
        || ui.shortcut_pressed(Shortcut::new('?'))
        || ui.shortcut_pressed(Shortcut::new('/').shift())
    {
        app.modal_hotkeys_open = true;
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('l')) {
        app.lock_now();
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('n')) {
        match app.tab {
            Tab::Vault => app.open_edit(None),
            Tab::Accounts => {
                app.modal_add_account = Some(AddAccountDraft {
                    label: String::new(),
                    kind: AddAccountKind::Local,
                });
            }
            Tab::Sends => super::sends::queue_focus_new(),
            Tab::Generator => super::generator::regenerate(app),
            _ => {}
        }
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('s')) && app.tab == Tab::Settings {
        app.apply_settings();
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('r')) {
        match app.tab {
            Tab::Generator => super::generator::regenerate(app),
            Tab::Watchtower => super::watchtower::spawn_scan(app, ui),
            _ => {}
        }
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('c').shift())
        && app.tab == Tab::Generator
        && !app.gen_result.is_empty()
    {
        let value = app.gen_result.clone();
        app.copy_secret(&value, "生成结果");
        return;
    }
    const TABS: [(char, Tab); 6] = [
        ('1', Tab::Vault),
        ('2', Tab::Generator),
        ('3', Tab::Watchtower),
        ('4', Tab::Sends),
        ('5', Tab::Accounts),
        ('6', Tab::Settings),
    ];
    for (ch, tab) in TABS {
        if ui.shortcut_pressed(Shortcut::command(ch)) {
            app.tab = tab;
            return;
        }
    }
}

/// 跨页上下移动列表选中项，返回 `(新选中 ID, 目标 0-based 页码)`。
pub(crate) fn step_selection(
    all_ids: &[&str],
    current: Option<&str>,
    current_page: usize,
    page_size: usize,
    delta: isize,
) -> Option<(String, usize)> {
    if all_ids.is_empty() {
        return None;
    }
    let next = match current.and_then(|id| all_ids.iter().position(|x| *x == id)) {
        Some(pos) => (pos as isize + delta).clamp(0, (all_ids.len() - 1) as isize) as usize,
        None => {
            if page_size == 0 {
                if delta >= 0 { 0 } else { all_ids.len() - 1 }
            } else {
                let start = (current_page.saturating_mul(page_size)).min(all_ids.len() - 1);
                let end = (start + page_size).min(all_ids.len());
                if delta >= 0 {
                    start
                } else {
                    end.saturating_sub(1)
                }
            }
        }
    };
    let next_page = next.checked_div(page_size).unwrap_or(0);
    Some((all_ids[next].to_owned(), next_page))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_selection_crosses_pages_and_clamps() {
        let ids: Vec<String> = (0..5).map(|i| format!("id-{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();

        // 空列表 → None。
        assert_eq!(step_selection(&[], None, 0, 2, 1), None);

        // 未选中时从当前页首 / 尾开始。
        assert_eq!(
            step_selection(&refs, None, 1, 2, 1),
            Some(("id-2".to_owned(), 1))
        );
        assert_eq!(
            step_selection(&refs, None, 1, 2, -1),
            Some(("id-3".to_owned(), 1))
        );

        // 跨页前进与后退。
        assert_eq!(
            step_selection(&refs, Some("id-1"), 0, 2, 1),
            Some(("id-2".to_owned(), 1))
        );
        assert_eq!(
            step_selection(&refs, Some("id-2"), 1, 2, -1),
            Some(("id-1".to_owned(), 0))
        );

        // 首尾钳制。
        assert_eq!(
            step_selection(&refs, Some("id-0"), 0, 2, -1),
            Some(("id-0".to_owned(), 0))
        );
        assert_eq!(
            step_selection(&refs, Some("id-4"), 2, 2, 1),
            Some(("id-4".to_owned(), 2))
        );

        // 选中 ID 被过滤移除（stale id）→ 退回当前页锚点。
        assert_eq!(
            step_selection(&refs, Some("stale-missing"), 1, 2, 1),
            Some(("id-2".to_owned(), 1))
        );
        assert_eq!(
            step_selection(&refs, Some("stale-missing"), 1, 2, -1),
            Some(("id-3".to_owned(), 1))
        );

        // page_size == 0（全部模式）。
        assert_eq!(
            step_selection(&refs, None, 0, 0, -1),
            Some(("id-4".to_owned(), 0))
        );
        assert_eq!(
            step_selection(&refs, Some("id-3"), 0, 0, 1),
            Some(("id-4".to_owned(), 0))
        );
    }

    #[test]
    fn focus_vault_search_is_one_shot() {
        let _ = take_focus_vault_search();
        assert!(!take_focus_vault_search());
        queue_focus_vault_search();
        assert!(take_focus_vault_search());
        assert!(!take_focus_vault_search());
    }

    #[test]
    fn key_hints_format_for_platform() {
        let hint = key_hint("K");
        let shint = shift_key_hint("C");
        if cfg!(target_os = "macos") {
            assert_eq!(hint, "⌘K");
            assert_eq!(shint, "⌘⇧C");
        } else {
            assert_eq!(hint, "Ctrl+K");
            assert_eq!(shint, "Ctrl+Shift+C");
        }
    }
}

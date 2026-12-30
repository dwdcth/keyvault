//! 全局键盘交互中枢：平台键位提示、弹窗打开守卫、页内搜索聚焦桥、
//! 壳层快捷键分发与密码库跨页上下选中纯函数。

use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(target_os = "macos"))]
use cpui::Key;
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
    "autotype_confirm",
    "reprompt_verify",
    "browser_pair",
    "browser_passkey",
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
    "lock_restore",
];

/// 密码库页内搜索框的一次性聚焦触发槽（跨 shell 与 vault 作用域）。
static FOCUS_VAULT_SEARCH: AtomicBool = AtomicBool::new(false);
/// 密码库页内文本框（搜索框 / 跳页框）当前是否持有键盘焦点。
static VAULT_TEXT_EDITING: AtomicBool = AtomicBool::new(false);

/// 记录密码库页内文本框焦点状态（供列表级 `Cmd/Ctrl+Z` 撤销快捷键避让）。
pub(crate) fn set_vault_text_editing(editing: bool) {
    VAULT_TEXT_EDITING.store(editing, Ordering::Relaxed);
}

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

/// 平台原生关闭窗口快捷键（macOS 为 `⌘W`，Windows/Linux 为 `Alt+F4`）。
pub(crate) fn close_window_shortcut() -> Shortcut {
    #[cfg(target_os = "macos")]
    {
        Shortcut::command('w')
    }
    #[cfg(not(target_os = "macos"))]
    {
        Shortcut::new(Key::F4).alt()
    }
}

/// 平台感知的关闭窗口快捷键展示文案。
pub(crate) fn close_window_key_hint() -> &'static str {
    if cfg!(target_os = "macos") {
        "⌘W"
    } else {
        "Alt+F4"
    }
}

/// 处理平台原生关闭窗口快捷键（统一走 `ui.request_close()`，完整触发
/// `App::close_requested` → 最小化到托盘 / macOS 隐藏 Dock / `lock_on_close`）。
pub(crate) fn handle_close_window_shortcut(ui: &mut Ui<'_>) -> bool {
    if ui.shortcut_pressed(close_window_shortcut()) {
        ui.request_close();
        true
    } else {
        false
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
        || app.browser.pending_pairing.is_some()
        || app.browser.pending_passkey.is_some()
        || app.quick_search_trigger
        || crate::autotype_confirm::is_pending()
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
            Tab::Vault | Tab::Totp => app.open_edit(None),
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
    const TABS: [(char, Tab); 7] = [
        ('1', Tab::Vault),
        ('2', Tab::Totp),
        ('3', Tab::Generator),
        ('4', Tab::Watchtower),
        ('5', Tab::Sends),
        ('6', Tab::Accounts),
        ('7', Tab::Settings),
    ];
    for (ch, tab) in TABS {
        if ui.shortcut_pressed(Shortcut::command(ch)) {
            app.tab = tab;
            return;
        }
    }
}

/// 密码库列表级撤销/重做（聚焦页内搜索/跳页框或弹窗打开时自动避让）。
pub(crate) fn handle_undo_redo_shortcuts(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if app.locked
        || app.tab != Tab::Vault
        || VAULT_TEXT_EDITING.load(Ordering::Relaxed)
        || any_modal_pending_or_open(app, ui)
    {
        return;
    }
    if ui.shortcut_pressed(Shortcut::command('z').shift())
        || ui.shortcut_pressed(Shortcut::command('y'))
    {
        crate::undo::perform_redo(app);
    } else if ui.shortcut_pressed(Shortcut::command('z')) {
        crate::undo::perform_undo(app);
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

    #[test]
    fn close_window_shortcut_requests_close_per_platform() {
        struct CloseApp(bool);
        impl cpui::App for CloseApp {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.0 |= handle_close_window_shortcut(ui);
            }
        }

        let sc = close_window_shortcut();
        if cfg!(target_os = "macos") {
            assert_eq!(sc, Shortcut::command('w'));
            assert_eq!(close_window_key_hint(), "⌘W");
        } else {
            assert_eq!(sc, Shortcut::new(Key::F4).alt());
            assert_eq!(close_window_key_hint(), "Alt+F4");
        }

        let mut target = cpui::Offscreen::new(320.0, 120.0, 1.0).expect("offscreen");
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut app = CloseApp(false);

        ctx.input.push_shortcut(sc);
        let out = ctx.frame(&mut target, &mut app);
        assert!(app.0);
        assert!(out.request_close, "必须经 request_close 触发 close_requested");
        assert!(!out.close_window, "不得绕过 close_requested 直接 close_window");

        // 非目标快捷键（非 macOS 下含 Ctrl+W，全平台含 Cmd/Ctrl+K）不得触发关闭。
        let unrelated = if cfg!(target_os = "macos") {
            Shortcut::command('k')
        } else {
            Shortcut::command('w')
        };
        app.0 = false;
        ctx.input.push_shortcut(unrelated);
        let out2 = ctx.frame(&mut target, &mut app);
        assert!(!app.0);
        assert!(!out2.request_close);
        assert!(!out2.close_window);
    }

    #[test]
    fn vault_text_editing_suppresses_list_undo_shortcut() {
        let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
        let item = app.vault.as_ref().unwrap().items[0].clone();
        let mut modified = item.clone();
        modified.name = "AfterEdit".to_owned();
        app.vault.as_mut().unwrap().items[0] = modified.clone();
        app.undo.record_item_change(
            "编辑条目",
            item.id.clone(),
            Some(item),
            Some(modified),
            None,
            None,
        );

        struct UndoHarness(crate::app::KeyVaultApp);
        impl cpui::App for UndoHarness {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                handle_undo_redo_shortcuts(&mut self.0, ui);
            }
        }
        let mut target = cpui::Offscreen::new(320.0, 120.0, 1.0).expect("offscreen");
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut h = UndoHarness(app);

        set_vault_text_editing(true);
        ctx.input.push_shortcut(Shortcut::command('z'));
        let _ = ctx.frame(&mut target, &mut h);
        assert!(h.0.undo.can_undo(), "聚焦文本框时不应消费列表级 Cmd+Z");
        assert_eq!(h.0.vault.as_ref().unwrap().items[0].name, "AfterEdit");

        set_vault_text_editing(false);
    }

    /// 自动扫描 views/ 下所有 `ui.dialog(...)` / `ui.sheet(...)` 键名（含常量引用），
    /// 确保没有遗漏登记在 `ALL_MODAL_KEYS` 中。
    #[test]
    fn all_view_dialog_keys_are_registered() {
        let views_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/views");
        let mut files = Vec::new();
        let mut stack = vec![views_dir];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read_dir") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    files.push(path);
                }
            }
        }
        let mut missing = Vec::new();
        for path in files {
            let text = std::fs::read_to_string(&path).expect("read_to_string");
            if text.contains("all_view_dialog_keys_are_registered") {
                continue;
            }
            let consts = collect_str_consts(&text);
            for key in extract_dialog_keys(&text, &consts) {
                if !ALL_MODAL_KEYS.contains(&key.as_str()) {
                    missing.push(format!("{}: {key}", path.display()));
                }
            }
        }
        assert!(missing.is_empty(), "未登记到 ALL_MODAL_KEYS 的弹窗键：{missing:?}");
    }

    fn collect_str_consts(text: &str) -> std::collections::HashMap<String, String> {
        let mut map = std::collections::HashMap::new();
        for line in text.lines() {
            let s = line.trim();
            let Some(rest) = s
                .strip_prefix("const ")
                .or_else(|| s.strip_prefix("pub const "))
                .or_else(|| s.strip_prefix("pub(crate) const "))
            else {
                continue;
            };
            let Some((lhs, rhs)) = rest.split_once(':') else { continue };
            let Some((_, val)) = rhs.split_once('=') else { continue };
            let val = val.trim().trim_end_matches(';').trim();
            if let Some(lit) = val.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                map.insert(lhs.trim().to_owned(), lit.to_owned());
            }
        }
        map
    }

    fn extract_dialog_keys(
        text: &str,
        consts: &std::collections::HashMap<String, String>,
    ) -> Vec<String> {
        let mut out = Vec::new();
        for needle in ["ui.dialog(", "ui.sheet("] {
            let mut rest = text;
            while let Some(pos) = rest.find(needle) {
                let after = &rest[pos + needle.len()..];
                rest = after;
                let Some(end) = after.find(')') else { break };
                let arg = after[..end].trim();
                if let Some(lit) = arg.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                    if !lit.is_empty() && !lit.contains("...") {
                        out.push(lit.to_owned());
                    }
                } else if let Some(val) = consts.get(arg) {
                    out.push(val.clone());
                }
            }
        }
        out
    }
}

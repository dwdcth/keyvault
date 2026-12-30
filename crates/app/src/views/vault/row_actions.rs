//! 密码库表格行内快捷动作与「复制为新条目」入口（从 `vault/mod.rs` 拆出，守行数红线）。
//!
//! 铁律：表格 `.show()` 闭包内仅收集 [`RowAction`]，退出闭包后统一由 [`dispatch`]
//! 执行；编辑与复制密码动作严格经过 `modals_reprompt::guard` 门控。

use chrono::Utc;
use cpui::Ui;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::views::modals_reprompt::{guard, PendingSecret};

/// 表格行延迟动作（在 `.show()` 闭包外统一派发）。
pub(super) enum RowAction {
    /// 选中条目打开详情。
    Select(String),
    /// 勾选/取消批量选择。
    ToggleBulk(String),
    /// 一键切换收藏星标。
    ToggleFavorite(String),
    /// 快捷复制用户名。
    CopyUsername(String),
    /// 快捷复制密码（受 reprompt 门控）。
    CopyPassword { id: String, reprompt: bool },
    /// 快捷复制 TOTP 验证码（受 reprompt 门控）。
    CopyTotp { id: String, reprompt: bool },
    /// 快捷编辑条目（受 reprompt 门控）。
    Edit { id: String, reprompt: bool },
    /// 移入回收站（经确认弹窗）。
    Trash(String),
    /// 从回收站恢复。
    Restore(String),
}

/// 将指定条目复制为新草稿并打开编辑弹窗（保留全部字段、清空 `editing_id`）。
pub(crate) fn open_duplicate(app: &mut KeyVaultApp, item_id: &str) {
    let Some(has_attachments) = app.item(Some(item_id)).map(|it| !it.attachments.is_empty()) else {
        return;
    };
    app.open_edit(Some(item_id));
    app.edit_draft.editing_id = None;
    let trimmed = app.edit_draft.name.trim_end();
    let suffix = if is_en() { " (copy)" } else { " (副本)" };
    let base = trimmed
        .strip_suffix(" (副本)")
        .or_else(|| trimmed.strip_suffix(" (copy)"))
        .unwrap_or(trimmed)
        .to_owned();
    app.edit_draft.name = if base.is_empty() {
        tr("副本").to_owned()
    } else {
        format!("{base}{suffix}")
    };
    app.edit_draft.password_confirm = app.edit_draft.password.clone();
    if has_attachments {
        app.push_toast(
            crate::toast_state::ToastTone::Info,
            tr("已复制为新草稿"),
            tr("原条目附件未自动复制，保存后可按需重新添加"),
        );
    }
}

/// 切换条目收藏并落盘（表格行与详情面板共用，保证 `updated_at` 与 `mark_dirty` 一致）。
pub(crate) fn toggle_favorite_and_save(app: &mut KeyVaultApp, id: &str) {
    let before = app.item(Some(id)).cloned();
    if apply_toggle_favorite(app, id) {
        let after = app.item(Some(id)).cloned();
        if let Err(e) = app.save_vault() {
            app.toast_err(tr("保存失败"), e.to_string());
        } else {
            let sel = app.vault_selected.clone();
            app.undo.record_item_change("切换收藏", id.to_owned(), before, after, sel.clone(), sel);
        }
    }
}

/// 恢复回收站条目并落盘（表格行与详情面板共用）。
pub(super) fn restore_and_save(app: &mut KeyVaultApp, id: &str) {
    let before = app.item(Some(id)).cloned();
    if apply_restore(app, id) {
        let after = app.item(Some(id)).cloned();
        if let Err(e) = app.save_vault() {
            app.toast_err(tr("保存失败"), e.to_string());
        } else {
            let sel = app.vault_selected.clone();
            app.undo.record_item_change("恢复条目", id.to_owned(), before, after, sel.clone(), sel);
            crate::views::accounts_sync::queue_remote_restore(app, &[id.to_owned()]);
            app.toast_ok(tr("已恢复"), tr("条目已移回密码库"));
        }
        app.refresh_watchtower();
    }
}

/// 派发单条表格行延迟动作。
pub(super) fn dispatch(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    action: RowAction,
    bulk_sel: &mut Vec<String>,
) {
    match action {
        RowAction::Select(id) => {
            app.vault_selected = Some(id);
            app.set_reveal_pw(false);
        }
        RowAction::ToggleBulk(id) => match bulk_sel.iter().position(|x| *x == id) {
            Some(pos) => {
                bulk_sel.remove(pos);
            }
            None => bulk_sel.push(id),
        },
        RowAction::ToggleFavorite(id) => toggle_favorite_and_save(app, &id),
        RowAction::CopyUsername(id) => {
            let username = app
                .item(Some(id.as_str()))
                .map(|it| it.username.clone())
                .unwrap_or_default();
            if !username.is_empty() {
                app.copy_secret(&username, tr("用户名"));
            }
        }
        RowAction::CopyPassword { id, reprompt } => {
            if guard(ui, app, &id, reprompt, PendingSecret::CopyPassword) {
                let pw = app
                    .item(Some(id.as_str()))
                    .map(|it| it.password.as_str().to_owned());
                if let Some(pw) = pw {
                    app.copy_secret(&pw, tr("密码"));
                }
            }
        }
        RowAction::CopyTotp { id, reprompt } => {
            if guard(ui, app, &id, reprompt, PendingSecret::CopyTotp) {
                let now = chrono::Utc::now().timestamp().max(0) as u64;
                let code = app
                    .item(Some(id.as_str()))
                    .and_then(|it| it.totp.as_ref())
                    .map(|cfg| keyvault_core::totp::code(cfg, now));
                if let Some(code) = code {
                    app.copy_secret(&code, tr("动态验证码"));
                }
            }
        }
        RowAction::Edit { id, reprompt } => {
            if guard(ui, app, &id, reprompt, PendingSecret::EditItem) {
                app.open_edit(Some(&id));
            }
        }
        RowAction::Trash(id) => {
            app.modal_confirm_delete = Some(id);
        }
        RowAction::Restore(id) => restore_and_save(app, &id),
    }
}

/// 切换条目收藏并标记 Bitwarden 同步脏位（供测试直接断言）。
fn apply_toggle_favorite(app: &mut KeyVaultApp, id: &str) -> bool {
    let Some(vault) = app.vault.as_mut() else {
        return false;
    };
    let Some(item) = vault.item_mut(id) else {
        return false;
    };
    item.favorite = !item.favorite;
    item.updated_at = Utc::now();
    keyvault_core::bitwarden::sync::mark_dirty(vault, id);
    true
}

/// 恢复回收站条目并标记 Bitwarden 同步脏位（供测试直接断言）。
fn apply_restore(app: &mut KeyVaultApp, id: &str) -> bool {
    let Some(vault) = app.vault.as_mut() else {
        return false;
    };
    let Some(item) = vault.item_mut(id) else {
        return false;
    };
    item.deleted = false;
    item.deleted_at = None;
    item.updated_at = Utc::now();
    keyvault_core::bitwarden::sync::mark_dirty(vault, id);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Tab;

    #[test]
    fn open_duplicate_creates_fresh_draft_copy() {
        let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
        let orig_id = app.vault.as_ref().unwrap().items[0].id.clone();
        let orig_name = app.vault.as_ref().unwrap().items[0].name.clone();
        let orig_pw = app.vault.as_ref().unwrap().items[0]
            .password
            .as_str()
            .to_owned();

        open_duplicate(&mut app, &orig_id);
        assert!(app.modal_edit_open);
        assert_eq!(app.edit_draft.editing_id, None);
        assert_eq!(app.edit_draft.name, format!("{orig_name} (副本)"));
        assert_eq!(app.edit_draft.password, orig_pw);
        assert_eq!(app.edit_draft.password_confirm, orig_pw);

        // 已带「 (副本)」后缀的条目再次复制时不无限叠加。
        app.item_mut(&orig_id).unwrap().name = format!("{orig_name} (副本)");
        open_duplicate(&mut app, &orig_id);
        assert_eq!(app.edit_draft.name, format!("{orig_name} (副本)"));
    }

    #[test]
    fn toggle_favorite_and_restore_update_item_and_timestamp() {
        let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        let before_fav = app.item(Some(&id)).unwrap().favorite;
        let past = Utc::now() - chrono::Duration::days(1);
        app.item_mut(&id).unwrap().updated_at = past;

        assert!(apply_toggle_favorite(&mut app, &id));
        let item = app.item(Some(&id)).unwrap();
        assert_eq!(item.favorite, !before_fav);
        assert!(item.updated_at > past);

        app.item_mut(&id).unwrap().deleted = true;
        app.item_mut(&id).unwrap().deleted_at = Some(past);
        app.item_mut(&id).unwrap().updated_at = past;
        assert!(apply_restore(&mut app, &id));
        let restored = app.item(Some(&id)).unwrap();
        assert!(!restored.deleted);
        assert!(restored.deleted_at.is_none());
        assert!(restored.updated_at > past);
    }
}

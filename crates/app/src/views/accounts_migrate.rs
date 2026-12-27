//! 账户条目迁移弹窗：将源账户下的未删除条目整体迁往目标账户。
//!
//! 架构对齐 `modals_account_edit.rs`：模块级草稿槽（避免膨胀 `app.rs`），
//! 在 `modals.rs::render_all` 每帧无条件挂载、`app_security::lock_now` 清理。
//! 迁出时会移除源账户遗留的 Bitwarden `cipher_id` 映射（不会删除远端云条目）；
//! 迁入 Bitwarden 账户后条目处于未映射态，下次推送即会上传同步至云端。

use std::sync::Mutex;

use cpui::{IconName, Ui};
use keyvault_core::model::{AccountKind, Vault};

use crate::app::{KeyVaultApp, ToastTone};

/// 弹窗 ID。
const DIALOG_ID: &str = "migrate_account_items";

/// 迁移目标可选项快照。
#[derive(Debug, Clone)]
pub struct MigrateTarget {
    /// 目标账户 ID。
    pub id: String,
    /// 目标账户显示名。
    pub label: String,
    /// 是否为 Bitwarden 账户。
    pub is_bitwarden: bool,
    /// 目标账户是否已锁定。
    pub locked: bool,
}

/// 迁移草稿。
#[derive(Debug, Clone)]
struct MigrateDraft {
    from_id: String,
    from_label: String,
    from_is_bitwarden: bool,
    count: usize,
    targets: Vec<MigrateTarget>,
    selected_target_id: String,
}

static DRAFT: Mutex<Option<MigrateDraft>> = Mutex::new(None);

fn lock_draft() -> std::sync::MutexGuard<'static, Option<MigrateDraft>> {
    DRAFT.lock().unwrap_or_else(|e| e.into_inner())
}

/// 锁定时清空模块级迁移草稿（`app_security::lock_now` 调用）。
pub fn clear_on_lock() {
    *lock_draft() = None;
}

/// 发起条目迁移请求（账户页卡片迁移按钮调用）。
pub fn request_migrate(
    from_id: &str,
    from_label: &str,
    from_is_bitwarden: bool,
    count: usize,
    targets: Vec<MigrateTarget>,
) {
    let selected_target_id = targets
        .iter()
        .find(|t| !t.locked)
        .or_else(|| targets.first())
        .map(|t| t.id.clone())
        .unwrap_or_default();
    if selected_target_id.is_empty() {
        return;
    }
    *lock_draft() = Some(MigrateDraft {
        from_id: from_id.to_owned(),
        from_label: from_label.to_owned(),
        from_is_bitwarden,
        count,
        targets,
        selected_target_id,
    });
}

/// 将 `from_id` 下全部未删除条目迁移至 `to_id`，返回迁移数量。
///
/// 会清理被迁移条目遗留的 `sync_state.mappings`（不删除远端云条目）；
/// 回收站条目保留在原账户不动。
pub(crate) fn migrate_items(
    vault: &mut Vault,
    from_id: &str,
    to_id: &str,
) -> Result<(usize, Vec<String>), String> {
    if from_id == to_id {
        return Err("源账户与目标账户不能相同".to_owned());
    }
    if !vault.accounts.iter().any(|a| a.id == from_id) {
        return Err("源账户不存在".to_owned());
    }
    let Some(target) = vault.accounts.iter().find(|a| a.id == to_id) else {
        return Err("目标账户不存在".to_owned());
    };
    if target.locked {
        return Err("目标账户已锁定，请先解锁后再迁移".to_owned());
    }

    let now = chrono::Utc::now();
    let mut moved_ids = Vec::new();
    for item in &mut vault.items {
        if !item.deleted && item.account_id == from_id {
            item.account_id = to_id.to_owned();
            item.updated_at = now;
            moved_ids.push(item.id.clone());
        }
    }
    for id in &moved_ids {
        vault.sync_state.mappings.remove(id);
    }
    Ok((moved_ids.len(), moved_ids))
}

/// 渲染迁移条目弹窗（`modals.rs::render_all` 每帧无条件调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let has_draft = lock_draft().is_some();
    if has_draft && !ui.is_dialog_open(DIALOG_ID) {
        ui.open_dialog(DIALOG_ID);
    }
    if !has_draft {
        return;
    }

    let mut close = false;
    let mut pending_confirm: Option<(String, String, String)> = None;
    {
        let mut slot = lock_draft();
        let Some(draft) = slot.as_mut() else {
            return;
        };
        let target_label = draft
            .targets
            .iter()
            .find(|t| t.id == draft.selected_target_id)
            .map(|t| t.label.clone())
            .unwrap_or_default();
        let target_is_bw = draft
            .targets
            .iter()
            .find(|t| t.id == draft.selected_target_id)
            .is_some_and(|t| t.is_bitwarden);
        let target_locked = draft
            .targets
            .iter()
            .find(|t| t.id == draft.selected_target_id)
            .is_some_and(|t| t.locked);

        ui.dialog(DIALOG_ID).title("迁移账户条目").children(|ui| {
            ui.alert(format!(
                "将账户「{}」名下 {} 条未删除条目迁移到目标账户（回收站条目保留在原账户）。",
                draft.from_label, draft.count
            ))
            .primary();
            if draft.from_is_bitwarden {
                ui.alert("注意：迁出不会删除 Bitwarden 云端已有条目，仅解除本地同步映射。")
                    .warning();
            } else if target_is_bw {
                ui.text("迁入 Bitwarden 账户后，条目将待推送至云端，推送完成后三方数量一致。")
                    .text_sm()
                    .muted();
            }

            ui.column().w_fill().gap(6).children(|ui| {
                ui.text("目标账户").text_sm().muted();
                ui.flow().w_fill().gap(8).children(|ui| {
                    let mut picked: Option<String> = None;
                    for target in &draft.targets {
                        let selected = target.id == draft.selected_target_id;
                        let title = if target.locked {
                            format!("{}（已锁定）", target.label)
                        } else {
                            target.label.clone()
                        };
                        ui.key(&target.id, |ui| {
                            let btn = ui.button(&title).small();
                            let clicked = if selected {
                                btn.primary().clicked()
                            } else {
                                btn.outline().clicked()
                            };
                            if clicked {
                                picked = Some(target.id.clone());
                            }
                        });
                    }
                    if let Some(id) = picked {
                        draft.selected_target_id = id;
                    }
                });
            });

            if target_locked {
                ui.alert("所选目标账户已锁定，请先解锁或选择其他账户。").warning();
            }

            let mut cancel = false;
            let mut confirm = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button("取消").outline().small().clicked();
                confirm = ui
                    .button("确认迁移")
                    .primary()
                    .small()
                    .icon(IconName::ArrowRight)
                    .disabled(target_locked || draft.selected_target_id.is_empty())
                    .clicked();
            });
            if cancel {
                close = true;
            } else if confirm {
                pending_confirm = Some((
                    draft.from_id.clone(),
                    draft.selected_target_id.clone(),
                    target_label,
                ));
                close = true;
            }
        });
    }

    if let Some((from_id, to_id, target_label)) = pending_confirm {
        let result = app
            .vault
            .as_mut()
            .ok_or_else(|| "保险库未解锁".to_owned())
            .and_then(|vault| migrate_items(vault, &from_id, &to_id));
        match result {
            Ok((moved, moved_ids)) => {
                // 清理已迁出条目关联的待决冲突（原映射已移除）。
                app.sync_conflicts
                    .queue
                    .retain(|p| !moved_ids.iter().any(|id| id == &p.local.id));
                app.sync_conflicts.sources.retain(|item_id, _| {
                    app.sync_conflicts
                        .queue
                        .iter()
                        .any(|p| &p.local.id == item_id)
                });
                if app.sync_conflicts.queue.is_empty() {
                    app.sync_conflicts.open = false;
                }
                if let Err(e) = app.save_vault() {
                    app.toast_err("保存失败", e.to_string());
                }
                app.refresh_watchtower();
                let target_is_bw = app.vault.as_ref().is_some_and(|v| {
                    v.accounts
                        .iter()
                        .any(|a| a.id == to_id && matches!(a.kind, AccountKind::Bitwarden { .. }))
                });
                let auto_pushed = target_is_bw
                    && app.vault.as_ref().is_some_and(|v| {
                        v.sync_state
                            .account_prefs
                            .get(&to_id)
                            .is_some_and(|p| p.auto_sync && p.bidirectional)
                    })
                    && super::accounts_sync::start_auto_push_if_ready(app, &to_id);
                if target_is_bw && !auto_pushed {
                    app.push_toast(
                        ToastTone::Success,
                        "条目已迁移",
                        format!("已迁移 {moved} 条到「{target_label}」，请点击推送同步到 Bitwarden"),
                    );
                } else {
                    app.toast_ok(
                        "条目已迁移",
                        format!("已迁移 {moved} 条到「{target_label}」"),
                    );
                }
            }
            Err(err) => app.toast_err("迁移失败", err),
        }
    }

    if close || ui.dialog_dismissed(DIALOG_ID) {
        *lock_draft() = None;
        if close {
            ui.close_dialog(DIALOG_ID);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use keyvault_core::model::{Account, CipherMapping, ItemKind, LoginData, SecretString, VaultItem};

    fn make_account(id: &str, label: &str, kind: AccountKind, locked: bool) -> Account {
        Account {
            id: id.to_owned(),
            label: label.to_owned(),
            kind,
            color_seed: 0x3B63D6,
            locked,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_sync_at: None,
        }
    }

    fn make_item(id: &str, account_id: &str, deleted: bool) -> VaultItem {
        VaultItem {
            id: id.to_owned(),
            account_id: account_id.to_owned(),
            name: id.to_owned(),
            username: "u".to_owned(),
            password: SecretString::new("p"),
            urls: Vec::new(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
        }
    }

    #[test]
    fn migrate_moves_alive_items_clears_mappings_and_guards_locked_target() {
        let mut vault = Vault {
            accounts: vec![
                make_account("local", "本地保险库", AccountKind::Local, false),
                make_account(
                    "bw",
                    "bitwarden",
                    AccountKind::Bitwarden {
                        server_url: "https://bw.example.com".to_owned(),
                        email: "a@b.c".to_owned(),
                    },
                    false,
                ),
                make_account("locked", "锁定库", AccountKind::Local, true),
            ],
            items: vec![
                make_item("i-alive", "local", false),
                make_item("i-trash", "local", true),
                make_item("i-bw", "bw", false),
            ],
            ..Vault::default()
        };
        vault.sync_state.mappings.insert(
            "i-alive".to_owned(),
            CipherMapping {
                cipher_id: "old-cipher".to_owned(),
                revision_date: Utc::now(),
                dirty: false,
            },
        );

        assert!(migrate_items(&mut vault, "local", "local").is_err());
        assert!(migrate_items(&mut vault, "local", "locked").is_err());
        assert!(migrate_items(&mut vault, "local", "missing").is_err());

        let (moved, ids) = migrate_items(&mut vault, "local", "bw").expect("迁移应成功");
        assert_eq!(moved, 1);
        assert_eq!(ids, vec!["i-alive"]);
        assert_eq!(vault.item("i-alive").unwrap().account_id, "bw");
        assert_eq!(vault.item("i-trash").unwrap().account_id, "local", "回收站条目留在原账户");
        assert!(!vault.sync_state.mappings.contains_key("i-alive"), "迁移应清除旧映射");

        // 默认账户选择与失效回退。
        assert_eq!(vault.default_account().unwrap().id, "local");
        vault.sync_state.default_account_id = Some("bw".to_owned());
        assert_eq!(vault.default_account().unwrap().id, "bw");
        vault.sync_state.default_account_id = Some("deleted".to_owned());
        assert_eq!(vault.default_account().unwrap().id, "local");
    }
}

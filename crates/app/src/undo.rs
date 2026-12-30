//! 条目级有界 Undo / Redo 栈（上限 32 步；锁库与切换库时立即清空）。
//!
//! 仅记录可逆的本地条目变更（新增 / 编辑 / 软删进回收站 / 收藏切换 / 恢复），
//! 绝不记录不可逆的彻底删除（purge）。所有快照随 `lock_now()` 丢弃并归零。

use keyvault_core::model::{Vault, VaultItem};

const MAX_UNDO_OPS: usize = 32;

/// 单个条目的变更前/后快照（`None` 表示新增或移除）。
#[derive(Clone)]
pub struct ItemDiff {
    pub id: String,
    pub before: Option<VaultItem>,
    pub after: Option<VaultItem>,
}

/// 一次可撤销/重做的操作记录。
#[derive(Clone)]
pub struct UndoOp {
    pub label: String,
    pub diffs: Vec<ItemDiff>,
    pub before_selected: Option<String>,
    pub after_selected: Option<String>,
}

/// 有界 Undo / Redo 历史栈。
#[derive(Default)]
pub struct UndoStack {
    undo: Vec<UndoOp>,
    redo: Vec<UndoOp>,
}

impl UndoStack {
    /// 推入一条新操作并清空 redo 栈（超出上限淘汰最旧项）。
    pub fn push(&mut self, op: UndoOp) {
        if op.diffs.is_empty() {
            return;
        }
        self.redo.clear();
        self.undo.push(op);
        if self.undo.len() > MAX_UNDO_OPS {
            self.undo.remove(0);
        }
    }

    /// 记录单条目变更（编辑 / 新增 / 软删 / 收藏）。
    pub fn record_item_change(
        &mut self,
        label: impl Into<String>,
        id: String,
        before: Option<VaultItem>,
        after: Option<VaultItem>,
        before_selected: Option<String>,
        after_selected: Option<String>,
    ) {
        if before == after {
            return;
        }
        self.push(UndoOp {
            label: label.into(),
            diffs: vec![ItemDiff { id, before, after }],
            before_selected,
            after_selected,
        });
    }

    /// 弹出待撤销操作并移入 redo 栈。
    pub fn pop_undo(&mut self) -> Option<UndoOp> {
        let op = self.undo.pop()?;
        self.redo.push(op.clone());
        Some(op)
    }

    /// 弹出待重做操作并移回 undo 栈。
    pub fn pop_redo(&mut self) -> Option<UndoOp> {
        let op = self.redo.pop()?;
        self.undo.push(op.clone());
        Some(op)
    }

    /// 撤销失败时回退到 undo 栈（避免操作丢失）。
    pub fn rollback_undo(&mut self) {
        if let Some(op) = self.redo.pop() {
            self.undo.push(op);
        }
    }

    /// 重做失败时回退到 redo 栈。
    pub fn rollback_redo(&mut self) {
        if let Some(op) = self.undo.pop() {
            self.redo.push(op);
        }
    }

    /// 立即清空所有内存快照（锁库 / 切库调用）。
    pub fn clear(&mut self) {
        self.undo.clear();
        self.undo.shrink_to_fit();
        self.redo.clear();
        self.redo.shrink_to_fit();
    }

    #[cfg(test)]
    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    #[cfg(test)]
    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
}

/// 将 diff 列表应用到内存保险库（`is_undo = true` 恢复 `before`，否则应用 `after`）。
pub fn apply_diffs(vault: &mut Vault, diffs: &[ItemDiff], is_undo: bool) {
    for diff in diffs {
        let target = if is_undo { &diff.before } else { &diff.after };
        match target {
            Some(item) => {
                if let Some(existing) = vault.item_mut(&diff.id) {
                    *existing = item.clone();
                } else {
                    vault.items.push(item.clone());
                }
                keyvault_core::bitwarden::sync::mark_dirty(vault, &diff.id);
            }
            None => {
                // 先标记脏位，确保若该条目已同步到远端，删除操作能随下次推送同步。
                keyvault_core::bitwarden::sync::mark_dirty(vault, &diff.id);
                vault.items.retain(|i| i.id != diff.id);
            }
        }
    }
}

/// 撤销最近一次可逆条目变更（`Cmd+Z` / `Ctrl+Z`）。
pub fn perform_undo(app: &mut crate::app::KeyVaultApp) {
    let Some(op) = app.undo.pop_undo() else {
        return;
    };
    let Some(vault) = app.vault.as_mut() else {
        app.undo.rollback_undo();
        return;
    };
    apply_diffs(vault, &op.diffs, true);
    app.vault_selected = op.before_selected.clone();
    if let Err(e) = app.save_vault() {
        if let Some(vault) = app.vault.as_mut() {
            apply_diffs(vault, &op.diffs, false);
        }
        app.vault_selected = op.after_selected.clone();
        app.undo.rollback_undo();
        app.toast_err(crate::i18n::tr("撤销失败"), e.to_string());
    } else {
        app.refresh_watchtower();
        app.toast_ok(crate::i18n::tr("已撤销"), crate::i18n::tr_dyn(&op.label));
    }
}

/// 重做最近一次撤销的条目变更（`Cmd+Shift+Z` / `Ctrl+Y`）。
pub fn perform_redo(app: &mut crate::app::KeyVaultApp) {
    let Some(op) = app.undo.pop_redo() else {
        return;
    };
    let Some(vault) = app.vault.as_mut() else {
        app.undo.rollback_redo();
        return;
    };
    apply_diffs(vault, &op.diffs, false);
    app.vault_selected = op.after_selected.clone();
    if let Err(e) = app.save_vault() {
        if let Some(vault) = app.vault.as_mut() {
            apply_diffs(vault, &op.diffs, true);
        }
        app.vault_selected = op.before_selected.clone();
        app.undo.rollback_redo();
        app.toast_err(crate::i18n::tr("重做失败"), e.to_string());
    } else {
        app.refresh_watchtower();
        app.toast_ok(crate::i18n::tr("已重做"), crate::i18n::tr_dyn(&op.label));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{ItemKind, LoginData, SecretString};

    fn make_item(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "a".into(),
            name: name.into(),
            username: "u".into(),
            password: SecretString::new("p"),
            urls: vec![],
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
    fn undo_redo_roundtrip_and_bounds() {
        let mut vault = Vault::default();
        let mut stack = UndoStack::default();
        let v1 = make_item("1", "Before");
        let v2 = make_item("1", "After");
        vault.items.push(v2.clone());
        stack.record_item_change("编辑条目", "1".into(), Some(v1), Some(v2), None, Some("1".into()));

        assert!(stack.can_undo());
        let op = stack.pop_undo().unwrap();
        apply_diffs(&mut vault, &op.diffs, true);
        assert_eq!(vault.item("1").unwrap().name, "Before");

        assert!(stack.can_redo());
        let op = stack.pop_redo().unwrap();
        apply_diffs(&mut vault, &op.diffs, false);
        assert_eq!(vault.item("1").unwrap().name, "After");

        for i in 0..40 {
            stack.record_item_change(
                "op",
                format!("k{i}"),
                None,
                Some(make_item(&format!("k{i}"), "x")),
                None,
                None,
            );
        }
        assert_eq!(stack.undo.len(), MAX_UNDO_OPS);
        stack.clear();
        assert!(!stack.can_undo() && !stack.can_redo());
    }

    #[test]
    fn undo_created_item_marks_existing_sync_mapping_dirty() {
        let mut vault = Vault::default();
        let mut stack = UndoStack::default();
        let created = make_item("sync-1", "New");
        vault.items.push(created.clone());
        keyvault_core::bitwarden::sync::set_mapping(
            &mut vault,
            "sync-1",
            "rem-1",
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        );
        assert!(!vault.sync_state.mappings.get("sync-1").unwrap().dirty);
        stack.record_item_change("新建条目", "sync-1".into(), None, Some(created), None, Some("sync-1".into()));

        let op = stack.pop_undo().unwrap();
        apply_diffs(&mut vault, &op.diffs, true);
        assert!(vault.item("sync-1").is_none());
        assert!(
            vault.sync_state.mappings.get("sync-1").unwrap().dirty,
            "撤销新建已同步条目必须 mark_dirty 以传播删除"
        );
    }
}

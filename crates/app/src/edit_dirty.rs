//! 编辑草稿脏状态判定（自 `edit.rs` 拆出，控行数红线）。

use keyvault_core::model::Vault;

use super::EditDraft;

impl EditDraft {
    /// 草稿相对原始条目（或空白新建草稿）是否存在未保存修改。
    ///
    /// 忽略纯 UI 状态字段：`confirm_discard`、`pending_kind`；新建草稿以
    /// `EditDraft::blank_with(account_id, kind_tag)` 为基线（不因类型切换误报，
    /// 仅当字段相对当前类型空白基线有改动时判脏）。
    pub fn is_dirty(&self, vault: Option<&Vault>) -> bool {
        let base = match self.editing_id.as_deref() {
            Some(id) => match vault.and_then(|v| v.item(id)) {
                Some(item) => Self::from_item(item, &self.account_id),
                None => return true,
            },
            None => Self::blank_with(self.account_id.clone(), self.kind_tag),
        };
        let pw_confirm_dirty =
            self.editing_id.is_none() && self.password_confirm != base.password_confirm;
        self.kind_tag != base.kind_tag
            || self.name != base.name
            || self.username != base.username
            || self.password != base.password
            || pw_confirm_dirty
            || self.totp != base.totp
            || self.notes != base.notes
            || self.tags != base.tags
            || self.favorite != base.favorite
            || self.kind_draft != base.kind_draft
            || self.urls != base.urls
            || self.fields != base.fields
            || self.folder != base.folder
            || self.expires != base.expires
            || self.reprompt != base.reprompt
            || self.ssh_certificate != base.ssh_certificate
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::ItemKindTag;

    #[test]
    fn is_dirty_ignores_ui_flags_and_detects_edits() {
        let mut draft = EditDraft::blank_with("acct-1".to_owned(), ItemKindTag::Login);
        assert!(!draft.is_dirty(None));
        draft.confirm_discard = true;
        draft.pending_kind = Some(ItemKindTag::Note);
        assert!(!draft.is_dirty(None), "UI 确认/切换标志不得触发脏状态");
        draft.name = "GitHub".to_owned();
        assert!(draft.is_dirty(None));

        let mut vault = Vault::default();
        let now = chrono::Utc::now();
        let item = draft.to_item("acct-1", "id-1", now);
        vault.items.push(item.clone());
        let mut existing = EditDraft::from_item(&item, "acct-1");
        assert!(!existing.is_dirty(Some(&vault)));
        existing.confirm_discard = true;
        assert!(!existing.is_dirty(Some(&vault)));
        existing.notes = "更新后的备注".to_owned();
        assert!(existing.is_dirty(Some(&vault)));
    }
}

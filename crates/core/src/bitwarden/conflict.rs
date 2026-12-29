//! Bitwarden 同步冲突解决（UI 冲突弹窗三按钮直调的纯逻辑层）。
//!
//! [`ConflictPair`]：`sync::apply_sync` 在「本地脏 且 远端 revisionDate 更新」
//! 的真冲突分支捕获的完整双方快照（本地脏版本保留在保险库内不动，等待用户
//! 决策）。
//!
//! 三种决策（零数据丢失原则）：
//! - [`resolve_conflict_keep_local`]：**保留本地**——映射 `dirty` 保持 true，
//!   下次同步推送时以本地覆盖远端；
//! - [`resolve_conflict_take_remote`]：**采用远端**——远端字段覆盖本地
//!   （保留本地条目 id / created_at / account_id），映射推进到远端修订时间
//!   并清 `dirty`；
//! - [`resolve_conflict_keep_both`]：**保留两者**——原条目按「采用远端」
//!   语义处理，`pair.local` 的内容另存为新条目（name 带 `(本地冲突副本)`
//!   后缀、新 UUID、account_id 同、**无映射**）。
//!
//! 本模块纯逻辑（零网络 / 零 UI 依赖），三分支终态单元测试见模块内 `tests`。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::{CipherMapping, Vault, VaultItem};

use super::sync::overwrite_fields;

/// 一条真冲突的完整双方快照（供 UI 冲突弹窗对比展示与解决）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictPair {
    /// 本地脏版本（保留在 vault 内不动，`dirty` 保持 true）。
    pub local: VaultItem,
    /// 远端新版内容（已解密）。
    pub remote: VaultItem,
    /// 冲突时的旧映射（`revision_date` = 本地已知的旧远端时间）。
    pub mapping: CipherMapping,
    /// 远端新 `revisionDate`。
    pub remote_revision: DateTime<Utc>,
}

// ===== 三分支解决（UI 冲突弹窗「保留本地 / 采用远端 / 保留两者」按钮直调） =====

/// 保留本地：本地条目与映射**原样不动**（冲突路径下 `dirty` 已为 true，
/// 下次同步推送时以本地覆盖远端）。返回是否存在该条目的映射。
pub fn resolve_conflict_keep_local(vault: &Vault, item_id: &str) -> bool {
    vault.sync_state.mappings.contains_key(item_id)
}

/// 采用远端：本地条目字段 ← `pair.remote` 覆盖（保留本地条目 id /
/// created_at / account_id），映射推进到 `pair.remote_revision`、
/// `dirty = false`。返回是否有该映射。
pub fn resolve_conflict_take_remote(vault: &mut Vault, pair: &ConflictPair) -> bool {
    take_remote_inplace(vault, &pair.local.id, &pair.remote, pair.remote_revision)
}

/// 保留两者：原条目按「采用远端」语义处理；`pair.local` 的内容另存为
/// 新条目（name + `(本地冲突副本)` 后缀、新 UUID、account_id 同、**无映射**、
/// `updated_at = now`）。返回新副本的 id（原条目丢失时 `None`）。
pub fn resolve_conflict_keep_both(vault: &mut Vault, pair: &ConflictPair) -> Option<String> {
    let local_id = pair.local.id.as_str();
    if !vault.items.iter().any(|item| item.id == local_id) {
        // 原条目丢失：无法「保留两者」。
        return None;
    }
    take_remote_inplace(vault, local_id, &pair.remote, pair.remote_revision);
    let mut copy = pair.local.clone();
    copy.id = Vault::new_uuid();
    copy.name = format!("{}(本地冲突副本)", pair.local.name);
    let now = Utc::now();
    copy.created_at = now;
    copy.updated_at = now;
    vault.items.push(copy.clone());
    // 新副本为纯本地条目（新 UUID 不可能已有映射，天然无映射）。
    Some(copy.id)
}

/// 内部共用：本地条目字段全量覆盖为远端版本（保留 id / account_id /
/// created_at），映射推进到远端修订时间（`dirty` 清零）。返回映射是否存在。
fn take_remote_inplace(
    vault: &mut Vault,
    local_id: &str,
    remote: &VaultItem,
    revision: DateTime<Utc>,
) -> bool {
    if let Some(item) = vault.items.iter_mut().find(|i| i.id == local_id) {
        overwrite_fields(item, remote);
    }
    let had_mapping = vault.sync_state.mappings.contains_key(local_id);
    if let Some(mapping) = vault.sync_state.mappings.get_mut(local_id) {
        mapping.revision_date = revision;
        mapping.dirty = false;
    }
    had_mapping
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemKind, LoginData, SecretString};

    /// 测试用固定时间戳（Unix 秒）。
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
    }

    /// 最小登录条目 fixture（与 `sync.rs` 测试同构）。
    fn plain_item(name: &str) -> VaultItem {
        let now = Utc::now();
        VaultItem {
            id: Vault::new_uuid(),
            account_id: "local-acc".to_owned(),
            name: name.to_owned(),
            username: "user".to_owned(),
            password: SecretString::new("pass"),
            urls: vec!["https://example.com".to_owned()],
            totp: None,
            notes: "notes".to_owned(),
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
            created_at: now,
            updated_at: now,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    /// 手工构造冲突态保险库：本地脏条目 + 旧映射（不经 `apply_sync`，
    /// 三分支语义不依赖合并入口）。
    fn conflicted_vault() -> (Vault, ConflictPair) {
        let mut vault = Vault::default();
        let mut local = plain_item("本地版本");
        local.username = "local-user".to_owned();
        let mut remote = plain_item("远端版本");
        remote.username = "remote-user".to_owned();
        remote.notes = "远端备注".to_owned();
        let mapping = CipherMapping {
            cipher_id: "cipher-9".to_owned(),
            revision_date: DateTime::<Utc>::UNIX_EPOCH,
            dirty: true,
        };
        vault.items.push(local.clone());
        vault
            .sync_state
            .mappings
            .insert(local.id.clone(), mapping.clone());
        let pair = ConflictPair {
            local,
            remote,
            mapping,
            remote_revision: ts(1_900_000_000),
        };
        (vault, pair)
    }

    #[test]
    fn resolve_conflict_keep_local_keeps_dirty_and_revision() {
        let (vault, pair) = conflicted_vault();
        let mapping_before = vault.sync_state.mappings.get(&pair.local.id).cloned().unwrap();
        assert!(resolve_conflict_keep_local(&vault, &pair.local.id));
        // dirty 仍 true 且 revision_date 未变。
        let mapping = vault.sync_state.mappings.get(&pair.local.id).unwrap();
        assert!(mapping.dirty);
        assert_eq!(mapping.revision_date, mapping_before.revision_date);
        assert_eq!(vault.items[0].name, "本地版本");
        // 不存在的条目 → false。
        assert!(!resolve_conflict_keep_local(&vault, "不存在的id"));
    }

    #[test]
    fn resolve_conflict_take_remote_overwrites_fields() {
        let (mut vault, pair) = conflicted_vault();
        let local_id = pair.local.id.clone();
        let local_created_at = vault.items[0].created_at;
        assert!(resolve_conflict_take_remote(&mut vault, &pair));
        // 字段等于 remote，保留本地 id / created_at / account_id。
        assert_eq!(vault.items[0].name, "远端版本");
        assert_eq!(vault.items[0].username, "remote-user");
        assert_eq!(vault.items[0].notes, "远端备注");
        assert_eq!(vault.items[0].id, local_id);
        assert_eq!(vault.items[0].created_at, local_created_at);
        assert_eq!(vault.items[0].account_id, "local-acc");
        // 映射：revision_date = remote_revision、dirty = false。
        let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
        assert_eq!(mapping.revision_date, pair.remote_revision);
        assert!(!mapping.dirty);
    }

    #[test]
    fn resolve_conflict_keep_both_copies_local_content() {
        let (mut vault, pair) = conflicted_vault();
        let local_id = pair.local.id.clone();
        let before_count = vault.items.len();
        let copy_id = resolve_conflict_keep_both(&mut vault, &pair).expect("应返回副本 id");

        // 原条目：take_remote 终态。
        assert_eq!(vault.items[0].name, "远端版本");
        assert_eq!(vault.items[0].username, "remote-user");
        assert_eq!(vault.items.iter().filter(|i| i.id == local_id).count(), 1);
        let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
        assert_eq!(mapping.revision_date, pair.remote_revision);
        assert!(!mapping.dirty);

        // 新副本存在：name 带后缀、内容 = pair.local、新 UUID。
        assert_eq!(vault.items.len(), before_count + 1);
        let copy = vault.items.iter().find(|i| i.id == copy_id).expect("副本缺失");
        assert_eq!(copy.name, "本地版本(本地冲突副本)");
        assert_eq!(copy.username, "local-user");
        assert_eq!(copy.account_id, pair.local.account_id);
        // 无映射（sync_state.mappings 不含副本）。
        assert!(!vault.sync_state.mappings.contains_key(&copy_id));

        // 原条目缺失 → None。
        let mut vault_missing = Vault::default();
        let missing_pair = ConflictPair {
            local: plain_item("幽灵"),
            remote: plain_item("远端"),
            mapping: CipherMapping {
                cipher_id: "x".to_owned(),
                revision_date: DateTime::<Utc>::UNIX_EPOCH,
                dirty: true,
            },
            remote_revision: DateTime::<Utc>::UNIX_EPOCH,
        };
        assert_eq!(resolve_conflict_keep_both(&mut vault_missing, &missing_pair), None);
    }
}
//! 远端同步内容哈希与 3-way 条目级合并逻辑（由 [`super`] 挂载并重导出）。

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bitwarden::ConflictPair;
use crate::model::{
    CipherMapping, CustomField, ItemKind, TotpConfig, Vault, VaultItem,
};

/// 计算字节切片的 SHA-256 小写十六进制摘要。
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    hex::encode(digest)
}

#[derive(Serialize)]
struct CanonicalItemContent<'a> {
    name: &'a str, username: &'a str, password: &'a str, urls: &'a [String],
    totp: &'a Option<TotpConfig>, notes: &'a str, tags: &'a [String], fields: &'a [CustomField],
    attachments: &'a [crate::model::AttachmentMeta], custom_icon: &'a Option<String>,
    kind: &'a ItemKind, folder_id: &'a Option<String>, favorite: bool, deleted: bool,
}

/// 计算单条 [`VaultItem`] 的确定性内容 SHA-256 hex。
pub fn item_content_hash(item: &VaultItem) -> String {
    let payload = CanonicalItemContent {
        name: &item.name, username: &item.username, password: item.password.as_str(),
        urls: &item.urls, totp: &item.totp, notes: &item.notes, tags: &item.tags,
        fields: &item.fields, attachments: &item.attachments, custom_icon: &item.custom_icon,
        kind: &item.kind, folder_id: &item.folder_id, favorite: item.favorite, deleted: item.deleted,
    };
    serde_json::to_vec(&payload)
        .map(|raw| sha256_hex(Zeroizing::new(raw).as_slice()))
        .unwrap_or_else(|_| sha256_hex(b""))
}

/// 快照保险库内全部条目的 `id -> content_hash` 基线映射。
pub fn snapshot_item_hashes(vault: &Vault) -> BTreeMap<String, String> {
    vault.items.iter().map(|i| (i.id.clone(), item_content_hash(i))).collect()
}

/// 3-way 合并统计与冲突列表。
#[derive(Debug, Clone, Default)]
pub struct MergeOutcome {
    pub added: usize,
    pub updated: usize,
    pub deleted: usize,
    pub conflicts: Vec<ConflictPair>,
}

fn overwrite_item_fields(local: &mut VaultItem, remote: &VaultItem) {
    local.name = remote.name.clone(); local.username = remote.username.clone();
    local.password = remote.password.clone(); local.urls = remote.urls.clone();
    local.totp = remote.totp.clone(); local.notes = remote.notes.clone();
    local.tags = remote.tags.clone(); local.fields = remote.fields.clone();
    local.attachments = remote.attachments.clone(); local.custom_icon = remote.custom_icon.clone();
    local.kind = remote.kind.clone(); local.folder_id = remote.folder_id.clone();
    local.favorite = remote.favorite; local.deleted = remote.deleted;
    local.deleted_at = remote.deleted_at; local.expires_at = remote.expires_at;
    local.password_changed_at = remote.password_changed_at; local.updated_at = remote.updated_at;
}

/// 以 `base_hashes` 为基线执行 3-way 条目级合并（零静默覆盖，保留 `account_prefs`/`remote_sync`）。
pub fn merge_vaults(
    local: &mut Vault,
    remote: &Vault,
    base_hashes: &BTreeMap<String, String>,
) -> MergeOutcome {
    merge_vaults_inner(local, remote, base_hashes).0
}

pub(super) fn merge_vaults_inner(
    local: &mut Vault,
    remote: &Vault,
    base_hashes: &BTreeMap<String, String>,
) -> (MergeOutcome, bool) {
    let mut outcome = MergeOutcome::default();
    let mut extras_changed = false;
    let mut local_idx: HashMap<String, usize> =
        local.items.iter().enumerate().map(|(i, it)| (it.id.clone(), i)).collect();
    let mut remote_ids = HashSet::with_capacity(remote.items.len());
    let mut added_accounts = HashSet::new();

    for remote_item in &remote.items {
        remote_ids.insert(remote_item.id.as_str());
        let remote_hash = item_content_hash(remote_item);
        let base_hash = base_hashes.get(&remote_item.id).map(String::as_str);
        match local_idx.get(&remote_item.id).copied() {
            None => {
                if base_hash.is_some_and(|b| b == remote_hash) {
                    continue;
                }
                added_accounts.insert(remote_item.account_id.clone());
                if !local.sync_state.mappings.contains_key(&remote_item.id)
                    && let Some(m) = remote.sync_state.mappings.get(&remote_item.id)
                {
                    local.sync_state.mappings.insert(remote_item.id.clone(), m.clone());
                }
                local_idx.insert(remote_item.id.clone(), local.items.len());
                local.items.push(remote_item.clone());
                outcome.added += 1;
            }
            Some(idx) => {
                let local_hash = item_content_hash(&local.items[idx]);
                if local_hash == remote_hash {
                    continue;
                }
                if base_hash == Some(local_hash.as_str()) {
                    overwrite_item_fields(&mut local.items[idx], remote_item);
                    outcome.updated += 1;
                } else if base_hash != Some(remote_hash.as_str()) {
                    let mapping = local.sync_state.mappings.get(&remote_item.id).cloned().unwrap_or(CipherMapping {
                        cipher_id: remote_item.id.clone(),
                        revision_date: remote_item.updated_at,
                        dirty: true,
                    });
                    outcome.conflicts.push(ConflictPair {
                        local: local.items[idx].clone(),
                        remote: remote_item.clone(),
                        mapping,
                        remote_revision: remote_item.updated_at,
                    });
                }
            }
        }
    }

    for item in &mut local.items {
        if !remote_ids.contains(item.id.as_str())
            && let Some(base) = base_hashes.get(&item.id)
            && item_content_hash(item) == *base
            && !item.deleted
        {
            let now = Utc::now();
            item.deleted = true;
            item.deleted_at = Some(now);
            item.updated_at = now;
            outcome.deleted += 1;
        }
    }

    for acc in &remote.accounts {
        if added_accounts.contains(&acc.id) && !local.accounts.iter().any(|a| a.id == acc.id) {
            local.accounts.push(acc.clone());
            extras_changed = true;
        }
    }
    for folder in &remote.folders {
        if !local.folders.iter().any(|f| f.id == folder.id) {
            local.folders.push(folder.clone());
            extras_changed = true;
        }
    }
    let prev_tombs = local.sync_state.deleted_passkey_ids.len();
    local.sync_state.deleted_passkey_ids.extend(remote.sync_state.deleted_passkey_ids.iter().cloned());
    extras_changed |= local.sync_state.deleted_passkey_ids.len() != prev_tombs;
    let prev_pks = local.passkeys.len();
    local.passkeys.retain(|p| !local.sync_state.deleted_passkey_ids.contains(&p.id));
    extras_changed |= local.passkeys.len() != prev_pks;
    // 两台设备各自初始化过不同 resource_key 时统一收敛采纳远端密钥，交由 respack_sync 解密合并重写。
    if remote.resource_key.is_some() && local.resource_key != remote.resource_key {
        local.resource_key = remote.resource_key.clone();
        extras_changed = true;
    }
    for cred in &remote.passkeys {
        if local.sync_state.deleted_passkey_ids.contains(&cred.id) {
            continue;
        }
        match local.passkeys.iter_mut().find(|p| p.id == cred.id) {
            Some(ex) if cred.sign_count > ex.sign_count => {
                ex.sign_count = cred.sign_count;
                extras_changed = true;
            }
            Some(_) => {}
            None => {
                local.passkeys.push(cred.clone());
                extras_changed = true;
            }
        }
    }
    (outcome, extras_changed)
}

pub(super) fn count_item_diff(local: &Vault, remote: &Vault) -> (usize, usize, usize) {
    let local_map: HashMap<&str, &VaultItem> = local.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let mut remote_ids = HashSet::with_capacity(remote.items.len());
    let (mut added, mut updated, mut deleted) = (0, 0, 0);
    for r in &remote.items {
        remote_ids.insert(r.id.as_str());
        match local_map.get(r.id.as_str()) {
            None => added += 1,
            Some(l) if item_content_hash(l) != item_content_hash(r) => {
                if r.deleted && !l.deleted { deleted += 1 } else { updated += 1 }
            }
            Some(_) => {}
        }
    }
    deleted += local.items.iter().filter(|l| !remote_ids.contains(l.id.as_str()) && !l.deleted).count();
    (added, updated, deleted)
}

pub(super) fn remote_covers_local(local: &Vault, remote: &Vault) -> bool {
    snapshot_item_hashes(local) == snapshot_item_hashes(remote)
        && local.folders.len() == remote.folders.len()
        && local.folders.iter().all(|f| remote.folders.iter().any(|rf| rf.id == f.id))
        && local.passkeys.len() == remote.passkeys.len()
        && local.passkeys.iter().all(|p| remote.passkeys.iter().any(|rp| rp.id == p.id && rp.sign_count >= p.sign_count))
        && local.sync_state.deleted_passkey_ids == remote.sync_state.deleted_passkey_ids
}

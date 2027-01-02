//! Bitwarden 全量同步后的元数据落库与远端永久删除清理（自 `sync.rs` 拆出，控行数红线）。

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{AttachmentMeta, Vault};

use super::{ApplyReport, DecryptedSync};

/// 在 `apply_sync` 末尾同步组织/集合/只读/Passkey 归属/Sends 元数据，
/// 并在 `remote.has_full_snapshot` 为 `true` 时执行安全的远端删除清理。
pub(super) fn sync_metadata_and_prune(
    vault: &mut Vault,
    account_id: &str,
    remote: &DecryptedSync,
    report: &mut ApplyReport,
) {
    if !remote.has_full_snapshot {
        return;
    }

    // 1) 刷新组织 / 集合 / 只读 / 归属元信息。
    if remote.read_only_ciphers.is_empty() {
        vault.sync_state.read_only_ciphers.remove(account_id);
    } else {
        let set: BTreeSet<String> = remote.read_only_ciphers.iter().cloned().collect();
        vault.sync_state.read_only_ciphers.insert(account_id.to_owned(), set);
    }
    if remote.cipher_org_meta.is_empty() {
        vault.sync_state.cipher_org_meta.remove(account_id);
    } else {
        vault
            .sync_state
            .cipher_org_meta
            .insert(account_id.to_owned(), remote.cipher_org_meta.clone());
    }
    if remote.organizations.is_empty() {
        vault.sync_state.synced_org_names.remove(account_id);
    } else {
        vault
            .sync_state
            .synced_org_names
            .insert(account_id.to_owned(), remote.organizations.clone());
    }
    if remote.collections.is_empty() {
        vault.sync_state.synced_collections.remove(account_id);
    } else {
        vault
            .sync_state
            .synced_collections
            .insert(account_id.to_owned(), remote.collections.clone());
    }
    if !remote.sends.is_empty() {
        vault.sync_state.cached_cloud_sends = remote.sends.clone();
    }

    // 2) 远端永久删除清理（仅针对当前账户映射中且不在 `remote_cipher_ids` 内的条目；
    //    `remote_cipher_ids` 包含解密失败的跳过条目，绝不误删）。
    let stale_local_ids: Vec<(String, String, bool)> = collect_stale_mappings(vault, account_id, remote);
    let mut removed_item_ids: BTreeSet<String> = BTreeSet::new();
    let mut purged_attachments: Vec<AttachmentMeta> = Vec::new();
    for (local_id, _cipher_id, dirty) in stale_local_ids {
        // 移除该账户映射（以及若归属本账户，移除旧单账户映射）。
        if let Some(acc_map) = vault.sync_state.account_mappings.get_mut(account_id) {
            acc_map.remove(&local_id);
        }
        let owned_by_account = vault
            .items
            .iter()
            .find(|it| it.id == local_id)
            .is_some_and(|it| it.account_id == account_id);
        if owned_by_account {
            vault.sync_state.mappings.remove(&local_id);
        }
        // 本地脏编辑保留本地条目（仅清失效映射）；非本账户源条目仅解除映射不删源条目。
        if dirty || !owned_by_account {
            continue;
        }
        if let Some(item) = vault.items.iter().find(|it| it.id == local_id) {
            purged_attachments.extend(item.attachments.iter().cloned());
            if let Some(att_map) = vault.sync_state.attachment_mappings.get_mut(account_id) {
                for att in &item.attachments {
                    att_map.remove(&att.id);
                }
            }
        }
        removed_item_ids.insert(local_id);
    }
    if !removed_item_ids.is_empty() {
        vault.items.retain(|it| !removed_item_ids.contains(&it.id));
        report.purged += removed_item_ids.len();
    }
    report.purged_attachments.extend(purged_attachments);

    // 3) 远端已删除文件夹清理（仅删此前属于本账户且本次消失的文件夹，绝不误删本地/KDBX 文件夹）。
    let prev_folders = vault
        .sync_state
        .synced_folder_ids
        .get(account_id)
        .cloned()
        .unwrap_or_default();
    let deleted_folders: Vec<String> = prev_folders
        .iter()
        .filter(|id| !remote.remote_folder_ids.contains(*id))
        .cloned()
        .collect();
    for fid in &deleted_folders {
        let parent = vault
            .folders
            .iter()
            .find(|f| &f.id == fid)
            .and_then(|f| f.parent_id.clone());
        for item in &mut vault.items {
            if item.folder_id.as_deref() == Some(fid.as_str()) {
                item.folder_id = parent.clone();
            }
        }
        for f in &mut vault.folders {
            if f.parent_id.as_deref() == Some(fid.as_str()) {
                f.parent_id = parent.clone();
            }
        }
        vault.folders.retain(|f| &f.id != fid);
    }
    let next_folders: BTreeSet<String> = remote.remote_folder_ids.iter().cloned().collect();
    vault
        .sync_state
        .synced_folder_ids
        .insert(account_id.to_owned(), next_folders);

    // 4) 远端 Passkey 删除清理与归属映射（仅在 skipped_ciphers == 0 时删消失凭据，防误删）。
    let prev_pks = vault
        .sync_state
        .synced_passkey_ids
        .get(account_id)
        .cloned()
        .unwrap_or_default();
    let current_pks: BTreeSet<String> = remote.passkeys.iter().map(|p| p.id.clone()).collect();
    if remote.skipped_ciphers == 0 {
        let deleted_pks: BTreeSet<String> = prev_pks.difference(&current_pks).cloned().collect();
        if !deleted_pks.is_empty() {
            vault.passkeys.retain(|p| !deleted_pks.contains(&p.id));
        }
        vault
            .sync_state
            .synced_passkey_ids
            .insert(account_id.to_owned(), current_pks);
        vault
            .sync_state
            .passkey_cipher_owners
            .insert(account_id.to_owned(), remote.passkey_owners.clone());
    } else {
        // 存在跳过条目时只做并集追加，不移除未知凭据。
        let mut merged_pks = prev_pks;
        merged_pks.extend(current_pks);
        vault
            .sync_state
            .synced_passkey_ids
            .insert(account_id.to_owned(), merged_pks);
        let entry = vault
            .sync_state
            .passkey_cipher_owners
            .entry(account_id.to_owned())
            .or_default();
        for (pk_id, cid) in &remote.passkey_owners {
            entry.insert(pk_id.clone(), cid.clone());
        }
    }
}

fn collect_stale_mappings(
    vault: &Vault,
    account_id: &str,
    remote: &DecryptedSync,
) -> Vec<(String, String, bool)> {
    let mut by_local: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for (local_id, mapping) in &vault.sync_state.mappings {
        let owned = vault
            .items
            .iter()
            .any(|it| it.id == *local_id && it.account_id == account_id);
        if owned {
            by_local.insert(local_id.clone(), (mapping.cipher_id.clone(), mapping.dirty));
        }
    }
    if let Some(acc_map) = vault.sync_state.account_mappings.get(account_id) {
        for (local_id, mapping) in acc_map {
            by_local.insert(local_id.clone(), (mapping.cipher_id.clone(), mapping.dirty));
        }
    }
    by_local
        .into_iter()
        .filter(|(_, (cipher_id, _))| !remote.remote_cipher_ids.contains(cipher_id))
        .map(|(local_id, (cipher_id, dirty))| (local_id, cipher_id, dirty))
        .collect()
}

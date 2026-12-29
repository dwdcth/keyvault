//! KDBX 同步闭环（Wave 10 Track D，P1-23）。
//!
//! 「本地为准回写 + 外部变更先拉取」的账户级同步：
//!
//! 1. **外部变更检测**：每次同步把 `.kdbx` 的 `mtime + size` 快照存进
//!    sidecar（默认 `<库文件名>.kvsync.json`，如 `vault.kdbx` →
//!    `vault.kvsync.json`；全部字段 `#[serde(default)]`，旧 / 陌生 sidecar
//!    安全兼容）。本次快照与上次不符（或无 sidecar）即视为外部变更；
//! 2. **拉取**（仅外部变更时）：打开库，把**无 `kv:id` 锚点**的条目导入为
//!    本地新条目（锚点是回写时打的本地条目 ID；无锚 = 本地从未写过 =
//!    外来条目）。旧版「仅导入未回写」路径导入的条目无锚，用
//!    （名称, 用户名, 主 URL）三元组去重防止重复拉取；
//! 3. **回写**：无论是否有外部变更都执行 [`super::export`] 的锚点 diff
//!    回写——本地条目（含刚拉取的）覆盖远端、新条目入库打锚，
//!    已删条目进回收站（详见 `export` 模块文档）；
//! 4. **快照更新**：回写完成后重新快照存 sidecar（我们自己的写入不计为
//!    下次的外部变更）。
//!
//! sidecar 写失败（如目录只读）不使同步失败：`KdbxSyncOutcome::state_saved`
//! 标记为 `false`，下次同步会重新检测到「变更」并重走拉取（幂等，锚点
//! 去重保证不重复）。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::{Folder, Vault, VaultItem};

use super::export::{self, ANCHOR_FIELD};
use super::export_extra::ExportExtras;
use super::import::{self, AttachmentSink, KdbxImport};

/// 上次同步时的 `.kdbx` 文件指纹（mtime + size）与 3-way 合并基线时间戳。
///
/// 全字段 `#[serde(default)]`：旧版 / 手写 sidecar 缺字段安全兼容。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdbxSyncState {
    /// 修改时间秒（UNIX epoch）。
    #[serde(default)]
    pub mtime_secs: u64,
    /// 修改时间纳秒部分。
    #[serde(default)]
    pub mtime_nanos: u32,
    /// 文件字节数。
    #[serde(default)]
    pub size: u64,
    /// 上次成功同步时间（anchored 3-way 合并基线）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at: Option<DateTime<Utc>>,
    /// 远端 KDBX 上次同步时的 ETag（仅 WebDAV/S3 使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_etag: Option<String>,
    /// 远端 KDBX 上次同步时的密文 SHA-256（仅 WebDAV/S3 使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_sha256: Option<String>,
}

impl KdbxSyncState {
    /// 仅比较本地文件指纹（忽略 `last_synced_at` 等同步元数据）。
    pub fn same_file(&self, other: &Self) -> bool {
        self.mtime_secs == other.mtime_secs
            && self.mtime_nanos == other.mtime_nanos
            && self.size == other.size
    }
}

/// 锚点条目的双向冲突记录（本地与远端均在上次同步后被修改）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxConflict {
    /// 本地条目快照。
    pub local: VaultItem,
    /// 远端条目快照（`id` 与 `local.id` 相同）。
    pub remote: VaultItem,
    /// 远端修改时间。
    pub remote_modified_at: DateTime<Utc>,
}

/// 外部变更检测结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileChange {
    /// 无 sidecar（首次同步）：文件内容对本地而言就是基线。
    First,
    /// mtime + size 与上次快照一致。
    Unchanged,
    /// 与上次快照不符（外部修改过）。
    Changed,
}

/// 一次账户级同步的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdbxSyncOutcome {
    /// 本次检测到的外部变更状态。
    pub change: FileChange,
    /// 本次拉取为本地新条目的数量（`KdbxImport::items.len()`）。
    pub pulled: usize,
    /// 本次由远端单方修改并回拉的锚点条目数量（`KdbxImport::updated_items.len()`）。
    pub updated: usize,
    /// 本次检出的双方修改冲突记录。
    pub conflicts: Vec<KdbxConflict>,
    /// 本次同步是否实际修改并保存了 `.kdbx` 文件。
    pub modified: bool,
    /// 同步后 sidecar 是否成功更新（`false` = 下次仍会检测为变更，幂等无害）。
    pub state_saved: bool,
}

/// 默认 sidecar 路径：`vault.kdbx` → `vault.kvsync.json`（同目录同名）。
pub fn default_sidecar_path(kdbx: &Path) -> PathBuf {
    let mut sidecar = kdbx.to_path_buf();
    sidecar.set_extension("kvsync.json");
    sidecar
}

/// 读取 sidecar 状态（文件缺失 / 读取 / 解析失败一律 `None` = 视同首次）。
pub fn load_state(sidecar: &Path) -> Option<KdbxSyncState> {
    let text = fs::read_to_string(sidecar).ok()?;
    serde_json::from_str(&text).ok()
}

/// 写 sidecar（0o600 私有写，内容非敏感但保持与 `.kdbx` 同等纪律）。
pub fn store_state(sidecar: &Path, state: &KdbxSyncState) -> Result<(), CoreError> {
    let text = serde_json::to_string(state)?;
    super::private_io::write_private(sidecar, text.as_bytes())
}

/// 当前 `.kdbx` 文件指纹（文件缺失 / 元数据不可读 → `None`）。
pub fn snapshot(kdbx: &Path) -> Option<KdbxSyncState> {
    let meta = fs::metadata(kdbx).ok()?;
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|mtime| mtime.duration_since(UNIX_EPOCH).ok())
        .map(|dur| (dur.as_secs(), dur.subsec_nanos()))
        .unwrap_or((0, 0));
    Some(KdbxSyncState {
        mtime_secs,
        mtime_nanos,
        size: meta.len(),
        ..KdbxSyncState::default()
    })
}

/// 外部变更检测：无 sidecar → `First`；指纹一致 → `Unchanged`；否则 `Changed`。
pub fn detect_change(kdbx: &Path, sidecar: &Path) -> FileChange {
    // 文件缺失：按 First 走（后续 open 会以 Io 报错，检测结果不参与语义）。
    let Some(current) = snapshot(kdbx) else {
        return FileChange::First;
    };
    match load_state(sidecar) {
        None => FileChange::First,
        Some(prev) if prev.same_file(&current) => FileChange::Unchanged,
        Some(_) => FileChange::Changed,
    }
}

/// 账户级同步闭环（「本地为准回写 + 外部变更先拉取」）。
///
/// - `vault`：本地保险库视图（app 侧可传「该账户条目 + 全部文件夹」的克隆
///   子集，同导出弹窗做法）；
/// - `sidecar`：`None` → [`default_sidecar_path`]；
/// - `sink`：附件迁移落点（外部变更拉取的新条目附件迁入 `.kvlt.attachments`；
///   `None` 跳过）；
/// - 返回 `(结果, 拉取到的导入数据)`：导入数据的条目已改挂 `account_id`、
///   `label` 为文件名主干，调用方合并进本地库后落盘即完成闭环。
///
/// 口令错误 / 解析失败 → [`CoreError::Kdbx`]；文件缺失 → [`CoreError::Io`]。
pub fn sync_kdbx_account(
    kdbx_path: &Path,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
    sidecar: Option<&Path>,
    sink: Option<&AttachmentSink<'_>>,
) -> Result<(KdbxSyncOutcome, KdbxImport), CoreError> {
    sync_kdbx_account_with_mode(
        kdbx_path,
        password,
        keyfile,
        vault,
        account_id,
        crate::model::SyncMode::Bidirectional,
        false,
        sidecar,
        sink,
    )
}

/// 按 [`crate::model::SyncMode`] 执行 KDBX 账户同步（兼容入口）：
/// - `ReadOnly`：仅拉取外部无锚条目与远端单方更新条目（不改动 `.kdbx` 文件）；
/// - `Bidirectional`：执行 3-way 锚点合并并回写（`include_all_items = true` 时回写全库未删除条目）。
#[allow(clippy::too_many_arguments)]
pub fn sync_kdbx_account_with_mode(
    kdbx_path: &Path,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
    sync_mode: crate::model::SyncMode,
    include_all_items: bool,
    sidecar: Option<&Path>,
    sink: Option<&AttachmentSink<'_>>,
) -> Result<(KdbxSyncOutcome, KdbxImport), CoreError> {
    sync_kdbx_account_full(
        kdbx_path,
        password,
        keyfile,
        vault,
        account_id,
        sync_mode,
        include_all_items,
        sidecar,
        sink,
        None,
    )
}

/// KDBX 账户级同步完整入口（含 P1-25 附加写回与 P1-23 锚点 3-way 冲突检测）。
#[allow(clippy::too_many_arguments)]
pub fn sync_kdbx_account_full(
    kdbx_path: &Path,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
    sync_mode: crate::model::SyncMode,
    include_all_items: bool,
    sidecar: Option<&Path>,
    sink: Option<&AttachmentSink<'_>>,
    extras: Option<&ExportExtras<'_>>,
) -> Result<(KdbxSyncOutcome, KdbxImport), CoreError> {
    let owned_sidecar = sidecar
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_sidecar_path(kdbx_path));
    let prev_state = load_state(&owned_sidecar);
    let last_synced_at = prev_state.as_ref().and_then(|s| s.last_synced_at);
    let change = detect_change(kdbx_path, &owned_sidecar);
    let mut database = export::open_database(kdbx_path, password, keyfile)?;
    let dedup_vault = if include_all_items {
        Vault {
            folders: vault.folders.clone(),
            items: vault
                .items
                .iter()
                .filter(|item| !item.deleted)
                .cloned()
                .map(|mut item| {
                    item.account_id = account_id.to_owned();
                    item
                })
                .collect(),
            ..Vault::default()
        }
    } else {
        vault.clone()
    };

    let (mut pulled, conflicts, anchor_added) = match change {
        FileChange::Unchanged if sync_mode == crate::model::SyncMode::Bidirectional => {
            (KdbxImport::default(), Vec::new(), false)
        }
        _ => pull_changes(
            &mut database,
            &dedup_vault,
            account_id,
            last_synced_at,
            sink,
        ),
    };
    pulled.label = import::account_label(kdbx_path);
    for item in &mut pulled.items {
        item.account_id = account_id.to_owned();
    }
    for item in &mut pulled.updated_items {
        item.account_id = account_id.to_owned();
    }

    if sync_mode == crate::model::SyncMode::ReadOnly {
        // 只读模式不向 .kdbx 写入锚点，也不更新 sidecar 快照，避免后续切换为双向时误判为已同步。
        return Ok((
            KdbxSyncOutcome {
                change,
                pulled: pulled.items.len(),
                updated: pulled.updated_items.len(),
                conflicts,
                modified: false,
                state_saved: false,
            },
            pulled,
        ));
    }

    let mut skip_ids: HashSet<String> = conflicts.iter().map(|c| c.local.id.clone()).collect();
    skip_ids.extend(pulled.updated_items.iter().map(|i| i.id.clone()));

    let mut effective = Vault {
        folders: vault.folders.clone(),
        ..Vault::default()
    };
    effective.folders.extend(pulled.folders.iter().cloned());
    effective.items = dedup_vault
        .items
        .iter()
        .filter(|item| item.account_id == account_id)
        .cloned()
        .chain(pulled.items.iter().cloned())
        .collect();
    let written = export::apply_write_back_with_extras(
        &mut database,
        &effective,
        account_id,
        extras,
        &skip_ids,
    );
    let modified = anchor_added || written;
    if modified {
        export::save_database(&database, kdbx_path, password, keyfile)?;
    }

    // 冲突未解决时不推进 last_synced_at，确保下次同步仍能检出同一冲突。
    let next_synced_at = if conflicts.is_empty() {
        Some(Utc::now())
    } else {
        last_synced_at
    };
    let state_saved = snapshot(kdbx_path)
        .and_then(|mut state| {
            state.last_synced_at = next_synced_at;
            store_state(&owned_sidecar, &state).ok()
        })
        .is_some();

    Ok((
        KdbxSyncOutcome {
            change,
            pulled: pulled.items.len(),
            updated: pulled.updated_items.len(),
            conflicts,
            modified,
            state_saved,
        },
        pulled,
    ))
}

/// 拉取变更：
/// 1. **无锚条目**：按（名称, 用户名, 主 URL）三元组去重，命中则原地补锚，
///    未命中则拉取为本地新条目（含附件迁移与自定义图标映射）；
/// 2. **有锚条目（P1-23 3-way）**：若存在 `last_synced_at` 基线，对比远端
///    `last_modification` 与本地 `updated_at`：
///    - 仅远端修改 → 拉取到 `updated_items`（保留本地 ID）；
///    - 双方均修改 → 发出 [`KdbxConflict`]，交由上层冲突中心处理。
fn pull_changes(
    database: &mut keepass::Database,
    vault: &Vault,
    account_id: &str,
    last_synced_at: Option<DateTime<Utc>>,
    sink: Option<&AttachmentSink<'_>>,
) -> (KdbxImport, Vec<KdbxConflict>, bool) {
    let local: Vec<&VaultItem> = vault
        .items
        .iter()
        .filter(|item| item.account_id == account_id)
        .collect();
    let local_by_id: HashMap<&str, &VaultItem> =
        local.iter().map(|item| (item.id.as_str(), *item)).collect();
    let mut anchor_added = false;

    // 第一遍：收集无锚点条目与候选链（含需更新的锚点条目链）。
    let mut needed_chains: Vec<Vec<String>> = Vec::new();
    let mut unanchored_triples: Vec<(keepass::db::EntryId, String, String, Option<String>)> =
        Vec::new();
    import::visit_entries(database, |entry, _deleted, chain| {
        match entry.get(ANCHOR_FIELD) {
            None => {
                needed_chains.push(chain.to_vec());
                unanchored_triples.push((
                    entry.id(),
                    entry.get_title().unwrap_or_default().to_owned(),
                    entry.get_username().unwrap_or_default().to_owned(),
                    entry.get_url().filter(|url| !url.is_empty()).map(str::to_owned),
                ));
            }
            Some(anchor_id) => {
                if let Some(base) = last_synced_at
                    && local_by_id.contains_key(anchor_id)
                    && entry
                        .times
                        .last_modification
                        .is_some_and(|lm| lm.and_utc() > base)
                {
                    needed_chains.push(chain.to_vec());
                }
            }
        }
    });

    // 三元组命中本地 → 原地补锚（指向本地条目 id），跳过重复拉取。
    for (entry_id, name, username, url) in &unanchored_triples {
        if let Some(item) = triple_hit(local.as_slice(), name, username, url.as_deref())
            && let Some(mut entry) = database.entry_mut(*entry_id)
        {
            entry.set_protected(ANCHOR_FIELD, item.id.as_str());
            anchor_added = true;
        }
    }

    // 文件夹：先登记本地已有文件夹路径，拉取链优先复用。
    let mut by_path: HashMap<Vec<String>, String> = HashMap::new();
    for (chain, id) in folder_paths(&vault.folders) {
        by_path.entry(chain).or_insert(id);
    }
    let mut new_folders: Vec<Folder> = Vec::new();
    let mut chain_ids: HashMap<Vec<String>, Folder> = HashMap::new();
    for chain in &needed_chains {
        for depth in 1..=chain.len() {
            let prefix = chain[..depth].to_vec();
            if chain_ids.contains_key(&prefix) {
                continue;
            }
            let id = by_path
                .get(&prefix)
                .cloned()
                .unwrap_or_else(Vault::new_uuid);
            let parent_id = (depth > 1)
                .then(|| chain_ids.get(&chain[..depth - 1]).map(|f| f.id.clone()))
                .flatten();
            let folder = Folder {
                id: id.clone(),
                name: prefix.last().cloned().unwrap_or_default(),
                parent_id: parent_id.clone(),
            };
            chain_ids.insert(prefix.clone(), folder.clone());
            if by_path.insert(prefix, id).is_none() {
                new_folders.push(folder);
            }
        }
    }

    let now = Utc::now();
    let mut out_items = Vec::new();
    let mut updated_items = Vec::new();
    let mut conflicts = Vec::new();
    let mut entry_icons = HashMap::new();
    let mut anchor_new: Vec<(keepass::db::EntryId, String)> = Vec::new();
    import::visit_entries(database, |entry, deleted, chain| {
        if let Some(anchor_id) = entry.get(ANCHOR_FIELD) {
            let (Some(base), Some(local_item), Some(last_mod)) = (
                last_synced_at,
                local_by_id.get(anchor_id).copied(),
                entry.times.last_modification,
            ) else {
                return;
            };
            let remote_mod = last_mod.and_utc();
            if remote_mod <= base {
                return;
            }
            let local_changed = local_item.updated_at > base;
            // 仅远端修改时迁入附件；双方冲突时跳过附件迁移防孤儿密文。
            let item_sink = if local_changed { None } else { sink };
            let mut remote_item =
                import::item_from_entry(&entry, deleted, chain, &chain_ids, item_sink, now);
            remote_item.id = local_item.id.clone();
            remote_item.account_id = account_id.to_owned();
            remote_item.created_at = local_item.created_at;
            remote_item.favorite = local_item.favorite;
            remote_item.reprompt = local_item.reprompt;
            remote_item.archived_at = local_item.archived_at;
            remote_item.uri_match_modes = local_item.uri_match_modes.clone();
            remote_item.fields.retain(|f| f.label != ANCHOR_FIELD);
            if remote_item.attachments.is_empty() && item_sink.is_none() {
                remote_item.attachments = local_item.attachments.clone();
            }
            if local_changed {
                conflicts.push(KdbxConflict {
                    local: local_item.clone(),
                    remote: remote_item,
                    remote_modified_at: remote_mod,
                });
            } else {
                if let Some(icon) = entry.custom_icon() {
                    entry_icons.insert(remote_item.id.clone(), icon.id().to_string());
                }
                updated_items.push(remote_item);
            }
            return;
        }
        // 无锚条目：先判重（probe 不迁附件），命中即止防泄漏孤儿附件。
        let probe = import::item_from_entry(&entry, deleted, chain, &chain_ids, None, now);
        if is_duplicate_of_local(&probe, &local) {
            return;
        }
        let item = if sink.is_some() {
            import::item_from_entry(&entry, deleted, chain, &chain_ids, sink, now)
        } else {
            probe
        };
        if let Some(icon) = entry.custom_icon() {
            entry_icons.insert(item.id.clone(), icon.id().to_string());
        }
        anchor_new.push((entry.id(), item.id.clone()));
        out_items.push(item);
    });
    for (entry_id, item_id) in anchor_new {
        if let Some(mut entry) = database.entry_mut(entry_id) {
            entry.set_protected(ANCHOR_FIELD, item_id.as_str());
            anchor_added = true;
        }
    }
    let custom_icons = import::collect_custom_icons(database);

    (
        KdbxImport {
            label: String::new(),
            items: out_items,
            folders: new_folders,
            updated_items,
            custom_icons,
            entry_icons,
        },
        conflicts,
        anchor_added,
    )
}

/// 三元组命中本地判定：名称非空且（名称, 用户名, 主 URL）与某本地条目
/// 全等 → 返回该本地条目；名称留空的条目不参与（无标识的笔记互不相同，
/// 宁可多拉不可丢）。
fn triple_hit<'a>(
    local: &[&'a VaultItem],
    name: &str,
    username: &str,
    url: Option<&str>,
) -> Option<&'a VaultItem> {
    if name.is_empty() {
        return None;
    }
    local.iter().copied().find(|existing| {
        existing.name == name
            && existing.username == username
            && existing.primary_url().unwrap_or_default() == url.unwrap_or_default()
    })
}

/// 三元组重复判定（[`triple_hit`] 的条目形态包装）。
fn is_duplicate_of_local(item: &VaultItem, local: &[&VaultItem]) -> bool {
    triple_hit(
        local,
        &item.name,
        &item.username,
        item.primary_url(),
    )
    .is_some()
}

/// 文件夹路径表（根→叶名字链 → id）；环引用 / 悬空父链按断链处理
/// （只登记该文件夹自身一层，语义与 `export::folder_chain` 一致）。
fn folder_paths(folders: &[Folder]) -> Vec<(Vec<String>, String)> {
    let mut out = Vec::new();
    for folder in folders {
        let mut chain = vec![folder.name.clone()];
        let mut visited: HashSet<&str> = HashSet::from([folder.id.as_str()]);
        let mut current = folder.parent_id.as_deref();
        while let Some(pid) = current
            && visited.insert(pid)
            && let Some(parent) = folders.iter().find(|f| f.id == pid)
        {
            chain.push(parent.name.clone());
            current = parent.parent_id.as_deref();
        }
        chain.reverse();
        out.push((chain, folder.id.clone()));
    }
    out
}


#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;

#[cfg(test)]
mod wave_a_tests {
    use super::*;
    use crate::model::{ItemKind, LoginData, SecretString, SyncMode};
    use chrono::TimeZone;
    use keepass::db::fields;
    use keepass::{Database, DatabaseKey};

    fn ts(sec: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 3, 1, 12, 0, sec).unwrap()
    }

    fn write_anchored(path: &Path, pw: &str, id: &str, title: &str, mod_at: DateTime<Utc>) {
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, title);
            e.set_unprotected(fields::USERNAME, "u");
            e.set_protected(fields::PASSWORD, "p");
            e.set_protected(ANCHOR_FIELD, id);
            e.times.creation = Some(ts(0).naive_utc());
            e.times.last_modification = Some(mod_at.naive_utc());
        });
        let mut buf = Vec::new();
        db.save(&mut buf, DatabaseKey::new().with_password(pw)).unwrap();
        fs::write(path, buf).unwrap();
    }

    fn make_local(id: &str, name: &str, updated_at: DateTime<Utc>) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "acc".into(),
            name: name.into(),
            username: "u".into(),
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
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: ts(0),
            updated_at,
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    #[test]
    fn anchored_three_way_pulls_remote_update_and_detects_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let kdbx = dir.path().join("three_way.kdbx");
        let sidecar = default_sidecar_path(&kdbx);
        let pw = "pw-3way";

        // 情形 1：仅远端修改（remote_mod = t20 > base = t10 >= local = t05）→ 拉入 updated_items。
        write_anchored(&kdbx, pw, "item-1", "RemoteNew", ts(20));
        store_state(
            &sidecar,
            &KdbxSyncState {
                mtime_secs: 1,
                size: 1,
                last_synced_at: Some(ts(10)),
                ..KdbxSyncState::default()
            },
        )
        .unwrap();
        let vault_pull = Vault {
            items: vec![make_local("item-1", "LocalOld", ts(5))],
            ..Vault::default()
        };
        let (out, pulled) = sync_kdbx_account_full(
            &kdbx, pw, None, &vault_pull, "acc", SyncMode::Bidirectional, false, Some(&sidecar), None, None,
        )
        .unwrap();
        assert_eq!(out.updated, 1);
        assert!(out.conflicts.is_empty());
        assert_eq!(pulled.updated_items[0].id, "item-1");
        assert_eq!(pulled.updated_items[0].name, "RemoteNew");

        // 情形 2：双方均修改（remote_mod = t20 > t10 且 local = t25 > t10）→ 冲突且不覆盖远端、不推进基线。
        write_anchored(&kdbx, pw, "item-1", "RemoteEdit", ts(20));
        store_state(
            &sidecar,
            &KdbxSyncState {
                mtime_secs: 1,
                size: 1,
                last_synced_at: Some(ts(10)),
                ..KdbxSyncState::default()
            },
        )
        .unwrap();
        let vault_conflict = Vault {
            items: vec![make_local("item-1", "LocalEdit", ts(25))],
            ..Vault::default()
        };
        let (out2, pulled2) = sync_kdbx_account_full(
            &kdbx, pw, None, &vault_conflict, "acc", SyncMode::Bidirectional, false, Some(&sidecar), None, None,
        )
        .unwrap();
        assert_eq!(out2.conflicts.len(), 1);
        assert_eq!(out2.conflicts[0].local.name, "LocalEdit");
        assert_eq!(out2.conflicts[0].remote.name, "RemoteEdit");
        assert!(pulled2.updated_items.is_empty());
        assert!(!out2.modified, "冲突条目不得被盲覆盖写回");
        assert_eq!(load_state(&sidecar).unwrap().last_synced_at, Some(ts(10)));
    }
}

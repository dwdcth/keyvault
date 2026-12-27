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

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::{Folder, Vault, VaultItem};

use super::export::{self, ANCHOR_FIELD};
use super::import::{self, AttachmentSink, KdbxImport};

/// 上次同步时的 `.kdbx` 文件指纹（mtime + size）。
///
/// 全字段 `#[serde(default)]`：旧版 / 手写 sidecar 缺字段按 0 处理；
/// 序列化为扁平 JSON（`{"mtime_secs":..,"mtime_nanos":..,"size":..}`）。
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
        Some(prev) if prev == current => FileChange::Unchanged,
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

/// 按 [`crate::model::SyncMode`] 执行 KDBX 账户同步：
/// - `ReadOnly`：仅拉取外部无锚条目（不改动 `.kdbx` 文件）；
/// - `Bidirectional`：拉取并回写（`include_all_items = true` 时回写全库未删除条目）。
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
    let owned_sidecar = sidecar
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_sidecar_path(kdbx_path));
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

    let mut pulled = match change {
        FileChange::Unchanged if sync_mode == crate::model::SyncMode::Bidirectional => {
            KdbxImport::default()
        }
        _ => pull_unanchored(&mut database, &dedup_vault, account_id, sink),
    };
    pulled.label = import::account_label(kdbx_path);
    for item in &mut pulled.items {
        item.account_id = account_id.to_owned();
    }

    if sync_mode == crate::model::SyncMode::ReadOnly {
        // 只读模式不向 .kdbx 写入锚点，也不更新 sidecar 快照，避免后续切换为双向时误判为已同步。
        return Ok((
            KdbxSyncOutcome {
                change,
                pulled: pulled.items.len(),
                state_saved: false,
            },
            pulled,
        ));
    }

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
    export::apply_write_back(&mut database, &effective, account_id);
    export::save_database(&database, kdbx_path, password, keyfile)?;

    let state_saved = snapshot(kdbx_path)
        .and_then(|state| store_state(&owned_sidecar, &state).ok())
        .is_some();

    Ok((
        KdbxSyncOutcome {
            change,
            pulled: pulled.items.len(),
            state_saved,
        },
        pulled,
    ))
}

/// 拉取全部**无锚点**条目为本地新条目（含组链折叠文件夹与附件迁移），
/// 用（名称, 用户名, 主 URL）三元组对本地同账户条目去重。
///
/// 三元组去重的存在意义：旧版「导入未回写」路径（`create_account` 直接
/// `import_kdbx`）导入的条目在文件里没有锚点，首次同步不 Triple-dedup 会
/// 整库重复拉取。锚点一旦由本次回写打上，后续同步即走精确的锚点语义。
///
/// Wave 10.1 P1-10 三个修复：
/// - **deleted 透传**：回收站组内的无锚条目以 `deleted = true` 拉取，
///   不再复活进本地主列表；
/// - **判重前置**：三元组命中本地的条目**不迁移附件**（probe 构造
///   `sink = None`）——防止每次外部变更都泄漏重复孤儿附件密文；
/// - **原地补锚**：三元组命中本地的无锚原件直接补写 `kv:id` 锚点
///   （指向本地条目 id），后续回写按锚点覆盖原件而非重复插入副本。
fn pull_unanchored(
    database: &mut keepass::Database,
    vault: &Vault,
    account_id: &str,
    sink: Option<&AttachmentSink<'_>>,
) -> KdbxImport {
    let local: Vec<&VaultItem> = vault
        .items
        .iter()
        .filter(|item| item.account_id == account_id)
        .collect();

    // 无锚点条目（EntryRef 不可跨迭代暂存 → 收链 / 三元组 / 锚点标记分遍走）。
    let mut unanchored_chains: Vec<Vec<String>> = Vec::new();
    let mut unanchored_triples: Vec<(keepass::db::EntryId, String, String, Option<String>)> =
        Vec::new();
    import::visit_entries(database, |entry, _deleted, chain| {
        // 有锚点 = 本地写过（或上次拉取过）→ 本地为准，不拉。
        if entry.get(ANCHOR_FIELD).is_none() {
            unanchored_chains.push(chain.to_vec());
            unanchored_triples.push((
                entry.id(),
                entry.get_title().unwrap_or_default().to_owned(),
                entry.get_username().unwrap_or_default().to_owned(),
                entry.get_url().filter(|url| !url.is_empty()).map(str::to_owned),
            ));
        }
    });

    // P1-10：三元组命中本地 → 原地补锚（本地条目 id）。补锚后的条目在
    // 第二遍自动跳过拉取，回写阶段按锚点覆盖原件（不再插入重复副本）。
    for (entry_id, name, username, url) in &unanchored_triples {
        if let Some(item) = triple_hit(local.as_slice(), name, username, url.as_deref())
            && let Some(mut entry) = database.entry_mut(*entry_id)
        {
            entry.set_protected(ANCHOR_FIELD, item.id.as_str());
        }
    }

    // 文件夹：先登记本地已有文件夹的路径（名字链 → id），拉取链优先复用。
    let mut by_path: HashMap<Vec<String>, String> = HashMap::new();
    for (chain, id) in folder_paths(&vault.folders) {
        by_path.entry(chain).or_insert(id);
    }
    let mut new_folders: Vec<Folder> = Vec::new();
    let mut chain_ids: HashMap<Vec<String>, crate::model::Folder> = HashMap::new();
    for chain in &unanchored_chains {
        for depth in 1..=chain.len() {
            let prefix = chain[..depth].to_vec();
            if chain_ids.contains_key(&prefix) {
                continue;
            }
            let id = match by_path.get(&prefix) {
                Some(existing) => existing.clone(),
                None => Vault::new_uuid(),
            };
            let parent_id = if depth > 1 {
                chain_ids.get(&chain[..depth - 1]).map(|f| f.id.clone())
            } else {
                None
            };
            chain_ids.insert(
                prefix.clone(),
                Folder {
                    id: id.clone(),
                    name: prefix.last().cloned().unwrap_or_default(),
                    parent_id: parent_id.clone(),
                },
            );
            if by_path.insert(prefix.clone(), id.clone()).is_none() {
                // 全新路径 → 需新建 Folder（父 = 前一级链）。
                new_folders.push(Folder {
                    id,
                    name: prefix.last().cloned().unwrap_or_default(),
                    parent_id,
                });
            }
        }
    }

    let now = chrono::Utc::now();
    let mut out_items = Vec::new();
    let mut anchor_new: Vec<(keepass::db::EntryId, String)> = Vec::new();
    import::visit_entries(database, |entry, deleted, chain| {
        // 有锚点的条目（含刚补锚的）在第一遍已排除；此处仅构造无锚点条目。
        if entry.get(ANCHOR_FIELD).is_some() {
            return;
        }
        // P1-10-b：先判重（probe 不迁附件），命中即止——防泄漏孤儿附件。
        let probe = import::item_from_entry(&entry, deleted, chain, &chain_ids, None, now);
        if is_duplicate_of_local(&probe, &local) {
            return;
        }
        // 未命中且有迁移落点 → 重新构造（附件随条目迁入 .kvlt.attachments）。
        let item = if sink.is_some() {
            import::item_from_entry(&entry, deleted, chain, &chain_ids, sink, now)
        } else {
            probe
        };
        // 回填锚点（仅在双向写回时随 database 落盘），防止 apply_write_back 重复插入副本。
        anchor_new.push((entry.id(), item.id.clone()));
        out_items.push(item);
    });
    for (entry_id, item_id) in anchor_new {
        if let Some(mut entry) = database.entry_mut(entry_id) {
            entry.set_protected(ANCHOR_FIELD, item_id.as_str());
        }
    }

    KdbxImport {
        label: String::new(),
        items: out_items,
        folders: new_folders,
    }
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

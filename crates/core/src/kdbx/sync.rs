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
    let owned_sidecar = sidecar.map(Path::to_path_buf).unwrap_or_else(|| default_sidecar_path(kdbx_path));
    let change = detect_change(kdbx_path, &owned_sidecar);
    // 拉取与回写共用一次解密打开。
    let mut database = export::open_database(kdbx_path, password, keyfile)?;

    // 2. 拉取：仅外部变更（First / Changed）时执行；Unchanged 下锚点集合
    //    稳定，拉取必然为空（跳过省一遍遍历）。
    let mut pulled = match change {
        FileChange::Unchanged => KdbxImport::default(),
        _ => pull_unanchored(&mut database, vault, account_id, sink),
    };
    pulled.label = import::account_label(kdbx_path);
    for item in &mut pulled.items {
        item.account_id = account_id.to_owned();
    }

    // 3. 回写（本地为准）：有效视图 = 本账户条目 + 拉取条目，文件夹 =
    //    本地已有 + 拉取新建（路径级去重后）。
    let mut effective = Vault {
        folders: vault.folders.clone(),
        ..Vault::default()
    };
    effective.folders.extend(pulled.folders.iter().cloned());
    effective.items = vault
        .items
        .iter()
        .filter(|item| item.account_id == account_id)
        .cloned()
        .chain(pulled.items.iter().cloned())
        .collect();
    export::apply_write_back(&mut database, &effective, account_id);
    export::save_database(&database, kdbx_path, password, keyfile)?;

    // 4. 回写后重新快照（我们自己的写入不计为下次的外部变更）。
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
        out_items.push(item);
    });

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
mod tests {
    use super::*;
    use crate::kdbx::import::import_kdbx_ex;
    use crate::model::SecretString;
    use keepass::db::fields;
    use keepass::{Database, DatabaseKey};

    /// 测试主密码。
    const PW: &str = "同步口令-2026";
    /// 测试账户 ID。
    const ACCOUNT: &str = "acc-sync";

    /// 把 `SystemTime` 定值写进文件的 mtime（测试确定性；需写权限句柄）。
    fn force_mtime(path: &Path, secs: u64) {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("打开文件失败");
        file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(secs))
            .expect("设置 mtime 失败");
    }

    /// 构造含 2 条条目（1 条在「工作」组）的手工库（无锚点，模拟外部
    /// KeePass 客户端创建的文件）并落盘。
    fn write_foreign_db(path: &Path) {
        let mut database = Database::new();
        {
            let mut root = database.root_mut();
            root.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "外部条目");
                entry.set_unprotected(fields::USERNAME, "ext-user");
                entry.set_protected(fields::PASSWORD, "ext-pw");
                entry.set_unprotected(fields::URL, "https://ext.example.com");
            });
            let mut work = root.add_group();
            work.name = "工作".into();
            work.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "组内条目");
                entry.set_unprotected(fields::USERNAME, "grouped-user");
                entry.set_protected(fields::PASSWORD, "grouped-pw");
            });
        }
        let mut buffer = Vec::new();
        database
            .save(&mut buffer, DatabaseKey::new().with_password(PW))
            .expect("保存测试库失败");
        fs::write(path, &buffer).expect("写盘失败");
    }

    /// 用 keepass 打开文件加 1 条新条目再保存（模拟外部编辑）。
    fn externally_add_entry(path: &Path, title: &str) {
        let mut file = fs::File::open(path).expect("打开失败");
        let mut database =
            Database::open(&mut file, DatabaseKey::new().with_password(PW)).expect("解析失败");
        database.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, title);
            entry.set_unprotected(fields::USERNAME, "newcomer");
            entry.set_protected(fields::PASSWORD, "new-pw");
        });
        let mut buffer = Vec::new();
        database
            .save(&mut buffer, DatabaseKey::new().with_password(PW))
            .expect("保存失败");
        fs::write(path, &buffer).expect("写盘失败");
        // 推后 mtime，确保与上次快照可区分（同秒同纳秒的极端情形）。
        force_mtime(path, 2_000_000_000);
    }

    // ===== 变更检测 =====

    #[test]
    fn detect_change_first_unchanged_and_changed() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let kdbx = dir.path().join("vault.kdbx");
        let sidecar = default_sidecar_path(&kdbx);
        fs::write(&kdbx, b"dummy").expect("写盘失败");
        force_mtime(&kdbx, 1_000_000_000);

        // 无 sidecar → First。
        assert_eq!(detect_change(&kdbx, &sidecar), FileChange::First);
        // 垃圾 sidecar → 同 First（解析失败安全降级）。
        fs::write(&sidecar, b"not-json{{{").expect("写盘失败");
        assert_eq!(detect_change(&kdbx, &sidecar), FileChange::First);

        // 存入快照 → Unchanged；sidecar JSON 可往返。
        let state = snapshot(&kdbx).expect("快照失败");
        store_state(&sidecar, &state).expect("写 sidecar 失败");
        assert_eq!(load_state(&sidecar), Some(state.clone()));
        assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Unchanged);

        // 仅 mtime 变 → Changed。
        force_mtime(&kdbx, 1_000_000_001);
        assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Changed);

        // mtime 还原 + size 变 → Changed。
        force_mtime(&kdbx, 1_000_000_000);
        fs::write(&kdbx, b"dummy-longer").expect("写盘失败");
        force_mtime(&kdbx, 1_000_000_000);
        assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Changed);

        // sidecar 未知字段向前兼容（多字段 JSON 仍可解析）。
        fs::write(
            &sidecar,
            format!(
                "{{\"mtime_secs\":{},\"mtime_nanos\":{},\"size\":{},\"future_field\":true}}",
                state.mtime_secs, state.mtime_nanos, state.size
            ),
        )
        .expect("写盘失败");
        assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Changed);
    }

    #[test]
    fn default_sidecar_path_rule() {
        assert_eq!(
            default_sidecar_path(Path::new("/x/vault.kdbx")),
            PathBuf::from("/x/vault.kvsync.json")
        );
        assert_eq!(
            default_sidecar_path(Path::new("/x/noext")),
            PathBuf::from("/x/noext.kvsync.json")
        );
    }

    // ===== 同步闭环 =====

    /// 构造本地条目 fixture（完整字段显式构造；VaultItem 无 Default）。
    fn local_item(id: &str, name: &str, username: &str, url: Option<&str>) -> VaultItem {
        let now = chrono::Utc::now();
        VaultItem {
            id: id.into(),
            account_id: ACCOUNT.into(),
            name: name.into(),
            username: username.into(),
            password: SecretString::new("pw"),
            urls: url.map(|u| vec![u.into()]).unwrap_or_default(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: crate::model::ItemKind::Login(crate::model::LoginData::default()),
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
        }
    }

    /// 首次同步：本地已有条目（旧导入路径，无锚点文件）→ 三元组去重不重复
    /// 拉取；回写给全部条目打锚；sidecar 落盘后二次同步 Unchanged 零拉取。
    #[test]
    fn first_sync_dedups_and_establishes_anchors() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let kdbx = dir.path().join("库.kdbx");
        write_foreign_db(&kdbx);

        // 本地：镜像外部条目（同名称/用户名/URL = 三元组重复）+ 1 条本地独有。
        let mut vault = Vault::default();
        let mirror = local_item("local-1", "外部条目", "ext-user", Some("https://ext.example.com"));
        let solo = local_item("local-2", "本地独有条目", "me", None);
        vault.items = vec![mirror, solo];

        let (outcome, pulled) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("同步失败");
        assert_eq!(outcome.change, FileChange::First);
        // 外部条目三元组重复跳过；组内条目（本地没有）拉取 1 条。
        assert_eq!(outcome.pulled, 1, "拉取数不符: {:?}", pulled.items);
        assert_eq!(pulled.items[0].name, "组内条目");
        assert_eq!(pulled.items[0].account_id, ACCOUNT);
        // 组链折叠出「工作」文件夹。
        assert_eq!(pulled.folders.len(), 1);
        assert_eq!(pulled.folders[0].name, "工作");
        assert_eq!(pulled.items[0].folder_id.as_deref(), Some(pulled.folders[0].id.as_str()));
        assert!(outcome.state_saved, "sidecar 应成功落盘");
        assert_eq!(pulled.label, "库");

        // 文件侧（P1-10 补锚后）：外部条目被**原地补锚并覆盖**（不再插入
        // 重复副本）+ 原组内条目（保守不动，无锚）+ 本地独有 1 条入库 +
        // 拉取的组内条目入库 = 4 条，其中 3 条带锚。
        let reopened = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
        assert_eq!(reopened.items.len(), 4);
        let anchored = reopened
            .items
            .iter()
            .filter(|item| {
                item.fields
                    .iter()
                    .any(|f| f.label == ANCHOR_FIELD && !f.value.as_str().is_empty())
            })
            .count();
        // 外部条目(local-1，补锚覆盖) + 本地独有(local-2) + 组内条目(新拉) 有锚；
        // 三元组命中的原件已被补锚覆盖（同一份，非新增副本）。
        assert_eq!(anchored, 3, "有锚条目数不符: {anchored}");

        // 模拟 UI 合并后的本地态（拉取条目 + 文件夹并入）再同步：
        // Unchanged、零拉取。
        vault.items.extend(pulled.items.iter().cloned());
        vault.folders.extend(pulled.folders.iter().cloned());
        let (outcome2, pulled2) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("二次同步失败");
        assert_eq!(outcome2.change, FileChange::Unchanged);
        assert_eq!(pulled2.items.len(), 0);

        // 本地新条目在 Unchanged 同步下也会回写（新 local-3）。
        vault.items.push(local_item("local-3", "离线新增", "me", None));
        let (outcome3, pulled3) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("三次同步失败");
        assert_eq!(outcome3.change, FileChange::Unchanged);
        assert_eq!(pulled3.items.len(), 0);
        let reopened3 = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
        // P1-10 原地补锚后三元命中不再插副本：4 原件（1 补锚）+ local-2
        // + local-3 = 5 条。
        assert_eq!(reopened3.items.len(), 5, "本地新条目应随回写入库（含补锚不增副本）");
    }

    /// 外部变更：外部新增条目 → 检测 Changed → 拉取 1 条 → 下次同步该条
    /// 已有锚不再拉取（锚点闭环）。
    #[test]
    fn changed_sync_pulls_new_remote_entries() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let kdbx = dir.path().join("库.kdbx");
        write_foreign_db(&kdbx);
        force_mtime(&kdbx, 1_500_000_000);

        // 空本地账户：First 同步拉全量（2 条）。
        let mut vault = Vault::default();
        let (outcome, pulled) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("同步失败");
        assert_eq!(outcome.change, FileChange::First);
        assert_eq!(pulled.items.len(), 2, "全量拉取数不符: {pulled:?}");

        // 模拟 UI 合并（拉取条目 / 文件夹并入本地态）。
        vault.items.extend(pulled.items.iter().cloned());
        vault.folders.extend(pulled.folders.iter().cloned());

        // 外部编辑：新增 1 条（模拟另一个 KeePass 客户端改动文件）。
        externally_add_entry(&kdbx, "外部新增");

        // 二次同步：Changed；文件里的 2 条原件被三元组去重，只拉真新增 1 条。
        let (outcome2, pulled2) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("二次同步失败");
        assert_eq!(outcome2.change, FileChange::Changed, "外部修改应检测为 Changed");
        assert_eq!(pulled2.items.len(), 1, "只拉新增: {pulled2:?}");
        assert_eq!(pulled2.items[0].name, "外部新增");
        assert_eq!(pulled2.items[0].username, "newcomer");
        assert_eq!(pulled2.items[0].password.as_str(), "new-pw");

        // 三次同步（合并后本地态）：拉取条目已打锚 + 原件三元组去重 → 零拉取。
        vault.items.extend(pulled2.items.iter().cloned());
        let (outcome3, pulled3) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("三次同步失败");
        assert_eq!(outcome3.change, FileChange::Unchanged);
        assert_eq!(pulled3.items.len(), 0);
    }

    /// 本地为准：本地改名 + Unchanged 文件 → 回写覆盖远端同名条目。
    #[test]
    fn local_changes_win_write_back() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let kdbx = dir.path().join("库.kdbx");
        write_foreign_db(&kdbx);
        force_mtime(&kdbx, 1_800_000_000);

        let vault = Vault::default();
        let (_, pulled) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("同步失败");
        assert_eq!(pulled.items.len(), 2);

        // 模拟 UI 合并后的本地态：拉取条目并入 + 其中一条改名。
        let mut local = vault.clone();
        local.items = pulled.items.clone();
        local.folders = pulled.folders.clone();
        let renamed = local.item_mut(&pulled.items[0].id).expect("缺条目");
        renamed.name = "本地改名后".into();
        renamed.password = SecretString::new("本地新密码");

        let (outcome2, pulled2) =
            sync_kdbx_account(&kdbx, PW, None, &local, ACCOUNT, None, None).expect("二次同步失败");
        assert_eq!(outcome2.change, FileChange::Unchanged);
        assert_eq!(pulled2.items.len(), 0, "无外部变更零拉取");

        let reopened = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
        let renamed_item = reopened
            .items
            .iter()
            .find(|item| item.name == "本地改名后")
            .expect("远端应被本地覆盖");
        assert_eq!(renamed_item.password.as_str(), "本地新密码");
        // 另一条不受影响。
        assert!(reopened.items.iter().any(|item| item.name == "组内条目"));
    }

    /// 错误路径：文件缺失 → Io；口令错误 → Kdbx。
    #[test]
    fn sync_error_paths() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let missing = dir.path().join("无.kdbx");
        let err =
            sync_kdbx_account(&missing, PW, None, &Vault::default(), ACCOUNT, None, None)
                .unwrap_err();
        assert!(matches!(err, CoreError::Io(_)), "实际: {err:?}");

        let kdbx = dir.path().join("库.kdbx");
        write_foreign_db(&kdbx);
        let err =
            sync_kdbx_account(&kdbx, "错误口令", None, &Vault::default(), ACCOUNT, None, None)
                .unwrap_err();
        assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
    }

    /// P1-10：外部回收站组内的无锚条目以 `deleted = true` 拉取
    /// （不复活进本地主列表）。
    #[test]
    fn pull_propagates_deleted_from_recycle_bin() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let kdbx = dir.path().join("库.kdbx");
        let mut database = Database::new();
        let bin_uuid;
        {
            let mut root = database.root_mut();
            root.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "存活条目");
                entry.set_unprotected(fields::USERNAME, "alive-user");
                entry.set_protected(fields::PASSWORD, "pw");
            });
            let mut bin = root.add_group();
            bin.name = "回收站".into();
            bin_uuid = bin.id().uuid();
            bin.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "已删条目");
                entry.set_unprotected(fields::USERNAME, "ghost-user");
                entry.set_protected(fields::PASSWORD, "pw");
            });
        }
        database.meta.recyclebin_uuid = Some(bin_uuid);
        database.meta.recyclebin_enabled = Some(true);
        let mut buffer = Vec::new();
        database
            .save(&mut buffer, DatabaseKey::new().with_password(PW))
            .expect("保存测试库失败");
        fs::write(&kdbx, &buffer).expect("写盘失败");

        let (outcome, pulled) =
            sync_kdbx_account(&kdbx, PW, None, &Vault::default(), ACCOUNT, None, None)
                .expect("同步失败");
        assert_eq!(outcome.pulled, 2);
        let ghost = pulled.items.iter().find(|i| i.name == "已删条目").expect("缺已删条目");
        assert!(ghost.deleted, "回收站条目必须以 deleted=true 拉取（不复活）");
        let alive = pulled.items.iter().find(|i| i.name == "存活条目").expect("缺存活条目");
        assert!(!alive.deleted);
    }

    /// P1-10：三元组命中本地的条目**不迁移附件**（判重前置）——外部条目
    /// 带附件 + 本地已有同（名称/用户名/URL）条目时，`.kvlt.attachments`
    /// 不得泄漏孤儿密文。
    #[test]
    fn pull_skips_attachment_migration_for_duplicates() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let kdbx = dir.path().join("库.kdbx");
        let vault_path = dir.path().join("vault.kvlt");
        let key = [7_u8; 32];
        let sink = AttachmentSink { vault_path: &vault_path, key: &key };

        let mut database = Database::new();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected(fields::TITLE, "带附件条目");
            entry.set_unprotected(fields::USERNAME, "att-user");
            entry.set_protected(fields::PASSWORD, "pw");
            entry.set_unprotected(fields::URL, "https://att.example.com");
            let _ = entry.add_attachment("机密.png", keepass::db::Value::protected(vec![9, 9, 9]));
        }
        let mut buffer = Vec::new();
        database
            .save(&mut buffer, DatabaseKey::new().with_password(PW))
            .expect("保存测试库失败");
        fs::write(&kdbx, &buffer).expect("写盘失败");

        // 本地已有同三元组条目（无锚镜像，旧导入路径形态）。
        let vault = Vault {
            items: vec![local_item(
                "local-att",
                "带附件条目",
                "att-user",
                Some("https://att.example.com"),
            )],
            ..Vault::default()
        };

        let (outcome, pulled) =
            sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, Some(&sink))
                .expect("同步失败");
        assert_eq!(outcome.pulled, 0, "三元组命中不应拉取: {pulled:?}");
        // 判重前置：附件密文绝不为命中条目落盘（防孤儿泄漏）。
        assert!(
            !crate::attachments::attachments_dir(&vault_path).exists(),
            "重复条目的附件不得迁移落盘"
        );
        // 补锚生效：原件被就地打上本地条目锚（回写覆盖而非新增副本）。
        let reopened = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
        assert_eq!(reopened.items.len(), 1, "不应出现重复副本: {:?}", reopened.items);
        assert!(
            reopened.items[0]
                .fields
                .iter()
                .any(|f| f.label == ANCHOR_FIELD && f.value.as_str() == "local-att"),
            "命中条目应被原地补锚"
        );
    }
}

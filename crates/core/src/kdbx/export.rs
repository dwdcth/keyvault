//! KeePass `.kdbx4` 写回（Wave 1，子代理 B；Wave 10 Track D 扩展密钥文件）。
//!
//! 公开入口（`lib.rs` `### kdbx` 段，签名冻结）：
//!
//! - [`export_kdbx`]：新建导出——把 `vault` 中指定账户的全部条目（含回收站）
//!   写成一个全新的 `.kdbx4` 数据库；
//! - [`write_back_kdbx`]：已有文件回写——打开现有 `.kdbx`，按锚点 diff 后
//!   原地保存；
//! - Wave 10 追加 `_ex` 变体（[`export_kdbx_ex`] / [`write_back_kdbx_ex`]）：
//!   额外接受**密钥文件**参数（`None` 与冻结签名行为一致），供
//!   `modals_kdbx` 导出弹窗与 `kdbx::sync` 同步闭环使用。
//!
//! ## 映射规则（[`import`](super::import) 的反向）
//!
//! | KeePass 字段 | KeyVault 字段 |
//! |---|---|
//! | `Title` | `VaultItem.name` |
//! | `UserName` | `VaultItem.username` |
//! | `Password`（受保护） | `VaultItem.password` |
//! | `URL` | `primary_url()`（首个非空 URL） |
//! | `Notes` | `VaultItem.notes` |
//! | `otp`（受保护） | TOTP 的 otpauth URI（[`crate::totp::to_otpauth_url`]） |
//! | `tags` | `VaultItem.tags` |
//! | 其余字段 | 自定义字段（`hidden` → 受保护 / 明文） |
//! | `Times` | `created_at` / `updated_at` / `expires_at`（UTC 秒精度） |
//!
//! ## 回写锚点
//!
//! 每条导出条目都带一个**受保护**自定义字段 `kv:id` = `VaultItem.id`；
//! [`write_back_kdbx`] 据此建立「本地条目 ID ↔ KeePass EntryId」映射：
//!
//! - 有锚点 → 覆盖该条目全部字段（含 `kv:id` 保持），并按删除状态归位组
//!   （删除 → 回收站组；还原 → 移回文件夹组 / 根）；
//! - 无锚点 → 新增条目（已删直接进回收站组，未删挂文件夹对应组）；
//! - 锚点指向 vault 中已不存在的条目 → **保持不动**（保守，不删不改动）。
//!
//! ## 分组树与健壮性
//!
//! 文件夹按 `parent_id` 解析为根到叶的名字链，逐层查找或创建同名组
//! （根文件夹挂数据库根组，子文件夹挂父组）。父链出现**环引用**或引用
//! 不存在的父文件夹时**断链挂根**：该文件夹自身直接作为根级组。
//! 文件夹名重复不合并（按名字逐层定位，同名即同组，条目不丢）。
//! 回收站条目进入数据库回收站组（`meta.recyclebin_uuid` 指向的组，
//! 不存在时创建并登记）。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use keepass::db::{CustomIconId, DatabaseSaveError, Entry, EntryId, GroupId, fields};
use keepass::Database;

use crate::error::CoreError;
use crate::model::{Folder, Vault, VaultItem};
use crate::totp::to_otpauth_url;

use super::export_extra::{self, ExportExtras};

/// 回写锚点字段名（受保护自定义字段，值 = `VaultItem.id`；`sync` 模块
/// 拉取侧据其判定「外来条目」）。
pub(crate) const ANCHOR_FIELD: &str = "kv:id";

/// 回收站组名（KeePass 中文客户端惯例名）。
const RECYCLE_BIN_NAME: &str = "回收站";

/// 新建导出 `.kdbx4`（冻结签名）：该账户全部条目（含回收站）→ 全新 keepass
/// 数据库 → 保存。
///
/// - 写路径不存在（如父目录缺失）→ [`CoreError::Io`]；
/// - 序列化 / 加密失败 → [`CoreError::Other`]；
/// - 旧版本库写回 → [`CoreError::Unsupported`]（新库恒为 KDBX4，正常不触发）。
pub fn export_kdbx(
    path: &Path,
    password: &str,
    vault: &Vault,
    account_id: &str,
) -> Result<(), CoreError> {
    export_kdbx_ex(path, password, None, vault, account_id)
}

/// 新建导出（Wave 10）：`keyfile` 参与新库加密（`None` = 仅口令）。
pub fn export_kdbx_ex(
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
) -> Result<(), CoreError> {
    export_kdbx_with_extras(path, password, keyfile, vault, account_id, None)
}

/// 新建导出（P1-25 完整版）：支持密钥文件、密码历史、加密附件与自定义图标写回。
pub fn export_kdbx_with_extras(
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
    extras: Option<&ExportExtras<'_>>,
) -> Result<(), CoreError> {
    let mut database = Database::new();
    let mut icon_cache: HashMap<[u8; 32], CustomIconId> = HashMap::new();
    for item in vault.items.iter().filter(|item| item.account_id == account_id) {
        // 回收站条目 → 数据库回收站组；存活条目 → 文件夹对应组（无文件夹挂根）。
        let target = if item.deleted {
            ensure_recycle_bin(&mut database)
        } else {
            folder_target(&mut database, &vault.folders, item)
        };
        let entry_id = add_item_entry(&mut database, target, item);
        if let Some(mut entry) = database.entry_mut(entry_id) {
            let _ = export_extra::apply_entry_extras(&mut entry, item, extras, &mut icon_cache);
        }
    }
    save_database(&database, path, password, keyfile)
}

/// 已有 `.kdbx` 回写（冻结签名）：打开现有库 → 按 `kv:id` 锚点 diff → 原地保存。
///
/// - 文件不存在 → [`CoreError::Io`]（`fs::File::open`）；
/// - 口令错误 / 解析失败 → [`CoreError::Kdbx`]（`DatabaseOpenError` 自动 From）。
pub fn write_back_kdbx(
    path: &Path,
    password: &str,
    vault: &Vault,
    account_id: &str,
) -> Result<(), CoreError> {
    write_back_kdbx_ex(path, password, None, vault, account_id)
}

/// 已有 `.kdbx` 回写（Wave 10）：`keyfile` 与打开既有库配套。
pub fn write_back_kdbx_ex(
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
) -> Result<(), CoreError> {
    write_back_kdbx_with_extras(path, password, keyfile, vault, account_id, None)
}

/// 已有 `.kdbx` 回写（P1-25 完整版）：额外支持密码历史、附件与自定义图标写回。
pub fn write_back_kdbx_with_extras(
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
    extras: Option<&ExportExtras<'_>>,
) -> Result<(), CoreError> {
    let mut database = open_database(path, password, keyfile)?;
    let empty_skip = HashSet::new();
    let _ = apply_write_back_with_extras(&mut database, vault, account_id, extras, &empty_skip);
    save_database(&database, path, password, keyfile)
}

/// 打开既有库（`sync` 模块复用：拉取与回写共用一次解密）。
pub(crate) fn open_database(
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
) -> Result<Database, CoreError> {
    let mut file = fs::File::open(path)?;
    let key = super::import::build_key(Some(password), keyfile)?;
    Ok(Database::open(&mut file, key)?)
}

/// 锚点 diff 回写主体（兼容旧调用；不跳过冲突条目）。
#[allow(dead_code)]
pub(crate) fn apply_write_back(
    database: &mut Database,
    vault: &Vault,
    account_id: &str,
) {
    let empty_skip = HashSet::new();
    let _ = apply_write_back_with_extras(database, vault, account_id, None, &empty_skip);
}

/// 锚点 diff 回写完整版（返回是否产生了实质性修改）：
/// - `skip_ids` 中的本地条目 ID（如双方冲突或远端单方更新）一律不动；
/// - `remote_newer` 条目保护字段与所在组不被盲覆盖；
/// - 写回附件、密码历史与可选自定义图标。
pub(crate) fn apply_write_back_with_extras(
    database: &mut Database,
    vault: &Vault,
    account_id: &str,
    extras: Option<&ExportExtras<'_>>,
    skip_ids: &HashSet<String>,
) -> bool {
    let anchors: HashMap<String, EntryId> = database
        .iter_all_entries()
        .filter_map(|entry| {
            entry
                .get(ANCHOR_FIELD)
                .map(|vault_item_id| (vault_item_id.to_owned(), entry.id()))
        })
        .collect();
    let mut icon_cache: HashMap<[u8; 32], CustomIconId> = HashMap::new();
    let mut modified = false;
    let mut any_history_changed = false;

    for item in vault.items.iter().filter(|item| item.account_id == account_id) {
        if skip_ids.contains(item.id.as_str()) {
            continue;
        }
        match anchors.get(item.id.as_str()) {
            // 有锚点：外部更新保护（P1-10）——条目 `last_modification` 晚于
            // 本地 `updated_at`（外部 KeePass 客户端改过）→ 保守不动，
            // 不盲覆盖字段与所在组。
            Some(entry_id) => {
                let remote_newer = database
                    .entry(*entry_id)
                    .and_then(|entry| entry.times.last_modification)
                    .is_some_and(|last_mod| last_mod.and_utc() > item.updated_at);
                if remote_newer {
                    continue;
                }
                if let Some(mut entry) = database.entry_mut(*entry_id) {
                    let before = (*entry).clone();
                    apply_item_fields(&mut entry, item);
                    let field_changed = export_extra::entry_snapshot_diff(&before, &entry);
                    let extra = export_extra::apply_entry_extras(&mut entry, item, extras, &mut icon_cache);
                    any_history_changed |= extra.history_changed;
                    modified |= field_changed || extra.any();
                }
                let target = if item.deleted {
                    ensure_recycle_bin(database)
                } else {
                    folder_target(database, &vault.folders, item)
                };
                modified |= move_entry_if_needed(database, *entry_id, target);
            }
            // 无锚点：新增条目（已删直接进回收站组，未删挂文件夹对应组）。
            None => {
                let target = if item.deleted {
                    ensure_recycle_bin(database)
                } else {
                    folder_target(database, &vault.folders, item)
                };
                let entry_id = add_item_entry(database, target, item);
                if let Some(mut entry) = database.entry_mut(entry_id) {
                    let extra = export_extra::apply_entry_extras(&mut entry, item, extras, &mut icon_cache);
                    any_history_changed |= extra.history_changed;
                }
                modified = true;
            }
        }
    }
    if any_history_changed {
        database.remove_unused_attachments();
    }
    modified
}

/// 保存数据库到路径：先完整序列化进内存（缓冲 [`zeroize::Zeroizing`]
/// 包裹，Drop 擦除），再写同目录 `.tmp`（0o600 + `sync_all`）后**原子
/// `rename`** 落盘（P1-10：失败不在磁盘上留下半截主文件，`.tmp` 残留
/// 会被下次写入覆盖；Wave 8 P0-8 的纪律升级为原子替换）。
pub(crate) fn save_database(
    database: &Database,
    path: &Path,
    password: &str,
    keyfile: Option<&Path>,
) -> Result<(), CoreError> {
    let mut buffer = zeroize::Zeroizing::new(Vec::new());
    let key = super::import::build_key(Some(password), keyfile)?;
    database
        .save(&mut *buffer, key)
        .map_err(|err| match err {
            DatabaseSaveError::Io(io) => CoreError::Io(io),
            DatabaseSaveError::UnsupportedVersion(_) => {
                CoreError::Unsupported("KDBX 3.x 写回暂不支持".into())
            }
            other => CoreError::Other(format!("KDBX 保存失败: {other}")),
        })?;
    super::private_io::write_private_atomic(path, &buffer)
}

/// 把 [`VaultItem`] 的全部字段写进一个 KeePass 条目（export 新建与
/// write_back 覆盖共用同一套映射，保证往返语义一致）。
///
/// 跳过与内建字段 / 锚点重名的自定义字段标签（防止覆盖标准字段与锚点）。
/// 写回覆盖路径**不整体 `clear()`**（P1-10）：远端条目上未被本地映射的
/// 自定义字段（收藏 / reprompt / 次要属性等）尽量保留，同名键被本地值
/// 覆盖。
fn apply_item_fields(entry: &mut Entry, item: &VaultItem) {
    entry.set_unprotected(fields::TITLE, item.name.as_str());
    entry.set_unprotected(fields::USERNAME, item.username.as_str());
    entry.set_protected(fields::PASSWORD, item.password.as_str());
    if let Some(url) = item.primary_url() {
        entry.set_unprotected(fields::URL, url);
    }
    entry.set_unprotected(fields::NOTES, item.notes.as_str());
    if let Some(totp) = &item.totp {
        entry.set_protected(fields::OTP, to_otpauth_url(totp));
    }
    entry.tags = item.tags.clone();
    for field in &item.fields {
        if is_reserved_field(&field.label) {
            continue;
        }
        // P1-10：受保护判定用 `effective_kind()`——`CustomField.hidden`
        // 布尔位与 `kind` 不一致的旧数据下，`FieldKind::Hidden` 语义优先，
        // 防隐藏字段明文写入 KDBX XML。
        if matches!(field.effective_kind(), crate::model::FieldKind::Hidden) {
            entry.set_protected(field.label.as_str(), field.value.as_str());
        } else {
            entry.set_unprotected(field.label.as_str(), field.value.as_str());
        }
    }
    // 回写 Auto-Type 启用状态、默认序列与窗口通配符关联规则（KDBX4 原生 `<AutoType>`）。
    let at_enabled = crate::autotype_meta::is_enabled(item);
    let at_seq = crate::autotype_meta::item_sequence(item);
    let at_assocs = crate::autotype_meta::associations(item);
    if !at_enabled || at_seq.is_some() || !at_assocs.is_empty() {
        entry.autotype = Some(keepass::db::AutoType {
            enabled: at_enabled,
            default_sequence: at_seq,
            data_transfer_obfuscation: keepass::db::DataTransferObfuscation::None,
            associations: at_assocs
                .into_iter()
                .map(|a| keepass::db::AutoTypeAssociation {
                    window: a.window,
                    sequence: a.sequence,
                })
                .collect(),
        });
    } else {
        entry.autotype = None;
    }
    // 回写锚点（受保护字段，随条目往返可寻回）。
    entry.set_protected(ANCHOR_FIELD, item.id.as_str());
    // 时间：UTC → KeePass 的 NaiveDateTime（秒精度）。
    entry.times.creation = Some(item.created_at.naive_utc());
    entry.times.last_modification = Some(item.updated_at.naive_utc());
    match item.expires_at {
        Some(expires_at) => {
            entry.times.expires = Some(true);
            entry.times.expiry = expires_at.naive_utc();
        }
        None => entry.times.expires = Some(false),
    }
}

/// KeePass 侧保留字段名（已映射到条目专有字段，自定义字段不得占用）。
fn is_reserved_field(label: &str) -> bool {
    fields::KNOWN_FIELDS.contains(&label)
        || label == fields::OTP
        || label == ANCHOR_FIELD
        || crate::autotype_meta::is_metadata_field(label)
}

/// 在目标组下新增一个条目并写入全部字段（目标组不存在时退回根组，条目不丢）。
fn add_item_entry(database: &mut Database, group_id: GroupId, item: &VaultItem) -> EntryId {
    match database.group_mut(group_id) {
        Some(mut group) => {
            let mut entry = group.add_entry();
            apply_item_fields(&mut entry, item);
            entry.id()
        }
        None => {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            apply_item_fields(&mut entry, item);
            entry.id()
        }
    }
}

/// 条目不在目标组时移动过去，返回是否实际发生移动。
fn move_entry_if_needed(database: &mut Database, entry_id: EntryId, target: GroupId) -> bool {
    let current = database.entry(entry_id).map(|entry| entry.parent().id());
    if current != Some(target)
        && let Some(mut entry) = database.entry_mut(entry_id)
    {
        return entry.move_to(target).is_ok();
    }
    false
}

/// 条目应挂的组：无文件夹 / 文件夹名链为空 → 根组；否则按名字链
/// （root → 叶）逐层查找或创建组。
fn folder_target(database: &mut Database, folders: &[Folder], item: &VaultItem) -> GroupId {
    let Some(folder_id) = item.folder_id.as_deref() else {
        return database.root().id();
    };
    let chain = folder_chain(folders, folder_id);
    if chain.is_empty() {
        database.root().id()
    } else {
        ensure_group_chain(database, &chain)
    }
}

/// 解析文件夹 → 建组名字链（root → 叶，供 [`ensure_group_chain`] 逐层建立）。
///
/// 健壮性：父链出现**环引用**（含自环）或引用不存在的父文件夹时**断链挂根**——
/// 只返回目标文件夹自身的名字一层。
fn folder_chain(folders: &[Folder], folder_id: &str) -> Vec<String> {
    let mut chain: Vec<String> = Vec::new();
    let mut visited: HashSet<&str> = HashSet::new();
    let mut current = folder_id;
    loop {
        if !visited.insert(current) {
            // 环：目标文件夹自身挂根（断环）。
            return folders
                .iter()
                .find(|folder| folder.id == folder_id)
                .map(|folder| vec![folder.name.clone()])
                .unwrap_or_default();
        }
        let Some(folder) = folders.iter().find(|folder| folder.id == current) else {
            // 起点文件夹本身不存在（悬空 folder_id）：无组可建 → 挂根。
            return Vec::new();
        };
        chain.push(folder.name.clone());
        match folder.parent_id.as_deref() {
            Some(parent_id) if folders.iter().any(|folder| folder.id == parent_id) => {
                current = parent_id;
            }
            _ => break,
        }
    }
    chain.reverse();
    chain
}

/// 按名字链（root → 叶）逐层查找或创建组，返回叶组 ID。
/// 首层挂在数据库根组下，其后每层挂前一组下。
fn ensure_group_chain(database: &mut Database, chain: &[String]) -> GroupId {
    let mut current = database.root().id();
    for name in chain {
        current = match child_group_by_name(database, current, name) {
            Some(existing) => existing,
            None => add_child_group(database, current, name),
        };
    }
    current
}

/// 在父组下找同名直接子组（P1-10：跳过回收站组——本地名为「回收站」的
/// 普通文件夹不得把存活条目折叠进真回收站，命中时视为不存在、新建同名组）。
fn child_group_by_name(database: &Database, parent: GroupId, name: &str) -> Option<GroupId> {
    let recycle_bin = database.recycle_bin().map(|group| group.id());
    let parent = database.group(parent)?;
    parent
        .groups()
        .find(|g| g.name == name && Some(g.id()) != recycle_bin)
        .map(|g| g.id())
}

/// 在父组下新建子组（父组不存在时退回根组，条目仍可挂根不丢）。
fn add_child_group(database: &mut Database, parent: GroupId, name: &str) -> GroupId {
    match database.group_mut(parent) {
        Some(mut parent_group) => {
            let mut group = parent_group.add_group();
            group.name = name.to_owned();
            group.id()
        }
        None => {
            let mut root = database.root_mut();
            let mut group = root.add_group();
            group.name = name.to_owned();
            group.id()
        }
    }
}

/// 取数据库回收站组 ID；不存在时新建并登记 `meta.recyclebin_uuid`。
fn ensure_recycle_bin(database: &mut Database) -> GroupId {
    if let Some(bin) = database.recycle_bin_mut() {
        return bin.id();
    }
    let bin_id = {
        let mut root = database.root_mut();
        let mut bin = root.add_group();
        bin.name = RECYCLE_BIN_NAME.to_owned();
        bin.id()
    };
    database.meta.recyclebin_uuid = Some(bin_id.uuid());
    database.meta.recyclebin_enabled = Some(true);
    bin_id
}


// 内联测试整体拆分至独立文件（Wave 8 行数红线；`#[path]` 挂载为
// `kdbx::export::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "export_tests.rs"]
mod tests;

//! KeePass `.kdbx4` 写回（Wave 1，子代理 B）。
//!
//! 两个字段同名的契约入口（`lib.rs` `### kdbx` 段，签名冻结）：
//!
//! - [`export_kdbx`]：新建导出——把 `vault` 中指定账户的全部条目（含回收站）
//!   写成一个全新的 `.kdbx4` 数据库；
//! - [`write_back_kdbx`]：已有文件回写——打开现有 `.kdbx`，按锚点 diff 后
//!   原地保存。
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

use keepass::db::{DatabaseSaveError, Entry, EntryId, GroupId, fields};
use keepass::{Database, DatabaseKey};

use crate::error::CoreError;
use crate::model::{Folder, Vault, VaultItem};
use crate::totp::to_otpauth_url;

/// 回写锚点字段名（受保护自定义字段，值 = `VaultItem.id`）。
const ANCHOR_FIELD: &str = "kv:id";

/// 回收站组名（KeePass 中文客户端惯例名）。
const RECYCLE_BIN_NAME: &str = "回收站";

/// 新建导出 `.kdbx4`：该账户全部条目（含回收站）→ 全新 keepass 数据库 → 保存。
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
    let mut database = Database::new();
    for item in vault.items.iter().filter(|item| item.account_id == account_id) {
        // 回收站条目 → 数据库回收站组；存活条目 → 文件夹对应组（无文件夹挂根）。
        let target = if item.deleted {
            ensure_recycle_bin(&mut database)
        } else {
            folder_target(&mut database, &vault.folders, item)
        };
        add_item_entry(&mut database, target, item);
    }
    save_database(&database, path, password)
}

/// 已有 `.kdbx` 回写：打开现有库 → 按 `kv:id` 锚点 diff → 原地保存。
///
/// - 文件不存在 → [`CoreError::Io`]（`fs::File::open`）；
/// - 口令错误 / 解析失败 → [`CoreError::Kdbx`]（`DatabaseOpenError` 自动 From）。
pub fn write_back_kdbx(
    path: &Path,
    password: &str,
    vault: &Vault,
    account_id: &str,
) -> Result<(), CoreError> {
    let mut file = fs::File::open(path)?;
    let mut database = Database::open(&mut file, DatabaseKey::new().with_password(password))?;

    // 现有条目按 kv:id 锚点字段建立映射：VaultItem.id ↔ KeePass EntryId。
    let anchors: HashMap<String, EntryId> = database
        .iter_all_entries()
        .filter_map(|entry| {
            entry
                .get(ANCHOR_FIELD)
                .map(|vault_item_id| (vault_item_id.to_owned(), entry.id()))
        })
        .collect();

    for item in vault.items.iter().filter(|item| item.account_id == account_id) {
        match anchors.get(item.id.as_str()) {
            // 有锚点：覆盖全部字段，再按删除状态归位组。
            Some(entry_id) => {
                if let Some(mut entry) = database.entry_mut(*entry_id) {
                    entry.fields.clear();
                    apply_item_fields(&mut entry, item);
                }
                let target = if item.deleted {
                    ensure_recycle_bin(&mut database)
                } else {
                    folder_target(&mut database, &vault.folders, item)
                };
                move_entry_if_needed(&mut database, *entry_id, target);
            }
            // 无锚点：新增条目（已删直接进回收站组，未删挂文件夹对应组）。
            None => {
                let target = if item.deleted {
                    ensure_recycle_bin(&mut database)
                } else {
                    folder_target(&mut database, &vault.folders, item)
                };
                add_item_entry(&mut database, target, item);
            }
        }
    }
    // 锚点指向 vault 中已不存在的条目：保守不动（不删除、不改动）。
    save_database(&database, path, password)
}

/// 保存数据库到路径：先完整序列化进内存，再一次性落盘
///（保存失败不在磁盘上留下半截文件）。
fn save_database(database: &Database, path: &Path, password: &str) -> Result<(), CoreError> {
    let mut buffer = Vec::new();
    let key = DatabaseKey::new().with_password(password);
    database
        .save(&mut buffer, key)
        .map_err(|err| match err {
            DatabaseSaveError::Io(io) => CoreError::Io(io),
            DatabaseSaveError::UnsupportedVersion(_) => {
                CoreError::Unsupported("KDBX 3.x 写回暂不支持".into())
            }
            other => CoreError::Other(format!("KDBX 保存失败: {other}")),
        })?;
    fs::write(path, buffer)?;
    Ok(())
}

/// 把 [`VaultItem`] 的全部字段写进一个 KeePass 条目（export 新建与
/// write_back 覆盖共用同一套映射，保证往返语义一致）。
///
/// 跳过与内建字段 / 锚点重名的自定义字段标签（防止覆盖标准字段与锚点）。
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
        if field.hidden {
            entry.set_protected(field.label.as_str(), field.value.as_str());
        } else {
            entry.set_unprotected(field.label.as_str(), field.value.as_str());
        }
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
    fields::KNOWN_FIELDS.contains(&label) || label == fields::OTP || label == ANCHOR_FIELD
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

/// 条目不在目标组时移动过去（已在目标组 / 条目不存在则不动，
/// 避免每次回写都改组内排序与 PreviousParentGroup 噪音）。
fn move_entry_if_needed(database: &mut Database, entry_id: EntryId, target: GroupId) {
    let current = database.entry(entry_id).map(|entry| entry.parent().id());
    if current != Some(target)
        && let Some(mut entry) = database.entry_mut(entry_id)
    {
        let _ = entry.move_to(target);
    }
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

/// 在父组下找同名直接子组。
fn child_group_by_name(database: &Database, parent: GroupId, name: &str) -> Option<GroupId> {
    let parent = database.group(parent)?;
    parent.groups().find(|g| g.name == name).map(|g| g.id())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::import_kdbx;
    use crate::model::{CustomField, ItemKind, LoginData, SecretString, TotpAlgorithm, TotpConfig};
    use chrono::{DateTime, Utc};

    /// 测试账户 ID（所有 fixture 条目归属）。
    const ACCOUNT: &str = "acc-kdbx";
    /// 导出 / 回写主密码（含中文，顺带覆盖非 ASCII 口令）。
    const MASTER_PW: &str = "主密码-2026";
    /// RFC 6238 共享密钥的 Base32（20 字节）。
    const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    /// 悬空父文件夹引用（不在 folders 里）。
    const MISSING_PARENT: &str = "f-missing";

    /// 文件夹 fixture 简写。
    fn folder(id: &str, name: &str, parent: Option<&str>) -> Folder {
        Folder {
            id: id.into(),
            name: name.into(),
            parent_id: parent.map(str::to_owned),
        }
    }

    /// 自定义字段 fixture 简写。
    fn custom(label: &str, value: &str, hidden: bool) -> CustomField {
        CustomField {
            label: label.into(),
            value: SecretString::new(value),
            hidden,
        }
    }

    /// 裸条目底稿（默认 Note、无凭证，测试里逐个加字段）。
    fn item(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: ACCOUNT.into(),
            name: name.into(),
            username: String::new(),
            password: SecretString::new(""),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Note,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: ts("2026-01-02T03:04:05Z"),
            updated_at: ts("2026-01-02T03:04:05Z"),
        }
    }

    /// 秒精度测试时间（KeePass Times 无亚秒，往返一致依赖秒精度）。
    fn ts(rfc3339: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(rfc3339)
            .expect("构造测试时间失败")
            .with_timezone(&Utc)
    }

    /// 主 fixture：登录条目（全字段）+ 子文件夹笔记 + 悬空父文件夹条目 + 回收站条目。
    fn fixture_vault() -> Vault {
        let folders = vec![
            folder("f-work", "工作", None),
            folder("f-sub", "子文件夹", Some("f-work")),
            folder("f-ghost", "幽灵父", Some(MISSING_PARENT)),
        ];
        let mut vault = Vault { folders, ..Vault::default() };

        // 登录条目：中文标题 / 密码 / URL / 备注 / 标签 / TOTP / 自定义字段（明文 + 隐藏）。
        let mut bank = item("bank-1", "银行·社保");
        bank.username = "张三@example.com".into();
        bank.password = SecretString::new("P@ssw0rd·银行");
        bank.urls = vec!["https://www.bank.example.cn".into()];
        bank.totp = Some(TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period: 60,
            secret: SecretString::new(RFC_SECRET_B32),
            issuer: Some("银行".into()),
            account_name: Some("张三@example.com".into()),
        });
        bank.notes = "工资卡 + 社保账号备注".into();
        bank.tags = vec!["财务".into(), "重要".into()];
        bank.fields = vec![
            custom("PIN", "123456", true),
            custom("开户网点", "市中心支行", false),
        ];
        bank.kind = ItemKind::Login(LoginData::default());
        bank.folder_id = Some("f-work".into());
        bank.expires_at = Some(ts("2027-06-30T00:00:00Z"));

        // 子文件夹笔记条目（无凭证要素 → Note）。
        let mut note = item("note-1", "服务器备忘");
        note.notes = "root 只允许密钥登录".into();
        note.folder_id = Some("f-sub".into());

        // 悬空父文件夹条目：父文件夹不存在 → 自身挂根。
        let mut ghost = item("ghost-1", "悬空父条目");
        ghost.username = "ghost-user".into();
        ghost.password = SecretString::new("ghost-pw");
        ghost.kind = ItemKind::Login(LoginData::default());
        ghost.folder_id = Some("f-ghost".into());

        // 回收站条目。
        let mut old = item("old-1", "旧密码");
        old.username = "old-user".into();
        old.password = SecretString::new("旧密码值");
        old.kind = ItemKind::Login(LoginData::default());
        old.deleted = true;
        old.deleted_at = Some(ts("2026-01-02T03:04:05Z"));

        vault.items = vec![bank, note, ghost, old];
        vault
    }

    /// 在导入条目里按 `kv:id` 锚点找原条目（锚点随自定义字段往返）。
    fn by_kv_id<'a>(items: &'a [VaultItem], vault_id: &str) -> &'a VaultItem {
        items
            .iter()
            .find(|item| {
                item.fields
                    .iter()
                    .any(|field| field.label == ANCHOR_FIELD && field.value.as_str() == vault_id)
            })
            .unwrap_or_else(|| panic!("找不到锚点为 {vault_id} 的条目"))
    }

    /// 重新打开导出的 `.kdbx`（结构断言用）。
    fn open_saved(path: &Path, password: &str) -> Database {
        let mut file = fs::File::open(path).expect("打开导出文件失败");
        Database::open(&mut file, DatabaseKey::new().with_password(password))
            .expect("重新打开导出库失败")
    }

    /// 从条目自定义字段表里取值（按标签）。
    fn field_value<'a>(item: &'a VaultItem, label: &str) -> Option<&'a str> {
        item.fields
            .iter()
            .find(|field| field.label == label)
            .map(|field| field.value.as_str())
    }

    /// 从条目自定义字段表里取 hidden 标志。
    fn field_hidden(item: &VaultItem, label: &str) -> bool {
        item.fields
            .iter()
            .find(|field| field.label == label)
            .map(|field| field.hidden)
            .unwrap_or(false)
    }

    /// 往返一致：export → import → 全字段断言 + 导出库结构断言。
    #[test]
    fn roundtrip_export_then_import() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("往返库.kdbx");
        let vault = fixture_vault();
        export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");

        // ---- 导入侧：全字段一致（锚点 kv:id 随自定义字段往返）----
        let (_, items) = import_kdbx(&path, Some(MASTER_PW)).expect("导入失败");
        assert_eq!(items.len(), 4, "条目数不符: {items:?}");

        let bank = by_kv_id(&items, "bank-1");
        assert_eq!(bank.name, "银行·社保");
        assert_eq!(bank.username, "张三@example.com");
        assert_eq!(bank.password.as_str(), "P@ssw0rd·银行");
        assert_eq!(bank.urls, ["https://www.bank.example.cn".to_owned()]);
        assert_eq!(bank.notes, "工资卡 + 社保账号备注");
        assert_eq!(bank.tags, ["财务".to_owned(), "重要".to_owned()]);
        assert!(matches!(bank.kind, ItemKind::Login(_)));
        assert!(!bank.deleted);
        let totp = bank.totp.as_ref().expect("TOTP 未映射");
        assert_eq!(totp.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(totp.secret.as_str(), RFC_SECRET_B32);
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);
        assert_eq!(totp.issuer.as_deref(), Some("银行"));
        // 自定义字段（label + value + hidden）+ 锚点字段。
        assert_eq!(field_value(bank, "PIN"), Some("123456"));
        assert!(field_hidden(bank, "PIN"), "PIN 应为隐藏字段");
        assert_eq!(field_value(bank, "开户网点"), Some("市中心支行"));
        assert!(!field_hidden(bank, "开户网点"), "开户网点应为明文字段");
        assert_eq!(field_value(bank, ANCHOR_FIELD), Some("bank-1"));
        assert!(field_hidden(bank, ANCHOR_FIELD), "kv:id 锚点应为隐藏字段");
        // 时间字段（KeePass Times 秒精度往返）。
        assert_eq!(bank.created_at, ts("2026-01-02T03:04:05Z"));
        assert_eq!(bank.updated_at, ts("2026-01-02T03:04:05Z"));
        assert_eq!(bank.expires_at, Some(ts("2027-06-30T00:00:00Z")));
        // 导入侧不映射 KeePass 组 → 文件夹为空（既有契约行为）。
        assert_eq!(bank.folder_id, None);

        let note = by_kv_id(&items, "note-1");
        assert!(matches!(note.kind, ItemKind::Note));
        assert_eq!(note.notes, "root 只允许密钥登录");
        assert_eq!(field_value(note, ANCHOR_FIELD), Some("note-1"));

        let ghost = by_kv_id(&items, "ghost-1");
        assert!(matches!(ghost.kind, ItemKind::Login(_)));
        assert_eq!(ghost.username, "ghost-user");
        assert_eq!(field_value(ghost, ANCHOR_FIELD), Some("ghost-1"));

        let old = by_kv_id(&items, "old-1");
        assert!(old.deleted, "回收站条目应 deleted=true");
        assert_eq!(old.username, "old-user");

        // ---- 结构侧：文件夹树 / 悬空父挂根 / 回收站组 ----
        let database = open_saved(&path, MASTER_PW);
        let root = database.root();
        assert_eq!(root.entries().count(), 0, "所有条目都应挂组，根组无直接条目");
        let root_child_names: HashSet<String> =
            root.groups().map(|g| g.name.clone()).collect();
        let expected: HashSet<String> = ["工作", "幽灵父", RECYCLE_BIN_NAME]
            .iter()
            .map(|name| name.to_string())
            .collect();
        assert_eq!(root_child_names, expected, "根组直接子组不符");

        let work = root
            .groups()
            .find(|g| g.name == "工作")
            .expect("缺 工作 组");
        assert!(work
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("bank-1")), "bank-1 应在 工作 组");
        let sub = work
            .groups()
            .find(|g| g.name == "子文件夹")
            .expect("缺 子文件夹 组");
        assert!(sub
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("note-1")), "note-1 应在 子文件夹 组");

        let ghost_group = root
            .groups()
            .find(|g| g.name == "幽灵父")
            .expect("悬空父文件夹应挂根");
        assert!(ghost_group
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("ghost-1")), "ghost-1 应在 幽灵父 组");

        let bin = database.recycle_bin().expect("回收站组应存在");
        assert!(bin
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("old-1")), "old-1 应在回收站组");
        assert_eq!(
            Some(bin.id().uuid()),
            database.meta.recyclebin_uuid,
            "meta.recyclebin_uuid 应指向回收站组"
        );
    }

    /// 环引用文件夹断链挂根（f-ca ↔ f-cb 互为父子）。
    #[test]
    fn cycle_folders_break_to_root() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("环引用库.kdbx");
        let folders = vec![
            folder("f-ca", "环A", Some("f-cb")),
            folder("f-cb", "环B", Some("f-ca")),
        ];
        let mut vault = Vault { folders, ..Vault::default() };
        let mut a = item("cyc-1", "环条目A");
        a.username = "user-a".into();
        a.password = SecretString::new("pw-a");
        a.kind = ItemKind::Login(LoginData::default());
        a.folder_id = Some("f-ca".into());
        let mut b = item("cyc-2", "环条目B");
        b.username = "user-b".into();
        b.password = SecretString::new("pw-b");
        b.kind = ItemKind::Login(LoginData::default());
        b.folder_id = Some("f-cb".into());
        vault.items = vec![a, b];
        export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");

        let database = open_saved(&path, MASTER_PW);
        let root = database.root();
        // 断环挂根：环A / 环B 都是根级组，不再互相嵌套。
        let names: HashSet<String> = root.groups().map(|g| g.name.clone()).collect();
        let expected: HashSet<String> = ["环A", "环B"]
            .iter()
            .map(|name| name.to_string())
            .collect();
        assert_eq!(names, expected, "环文件夹应各自挂根: {names:?}");
        let g_a = root.groups().find(|g| g.name == "环A").expect("缺 环A 组");
        assert_eq!(g_a.groups().count(), 0, "环A 不应再嵌套子组");
        assert!(g_a
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("cyc-1")), "cyc-1 应在 环A 组");
        let g_b = root.groups().find(|g| g.name == "环B").expect("缺 环B 组");
        assert_eq!(g_b.groups().count(), 0, "环B 不应再嵌套子组");
        assert!(g_b
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("cyc-2")), "cyc-2 应在 环B 组");

        // 导入侧不受影响（无死循环）。
        let (_, items) = import_kdbx(&path, Some(MASTER_PW)).expect("导入失败");
        assert_eq!(items.len(), 2);
    }

    /// 回写生效：export → 修改 vault（改名 / 改密码 / 新增 / 删除→回收站 / 还原）
    /// → write_back → 再 import 断言变更生效、未提及条目保留。
    #[test]
    fn write_back_applies_changes() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("回写库.kdbx");
        let mut vault = fixture_vault();
        export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");

        // bank-1：改名 + 改密码 + 改备注（其余字段不动，验证全量覆盖映射）。
        let bank = vault.item_mut("bank-1").expect("底稿缺 bank-1");
        bank.name = "银行·社保2".into();
        bank.password = SecretString::new("新密码·2026");
        bank.notes = "改后的备注".into();

        // 新增条目（无锚点 → 应新增进根组）。
        let mut fresh = item("fresh-1", "新增条目");
        fresh.username = "new-user".into();
        fresh.password = SecretString::new("fresh-pw");
        fresh.kind = ItemKind::Login(LoginData::default());
        vault.items.push(fresh);

        // note-1：本地删除 → 回收站。
        vault.item_mut("note-1").expect("底稿缺 note-1").deleted = true;
        // old-1：从回收站还原。
        vault.item_mut("old-1").expect("底稿缺 old-1").deleted = false;

        write_back_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("回写失败");

        // ---- 导入侧：变更全部生效 ----
        let (_, items) = import_kdbx(&path, Some(MASTER_PW)).expect("回写后导入失败");
        assert_eq!(items.len(), 5, "4 原有条目 + 1 新增: {items:?}");

        let bank = by_kv_id(&items, "bank-1");
        assert_eq!(bank.name, "银行·社保2");
        assert_eq!(bank.password.as_str(), "新密码·2026");
        assert_eq!(bank.notes, "改后的备注");
        assert!(!bank.deleted);
        // 全量覆盖映射：其余字段按 vault 当前值保留。
        assert_eq!(bank.username, "张三@example.com");
        assert_eq!(bank.urls, ["https://www.bank.example.cn".to_owned()]);
        assert_eq!(bank.tags, ["财务".to_owned(), "重要".to_owned()]);
        assert!(bank.totp.is_some(), "TOTP 应保留");

        let fresh = by_kv_id(&items, "fresh-1");
        assert_eq!(fresh.username, "new-user");
        assert_eq!(fresh.password.as_str(), "fresh-pw");
        assert!(!fresh.deleted, "新增条目应在根组（非回收站）");

        assert!(
            by_kv_id(&items, "note-1").deleted,
            "本地删除条目应移入回收站"
        );
        assert!(
            !by_kv_id(&items, "old-1").deleted,
            "还原条目应移出回收站"
        );
        // 未提及的旧条目保留。
        assert_eq!(by_kv_id(&items, "ghost-1").username, "ghost-user");

        // ---- 结构侧：删除/还原/新增的组归位 ----
        let database = open_saved(&path, MASTER_PW);
        let bin = database.recycle_bin().expect("回收站组应存在");
        assert!(bin.entries().any(|e| e.get(ANCHOR_FIELD) == Some("note-1")));
        assert!(
            !bin.entries().any(|e| e.get(ANCHOR_FIELD) == Some("old-1")),
            "还原条目不应留在回收站"
        );
        assert!(
            !bin.entries().any(|e| e.get(ANCHOR_FIELD) == Some("bank-1")),
            "未删除条目不应进回收站"
        );
        let root = database.root();
        assert!(root
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("fresh-1")), "新增条目应挂根组");
        assert!(root
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("old-1")), "还原条目应挂根组");
        // 未动条目仍在原文件夹组。
        let work = root
            .groups()
            .find(|g| g.name == "工作")
            .expect("缺 工作 组");
        assert!(work
            .entries()
            .any(|e| e.get(ANCHOR_FIELD) == Some("bank-1")), "bank-1 应仍在 工作 组");
    }

    /// 锚点指向 vault 已不存在的条目 / 无锚点条目 → 保守不动。
    #[test]
    fn write_back_leaves_unrelated_entries_untouched() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("外来库.kdbx");
        // 手工构造既有库：根组 1 条无锚条目 + 别组 1 条幽灵锚点条目。
        let mut database = Database::new();
        {
            let mut root = database.root_mut();
            root.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "无锚条目");
                entry.set_unprotected(fields::USERNAME, "someone");
            });
            let mut other = root.add_group();
            other.name = "别组".into();
            other.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "幽灵锚点");
                entry.set_protected(fields::PASSWORD, "幽灵密码");
                entry.set_protected(ANCHOR_FIELD, "ghost-id-404");
                entry.tags.push("幽灵标签".into());
            });
        }
        save_database(&database, &path, MASTER_PW).expect("写盘失败");

        // 本账户零条目：回写不应动任何现有条目。
        let vault = Vault::default();
        write_back_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("回写失败");

        let reopened = open_saved(&path, MASTER_PW);
        let root = reopened.root();
        assert_eq!(root.entries().count(), 1, "无锚条目应原样保留在根组");
        let no_anchor = root
            .entries()
            .find(|e| e.get(fields::TITLE) == Some("无锚条目"))
            .expect("缺 无锚条目");
        assert_eq!(no_anchor.get(fields::USERNAME), Some("someone"));
        assert_eq!(no_anchor.get(ANCHOR_FIELD), None, "不应被凭空打上锚点");

        let other = root
            .groups()
            .find(|g| g.name == "别组")
            .expect("缺 别组");
        assert_eq!(other.entries().count(), 1, "幽灵锚点条目应原样保留");
        let ghost = other.entries().next().expect("缺幽灵条目");
        assert_eq!(ghost.get(ANCHOR_FIELD), Some("ghost-id-404"));
        assert_eq!(ghost.get_password(), Some("幽灵密码"));
        assert_eq!(ghost.get(fields::TITLE), Some("幽灵锚点"));
        assert_eq!(ghost.tags, ["幽灵标签".to_owned()]);
    }

    /// 错误路径：export 父目录不存在 → Io；write_back 文件缺失 → Io、口令错误 → Kdbx。
    #[test]
    fn error_paths_io_and_kdbx() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let vault = fixture_vault();

        let err = export_kdbx(
            &dir.path().join("no/such/dir/vault.kdbx"),
            MASTER_PW,
            &vault,
            ACCOUNT,
        )
        .unwrap_err();
        assert!(matches!(err, CoreError::Io(_)), "导出到不存在的目录应为 Io，实际: {err:?}");

        let err = write_back_kdbx(&dir.path().join("nope.kdbx"), MASTER_PW, &vault, ACCOUNT)
            .unwrap_err();
        assert!(matches!(err, CoreError::Io(_)), "文件不存在应为 Io，实际: {err:?}");

        let path = dir.path().join("错误口令库.kdbx");
        export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");
        let err = write_back_kdbx(&path, "错误口令", &vault, ACCOUNT).unwrap_err();
        assert!(matches!(err, CoreError::Kdbx(_)), "口令错误应为 Kdbx，实际: {err:?}");
    }
}
//! KeePass `.kdbx` 只读导入：`keepass 0.18.9` 真实解析 → KeyVault 条目映射。
//!
//! 返回 `(账户标签, 条目列表)`：标签取文件名主干（`vault.kdbx` → `vault`）；
//! 条目的 `account_id` **留空字符串**，由调用方（app 的 `create_account`
//! Kdbx 分支，见 `crates/app/src/views/modals.rs`）在导入后统一改写为
//! 本账户 ID——导入器不假设账户身份。
//!
//! 字段映射：
//! - `Title` / `UserName` / `Password` / `URL` / `Notes` → [`VaultItem`] 公共字段；
//! - OTP 字段（`otp` / `otpauth` / `TOTP Seed` / `TOTP`，按序取首个非空）：
//!   值是 otpauth URI 时经 [`crate::totp::parse_otpauth`] 解析为 [`TotpConfig`]，
//!   解析失败（如裸 Base32 种子）按契约静默忽略为 `None`；
//! - 内建字段以外的其余字段 → 自定义字段（受保护字段 `hidden = true`）；
//! - KeePass entry `tags` → 条目标签；
//! - `Times.expires == Some(true)` → `expires_at`；
//! - 回收站组（`Meta.RecycleBinUUID`，含其子组）内的条目 → `deleted = true`；
//! - 类型启发：无任何凭证要素（用户名 / 密码 / URL / TOTP 全空）→ `Note`，
//!   否则 `Login`；
//! - 条目 ID 重新分配（`Vault::new_uuid`），与本地保险库无碰撞。
//!
//! 附件本体不迁移（KeyVault 只存附件元数据，导入阶段无对应来源）。

use std::fs;
use std::path::Path;

use chrono::{DateTime, NaiveDateTime, Utc};
use keepass::db::{Entry, EntryId, GroupId, GroupRef, Times, fields};
use keepass::{Database, DatabaseKey};

use crate::error::CoreError;
use crate::model::{
    CustomField, ItemKind, LoginData, SecretString, TotpConfig, Vault, VaultItem,
};
use crate::totp::parse_otpauth;

/// 导入 `.kdbx` 文件（只读）：`(账户标签 = 文件名主干, 条目列表)`。
///
/// - 文件不存在等 IO 错误 → [`CoreError::Io`]；
/// - keepass 解析失败 / 口令错误 → [`CoreError::Kdbx`]
///   （底层 `keepass::db::DatabaseOpenError`，含密钥错误与解密失败）；
/// - 未提供口令（或口令为空白）时仍以**空密钥**尝试打开——加密库一律会因
///   空密钥组件失败（`DatabaseOpenError::Key`），同样归入 [`CoreError::Kdbx`]；
///   `Some("")` 与 `None` 语义一致。
pub fn import_kdbx(
    path: &Path,
    password: Option<&str>,
) -> Result<(String, Vec<VaultItem>), CoreError> {
    let mut file = fs::File::open(path)?;
    let key = match password {
        // 空白口令视同未提供。
        Some(pw) if !pw.trim().is_empty() => DatabaseKey::new().with_password(pw),
        _ => DatabaseKey::new(),
    };
    let database = Database::open(&mut file, key)?;
    let label = account_label(path);
    Ok((label, collect_items(&database)))
}

/// 账户标签 = 文件名主干（`/path/vault.kdbx` → `vault`；
/// 无主干（如路径以 `..` 结尾）时退回整段路径文本）。
fn account_label(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// 递归遍历根组收集全部条目；回收站组内条目标记 `deleted`。
fn collect_items(database: &Database) -> Vec<VaultItem> {
    let recycle_bin_id = database.recycle_bin().map(|group| group.id());
    let mut ids: Vec<(EntryId, bool)> = Vec::new();
    walk_group(database.root(), recycle_bin_id, false, &mut ids);
    let now = Utc::now();
    ids.into_iter()
        .filter_map(|(id, deleted)| {
            database.entry(id).map(|entry| to_item(&entry, deleted, now))
        })
        .collect()
}

/// 先序遍历组树：本组条目 + 递归子组（进入回收站后整棵子树都算 deleted）。
fn walk_group(
    group: GroupRef<'_>,
    recycle_bin_id: Option<GroupId>,
    in_recycle_bin: bool,
    out: &mut Vec<(EntryId, bool)>,
) {
    let in_recycle_bin = in_recycle_bin || Some(group.id()) == recycle_bin_id;
    for entry in group.entries() {
        out.push((entry.id(), in_recycle_bin));
    }
    for child in group.groups() {
        walk_group(child, recycle_bin_id, in_recycle_bin, out);
    }
}

/// 单个 KeePass 条目 → KeyVault 条目（映射规则见模块文档）。
fn to_item(entry: &Entry, deleted: bool, fallback_time: DateTime<Utc>) -> VaultItem {
    let username = entry.get_username().unwrap_or_default().to_owned();
    let password = entry.get_password().unwrap_or_default().to_owned();
    let url = entry
        .get_url()
        .filter(|url| !url.is_empty())
        .map(str::to_owned);
    let totp = extract_totp(entry);
    let notes = entry.get(fields::NOTES).unwrap_or_default().to_owned();

    // 类型启发：无任何凭证要素 → 安全笔记，否则登录凭证。
    let has_credential =
        !username.is_empty() || !password.is_empty() || url.is_some() || totp.is_some();
    let kind = if has_credential {
        ItemKind::Login(LoginData::default())
    } else {
        ItemKind::Note
    };

    VaultItem {
        id: Vault::new_uuid(),
        // 调用方（modals.rs create_account）导入后统一改写为本账户 ID。
        account_id: String::new(),
        name: entry.get_title().unwrap_or_default().to_owned(),
        username,
        password: SecretString::new(password),
        urls: url.map(|url| vec![url]).unwrap_or_default(),
        totp,
        notes,
        tags: entry.tags.clone(),
        fields: custom_fields(entry),
        // 附件本体不入 KeyVault 库，导入阶段不迁移（仅元数据模型存在）。
        attachments: Vec::new(),
        kind,
        // KeePass 组不映射为文件夹（本阶段无组→文件夹导入策略）。
        folder_id: None,
        favorite: false,
        deleted,
        deleted_at: None,
        expires_at: expires_at_of(&entry.times),
        password_changed_at: None,
        created_at: entry
            .times
            .creation
            .map(naive_to_utc)
            .unwrap_or(fallback_time),
        updated_at: entry
            .times
            .last_modification
            .map(naive_to_utc)
            .unwrap_or(fallback_time),
    }
}

/// 常见 OTP 字段键（KeePassXC / KeePass2 生态约定，按序优先）。
const OTP_KEYS: [&str; 4] = ["otp", "otpauth", "TOTP Seed", "TOTP"];

/// 提取并解析 TOTP：取首个非空 OTP 字段的值，按 otpauth URI 解析；
/// 失败（字段值不是 URI、Base32 裸种子等）静默忽略为 `None`。
fn extract_totp(entry: &Entry) -> Option<TotpConfig> {
    OTP_KEYS
        .iter()
        .filter_map(|key| entry.get(key).filter(|value| !value.trim().is_empty()))
        .find_map(|raw| parse_otpauth(raw).ok())
}

/// KeePass 内建字段名（已映射到 VaultItem 专有字段，不进自定义字段）。
fn is_builtin_field(key: &str) -> bool {
    fields::KNOWN_FIELDS.contains(&key) || key == fields::OTP
}

/// 其余字段 → 自定义字段（受保护字段 `hidden = true`）。
fn custom_fields(entry: &Entry) -> Vec<CustomField> {
    entry
        .fields
        .iter()
        .filter(|(key, _)| !is_builtin_field(key))
        .map(|(key, value)| CustomField {
            label: key.clone(),
            value: SecretString::new(value.get().to_string()),
            hidden: value.is_protected(),
        })
        .collect()
}

/// 过期时间：`Times.expires == Some(true)` 时取 `Times.expiry`。
fn expires_at_of(times: &Times) -> Option<DateTime<Utc>> {
    times
        .expires
        .filter(|expires| *expires)
        .map(|_| naive_to_utc(times.expiry))
}

/// `NaiveDateTime`（KeePass 文件内即 UTC、秒精度）→ `DateTime<Utc>`。
fn naive_to_utc(time: NaiveDateTime) -> DateTime<Utc> {
    time.and_utc()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造测试数据库：1 个登录条目（全字段）+ 1 个纯笔记条目 + 回收站组内
    /// 1 个已删条目（`meta.recyclebin_uuid` 指向该组）。
    fn fixture_database() -> Database {
        let mut database = Database::new();
        let bin_id;
        {
            let mut root = database.root_mut();
            root.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "GitHub");
                entry.set_unprotected(fields::USERNAME, "octocat");
                entry.set_protected(fields::PASSWORD, "hunter2");
                entry.set_unprotected(fields::URL, "https://github.com");
                entry.set_unprotected(fields::NOTES, "工作账号");
                entry.set_unprotected(
                    fields::OTP,
                    "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
                );
                entry.set_unprotected("自定义字段", "值");
                entry.tags.push("dev".into());
            });
            // 纯笔记条目：只有标题 + 备注（类型启发应判为 Note）。
            root.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "服务器备忘");
                entry.set_unprotected(fields::NOTES, "root 只允许密钥登录");
            });
            // 回收站组与其中的条目。
            let mut bin = root.add_group();
            bin.name = "回收站".into();
            bin_id = bin.id();
            bin.add_entry().edit(|entry| {
                entry.set_unprotected(fields::TITLE, "旧账号");
                entry.set_unprotected(fields::USERNAME, "old-user");
            });
        }
        // 标记回收站组（保存后随 XML 元数据往返）。
        database.meta.recyclebin_uuid = Some(bin_id.uuid());
        database
    }

    /// 用 keepass 自身（`save_kdbx4` feature）把测试库写成真实 `.kdbx` 文件。
    fn write_fixture(path: &Path) {
        // save 只需 &self，无需 mut 绑定。
        let database = fixture_database();
        let mut buffer = Vec::new();
        database
            .save(
                &mut buffer,
                DatabaseKey::new().with_password("主密码"),
            )
            .expect("保存测试库失败");
        fs::write(path, &buffer).expect("写盘失败");
    }

    #[test]
    fn roundtrip_real_kdbx_file() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("示例库.kdbx");
        write_fixture(&path);

        let (label, items) = import_kdbx(&path, Some("主密码")).expect("导入失败");
        // 账户标签 = 文件名主干。
        assert_eq!(label, "示例库");
        assert_eq!(items.len(), 3);
        assert!(items.iter().all(|item| item.account_id.is_empty()));

        // ---- 登录条目：全字段映射 ----
        let login = items
            .iter()
            .find(|item| item.name == "GitHub")
            .expect("缺登录条目");
        assert!(matches!(login.kind, ItemKind::Login(_)));
        assert_eq!(login.username, "octocat");
        assert_eq!(login.password.as_str(), "hunter2");
        assert_eq!(login.urls, ["https://github.com".to_owned()]);
        assert_eq!(login.notes, "工作账号");
        assert_eq!(login.tags, ["dev".to_owned()]);
        let totp = login.totp.as_ref().expect("TOTP 未映射");
        assert_eq!(totp.secret.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.period, 30);
        // 自定义字段（内建字段全部跳过）。
        assert_eq!(login.fields.len(), 1);
        assert_eq!(login.fields[0].label, "自定义字段");
        assert_eq!(login.fields[0].value.as_str(), "值");
        assert!(!login.deleted);
        assert_eq!(login.folder_id, None);
        // 时间字段来自 KeePass Times（秒精度，不晚于现在）。
        assert!(login.created_at <= Utc::now());
        assert!(login.updated_at <= Utc::now());

        // ---- 纯笔记条目：无凭证要素 → Note ----
        let note = items
            .iter()
            .find(|item| item.name == "服务器备忘")
            .expect("缺笔记条目");
        assert!(matches!(note.kind, ItemKind::Note));
        assert_eq!(note.notes, "root 只允许密钥登录");
        assert_eq!(note.username, "");
        assert!(note.totp.is_none());

        // ---- 回收站条目：deleted 标记 ----
        let trashed = items
            .iter()
            .find(|item| item.name == "旧账号")
            .expect("缺回收站条目");
        assert!(trashed.deleted);
        assert_eq!(trashed.username, "old-user");
    }

    #[test]
    fn missing_file_is_io_error() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let err =
            import_kdbx(&dir.path().join("nope.kdbx"), Some("pw")).unwrap_err();
        assert!(matches!(err, CoreError::Io(_)), "实际: {err:?}");
    }

    #[test]
    fn garbage_bytes_is_kdbx_error() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("garbage.kdbx");
        // 垃圾字节（不是任何合法的 KDB/KDBX 版本签名）→ VersionParse 失败。
        let garbage = [0xDEu8, 0xAD, 0xBE, 0xEF].repeat(32);
        fs::write(&path, &garbage).expect("写入失败");
        let err = import_kdbx(&path, Some("pw")).unwrap_err();
        assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
    }

    #[test]
    fn wrong_password_is_kdbx_error() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kdbx");
        write_fixture(&path);
        let err = import_kdbx(&path, Some("错误口令")).unwrap_err();
        assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
    }

    #[test]
    fn missing_or_blank_password_is_kdbx_error() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kdbx");
        write_fixture(&path);
        // 未提供口令：空密钥组件错误（DatabaseOpenError::Key）。
        let err = import_kdbx(&path, None).unwrap_err();
        assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
        // 空白口令与未提供同语义。
        let err = import_kdbx(&path, Some("   ")).unwrap_err();
        assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
    }

    #[test]
    fn account_label_falls_back_to_full_path() {
        assert_eq!(account_label(Path::new("/x/vault.kdbx")), "vault");
        assert_eq!(account_label(Path::new("多段 名.kdbx")), "多段 名");
        // 无主干（如 `..`）→ 退回整段路径。
        assert_eq!(account_label(Path::new("..")), "..");
    }
}
//! 导入导出：明文 JSON 信封、登录类 CSV 与 KVBAK 加密备份。
//!
//! - [`export_json`] / [`import_json`]：完整保险库的明文 JSON（迁移 / 备档）；
//! - [`export_csv_logins`]：仅登录类条目的 CSV（供其他密码管理器导入）；
//! - [`export_encrypted_backup`] / [`import_backup`]：KVBAK1 加密备份
//!   （Argon2id + XChaCha20-Poly1305，base64 文本，可离线保管）。
//!
//! KVBAK1 字节布局：
//! `b"KVBAK"[5] | version u8 = 0x01 | salt[16] | nonce[24] | ciphertext(ct+tag[16])`
//! ——整体 base64（STANDARD，含 padding）编码为单行文本。
//!
//! 口令错误 / 密文被篡改在 [`import_backup`] 中归一化为
//! [`CoreError::BadPassword`]（与 `store::VaultFile::unlock` 同语义，
//! 不泄露具体失败原因）。

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams};
use crate::error::CoreError;
use crate::model::{ItemKindTag, Vault, VaultItem};

/// 备份魔数。
pub const BACKUP_MAGIC: [u8; 5] = *b"KVBAK";
/// 备份格式版本。
pub const BACKUP_VERSION: u8 = 0x01;

/// JSON 信封格式名。
const EXPORT_FORMAT: &str = "keyvault-export";
/// JSON 信封版本。
const EXPORT_VERSION: u32 = 1;

/// 备份盐长度（与 `crypto::SALT_LEN` 一致，16 字节）。
const BACKUP_SALT_LEN: usize = crypto::SALT_LEN;
/// 备份 nonce 长度（与 `crypto::NONCE_LEN` 一致，24 字节）。
const BACKUP_NONCE_LEN: usize = crypto::NONCE_LEN;
/// 头部偏移：salt 段起始。
const OFF_SALT: usize = BACKUP_MAGIC.len() + 1;
/// 头部偏移：nonce 段起始。
const OFF_NONCE: usize = OFF_SALT + BACKUP_SALT_LEN;
/// 头部偏移：密文段起始（= 完整头长）。
const OFF_CT: usize = OFF_NONCE + BACKUP_NONCE_LEN;

// ===== JSON 信封 =====

/// 导出信封：`{format, version, exported_at, vault}`。
#[derive(Serialize)]
struct ExportEnvelope<'a> {
    format: &'static str,
    version: u32,
    exported_at: String,
    vault: &'a Vault,
}

/// 导入信封（`exported_at` 时间戳不参与业务，跳过解析）。
#[derive(Deserialize)]
struct ImportEnvelope {
    format: String,
    version: u32,
    vault: Vault,
}

/// 整个保险库导出为明文 JSON 文本（信封结构见模块文档）。
///
/// 会剥离 `sync_state.account_prefs`（避免记住的 Bitwarden 主密码随明文导出泄漏）与
/// `sync_state.remote_sync`（避免 WebDAV / S3 密钥与端点基线随明文导出泄漏），
/// 保留 `mappings` 与 `deleted_passkey_ids`。明文仍包含条目秘密——请调用方提醒用户妥善保管。
pub fn export_json(vault: &Vault) -> Result<String, CoreError> {
    let mut sanitized = vault.clone();
    sanitized.sync_state.account_prefs.clear();
    sanitized.sync_state.remote_sync = None;
    sanitized.resource_key = None;
    let envelope = ExportEnvelope {
        format: EXPORT_FORMAT,
        version: EXPORT_VERSION,
        exported_at: Utc::now().to_rfc3339(),
        vault: &sanitized,
    };
    Ok(serde_json::to_string_pretty(&envelope)?)
}

/// 条目切片导出为明文 JSON 数组文本（Wave 8 冻结契约）。
///
/// 与 [`export_json`] 的信封格式不同：直接序列化 `[&VaultItem]` 数组，
/// 避免为部分导出克隆整个 [`Vault`]（回收站条目是否包含由调用方过滤）。
pub fn export_items_json(items: &[&VaultItem]) -> Result<String, CoreError> {
    Ok(serde_json::to_string_pretty(items)?)
}

/// 解析 JSON 信封为保险库。
///
/// `format` 不符或版本不支持 → [`CoreError::Format`]；
/// 结构不合法 / 非法 JSON → [`CoreError::Json`]。
pub fn import_json(text: &str) -> Result<Vault, CoreError> {
    let envelope: ImportEnvelope = serde_json::from_str(text)?;
    if envelope.format != EXPORT_FORMAT {
        return Err(CoreError::Format(format!(
            "不是 KeyVault 导出文件（format = \"{}\"，期望 \"{EXPORT_FORMAT}\"）",
            envelope.format
        )));
    }
    if envelope.version != EXPORT_VERSION {
        return Err(CoreError::Format(format!(
            "不支持的导出版本：{}（当前 {EXPORT_VERSION}）",
            envelope.version
        )));
    }
    Ok(envelope.vault)
}

// ===== CSV（登录类） =====

/// CSV 列头（登录类导出）。
const CSV_HEADERS: [&str; 8] = ["名称", "用户名", "密码", "URL", "TOTP", "标签", "备注", "收藏"];

/// 登录类条目导出为 CSV 文本。
///
/// - 只导出 `kind = Login` 且未进回收站的条目（其他类型跳过，不是报错）；
/// - 密码列是**明文**——导出本来就是明文用途；
/// - 标签列：多个标签以 `|` 连接；
/// - TOTP 列：完整 otpauth URI（Bitwarden / KeePassXC 可直接导入）；
/// - 收藏列：`true` / `false`。
pub fn export_csv_logins(items: &[VaultItem]) -> Result<String, CoreError> {
    // 注意：`WriterBuilder::from_writer` 是 `(&self, wtr)` 构建器方法，
    // 无接收者形态是 `csv::Writer::from_writer`（见 csv 1.4 源码 writer.rs）。
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer.write_record(CSV_HEADERS).map_err(csv_error)?;
    for item in items {
        // 回收站条目与登录以外的类型都不进 CSV。
        if item.deleted || item.kind_tag() != ItemKindTag::Login {
            continue;
        }
        // TOTP 列：完整 otpauth URI；无 TOTP → 空串。
        let totp = item
            .totp
            .as_ref()
            .map(crate::totp::to_otpauth_url)
            .unwrap_or_default();
        let tags = item.tags.join("|");
        let favorite = if item.favorite { "true" } else { "false" };
        writer
            .write_record([
                item.name.as_str(),
                item.username.as_str(),
                item.password.as_str(),
                item.primary_url().unwrap_or_default(),
                totp.as_str(),
                tags.as_str(),
                item.notes.as_str(),
                favorite,
            ])
            .map_err(csv_error)?;
    }
    let bytes = writer
        .into_inner()
        .map_err(|e| CoreError::Other(format!("CSV 收尾失败: {e}")))?;
    // 行内容全部来自 `&str` / String，必然是合法 UTF-8；仍显式兜底。
    String::from_utf8(bytes).map_err(|e| CoreError::Format(format!("CSV 输出非 UTF-8: {e}")))
}

/// csv crate 错误统一包装。
fn csv_error(e: csv::Error) -> CoreError {
    CoreError::Other(format!("CSV 写入失败: {e}"))
}

// ===== KVBAK 加密备份 =====

/// 导出 KVBAK1 加密备份（base64 文本，见模块文档的布局）。
///
/// 密钥 = 备份口令 + 随机盐按默认 Argon2id 参数派生；nonce 每次随机。
/// 保险库本体以 JSON 序列化后整体加密（与 KVLT 存储同构）。
pub fn export_encrypted_backup(vault: &Vault, password: &str) -> Result<String, CoreError> {
    let salt = crypto::random_salt();
    let nonce = crypto::random_nonce();
    let key = crypto::derive_key(password, &salt, &KdfParams::default())?;
    // P0-8：明文 JSON 序列化缓冲以 Zeroizing 包裹（Drop 擦除）。
    let plaintext = Zeroizing::new(serde_json::to_vec(vault)?);
    let ciphertext = crypto::ciphertext_with_nonce(&key, &nonce, &plaintext)?;
    let mut out = Vec::with_capacity(OFF_CT + ciphertext.len());
    out.extend_from_slice(&BACKUP_MAGIC);
    out.push(BACKUP_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(BASE64.encode(out))
}

/// 导入 KVBAK 备份（base64 文本 → 校验头 → Argon2id 派生 → AEAD 解密）。
///
/// 口令错误 / 密文被篡改 → [`CoreError::BadPassword`]；
/// base64 损坏 / 魔数与版本不符 / 长度不足 → [`CoreError::Format`]。
pub fn import_backup(data: &str, password: &str) -> Result<Vault, CoreError> {
    let raw = BASE64
        .decode(data.trim())
        .map_err(|e| CoreError::Format(format!("备份 base64 解码失败: {e}")))?;
    // 头（5+1+16+24）+ 至少一个 tag（16）。
    if raw.len() < OFF_CT + crypto::TAG_LEN {
        return Err(CoreError::Format(format!(
            "备份数据过短（{} 字节，最少 {} 字节）",
            raw.len(),
            OFF_CT + crypto::TAG_LEN
        )));
    }
    if raw[..BACKUP_MAGIC.len()] != BACKUP_MAGIC {
        return Err(CoreError::Format(format!(
            "备份魔数不匹配：{:?}（期望 {:?}）",
            &raw[..BACKUP_MAGIC.len()],
            BACKUP_MAGIC
        )));
    }
    let version = raw[BACKUP_MAGIC.len()];
    if version != BACKUP_VERSION {
        return Err(CoreError::Format(format!(
            "不支持的备份版本：{version}（当前 {BACKUP_VERSION}）"
        )));
    }
    // 长度已由头部校验保证，`try_into` 失败分支仅作防御性兜底。
    let salt: [u8; BACKUP_SALT_LEN] = raw[OFF_SALT..OFF_NONCE]
        .try_into()
        .map_err(|_| CoreError::Format("备份盐长度异常".into()))?;
    let nonce: [u8; BACKUP_NONCE_LEN] = raw[OFF_NONCE..OFF_CT]
        .try_into()
        .map_err(|_| CoreError::Format("备份 nonce 长度异常".into()))?;
    let key = crypto::derive_key(password, &salt, &KdfParams::default())?;
    // P0-8：解密出的明文缓冲以 Zeroizing 包裹（Drop 擦除）。
    let plaintext = Zeroizing::new(
        crypto::decrypt(&key, &nonce, &raw[OFF_CT..]).map_err(|e| match e {
            // 口令错误 / 篡改 → BadPassword（不区分具体原因）。
            CoreError::Crypto(_) => CoreError::BadPassword,
            other => other,
        })?,
    );
    serde_json::from_slice(&plaintext).map_err(CoreError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    // 测试模块里显式引入（不依赖 `use super::*` 对匿名 trait 导入的传递）。
    use crate::model::{
        Account, AccountKind, ItemKind, LoginData, SecretString, TotpAlgorithm, TotpConfig,
    };

    /// 测试用完整保险库（账户 + 登录 + 笔记条目 + 文件夹）。
    fn test_vault() -> Vault {
        let now = Utc::now();
        let account = Account {
            id: "acc-local".into(),
            label: "本地保险库".into(),
            kind: AccountKind::Local,
            color_seed: 0,
            locked: false,
            created_at: now,
            updated_at: now,
            last_sync_at: None,
        };
        let login = VaultItem {
            id: "item-1".into(),
            account_id: "acc-local".into(),
            name: "GitHub".into(),
            username: "octocat".into(),
            password: SecretString::new("hunter2"),
            urls: vec!["https://github.com".into()],
            totp: Some(sample_totp()),
            notes: "工作账号".into(),
            tags: vec!["dev".into()],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: Some("folder-1".into()),
            favorite: true,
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
        };
        let note = VaultItem {
            id: "item-2".into(),
            account_id: "acc-local".into(),
            name: "服务器备忘".into(),
            username: String::new(),
            password: SecretString::default(),
            urls: vec![],
            totp: None,
            notes: "root 只允许密钥登录".into(),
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
            created_at: now,
            updated_at: now,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        };
        Vault {
            accounts: vec![account],
            folders: vec![crate::model::Folder {
                id: "folder-1".into(),
                name: "工作".into(),
                parent_id: None,
            }],
            items: vec![login, note],
            sends: vec![],
            sync_state: Default::default(),
            passkeys: Vec::new(),
            gen_history: Vec::new(),
            resource_key: None,
        }
    }

    /// 标准 otpauth URI 对应的 TOTP 配置（RFC 4226 示例密钥）。
    fn sample_totp() -> TotpConfig {
        TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::new("JBSWY3DPEHPK3PXP"),
            issuer: Some("GitHub".into()),
            account_name: Some("octocat".into()),
        }
    }

    /// 便捷构造登录条目（CSV 测试用；字段对齐领域模型，参数偏多可读性更好）。
    #[allow(clippy::too_many_arguments)]
    fn login_item(
        id: &str,
        name: &str,
        username: &str,
        password: &str,
        tags: &[&str],
        favorite: bool,
        deleted: bool,
        totp: Option<TotpConfig>,
    ) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "acc-local".into(),
            name: name.into(),
            username: username.into(),
            password: SecretString::new(password),
            urls: vec!["https://example.com".into()],
            totp,
            notes: "备注文本".into(),
            tags: tags.iter().map(|t| (*t).into()).collect(),
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite,
            deleted,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    /// 笔记条目（CSV 排除测试用）。
    fn note_item(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "acc-local".into(),
            name: name.into(),
            username: String::new(),
            password: SecretString::default(),
            urls: vec![],
            totp: None,
            notes: "纯笔记".into(),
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
            created_at: Utc::now(),
            updated_at: Utc::now(),
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    #[test]
    fn json_roundtrip_ignores_exported_at() {
        let vault = test_vault();
        let text = export_json(&vault).expect("导出失败");
        // 信封结构正确（pretty JSON 的 `key: value` 间距形态）。
        assert!(text.contains("\"format\": \"keyvault-export\""));
        assert!(text.contains("\"version\": 1"));
        assert!(text.contains("\"exported_at\": "));
        // 往返后除 exported_at（在信封层）外完全相等。
        let imported = import_json(&text).expect("导入失败");
        assert_eq!(imported, vault);
    }

    #[test]
    fn export_json_strips_saved_passwords_but_keeps_sync_metadata() {
        let mut vault = test_vault();
        vault.sync_state.account_prefs.insert(
            "bw-acc".to_owned(),
            crate::model::SyncAccountPrefs {
                remember_password: true,
                auto_sync: true,
                auto_sync_interval_mins: 15,
                bidirectional: false,
                saved_password: Some(SecretString::new("bw-master-secret-xyz")),
                bw_refresh_token: None,
            },
        );
        vault.sync_state.remote_sync = Some(crate::model::RemoteSyncConfig {
            kind: crate::model::RemoteSyncKind::WebDav,
            endpoint: "https://dav.example.com/vault.kvlt".to_owned(),
            username: "dav-user".to_owned(),
            password: Some(SecretString::new("webdav-app-secret-999")),
            ..Default::default()
        });
        vault.sync_state.mappings.insert(
            "item-1".to_owned(),
            crate::model::CipherMapping {
                cipher_id: "cipher-1".to_owned(),
                revision_date: Utc::now(),
                dirty: false,
            },
        );
        vault.sync_state.deleted_passkey_ids.insert("pk-tombstone".to_owned());

        let text = export_json(&vault).expect("导出失败");
        assert!(!text.contains("bw-master-secret-xyz"), "导出 JSON 不得泄露 saved_password");
        assert!(!text.contains("saved_password"), "导出 JSON 不得包含 saved_password 字段");
        assert!(!text.contains("webdav-app-secret-999"), "导出 JSON 不得泄露 WebDAV 密码");
        assert!(!text.contains("remote_sync"), "导出 JSON 不得包含 remote_sync 字段");
        let imported = import_json(&text).expect("导入失败");
        assert!(imported.sync_state.account_prefs.is_empty());
        assert!(imported.sync_state.remote_sync.is_none());
        assert!(imported.sync_state.mappings.contains_key("item-1"));
        assert!(imported.sync_state.deleted_passkey_ids.contains("pk-tombstone"));
    }

    #[test]
    fn export_items_json_serializes_slice_array() {
        let vault = test_vault();
        let refs: Vec<&VaultItem> = vault.items.iter().collect();
        let text = export_items_json(&refs).expect("切片导出失败");
        // 直接数组形态（非信封），顺序与切片一致。
        let parsed: Vec<VaultItem> = serde_json::from_str(&text).expect("回读失败");
        assert_eq!(parsed, vault.items);
        // 空切片 → 空数组文本。
        assert_eq!(export_items_json(&[]).expect("空切片失败"), "[]");
    }

    #[test]
    fn import_json_rejects_foreign_format() {
        // 格式标记不符 → Format。
        let foreign = serde_json::json!({
            "format": "bitwarden",
            "version": 1,
            "vault": {"accounts": [], "folders": [], "items": [], "sends": []},
        })
        .to_string();
        assert!(matches!(import_json(&foreign), Err(CoreError::Format(_))));
        // 非 JSON → Json。
        assert!(matches!(import_json("不是 JSON"), Err(CoreError::Json(_))));
        // 缺字段 → Json。
        assert!(matches!(import_json("{\"format\":\"keyvault-export\"}"), Err(CoreError::Json(_))));
    }

    #[test]
    fn csv_header_and_logins_only() {
        let items = vec![
            login_item("1", "GitHub", "octocat", "hunter2", &["dev", "工作"], true, false, Some(sample_totp())),
            login_item("2", "Wiki", "alice", "pw2", &[], false, false, None),
            // 非登录类：跳过。
            note_item("n", "纯笔记"),
            // 回收站登录：跳过。
            login_item("3", "旧账号", "old", "pw3", &[], false, true, None),
        ];
        let text = export_csv_logins(&items).expect("导出失败");
        assert!(!text.is_empty());

        let mut reader = csv::Reader::from_reader(text.as_bytes());
        let headers = reader.headers().expect("读取表头失败");
        assert_eq!(headers.iter().collect::<Vec<_>>(), CSV_HEADERS);

        let records: Vec<csv::StringRecord> =
            reader.records().map(|r| r.expect("读取记录失败")).collect();
        assert_eq!(records.len(), 2, "只有两条登录条目进 CSV");

        // 第一行：GitHub（含明文密码、标签拼接、收藏 true、TOTP otpauth URI）。
        assert_eq!(records[0].get(0), Some("GitHub"));
        assert_eq!(records[0].get(1), Some("octocat"));
        assert_eq!(records[0].get(2), Some("hunter2"));
        assert_eq!(records[0].get(3), Some("https://example.com"));
        assert_eq!(records[0].get(5), Some("dev|工作"));
        assert_eq!(records[0].get(6), Some("备注文本"));
        assert_eq!(records[0].get(7), Some("true"));
        // TOTP 列包含 Base32 密钥（otpauth URI 形态）。
        assert!(records[0].get(4).unwrap_or_default().contains("JBSWY3DPEHPK3PXP"));

        // 第二行：无标签、无 TOTP、收藏 false。
        assert_eq!(records[1].get(0), Some("Wiki"));
        assert_eq!(records[1].get(4), Some(""));
        assert_eq!(records[1].get(5), Some(""));
        assert_eq!(records[1].get(7), Some("false"));
    }

    #[test]
    fn csv_notes_with_comma_are_quoted_correctly() {
        // 备注含逗号与引号 → csv 正确转义，读回值不变。
        let mut item = login_item("q", "名字,带逗号", "u", "p", &[], false, false, None);
        item.notes = "他说:\"hello, world\"".into();
        let text = export_csv_logins(&[item]).expect("导出失败");
        let mut reader = csv::Reader::from_reader(text.as_bytes());
        let records: Vec<csv::StringRecord> =
            reader.records().map(|r| r.expect("读取记录失败")).collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].get(0), Some("名字,带逗号"));
        assert_eq!(records[0].get(6), Some("他说:\"hello, world\""));
    }

    #[test]
    fn backup_roundtrip_and_rejections() {
        let vault = test_vault();
        let backup = export_encrypted_backup(&vault, "备份口令").expect("导出失败");
        // 输出为纯 base64 文本。
        assert!(
            backup
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        );

        // 正确口令 → 完整保险库恢复（全等）。
        let restored = import_backup(&backup, "备份口令").expect("导入失败");
        assert_eq!(restored, vault);

        // 错误口令 → BadPassword。
        let err = import_backup(&backup, "错误口令").unwrap_err();
        assert!(matches!(err, CoreError::BadPassword), "实际: {err:?}");

        // 损坏 base64 → Format。
        let err = import_backup("!!!不是 base64!!!", "pw").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");

        // 合法 base64 但魔数不符 → Format。
        let garbage = BASE64.encode("this is definitely not a KVBAK backup file");
        let err = import_backup(&garbage, "pw").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");

        // 篡改密文末字节 → tag 校验失败 → BadPassword。
        let mut raw = BASE64.decode(&backup).expect("解码失败");
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = BASE64.encode(raw);
        let err = import_backup(&tampered, "备份口令").unwrap_err();
        assert!(matches!(err, CoreError::BadPassword), "实际: {err:?}");

        // 前后空白不影响解码（文件读写常带换行）。
        let padded = format!("  {backup}\n");
        assert_eq!(import_backup(&padded, "备份口令").expect("导入失败"), vault);
    }

    #[test]
    fn backup_layout_is_kvbak1() {
        let vault = test_vault();
        let backup = export_encrypted_backup(&vault, "pw").expect("导出失败");
        let raw = BASE64.decode(&backup).expect("解码失败");
        // 头部结构：KVBAK + 0x01 + salt[16] + nonce[24]。
        assert_eq!(raw[..5], BACKUP_MAGIC);
        assert_eq!(raw[5], BACKUP_VERSION);
        assert_eq!(raw.len(), OFF_CT + serde_json::to_vec(&vault).expect("序列化失败").len() + crypto::TAG_LEN);
    }
}
//! 多源迁移导入（Wave 4）：Bitwarden JSON / 1Password CSV / Chrome 密码 CSV /
//! Firefox 密码 CSV → `Vec<VaultItem>` + `Vec<Folder>`。
//!
//! Wave 10 Track D（P1-20）新增 7 家：LastPass CSV、Dashlane CSV/JSON、
//! Enpass JSON、Keeper CSV/JSON、NordPass CSV、Proton Pass CSV/JSON、
//! Safari CSV（CSV 家族在 `extra_sources`，JSON 家族在
//! `extra_sources_json`；格式取证链见各模块文档）。
//!
//! 契约见 `lib.rs`「importers」节：条目全部换新 UUID（`Vault::new_uuid()`）、
//! 时间戳取当前；行级坏数据跳过不报错；整体非 CSV/JSON → `Err(Format)`；
//! Bitwarden 加密导出 → `Err(Unsupported)`。TOTP 字段兼容 otpauth URI 与裸
//! Base32 密钥两种形态。内部按源拆子模块（`bitwarden` / `csv_sources` /
//! `extra_sources`），公共 API 统一从本模块导出。

mod bitwarden;
mod csv_sources;
mod extra_sources;
mod extra_sources_json;
mod onepassword_1pux;

use chrono::Utc;

use crate::model::{CustomField, Folder, SecretString, TotpConfig, VaultItem};

pub use bitwarden::import_bitwarden_json;
pub use csv_sources::{import_1password_csv, import_chrome_csv, import_firefox_csv};
pub use extra_sources::{
    import_dashlane, import_dashlane_csv, import_keeper, import_keeper_csv, import_lastpass_csv,
    import_nordpass_csv, import_protonpass, import_protonpass_csv, import_safari_csv,
};
pub use extra_sources_json::{
    import_dashlane_json, import_enpass_json, import_keeper_json, import_protonpass_json,
};
pub use onepassword_1pux::{
    Import1puxResult, PendingImportAttachment, import_1pux_bytes, import_1pux_file,
};

/// 一次导入的结果：条目 + 重建的文件夹。
#[derive(Debug, Clone, Default)]
pub struct ImportResult {
    /// 导入的条目（全新 UUID / account_id）。
    pub items: Vec<VaultItem>,
    /// 重建的文件夹（新 UUID；条目 `folder_id` 已指向新 ID）。
    pub folders: Vec<Folder>,
}

/// 构建一个带默认公共字段的空白条目（各导入器共用的起点）：
/// 新 UUID、时间戳取当前、未删除、无附件 / 过期 / 回收站时间。
pub(crate) fn base_item(account_id: &str) -> VaultItem {
    let now = Utc::now();
    VaultItem {
        id: crate::model::Vault::new_uuid(),
        account_id: account_id.to_owned(),
        name: String::new(),
        username: String::new(),
        password: SecretString::default(),
        urls: Vec::new(),
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: Default::default(),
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

/// 剥离 UTF-8 BOM（`\u{feff}`；Windows 导出工具常带，serde_json / csv
/// 均不自动容忍——各导入器入口统一调用，P1-11）。
pub(crate) fn strip_bom(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

/// 解析源数据中的 TOTP 字段并写入条目（失败一律放弃该字段，绝不报错）：
/// - `otpauth://` URI → [`crate::totp::parse_otpauth`]；
/// - 裸 Base32 串（非空且只含 `A-Z2-7`）→ 默认参数配置；
/// - 空串 → `None`；
/// - **其他无法识别的形态**（P1-11）→ 原值保留为隐藏自定义字段
///   `TOTP`（不臆造解析，也不丢用户数据）。
pub(crate) fn parse_totp_field(raw: &str) -> Option<TotpConfig> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with("otpauth://") {
        return crate::totp::parse_otpauth(raw).ok();
    }
    if raw.chars().all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)) {
        return Some(TotpConfig {
            secret: SecretString::new(raw),
            ..TotpConfig::default()
        });
    }
    None
}

/// [`parse_totp_field`] 的条目写入形态：解析成功 → `item.totp`；
/// 非空但无法解析 → 保留为隐藏自定义字段 `TOTP`（P1-11）。
pub(crate) fn apply_totp(item: &mut VaultItem, raw: &str) {
    match parse_totp_field(raw) {
        Some(config) => item.totp = Some(config),
        None if !raw.trim().is_empty() => item.fields.push(CustomField {
            label: "TOTP".to_owned(),
            value: SecretString::new(raw.to_owned()),
            hidden: true,
            kind: Default::default(),
        }),
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_result_default_is_empty() {
        let result = ImportResult::default();
        assert!(result.items.is_empty());
        assert!(result.folders.is_empty());
    }

    #[test]
    fn base_item_fills_common_defaults() {
        let item = base_item("acct-1");
        assert_eq!(item.account_id, "acct-1");
        assert!(!item.id.is_empty());
        assert!(!item.deleted);
        assert!(item.deleted_at.is_none());
        assert!(item.attachments.is_empty());
        assert!(item.expires_at.is_none());
        assert!(item.password_changed_at.is_none());
        assert!(item.folder_id.is_none());
        // UUID 形态粗校验（v4 带连字符 36 字符）
        assert_eq!(item.id.len(), 36);
    }

    #[test]
    fn totp_field_bare_base32_gets_default_config() {
        let config = parse_totp_field("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            .expect("裸 Base32 应生成默认配置");
        assert_eq!(config.secret.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(config.digits, 6);
        assert_eq!(config.period, 30);
        assert!(config.issuer.is_none());
    }

    #[test]
    fn totp_field_otpauth_uri_parsed_via_totp_module() {
        let config = parse_totp_field(
            "otpauth://totp/GitHub:octocat%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&issuer=GitHub",
        )
        .expect("合法 otpauth URI 应解析成功");
        assert_eq!(config.digits, 8);
        assert_eq!(config.period, 60);
        assert_eq!(config.issuer.as_deref(), Some("GitHub"));
    }

    #[test]
    fn totp_field_invalid_forms_are_skipped() {
        // 空 / 纯空白 → None
        assert!(parse_totp_field("").is_none());
        assert!(parse_totp_field("   ").is_none());
        // 无法解析的 otpauth（密钥过短）→ None（不报错）
        assert!(parse_totp_field("otpauth://totp/x?secret=TOOSHORT").is_none());
        // 非 Base32 字母表（含小写与数字 0/1/8/9）→ None
        assert!(parse_totp_field("gezdgnbvgy3tqojq").is_none());
        assert!(parse_totp_field("ABCDEF0189").is_none());
        assert!(parse_totp_field("随便一串").is_none());
    }
}

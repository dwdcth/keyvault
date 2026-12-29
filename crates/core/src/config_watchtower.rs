//! 安全体检设置（`[watchtower_opts]` 段，自 `config.rs` 拆出控行数红线）。
//!
//! 全部检查开关缺省为 `true`，旧配置缺失新字段（如 `check_passkey_available`）
//! 时逐字段补默认，零迁移成本。

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// 安全体检设置（`[watchtower_opts]` 段，Wave 10；全部缺省开启检查、
/// 无忽略名单——旧配置零迁移成本）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerOpts {
    /// 弱密码检查。
    #[serde(default = "default_true")]
    pub check_weak_password: bool,
    /// 重复密码检查。
    #[serde(default = "default_true")]
    pub check_duplicate_password: bool,
    /// 未开 2FA 检查（需 2fa.directory 目录数据或内置快照）。
    #[serde(default = "default_true")]
    pub check_missing_tfa: bool,
    /// 不安全 URL 检查。
    #[serde(default = "default_true")]
    pub check_insecure_url: bool,
    /// 即将过期检查（条目 expires_at + 支付卡有效期）。
    #[serde(default = "default_true")]
    pub check_expiring: bool,
    /// 重复条目检查。
    #[serde(default = "default_true")]
    pub check_duplicate_item: bool,
    /// 信息不全检查。
    #[serde(default = "default_true")]
    pub check_incomplete: bool,
    /// HIBP 已泄露密码检查。
    #[serde(default = "default_true")]
    pub check_compromised: bool,
    /// 网站级泄露（HIBP Breaches，需 API Key）。
    #[serde(default = "default_true")]
    pub check_website_pwned: bool,
    /// 同条目重复 URI 检查。
    #[serde(default = "default_true")]
    pub check_duplicate_uris: bool,
    /// 过宽 URI 检查（裸域名影响自动填充精度）。
    #[serde(default = "default_true")]
    pub check_broad_uris: bool,
    /// TOTP 密钥不可用检查。
    #[serde(default = "default_true")]
    pub check_totp_unusable: bool,
    /// 弱 SSH 密钥检查（含 OpenSSH 证书检查）。
    #[serde(default = "default_true")]
    pub check_weak_ssh_key: bool,
    /// 可用 Passkey 站点检查（需 passkeys.directory 目录数据或内置快照）。
    #[serde(default = "default_true")]
    pub check_passkey_available: bool,
    /// 弱密码豁免：纯数字短码（PIN 型）不计弱。
    #[serde(default)]
    pub skip_pin_passwords: bool,
    /// 忽略名单（条目 ID 集合：命中即跳过全部检查与提醒）。
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub ignored_item_ids: BTreeSet<String>,
    /// HIBP API Key（可选，空串 = 用免 Key 的密码 range API 路径）。
    #[serde(default)]
    pub hibp_api_key: String,
}

impl Default for WatchtowerOpts {
    fn default() -> Self {
        Self {
            check_weak_password: true,
            check_duplicate_password: true,
            check_missing_tfa: true,
            check_insecure_url: true,
            check_expiring: true,
            check_duplicate_item: true,
            check_incomplete: true,
            check_compromised: true,
            check_website_pwned: true,
            check_duplicate_uris: true,
            check_broad_uris: true,
            check_totp_unusable: true,
            check_weak_ssh_key: true,
            check_passkey_available: true,
            skip_pin_passwords: false,
            ignored_item_ids: BTreeSet::new(),
            hibp_api_key: String::new(),
        }
    }
}

/// `#[serde(default)]` 用的 `true` 构造。
const fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passkey_available_defaults_true_and_roundtrips_false() {
        assert!(WatchtowerOpts::default().check_passkey_available);

        let old: WatchtowerOpts = toml::from_str("check_weak_password = false\n").expect("解析失败");
        assert!(!old.check_weak_password);
        assert!(old.check_passkey_available, "旧配置缺失字段应缺省为 true");

        let custom = WatchtowerOpts {
            check_passkey_available: false,
            ..WatchtowerOpts::default()
        };
        let encoded = toml::to_string(&custom).expect("序列化失败");
        let decoded: WatchtowerOpts = toml::from_str(&encoded).expect("回读失败");
        assert!(!decoded.check_passkey_available);
    }
}

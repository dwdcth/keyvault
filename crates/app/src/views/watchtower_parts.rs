//! Watchtower 视图的纯逻辑部件（从 `views/watchtower.rs` 拆出，行数红线）：
//! cfg ↔ ScanExtras 组装、逐检查开关映射、检查说明 / 危险级、HIBP 快照
//! 缩减与 RP ID 归一。UI 状态（busy / 结果槽）留在视图本文件。

use std::collections::{BTreeMap, BTreeSet};

use keyvault_core::config::WatchtowerOpts;
use keyvault_core::model::{Vault, VaultItem};
use keyvault_core::watchtower::extra::{self, BreachInfo};
use keyvault_core::watchtower::{Check, ScanExtras};

/// worker 侧组装扩展上下文（缓存索引 + cfg 开关 / 忽略名单）。
///
/// Wave 10 Track 3 P1-9：`pub` 供 `app.rs::refresh_watchtower` 复用
///（同步路径不再丢弃配置开关与目录缓存——主控接线点）。
pub fn extras_from_cfg(opts: &WatchtowerOpts, passkey_rp_ids: BTreeSet<String>) -> ScanExtras {
    let dir = extra::cache_default_dir();
    let tfa = extra::load_tfa_index(&dir)
        .map(|index| index.domains)
        .unwrap_or_default();
    let passkeys = extra::load_passkeys_index(&dir)
        .map(|index| index.domains)
        .unwrap_or_default();
    // 每域名仅保留最新一次泄露（扫描期提示用）。
    let website_breaches: BTreeMap<String, BreachInfo> = extra::load_breach_index(&dir)
        .map(|index| {
            index
                .by_domain
                .into_iter()
                .filter_map(|(domain, mut list)| list.pop().map(|latest| (domain, latest)))
                .collect()
        })
        .unwrap_or_default();
    let mut disabled_checks = BTreeSet::new();
    for (check, enabled) in check_flags(opts) {
        if !enabled {
            disabled_checks.insert(check);
        }
    }
    ScanExtras {
        tfa_domains: tfa,
        passkey_domains: passkeys,
        website_breaches,
        passkey_rp_ids,
        skip_pin_passwords: opts.skip_pin_passwords,
        ignored_item_ids: opts.ignored_item_ids.clone(),
        disabled_checks,
    }
}

/// 保险库 Passkey RP ID 集（P1-9：归一——可存完整 URL / 大写 / 尾点形态，
/// 统一裸小写 host 后入扫描上下文，配合 core 的子域覆盖匹配）。
pub fn normalized_rp_ids(vault: &Vault) -> BTreeSet<String> {
    vault
        .passkeys
        .iter()
        .map(|p| normalize_rp_id(&p.rp_id))
        .collect()
}

/// RP ID 归一（与 `core::watchtower` 的 `normalized_rp_id` 同语义）：
/// 取 host、小写、剥 FQDN 尾点；无法按 URL 解析时按裸域名处理。
fn normalize_rp_id(rp: &str) -> String {
    let trimmed = rp.trim();
    let host = url::Url::parse(trimmed)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| trimmed.to_owned());
    host.to_ascii_lowercase().trim_end_matches('.').to_owned()
}

/// cfg 逐检查开关 → (Check, 是否启用)。`PasskeyAvailable` 无独立 cfg 开关
///（冻结的 WatchtowerOpts 未含该字段），恒开（有索引才生效）。
pub fn check_flags(opts: &WatchtowerOpts) -> Vec<(Check, bool)> {
    vec![
        (Check::WeakPassword, opts.check_weak_password),
        (Check::DuplicatePassword, opts.check_duplicate_password),
        (Check::MissingTfa, opts.check_missing_tfa),
        (Check::InsecureUrl, opts.check_insecure_url),
        (Check::ExpiringSoon, opts.check_expiring),
        (Check::DuplicateItem, opts.check_duplicate_item),
        (Check::Incomplete, opts.check_incomplete),
        (Check::Compromised, opts.check_compromised),
        (Check::WebsitePwned, opts.check_website_pwned),
        (Check::DuplicateUris, opts.check_duplicate_uris),
        (Check::BroadUri, opts.check_broad_uris),
        (Check::TotpUnusable, opts.check_totp_unusable),
        (Check::WeakSshKey, opts.check_weak_ssh_key),
        (Check::PasskeyAvailable, true),
    ]
}

/// 把单检查开关写回 cfg（未知映射忽略）。
pub fn apply_check_flag(opts: &mut WatchtowerOpts, check: Check, value: bool) {
    match check {
        Check::WeakPassword => opts.check_weak_password = value,
        Check::DuplicatePassword => opts.check_duplicate_password = value,
        Check::MissingTfa => opts.check_missing_tfa = value,
        Check::InsecureUrl => opts.check_insecure_url = value,
        Check::ExpiringSoon => opts.check_expiring = value,
        Check::DuplicateItem => opts.check_duplicate_item = value,
        Check::Incomplete => opts.check_incomplete = value,
        Check::Compromised => opts.check_compromised = value,
        Check::WebsitePwned => opts.check_website_pwned = value,
        Check::DuplicateUris => opts.check_duplicate_uris = value,
        Check::BroadUri => opts.check_broad_uris = value,
        Check::TotpUnusable => opts.check_totp_unusable = value,
        Check::WeakSshKey => opts.check_weak_ssh_key = value,
        // 无独立 cfg 开关（见 check_flags 注记）。
        Check::PasskeyAvailable => {}
    }
}

/// 每类风险的一行说明。
pub fn check_desc(check: Check) -> &'static str {
    match check {
        Check::WeakPassword => "zxcvbn 强度评分偏低的弱密码",
        Check::DuplicatePassword => "多个条目共用同一个密码",
        Check::MissingTfa => "目录确认支持 TOTP 的站点未配 TOTP",
        Check::InsecureUrl => "仍以 http 明文访问的地址",
        Check::ExpiringSoon => "到期时间 / 卡证有效期临近或已过期",
        Check::DuplicateItem => "名称与用户名高度重复的条目",
        Check::Incomplete => "关键字段缺失的不完整条目",
        Check::Compromised => "密码命中已泄露前缀库",
        Check::WebsitePwned => "条目域名出现在 HIBP 网站级泄露",
        Check::DuplicateUris => "同一条目内出现重复域名 URI",
        Check::BroadUri => "前缀匹配下的裸主机 URI 会误命中仿冒域名",
        Check::TotpUnusable => "TOTP 密钥为空或解码为 0 字节",
        Check::WeakSshKey => "DSA 或低于 3072 位的 RSA 密钥",
        Check::PasskeyAvailable => "站点支持 Passkey 登录，可添加凭据",
    }
}

/// 高危类：弱密码 / 已泄露 / 网站泄露（计数与边框着色更重）。
pub fn is_critical(check: Check) -> bool {
    matches!(
        check,
        Check::WeakPassword | Check::Compromised | Check::WebsitePwned
    )
}

/// HIBP worker 的缩减条目快照：仅保留 (id, password, deleted)。
///
/// `HibpClient::compromised_item_ids` 只读这三个字段；其余字段置空默认，
/// 最小化后台线程上的明文暴露面（名称 / URL / 备注不进 worker）。
pub fn reduced_for_hibp(item: &VaultItem) -> VaultItem {
    VaultItem {
        id: item.id.clone(),
        account_id: String::new(),
        name: String::new(),
        username: String::new(),
        password: item.password.clone(),
        urls: Vec::new(),
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: keyvault_core::model::ItemKind::Note,
        folder_id: None,
        favorite: false,
        deleted: item.deleted,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        updated_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HIBP 缩减快照保留 (id, password, deleted)，其余字段为空。
    #[test]
    fn hibp_snapshot_keeps_only_id_password_deleted() {
        let at = chrono::Utc::now();
        let mut item = VaultItem {
            id: "i-1".to_owned(),
            account_id: "a".to_owned(),
            name: "敏感名称".to_owned(),
            username: "敏感用户".to_owned(),
            password: keyvault_core::model::SecretString::new("pw"),
            urls: vec!["https://secret.example".to_owned()],
            totp: None,
            notes: "敏感备注".to_owned(),
            tags: vec!["机密".to_owned()],
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: keyvault_core::model::ItemKind::Note,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: at,
            updated_at: at,
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
        };
        item.name = "敏感名称".to_owned();
        let reduced = reduced_for_hibp(&item);
        assert_eq!(reduced.id, item.id);
        assert_eq!(reduced.password.as_str(), item.password.as_str());
        assert_eq!(reduced.deleted, item.deleted);
        assert!(reduced.name.is_empty() && reduced.notes.is_empty() && reduced.urls.is_empty());
    }

    /// P1-9：RP ID 归一——完整 URL / 大写 / 尾点统一为裸小写 host。
    #[test]
    fn rp_ids_normalize_url_case_and_trailing_dot() {
        let vault = keyvault_core::model::Vault {
            passkeys: vec![
                test_credential("https://Example.COM./"),
                test_credential("bare.example"),
            ],
            ..Default::default()
        };
        let ids = normalized_rp_ids(&vault);
        let expect: BTreeSet<String> =
            ["example.com".to_owned(), "bare.example".to_owned()].into_iter().collect();
        assert_eq!(ids, expect);
    }

    /// 最小 PasskeyCredential 占位（归一测试只关心 rp_id）。
    fn test_credential(rp_id: &str) -> keyvault_core::passkeys::PasskeyCredential {
        keyvault_core::passkeys::PasskeyCredential {
            id: format!("cred-{rp_id}"),
            raw_id: Vec::new(),
            rp_id: rp_id.to_owned(),
            user_name: String::new(),
            user_display_name: String::new(),
            user_id: Vec::new(),
            alg: keyvault_core::passkeys::PasskeyAlg::EdDsa,
            private_key: keyvault_core::model::SecretString::new("x"),
            cose_public_key: Vec::new(),
            sign_count: 0,
            created_at: chrono::Utc::now(),
        }
    }
}

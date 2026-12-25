//! 安全体检引擎（Watchtower）：对保险库条目做 8 维检查并给出 0..=100 健康分。
//!
//! 8 个检查维度（只扫描**非回收站**条目）：
//! 1. [`Check::WeakPassword`] 弱密码（zxcvbn 评分 <= 阈值）
//! 2. [`Check::DuplicatePassword`] 重复密码（同明文密码被多个条目共用）
//! 3. [`Check::MissingTfa`] 未开 2FA（登录条目有密码但没配 TOTP）
//! 4. [`Check::InsecureUrl`] 不安全链接（明文 `http://` 或无法解析的 URL）
//! 5. [`Check::ExpiringSoon`] 即将过期（`expires_at` 在窗口期内）
//! 6. [`Check::DuplicateItem`] 重复条目（同 `name` + `username`）
//! 7. [`Check::Incomplete`] 信息不全（登录条目缺用户名 / 密码 / URL）
//! 8. [`Check::Compromised`] 已泄露（双轨：在线 HIBP k-Anonymity 命中的
//!    条目 ID 集（`hibp::compromised_item_ids` 回写）或离线 SHA-1 前缀出现在
//!    HIBP 泄露库）
//!
//! 健康分 = 100 饱和减去发现数 ×5（0 分封底）。

use std::collections::{HashMap, HashSet};

use chrono::{Duration, Utc};
use sha1::{Digest, Sha1};
use url::Url;

use crate::generator::zxcvbn_score;
use crate::model::{ItemKind, VaultItem};

/// 检查维度（8 类；app 视图层用 `==` 比较，故派生 `PartialEq`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// 弱密码。
    WeakPassword,
    /// 重复密码。
    DuplicatePassword,
    /// 未开 2FA。
    MissingTfa,
    /// 不安全链接。
    InsecureUrl,
    /// 即将过期。
    ExpiringSoon,
    /// 重复条目。
    DuplicateItem,
    /// 信息不全。
    Incomplete,
    /// 已泄露。
    Compromised,
}

impl Check {
    /// 中文标签（8 类，与 app 视图展示一一对应）。
    pub fn label(self) -> &'static str {
        match self {
            Self::WeakPassword => "弱密码",
            Self::DuplicatePassword => "重复密码",
            Self::MissingTfa => "未开2FA",
            Self::InsecureUrl => "不安全链接",
            Self::ExpiringSoon => "即将过期",
            Self::DuplicateItem => "重复条目",
            Self::Incomplete => "信息不全",
            Self::Compromised => "已泄露",
        }
    }
}

/// 体检选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchtowerOptions {
    /// zxcvbn 评分 <= 该值视为弱密码（默认 2）。
    pub weak_score_max: u8,
    /// 距今多少天内到期算"即将过期"（默认 14 天）。
    pub expiring_days: u64,
    /// HIBP 泄露库 SHA-1 前缀（5 位 hex，大小写不敏感，统一按大写比较）——
    /// 离线前缀模式。
    pub compromised_prefixes: HashSet<String>,
    /// 在线 HIBP k-Anonymity 命中的条目 ID 集（`hibp::compromised_item_ids`
    /// 回写，Wave 1）——在线模式。
    pub compromised_items: HashSet<String>,
}

impl Default for WatchtowerOptions {
    /// 弱密码阈值 2、14 天过期窗口、空前缀集、空条目集。
    fn default() -> Self {
        Self {
            weak_score_max: 2,
            expiring_days: 14,
            compromised_prefixes: HashSet::new(),
            compromised_items: HashSet::new(),
        }
    }
}

/// 单条体检发现。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchtowerFinding {
    /// 检查维度。
    pub check: Check,
    /// 条目 ID。
    pub item_id: String,
    /// 人读细节（中文，含具体值）。
    pub detail: String,
}

/// 体检报告：发现列表 + 0..=100 健康分。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchtowerReport {
    /// 全部发现（按检查维度分组、组内按条目输入顺序）。
    pub findings: Vec<WatchtowerFinding>,
    /// 健康分：`100 - findings × 5`（饱和减到 0）。
    pub score: u32,
}

impl WatchtowerReport {
    /// 某类检查的发现条数。
    pub fn count(&self, check: Check) -> usize {
        self.findings.iter().filter(|f| f.check == check).count()
    }

    /// 某类检查受影响的条目 ID（按发现顺序）。
    pub fn affected_ids(&self, check: Check) -> Vec<String> {
        self.findings
            .iter()
            .filter(|f| f.check == check)
            .map(|f| f.item_id.clone())
            .collect()
    }
}

/// 对全部（非回收站）条目跑 8 维检查，产出体检报告。
pub fn scan(items: &[VaultItem], opts: &WatchtowerOptions) -> WatchtowerReport {
    let now = Utc::now();
    // expiring_days 为 u64 天数，远小于 i64::MAX，转换安全
    let expire_limit = now + Duration::days(opts.expiring_days as i64);
    let alive: Vec<&VaultItem> = items.iter().filter(|item| !item.deleted).collect();
    let mut findings: Vec<WatchtowerFinding> = Vec::new();

    // === 1. 弱密码 ===
    for item in &alive {
        if item.password.is_empty() {
            continue;
        }
        let score = zxcvbn_score(item.password.as_str());
        if score <= opts.weak_score_max {
            findings.push(WatchtowerFinding {
                check: Check::WeakPassword,
                item_id: item.id.clone(),
                detail: format!("zxcvbn 评分 {score}/4"),
            });
        }
    }

    // === 2. 重复密码（同一明文密码 >= 2 个条目，每个涉及条目一条发现） ===
    let mut by_password: HashMap<&str, Vec<&VaultItem>> = HashMap::new();
    for item in &alive {
        if item.password.is_empty() {
            continue;
        }
        by_password.entry(item.password.as_str()).or_default().push(*item);
    }
    for item in &alive {
        if item.password.is_empty() {
            continue;
        }
        let Some(group) = by_password.get(item.password.as_str()) else {
            continue;
        };
        if group.len() < 2 {
            continue;
        }
        // 组内首个"其他条目"作为参照（按输入顺序，结果确定）
        let Some(other) = group.iter().find(|entry| entry.id != item.id) else {
            continue;
        };
        findings.push(WatchtowerFinding {
            check: Check::DuplicatePassword,
            item_id: item.id.clone(),
            detail: format!("与「{}」共用密码", other.name),
        });
    }

    // === 3. 未开 2FA（登录条目有密码但没配 TOTP） ===
    for item in &alive {
        if matches!(item.kind, ItemKind::Login(_))
            && !item.password.is_empty()
            && item.totp.is_none()
        {
            findings.push(WatchtowerFinding {
                check: Check::MissingTfa,
                item_id: item.id.clone(),
                detail: "该服务支持 2FA 但条目未配置 TOTP".into(),
            });
        }
    }

    // === 4. 不安全链接（明文 http:// 或解析失败的非空 URL；一址一条、最多一条） ===
    for item in &alive {
        for url in &item.urls {
            if url.is_empty() {
                continue;
            }
            if url.to_ascii_lowercase().starts_with("http://") {
                findings.push(WatchtowerFinding {
                    check: Check::InsecureUrl,
                    item_id: item.id.clone(),
                    detail: format!("使用明文 HTTP 链接: {url}"),
                });
                break;
            }
            if Url::parse(url).is_err() {
                findings.push(WatchtowerFinding {
                    check: Check::InsecureUrl,
                    item_id: item.id.clone(),
                    detail: format!("URL 无法解析: {url}"),
                });
                break;
            }
        }
    }

    // === 5. 即将过期（expires_at 在 now..=now+expiring_days 内） ===
    for item in &alive {
        let Some(expires_at) = item.expires_at else {
            continue;
        };
        if expires_at >= now && expires_at <= expire_limit {
            findings.push(WatchtowerFinding {
                check: Check::ExpiringSoon,
                item_id: item.id.clone(),
                detail: format!("将于 {} 到期", expires_at.format("%Y-%m-%d")),
            });
        }
    }

    // === 6. 重复条目（同非空 name + username 且 >= 2 条） ===
    let mut by_name_user: HashMap<(&str, &str), Vec<&VaultItem>> = HashMap::new();
    for item in &alive {
        if item.name.is_empty() || item.username.is_empty() {
            continue;
        }
        by_name_user
            .entry((item.name.as_str(), item.username.as_str()))
            .or_default()
            .push(*item);
    }
    for item in &alive {
        if item.name.is_empty() || item.username.is_empty() {
            continue;
        }
        let Some(group) = by_name_user.get(&(item.name.as_str(), item.username.as_str())) else {
            continue;
        };
        if group.len() < 2 {
            continue;
        }
        let Some(other) = group.iter().find(|entry| entry.id != item.id) else {
            continue;
        };
        findings.push(WatchtowerFinding {
            check: Check::DuplicateItem,
            item_id: item.id.clone(),
            detail: format!("与「{}」重复", other.name),
        });
    }

    // === 7. 信息不全（登录条目缺用户名 / 密码 / URL） ===
    for item in &alive {
        if !matches!(item.kind, ItemKind::Login(_)) {
            continue;
        }
        let mut missing: Vec<&str> = Vec::new();
        if item.username.is_empty() {
            missing.push("用户名");
        }
        if item.password.is_empty() {
            missing.push("密码");
        }
        if item.urls.is_empty() {
            missing.push("URL");
        }
        if !missing.is_empty() {
            findings.push(WatchtowerFinding {
                check: Check::Incomplete,
                item_id: item.id.clone(),
                detail: format!("缺少：{}", missing.join("、")),
            });
        }
    }

    // === 8. 已泄露（双轨：离线 SHA-1 前缀泄露库 或 在线命中条目 ID 集） ===
    // 检查对象范围与其它检查一致：非回收站且有密码的条目。
    let prefixes: HashSet<String> = opts
        .compromised_prefixes
        .iter()
        .map(|p| p.to_ascii_uppercase())
        .collect();
    for item in &alive {
        if item.password.is_empty() {
            continue;
        }
        // 离线前缀模式（统一大写比较）。
        let prefix = sha1_prefix(item.password.as_str());
        if prefixes.contains(&prefix) {
            findings.push(WatchtowerFinding {
                check: Check::Compromised,
                item_id: item.id.clone(),
                detail: "SHA-1 前缀出现在泄露库".into(),
            });
            continue;
        }
        // 在线模式：条目 ID 命中（hibp::compromised_item_ids 回写）。
        if opts.compromised_items.contains(&item.id) {
            findings.push(WatchtowerFinding {
                check: Check::Compromised,
                item_id: item.id.clone(),
                detail: "HIBP 在线泄露检测命中".into(),
            });
        }
    }

    let score = 100u32.saturating_sub((findings.len() * 5) as u32);
    WatchtowerReport { findings, score }
}

/// 计算密码的 HIBP SHA-1 前缀：SHA-1 摘要的前 5 位大写 hex 字符。
pub fn sha1_prefix(password: &str) -> String {
    let digest = Sha1::digest(password.as_bytes());
    // 前 3 字节 = 6 个 hex 字符，截取前 5 位
    let hex_upper = hex::encode_upper(&digest[..3]);
    hex_upper[..5].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CardData, LoginData, SecretString, TotpConfig};

    /// 已知强密码底稿（zxcvbn >= 3 分，见下方前提断言）。
    const STRONG_BASE: &str = "x7$Kq9#2mLvZTRp4";

    /// 一个"健康"的登录条目底稿：强密码、有 TOTP、https URL、信息齐全 → 无任何发现。
    fn healthy(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "acc-1".into(),
            name: name.into(),
            username: "user@example.com".into(),
            // 每个条目独立强密码，避免底稿之间互相触发"重复密码"
            password: SecretString::new(format!("{STRONG_BASE}#{id}")),
            urls: vec!["https://example.com".into()],
            totp: Some(TotpConfig::default()),
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    /// 受影响条目 ID 列表（owned，便于与 `[&str; N]` 断言比较）。
    fn ids(report: &WatchtowerReport, check: Check) -> Vec<String> {
        report.affected_ids(check)
    }

    #[test]
    fn check_labels_are_chinese() {
        assert_eq!(Check::WeakPassword.label(), "弱密码");
        assert_eq!(Check::DuplicatePassword.label(), "重复密码");
        assert_eq!(Check::MissingTfa.label(), "未开2FA");
        assert_eq!(Check::InsecureUrl.label(), "不安全链接");
        assert_eq!(Check::ExpiringSoon.label(), "即将过期");
        assert_eq!(Check::DuplicateItem.label(), "重复条目");
        assert_eq!(Check::Incomplete.label(), "信息不全");
        assert_eq!(Check::Compromised.label(), "已泄露");
    }

    #[test]
    fn scan_detects_each_check_without_false_positives() {
        let mut weak = healthy("w-1", "弱密码条目");
        weak.password = SecretString::new("123456");

        let mut dup_a = healthy("dup-a", "共用密码 A");
        dup_a.password = SecretString::new(STRONG_BASE);
        let mut dup_b = healthy("dup-b", "共用密码 B");
        dup_b.password = SecretString::new(STRONG_BASE);

        let mut no_tfa = healthy("tfa-1", "未开 2FA 条目");
        no_tfa.totp = None;

        let mut plain_http = healthy("http-1", "明文链接条目");
        plain_http.urls = vec!["http://plain.example.com".into()];
        let mut bad_url = healthy("bad-url", "坏链接条目");
        bad_url.urls = vec!["not a valid url ?? spaces".into()];

        let mut expiring = healthy("expire-1", "快过期条目");
        expiring.expires_at = Some(Utc::now() + Duration::days(3));
        let mut far_future = healthy("expire-2", "远期条目");
        far_future.expires_at = Some(Utc::now() + Duration::days(300));

        let mut same_a = healthy("same-a", "GitHub");
        same_a.username = "octocat".into();
        let mut same_b = healthy("same-b", "GitHub");
        same_b.username = "octocat".into();

        let mut missing_user = healthy("inc-1", "缺用户名");
        missing_user.username = String::new();
        let mut missing_pw = healthy("inc-2", "缺密码");
        missing_pw.password = SecretString::new("");
        let mut missing_url = healthy("inc-3", "缺 URL");
        missing_url.urls = vec![];

        let mut note = healthy("note-1", "笔记条目");
        note.kind = ItemKind::Note;
        let mut card = healthy("card-1", "支付卡条目");
        card.kind = ItemKind::Card(CardData::default());
        card.username = String::new(); // 非 Login 不算信息不全

        let clean = healthy("clean-1", "干净条目");

        let items = vec![
            weak,
            dup_a,
            dup_b,
            no_tfa,
            plain_http,
            bad_url,
            expiring,
            far_future,
            same_a,
            same_b,
            missing_user,
            missing_pw,
            missing_url,
            note,
            card,
            clean,
        ];

        // 前提：除 w-1 外，所有登录条目密码确实是强密码（>= 3 分）
        for item in &items {
            if item.id != "w-1"
                && matches!(item.kind, ItemKind::Login(_))
                && !item.password.is_empty()
            {
                assert!(
                    zxcvbn_score(item.password.as_str()) >= 3,
                    "底稿密码强度不足（fixture 设计失效）: {} -> {}",
                    item.id,
                    item.password.as_str()
                );
            }
        }

        let report = scan(&items, &WatchtowerOptions::default());
        assert_eq!(report.findings.len(), 12, "发现总数应为 12");
        assert_eq!(report.score, 40, "100 - 12*5 = 40");

        assert_eq!(report.count(Check::WeakPassword), 1);
        assert_eq!(ids(&report, Check::WeakPassword), ["w-1"]);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.check == Check::WeakPassword && f.detail.contains("zxcvbn 评分"))
        );

        assert_eq!(report.count(Check::DuplicatePassword), 2);
        assert_eq!(ids(&report, Check::DuplicatePassword), ["dup-a", "dup-b"]);
        let dup_detail = &report
            .findings
            .iter()
            .find(|f| f.check == Check::DuplicatePassword)
            .expect("测试内允许 expect");
        assert!(dup_detail.detail.contains("「共用密码 B」共用密码"));

        assert_eq!(report.count(Check::MissingTfa), 1);
        assert_eq!(ids(&report, Check::MissingTfa), ["tfa-1"]);

        assert_eq!(report.count(Check::InsecureUrl), 2);
        assert_eq!(ids(&report, Check::InsecureUrl), ["http-1", "bad-url"]);

        assert_eq!(report.count(Check::ExpiringSoon), 1);
        assert_eq!(ids(&report, Check::ExpiringSoon), ["expire-1"]);
        let expiring_detail = &report
            .findings
            .iter()
            .find(|f| f.check == Check::ExpiringSoon)
            .expect("测试内允许 expect");
        assert!(
            expiring_detail.detail.contains("到期"),
            "到期详情应含日期: {}",
            expiring_detail.detail
        );

        assert_eq!(report.count(Check::DuplicateItem), 2);
        assert_eq!(ids(&report, Check::DuplicateItem), ["same-a", "same-b"]);

        assert_eq!(report.count(Check::Incomplete), 3);
        assert_eq!(ids(&report, Check::Incomplete), ["inc-1", "inc-2", "inc-3"]);
        let incomplete_detail = &report
            .findings
            .iter()
            .find(|f| f.check == Check::Incomplete)
            .expect("测试内允许 expect");
        assert!(incomplete_detail.detail.contains("缺少"));

        assert_eq!(report.count(Check::Compromised), 0);
    }

    #[test]
    fn score_saturates_to_zero() {
        let items: Vec<VaultItem> = (0..30)
            .map(|i| {
                let mut item = healthy(&format!("bulk-{i}"), &format!("批量条目 {i}"));
                item.password = SecretString::new(format!("p{i}!"));
                item
            })
            .collect();
        let report = scan(&items, &WatchtowerOptions::default());
        assert_eq!(report.count(Check::WeakPassword), 30);
        assert_eq!(report.score, 0, "30 条弱密码发现 → 100 - 150 饱和到 0");
    }

    #[test]
    fn deleted_items_are_ignored() {
        let mut del_weak = healthy("del-1", "已删除的坏条目");
        del_weak.deleted = true;
        del_weak.password = SecretString::new("123456"); // 弱
        del_weak.urls = vec!["http://bad.example.com".into()]; // 明文
        del_weak.expires_at = Some(Utc::now() + Duration::days(1)); // 快过期

        let mut del_dup = healthy("del-2", "已删除的同名条目");
        del_dup.deleted = true;
        del_dup.name = "GitHub".into();
        del_dup.username = "octocat".into();
        del_dup.password = SecretString::new("123456"); // 与 del-1 同密码

        let mut live_a = healthy("live-a", "GitHub");
        live_a.username = "octocat".into();
        let mut live_b = healthy("live-b", "GitHub");
        live_b.username = "octocat".into();

        let report = scan(
            &[del_weak, del_dup, live_a.clone(), live_b.clone()],
            &WatchtowerOptions::default(),
        );
        // 回收站条目不产生任何发现
        for finding in &report.findings {
            assert!(
                !finding.item_id.starts_with("del-"),
                "回收站条目不应出现在体检结果中: {finding:?}"
            );
        }
        assert_eq!(report.count(Check::WeakPassword), 0);
        assert_eq!(report.count(Check::DuplicatePassword), 0);
        assert_eq!(report.count(Check::InsecureUrl), 0);
        assert_eq!(report.count(Check::ExpiringSoon), 0);
        assert_eq!(report.count(Check::DuplicateItem), 2);
        assert_eq!(ids(&report, Check::DuplicateItem), ["live-a", "live-b"]);
    }

    #[test]
    fn sha1_prefix_is_five_uppercase_hex_chars() {
        // SHA-1("abc")   = a9993e364706816a...
        assert_eq!(sha1_prefix("abc"), "A9993");
        // SHA-1("123456") = 7c4a8d09ca3762...
        assert_eq!(sha1_prefix("123456"), "7C4A8");
        assert_eq!(sha1_prefix("").len(), 5);
    }

    #[test]
    fn compromised_matches_prefix_case_insensitively() {
        let mut leaked = healthy("leak-1", "已泄露条目");
        leaked.password = SecretString::new("abc");

        for prefix in ["A9993", "a9993", "a999"] {
            let mut opts = WatchtowerOptions::default();
            opts.compromised_prefixes.insert(prefix.into());
            let report = scan(&[leaked.clone()], &opts);
            if prefix == "a999" {
                // 长度不符（非 5 位）不命中
                assert_eq!(report.count(Check::Compromised), 0);
            } else {
                assert_eq!(
                    report.count(Check::Compromised),
                    1,
                    "前缀 {prefix} 应命中"
                );
                assert_eq!(ids(&report, Check::Compromised), ["leak-1"]);
                let detail = &report
                    .findings
                    .iter()
                    .find(|f| f.check == Check::Compromised)
                    .expect("测试内允许 expect")
                    .detail;
                assert_eq!(detail, "SHA-1 前缀出现在泄露库");
            }
        }
    }

    #[test]
    fn compromised_items_online_hits_flag_only_scoped_entries() {
        let online_hit = healthy("hit-online", "在线命中条目");
        // 回收站条目与空密码条目不在在线泄露判定范围内。
        let mut deleted = healthy("hit-del", "回收站泄露条目");
        deleted.deleted = true;
        let mut empty_pw = healthy("hit-empty", "空密码泄露条目");
        empty_pw.password = SecretString::new("");

        let mut opts = WatchtowerOptions::default();
        opts.compromised_items.insert("hit-online".into());
        opts.compromised_items.insert("hit-del".into());
        opts.compromised_items.insert("hit-empty".into());
        let report = scan(&[online_hit, deleted, empty_pw], &opts);
        assert_eq!(report.count(Check::Compromised), 1);
        assert_eq!(ids(&report, Check::Compromised), ["hit-online"]);
        let detail = &report
            .findings
            .iter()
            .find(|f| f.check == Check::Compromised)
            .expect("测试内允许 expect")
            .detail;
        assert_eq!(detail, "HIBP 在线泄露检测命中");
    }

    #[test]
    fn compromised_empty_sets_have_no_effect() {
        // Default：空前缀集 + 空条目集 → 无 Compromised 发现。
        let item = healthy("clean-online", "干净条目");
        let report = scan(&[item], &WatchtowerOptions::default());
        assert_eq!(report.count(Check::Compromised), 0);
    }

    #[test]
    fn compromised_online_and_offline_stack_without_duplicates() {
        let online_hit = healthy("stack-online", "在线命中条目");
        let mut offline_hit = healthy("stack-offline", "离线命中条目");
        offline_hit.password = SecretString::new("abc"); // SHA-1 前缀 A9993
        let mut both_hit = healthy("stack-both", "双轨命中条目");
        both_hit.password = SecretString::new("abc"); // 同前缀 A9993

        let mut opts = WatchtowerOptions::default();
        opts.compromised_prefixes.insert("A9993".into());
        opts.compromised_items.insert("stack-online".into());
        opts.compromised_items.insert("stack-both".into());
        let report = scan(&[online_hit, offline_hit, both_hit], &opts);
        // 三条全部命中；双轨同时命中（both_hit）只出一条发现，不重复计数。
        assert_eq!(report.count(Check::Compromised), 3);
        assert_eq!(
            ids(&report, Check::Compromised),
            ["stack-online", "stack-offline", "stack-both"]
        );
    }

    #[test]
    fn expiring_window_is_inclusive_and_forward_only() {
        let mut already_expired = healthy("past-1", "已过期条目");
        already_expired.expires_at = Some(Utc::now() - Duration::days(1));
        let report = scan(&[already_expired], &WatchtowerOptions::default());
        // 已经过期（早于 now）不算"即将过期"
        assert_eq!(report.count(Check::ExpiringSoon), 0);
    }
}
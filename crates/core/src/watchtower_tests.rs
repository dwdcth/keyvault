//! `watchtower::scan_with` 的内联测试（自 watchtower.rs 拆出控行数）。
//!
//! 红线 10：目录索引（2fa.directory / passkeys.directory / HIBP breaches）
//! 一律使用**显式注入的假索引数据**（保留域 example.test 等），绝不编造
//! 真实域名清单；真实数据只经 `watchtower_extra::update_*` 网络拉取。

use super::*;
use chrono::Datelike as _;
use crate::model::{
    BankAccountData, CardData, DriversLicenseData, ItemKind, LoginData, PassportData, SecretString,
    SshKeyData, TotpConfig,
};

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
        totp: Some(TotpConfig {
            secret: SecretString::new("JBSWY3DPEHPK3PXP"),
            ..TotpConfig::default()
        }),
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
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
    }
}

/// 受影响条目 ID 列表（owned，便于与 `[&str; N]` 断言比较）。
fn ids(report: &WatchtowerReport, check: Check) -> Vec<String> {
    report.affected_ids(check)
}

/// 注入用假 2fa 索引（example.com 支持 TOTP；显式注入，非编造清单）。
fn fake_tfa_index() -> BTreeSet<String> {
    ["example.com", "totp-site.test"]
        .iter()
        .map(|s| s.to_string())
        .collect()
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
    assert_eq!(Check::WebsitePwned.label(), "网站泄露");
    assert_eq!(Check::DuplicateUris.label(), "重复URI");
    assert_eq!(Check::BroadUri.label(), "过宽URI");
    assert_eq!(Check::TotpUnusable.label(), "TOTP失效");
    assert_eq!(Check::WeakSshKey.label(), "弱SSH密钥");
    assert_eq!(Check::PasskeyAvailable.label(), "可用Passkey");
}

#[test]
fn scan_detects_each_check_without_false_positives() {
    let mut weak = healthy("w-1", "弱密码条目");
    weak.password = SecretString::new("123456");

    let mut dup_a = healthy("dup-a", "共用密码 A");
    dup_a.password = SecretString::new(STRONG_BASE);
    let mut dup_b = healthy("dup-b", "共用密码 B");
    dup_b.password = SecretString::new(STRONG_BASE);

    // 未开 2FA：域名需命中注入的假索引才报（消除旧版全量误报）。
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

    // === 无目录数据（scan / 空 extras）：MissingTfa 必须零发现（红线 10）===
    let report = scan(&items, &WatchtowerOptions::default());
    assert_eq!(report.count(Check::MissingTfa), 0, "无索引时不得误报 2FA");
    assert_eq!(report.count(Check::WebsitePwned), 0);
    assert_eq!(report.count(Check::PasskeyAvailable), 0);
    assert_eq!(report.findings.len(), 11);
    assert_eq!(report.score, 45, "100 - 11*5 = 45");

    // === 注入假 2fa 索引（显式注入，见 fake_tfa_index 注释）===
    let extras = ScanExtras {
        tfa_domains: fake_tfa_index(),
        ..ScanExtras::default()
    };
    let report = scan_with(&items, &WatchtowerOptions::default(), &extras);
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
    // 其余新维度在默认 fixture 下零误报。
    assert_eq!(report.count(Check::DuplicateUris), 0);
    assert_eq!(report.count(Check::BroadUri), 0);
    assert_eq!(report.count(Check::TotpUnusable), 0);
    assert_eq!(report.count(Check::WeakSshKey), 0);
}

#[test]
fn missing_tfa_requires_domain_hit_not_password() {
    let mut on_index = healthy("hit", "索引站点");
    on_index.totp = None;
    on_index.urls = vec!["https://www.example.com/login".into()];
    // 深子域也应命中（host 逐级上溯）。
    let mut deep = healthy("deep", "深子域条目");
    deep.totp = None;
    deep.urls = vec!["https://a.b.example.com".into()];
    // 不在索引的站点不报。
    let mut off_index = healthy("miss", "非索引站点");
    off_index.totp = None;
    off_index.urls = vec!["https://unknown-site.example".into()];

    let extras = ScanExtras {
        tfa_domains: fake_tfa_index(),
        ..ScanExtras::default()
    };
    let report = scan_with(
        &[on_index, deep, off_index],
        &WatchtowerOptions::default(),
        &extras,
    );
    assert_eq!(ids(&report, Check::MissingTfa), ["hit", "deep"]);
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
fn ignored_items_are_skipped_via_extras() {
    let mut weak = healthy("ign-1", "被忽略的弱密码");
    weak.password = SecretString::new("123456");
    let mut also_weak = healthy("ign-2", "正常参与扫描");
    also_weak.password = SecretString::new("123456");

    let extras = ScanExtras {
        ignored_item_ids: ["ign-1".into()].into_iter().collect(),
        ..ScanExtras::default()
    };
    let report = scan_with(&[weak, also_weak], &WatchtowerOptions::default(), &extras);
    assert_eq!(ids(&report, Check::WeakPassword), ["ign-2"]);
}

#[test]
fn disabled_checks_are_skipped() {
    let mut weak = healthy("dis-1", "弱密码条目");
    weak.password = SecretString::new("123456");
    let mut dup_a = healthy("dis-a", "共用密码 A");
    dup_a.password = SecretString::new(STRONG_BASE);
    let mut dup_b = healthy("dis-b", "共用密码 B");
    dup_b.password = SecretString::new(STRONG_BASE);

    let extras = ScanExtras {
        disabled_checks: [Check::WeakPassword].into_iter().collect(),
        ..ScanExtras::default()
    };
    let items = [weak, dup_a, dup_b];
    let report = scan_with(&items, &WatchtowerOptions::default(), &extras);
    assert_eq!(report.count(Check::WeakPassword), 0, "被禁用的检查跳过");
    assert_eq!(report.count(Check::DuplicatePassword), 2, "未禁用照常");
}

#[test]
fn pin_like_passwords_exempted_when_enabled() {
    let mut pin_pw = healthy("pin-1", "PIN 型密码条目");
    pin_pw.password = SecretString::new("482913");
    // 关闭豁免（默认）→ 弱；开启豁免 → 跳过。
    let report = scan(&[pin_pw.clone()], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::WeakPassword), 1);
    let extras = ScanExtras {
        skip_pin_passwords: true,
        ..ScanExtras::default()
    };
    let report = scan_with(&[pin_pw], &WatchtowerOptions::default(), &extras);
    assert_eq!(report.count(Check::WeakPassword), 0);
    // 13 位纯数字不再是"短码"，豁免不生效。
    let mut long_pin = healthy("pin-2", "长数字密码");
    long_pin.password = SecretString::new("1234567890123");
    let report = scan_with(&[long_pin], &WatchtowerOptions::default(), &extras);
    assert_eq!(report.count(Check::WeakPassword), 1);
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
    // Wave10 审查修复 P1-9①：已过期也计入提示（文案区分「已于」）。
    assert_eq!(report.count(Check::ExpiringSoon), 1, "已过期必须提示");
    assert!(report.findings[0].detail.contains("已于"), "实际: {:?}", report.findings[0].detail);
}

// ============================ P1-14：卡 / 证类到期 ============================

#[test]
fn card_expiry_two_and_four_digit_years() {
    let mut card_2y = healthy("card-2y", "两位年支付卡");
    card_2y.kind = ItemKind::Card(CardData {
        expiry_month: "12".into(),
        expiry_year: "49".into(), // → 2049
        ..CardData::default()
    });
    let report = scan(&[card_2y], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::ExpiringSoon), 0, "2049 年不到期");

    // 构造"已过期"卡：年份取当前年的上一年（4 位形态）。
    let last_year = (Utc::now().year() - 1).to_string();
    let mut card_past = healthy("card-past", "已过期支付卡");
    card_past.kind = ItemKind::Card(CardData {
        expiry_month: "1".into(),
        expiry_year: last_year,
        ..CardData::default()
    });
    let report = scan(&[card_past], &WatchtowerOptions::default());
    assert_eq!(ids(&report, Check::ExpiringSoon), ["card-past"]);
    assert!(
        report.findings[0].detail.contains("已于"),
        "过期详情应为已过期: {}",
        report.findings[0].detail
    );

    // 即将到期：下一个月度末（用 62 天窗口消除对当前日期的敏感性——
    // 任何一天到下月末最多 62 天）。
    let next_month_year = if Utc::now().month() == 12 {
        Utc::now().year() + 1
    } else {
        Utc::now().year()
    };
    let next_month = (Utc::now().month() % 12) + 1;
    let mut card_soon = healthy("card-soon", "快到期支付卡");
    card_soon.kind = ItemKind::Card(CardData {
        expiry_month: next_month.to_string(),
        expiry_year: next_month_year.to_string(),
        ..CardData::default()
    });
    let wide_opts = WatchtowerOptions {
        expiring_days: 62,
        ..WatchtowerOptions::default()
    };
    let report = scan(&[card_soon], &wide_opts);
    assert_eq!(ids(&report, Check::ExpiringSoon), ["card-soon"]);
    assert!(report.findings[0].detail.contains("将于"));

    // 非法字段（13 月 / 空年）宽容忍：零发现不 panic。
    let mut card_bad = healthy("card-bad", "字段非法支付卡");
    card_bad.kind = ItemKind::Card(CardData {
        expiry_month: "13".into(),
        expiry_year: "2027".into(),
        ..CardData::default()
    });
    let report = scan(&[card_bad], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::ExpiringSoon), 0);
}

#[test]
fn bank_and_documents_expiry() {
    // BankAccount MM/YY。
    let past_year_2d = format!("{:02}", (Utc::now().year() - 1) % 100);
    let mut bank = healthy("bank-1", "过期银行卡");
    bank.kind = ItemKind::BankAccount(BankAccountData {
        expiry: format!("06/{past_year_2d}"),
        ..BankAccountData::default()
    });
    let report = scan(&[bank], &WatchtowerOptions::default());
    assert_eq!(ids(&report, Check::ExpiringSoon), ["bank-1"]);

    // DriversLicense / Passport YYYY-MM-DD。
    let soon = (Utc::now().date_naive() + Duration::days(5))
        .format("%Y-%m-%d")
        .to_string();
    let mut dl = healthy("dl-1", "快到期驾照");
    dl.kind = ItemKind::DriversLicense(DriversLicenseData {
        expiry_date: soon.clone(),
        ..DriversLicenseData::default()
    });
    let mut pp = healthy("pp-1", "快到期护照");
    pp.kind = ItemKind::Passport(PassportData {
        expiry_date: soon,
        ..PassportData::default()
    });
    let report = scan(&[dl, pp], &WatchtowerOptions::default());
    assert_eq!(ids(&report, Check::ExpiringSoon), ["dl-1", "pp-1"]);

    // 日期格式非法 → 宽容忍。
    let mut bad = healthy("dl-bad", "日期非法驾照");
    bad.kind = ItemKind::DriversLicense(DriversLicenseData {
        expiry_date: "不是日期".into(),
        ..DriversLicenseData::default()
    });
    let report = scan(&[bad], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::ExpiringSoon), 0);
}

// ============================ P1-13：网站级泄露 ============================

#[test]
fn website_pwned_matches_domain_with_walkup() {
    // 注入假泄露索引（显式构造，非编造真实数据）。
    let mut breaches = BTreeMap::new();
    breaches.insert(
        "example.test".to_owned(),
        extra::BreachInfo {
            name: "TestBreach2020".into(),
            date: Some("2020-05-01".into()),
            pwn_count: 1000,
        },
    );
    let extras = ScanExtras {
        website_breaches: breaches,
        ..ScanExtras::default()
    };
    let mut hit = healthy("wp-1", "泄露站点条目");
    hit.urls = vec!["https://www.example.test/login".into()];
    let mut miss = healthy("wp-2", "无关站点条目");
    miss.urls = vec!["https://clean-site.example".into()];

    let report = scan_with(&[hit, miss], &WatchtowerOptions::default(), &extras);
    assert_eq!(ids(&report, Check::WebsitePwned), ["wp-1"]);
    assert!(
        report.findings[0].detail.contains("TestBreach2020"),
        "详情应含泄露名: {}",
        report.findings[0].detail
    );
    // 空索引整体跳过。
    let report = scan_with(
        &[healthy("wp-3", "空索引条目")],
        &WatchtowerOptions::default(),
        &ScanExtras::default(),
    );
    assert_eq!(report.count(Check::WebsitePwned), 0);
}

// ============================ P2-1：重复 / 过宽 URI ============================

#[test]
fn duplicate_uris_detected_per_item() {
    let mut dup = healthy("uri-dup", "重复 URI 条目");
    dup.urls = vec![
        "https://example.com/a".into(),
        "https://www.example.com/b".into(),
        "https://other.example".into(),
    ];
    let single = healthy("uri-one", "单 URI 条目");
    let report = scan(&[dup, single], &WatchtowerOptions::default());
    assert_eq!(ids(&report, Check::DuplicateUris), ["uri-dup"]);
    assert!(
        report.findings[0].detail.contains("example.com ×2"),
        "详情应含重复域名: {}",
        report.findings[0].detail
    );
}

#[test]
fn broad_uri_detected_for_prefix_mode_bare_host() {
    use crate::model::CustomField;
    // 前缀匹配模式 + 裸主机 URI → 过宽。
    let mut broad = healthy("uri-broad", "过宽 URI 条目");
    broad.urls = vec!["https://example.com".into()];
    broad.fields = vec![CustomField {
        label: crate::url_match::MODE_FIELD.into(),
        value: SecretString::new("starts-with"),
        hidden: false,
        kind: Default::default(),
    }];
    // 前缀匹配 + 带路径 URI → 不算过宽。
    let mut narrow = healthy("uri-narrow", "带路径前缀条目");
    narrow.urls = vec!["https://example.com/app/".into()];
    narrow.fields = broad.fields.clone();
    // 域名匹配模式（默认）+ 裸主机 → 正常用法不报。
    let let_domain = healthy("uri-domain", "域名匹配条目");

    let report = scan(&[broad, narrow, let_domain], &WatchtowerOptions::default());
    assert_eq!(ids(&report, Check::BroadUri), ["uri-broad"]);
}

// ============================ P2-2 / P2-3：TOTP 与 SSH ============================

#[test]
fn totp_unusable_detected() {
    let mut empty_secret = healthy("totp-bad", "空密钥条目");
    empty_secret.totp = Some(TotpConfig {
        secret: SecretString::new("   "),
        ..TotpConfig::default()
    });
    // 合法 Base32 密钥不报。
    let good = healthy("totp-good", "正常 TOTP 条目");
    // 非 Base32 密钥（totp 模块按原始字节兜底）不报。
    let mut raw = healthy("totp-raw", "原始字节密钥条目");
    raw.totp = Some(TotpConfig {
        secret: SecretString::new("!!!非base32!!!"),
        ..TotpConfig::default()
    });

    let report = scan(&[empty_secret, good, raw], &WatchtowerOptions::default());
    assert_eq!(ids(&report, Check::TotpUnusable), ["totp-bad"]);
}

#[test]
fn weak_ssh_key_detected() {
    fn ssh_item(id: &str, public_key: &str) -> VaultItem {
        let mut item = healthy(id, id);
        item.kind = ItemKind::SshKey(SshKeyData {
            public_key: public_key.to_owned(),
            ..SshKeyData::default()
        });
        item
    }
    // 手工构造 RSA-2048 公钥 blob（string "ssh-rsa" | string e | string n）。
    use base64::Engine as _;
    fn ssh_string(bytes: &[u8]) -> Vec<u8> {
        let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }
    let mut blob = ssh_string(b"ssh-rsa");
    blob.extend(ssh_string(&[0x01, 0x00, 0x01])); // e = 65537
    let modulus = vec![0xC1u8; 256]; // 2048 位（最高位已置，无前导零）
    blob.extend(ssh_string(&modulus));
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    let rsa2048 = format!("ssh-rsa {b64} test@host");

    let dsa = "ssh-dss AAAAB3NzaC1kc3MAAACBAK test@host";
    let ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample test@host";
    let garbage = "not-a-key";

    let report = scan(
        &[
            ssh_item("ssh-rsa2048", &rsa2048),
            ssh_item("ssh-dss", dsa),
            ssh_item("ssh-ed25519", ed25519),
            ssh_item("ssh-garbage", garbage),
        ],
        &WatchtowerOptions::default(),
    );
    assert_eq!(ids(&report, Check::WeakSshKey), ["ssh-rsa2048", "ssh-dss"]);
    let details: Vec<&str> = report
        .findings
        .iter()
        .map(|f| f.detail.as_str())
        .collect();
    assert!(details[0].contains("3072"), "RSA 位长提示: {}", details[0]);
    assert!(details[1].contains("DSA"), "DSA 提示: {}", details[1]);
}

// ============================ P1-12：Passkey 可用 ============================

#[test]
fn passkey_available_needs_index_and_rp_exemption() {
    // 注入假 passkeys 索引（显式构造；豁免为站点级——同站点无法同时
    // 期望「建议」与「豁免」，故用双域名分别验证两分支）。
    let passkeys: BTreeSet<String> = ["example.com", "github.com"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut on_site = healthy("pk-1", "Passkey 站点条目");
    on_site.urls = vec!["https://example.com".into()];
    // 已有该站点 Passkey 凭据 → 不再建议（站点级豁免）。
    let mut has_pk = healthy("pk-2", "已有 Passkey 条目");
    has_pk.urls = vec!["https://www.github.com".into()];
    let mut off_site = healthy("pk-3", "非 Passkey 站点条目");
    off_site.urls = vec!["https://other-site.example".into()];

    let extras = ScanExtras {
        passkey_domains: passkeys.clone(),
        passkey_rp_ids: ["github.com".to_owned()].into_iter().collect(),
        ..ScanExtras::default()
    };
    let items = [on_site, has_pk, off_site];
    let report = scan_with(&items, &WatchtowerOptions::default(), &extras);
    assert_eq!(ids(&report, Check::PasskeyAvailable), ["pk-1"]);

    // 无索引 → 整体跳过。
    let report = scan_with(&items, &WatchtowerOptions::default(), &ScanExtras::default());
    assert_eq!(report.count(Check::PasskeyAvailable), 0);
}

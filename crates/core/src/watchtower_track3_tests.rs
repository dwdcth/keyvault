//! Wave 10 Track 3 审查修复的 `watchtower` 回归测试（经 `#[path]` 挂载为
//! `watchtower::track3_tests`；`watchtower_tests.rs` 不在 Track 3 文件归属内，
//! 新增断言全部落在本文件）。

use super::*;
use crate::model::{ItemKind, LoginData, SecretString, VaultItem};
use chrono::{Duration, Utc};

/// 最小存活登录条目。
fn item(id: &str) -> VaultItem {
    let at = Utc::now();
    VaultItem {
        id: id.to_owned(),
        account_id: "a1".to_owned(),
        name: format!("条目 {id}"),
        username: "user".to_owned(),
        password: SecretString::new("irrelevant"),
        urls: vec![],
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: ItemKind::Login(LoginData::default()),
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
        custom_icon: None,
    }
}

/// P1-9①：已过期的 `expires_at` 必须计入 ExpiringSoon（此前窗口下界排除）。
#[test]
fn expired_expires_at_is_reported() {
    let mut past = item("past-1");
    past.expires_at = Some(Utc::now() - Duration::days(3));
    let report = scan(&[past], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::ExpiringSoon), 1, "已过期必须提示");
    // findings 顺序不保证（弱密码发现可能排在前面），按检查类型定位。
    let finding = report
        .findings
        .iter()
        .find(|f| f.check == Check::ExpiringSoon)
        .expect("应有 ExpiringSoon 发现");
    assert!(
        finding.detail.contains("已于"),
        "详情应为已过期：{}",
        finding.detail
    );

    // 远期未来仍不提示（窗口外）。
    let mut far = item("far-1");
    far.expires_at = Some(Utc::now() + Duration::days(365));
    let report = scan(&[far], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::ExpiringSoon), 0, "窗口外不提示");
}

/// P1-9③：MissingTfa 检查**全部** URL——第一条未收录、第二条命中目录。
#[test]
fn missing_tfa_checks_all_urls() {
    let mut it = item("tfa-1");
    it.urls = vec![
        "https://unindexed.example".to_owned(),
        "https://totp.example.test".to_owned(),
    ];
    let extras = ScanExtras {
        tfa_domains: ["totp.example.test"].into_iter().map(str::to_owned).collect(),
        ..ScanExtras::default()
    };
    let report = scan_with(&[it], &WatchtowerOptions::default(), &extras);
    assert_eq!(
        report.count(Check::MissingTfa),
        1,
        "第二条 URL 命中目录必须提示（此前只看第一条漏报）"
    );

    // 仅第一条命中同理。
    let mut rev = item("tfa-2");
    rev.urls = vec![
        "https://totp.example.test".to_owned(),
        "https://unindexed.example".to_owned(),
    ];
    let report = scan_with(&[rev], &WatchtowerOptions::default(), &extras);
    assert_eq!(report.count(Check::MissingTfa), 1);
}

/// P1-9⑤：前导空白的明文 http 链接必须按**解析后** scheme 判定。
#[test]
fn insecure_url_leading_whitespace_http_is_flagged() {
    let mut it = item("http-1");
    it.urls = vec!["  http://plain.example".to_owned()];
    let report = scan(&[it], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::InsecureUrl), 1, "前导空白不得绕过 http 判定");

    // 常规 https 不提示；解析失败照旧提示。
    let mut ok = item("http-2");
    ok.urls = vec!["https://secure.example".to_owned()];
    assert_eq!(scan(&[ok], &WatchtowerOptions::default()).count(Check::InsecureUrl), 0);
    let mut bad = item("http-3");
    bad.urls = vec!["not a url".to_owned()];
    assert_eq!(scan(&[bad], &WatchtowerOptions::default()).count(Check::InsecureUrl), 1);
}

/// P1-9④：PasskeyAvailable 检查全部 URL，且 RP ID 归一（完整 URL / 大写 /
/// 尾点）+ 子域覆盖（`example.com` 覆盖 `login.example.com`）。
#[test]
fn passkey_available_all_urls_and_rp_normalization() {
    let extras = ScanExtras {
        passkey_domains: ["pk.example.test", "other.example.net"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        // RP 以完整 URL + 大写 + 尾点形态存放在保险库。
        passkey_rp_ids: ["https://PK.Example.Test./".to_owned()].into_iter().collect(),
        ..ScanExtras::default()
    };

    // 子域站点（login.pk.example.test）：被归一后的 RP 覆盖 → 不提示。
    let mut covered = item("pk-1");
    covered.urls = vec!["https://login.pk.example.test".to_owned()];
    let report = scan_with(&[covered], &WatchtowerOptions::default(), &extras);
    assert_eq!(report.count(Check::PasskeyAvailable), 0, "RP 子域覆盖生效");

    // 未覆盖站点：第一条 URL 无关、第二条命中目录但不在 RP 覆盖内（RP 自
    // 身的裸域 pk.example.test 属已覆盖，故用另一目录域）→ 提示（全 URL 检
    // 查）。
    let mut it = item("pk-2");
    it.urls = vec![
        "https://unrelated.example".to_owned(),
        "https://other.example.net".to_owned(),
    ];
    let report = scan_with(&[it], &WatchtowerOptions::default(), &extras);
    assert_eq!(report.count(Check::PasskeyAvailable), 1);

    // 无 RP 覆盖时裸域也提示（子域方向不反向放大）。
    let mut bare = item("pk-3");
    bare.urls = vec!["https://pk.example.test".to_owned()];
    let mut no_rp = extras.clone();
    no_rp.passkey_rp_ids.clear();
    let report = scan_with(&[bare], &WatchtowerOptions::default(), &no_rp);
    assert_eq!(report.count(Check::PasskeyAvailable), 1);
}

/// P1-9②：BroadUri 兼顾逐 URL `uri_match_modes`（无条目级遗留字段时，
/// StartsWith 数码 2 的裸主机 URL 仍被识别）。
#[test]
fn broad_uri_honors_per_url_match_modes() {
    let mut it = item("broad-1");
    it.urls = vec!["https://example.com".to_owned()];
    it.uri_match_modes
        .insert("https://example.com".to_owned(), 2); // BW StartsWith
    let report = scan(&[it], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::BroadUri), 1, "逐 URL StartsWith 模式必须识别");

    // 同一 URL 换成 Host 模式（数码 1）→ 不再算过宽。
    let mut host_mode = item("broad-2");
    host_mode.urls = vec!["https://example.com".to_owned()];
    host_mode
        .uri_match_modes
        .insert("https://example.com".to_owned(), 1);
    let report = scan(&[host_mode], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::BroadUri), 0);

    // StartsWith 但带路径 → 不算裸主机。
    let mut with_path = item("broad-3");
    with_path.urls = vec!["https://example.com/app/".to_owned()];
    with_path
        .uri_match_modes
        .insert("https://example.com/app/".to_owned(), 2);
    let report = scan(&[with_path], &WatchtowerOptions::default());
    assert_eq!(report.count(Check::BroadUri), 0);
}

/// P2：SSH blob 长度字段损坏（超长 len）安全返回 None，不 panic。
#[test]
fn rsa_modulus_bits_malformed_length_is_rejected_safely() {
    use base64::Engine as _;
    // `ssh-rsa` string + 长度字段声明 0xFFFFFFF0 字节（明显越界）。
    let mut blob = Vec::new();
    blob.extend_from_slice(&7u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-rsa");
    blob.extend_from_slice(&0xFFFFFFF0u32.to_be_bytes());
    blob.extend_from_slice(b"junk");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&blob);
    assert!(rsa_modulus_bits(&b64).is_none(), "越界长度必须安全拒绝");
    assert!(ssh_key_weakness(&format!("ssh-rsa {b64}")).is_none());
}

//! Wave 10 Track 3（P1-10）回归测试：FQDN 尾点归一 / `is_blocked` 防绕过、
//! 等价域名 `BaseDomain` 的 scheme / 端口 / 子域语义、`Exact` / `StartsWith`
//! 收紧。经 `#[path]` 挂载为 `url_match::track3_tests`。

use super::*;
use crate::model::{CustomField, ItemKind, LoginData, SecretString};
use chrono::Utc;

/// 最小登录条目。
fn item(fields: Vec<CustomField>) -> VaultItem {
    let at = Utc::now();
    VaultItem {
        id: "uuid-1".to_owned(),
        account_id: "acc".to_owned(),
        name: "name".to_owned(),
        username: "user".to_owned(),
        password: SecretString::new("pw"),
        urls: vec![],
        totp: None,
        notes: String::new(),
        tags: vec![],
        fields,
        attachments: vec![],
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

/// P1-10：FQDN 尾点（绝对形式）不再绕过 `is_blocked`。
#[test]
fn trailing_dot_cannot_bypass_is_blocked() {
    let blocked = vec!["evil.com".to_owned()];
    // 尾点绝对形式 = 同一站点，必须命中。
    assert!(is_blocked(&blocked, "https://evil.com."), "尾点绕过黑名单");
    assert!(is_blocked(&blocked, "https://sub.evil.com."), "子域尾点同样命中");
    // URL pattern 形态的尾点同样归一。
    let blocked_url = vec!["https://evil.com".to_owned()];
    assert!(is_blocked(&blocked_url, "https://evil.com./login"));
    // 无关域名不误伤。
    assert!(!is_blocked(&blocked, "https://evil.com.example.org"));
    assert!(!is_blocked(&blocked, "https://good.example"));
}

/// P1-10：BaseDomain / Host 匹配对尾点归一（同站不同写法应命中）。
#[test]
fn trailing_dot_matches_in_domain_and_host_modes() {
    assert!(matches_with_mode(
        MatchMode::BaseDomain,
        "https://example.com",
        "https://example.com./path"
    ));
    assert!(matches_with_mode(
        MatchMode::Host,
        "https://example.com.",
        "https://example.com"
    ));
    // 条目侧带尾点也归一（页面子域命中）。
    assert!(matches_with_mode(
        MatchMode::BaseDomain,
        "https://example.com.",
        "https://sub.example.com"
    ));
}

/// P1-10：等价域名 `BaseDomain` 保留 scheme / 端口校验并支持子域。
#[test]
fn base_domain_equivalence_keeps_scheme_port_and_adds_subdomains() {
    let groups = vec![vec!["example.com".to_owned(), "example.org".to_owned()]];
    let m = |i: &str, p: &str| matches_with_mode_domains(MatchMode::BaseDomain, i, p, &groups);
    // 等价 + 子域：条目 example.com，页面 sub.example.org → 命中。
    assert!(m("https://example.com", "https://sub.example.org/login"));
    // 等价 + 裸域。
    assert!(m("https://example.com", "https://example.org"));
    // 端口不同 → 不命中（等价域名不得放宽端口）。
    assert!(!m("https://example.com:8443", "https://example.org"));
    assert!(!m("https://example.com", "https://example.org:8443"));
    // scheme：http/https 等价照旧，非 web scheme 与 https 不等价。
    assert!(m("http://example.com", "https://example.org"));
    assert!(!m("ftp://example.com", "https://example.org"));
    // 兄弟子域 + 等价域名（条目 passport.example.com，页面 mail.example.org）→ 命中。
    assert!(m("https://sub.example.org", "https://example.com"));
    assert!(m("https://passport.example.org", "https://mail.example.com"));
}

/// P1-10：`Exact` / `StartsWith` 不再套用等价域名放宽。
#[test]
fn exact_and_starts_with_no_equivalence_relaxation() {
    let groups = vec![vec!["example.com".to_owned(), "example.org".to_owned()]];
    assert!(!matches_with_mode_domains(
        MatchMode::Exact,
        "https://example.com/login",
        "https://example.org/login",
        &groups
    ));
    assert!(!matches_with_mode_domains(
        MatchMode::StartsWith,
        "https://example.com/app/",
        "https://example.org/app/deep",
        &groups
    ));
    // 无等价组时原语义不受影响。
    assert!(matches_with_mode_domains(
        MatchMode::Exact,
        "https://example.com/login",
        "https://example.com/login",
        &[]
    ));
    assert!(matches_with_mode_domains(
        MatchMode::StartsWith,
        "https://example.com/app/",
        "https://example.com/app/deep",
        &[]
    ));
}

/// P1-9（matcher 兼容）：逐 URL 生效模式 helper 的优先级链。
#[test]
fn effective_mode_prefers_per_url_bw_code() {
    let mut it = item(vec![crate::model::CustomField {
        label: MODE_FIELD.to_owned(),
        value: SecretString::new("host"),
        hidden: false,
        kind: Default::default(),
    }]);
    it.urls = vec!["https://a.example.com".to_owned(), "https://b.example.com".to_owned()];
    // 无逐 URL 模式 → 遗留条目级字段（Host）。
    assert_eq!(effective_mode(&it, "https://a.example.com"), MatchMode::Host);
    // 逐 URL BW 数码优先（StartsWith = 2）。
    it.uri_match_modes
        .insert("https://a.example.com".to_owned(), 2);
    assert_eq!(effective_mode(&it, "https://a.example.com"), MatchMode::StartsWith);
    assert_eq!(effective_mode(&it, "https://b.example.com"), MatchMode::Host);
    // 未知数码（9）回退遗留字段。
    it.uri_match_modes
        .insert("https://b.example.com".to_owned(), 9);
    assert_eq!(effective_mode(&it, "https://b.example.com"), MatchMode::Host);
}

#[test]
fn bare_host_cannot_bypass_is_blocked() {
    let blocked = vec!["https://evil.com".to_owned()];
    assert!(is_blocked(&blocked, "evil.com"));
    assert!(is_blocked(&blocked, "sub.evil.com/login"));
    assert!(is_blocked(&blocked, "evil.com:8443/phish"));
    assert!(!is_blocked(&blocked, "not a url"));
}

#[test]
fn adversarial_public_suffixes_and_equivalent_domains_stay_isolated() {
    assert!(!matches_with_mode(MatchMode::BaseDomain, "https://a.sd.cn", "https://b.sd.cn"));
    assert!(!matches_with_mode(MatchMode::BaseDomain, "https://a.com.co", "https://b.com.co"));
    assert!(!matches_with_mode(
        MatchMode::BaseDomain,
        "https://ec2-1.compute-1.amazonaws.com",
        "https://ec2-2.compute-1.amazonaws.com"
    ));
    assert!(!matches_with_mode(
        MatchMode::BaseDomain,
        "https://my-lb.us-east-1.elb.amazonaws.com",
        "https://other-lb.us-east-1.elb.amazonaws.com"
    ));
    let injected = vec![vec!["com.cn".to_owned(), "github.io".to_owned()]];
    assert!(!matches_with_mode_domains(
        MatchMode::BaseDomain,
        "https://a.com.cn",
        "https://b.github.io",
        &injected
    ));
    assert!(!matches_with_mode_domains(
        MatchMode::BaseDomain,
        "https://a.com.cn",
        "https://b.com.cn",
        &injected
    ));
}

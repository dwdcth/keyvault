//! 条目级 URL 匹配模式（Wave 4）：`BaseDomain`（默认）/ `Host` / `Exact` /
//! `StartsWith` / `Regex` / `Never`、Blocked URIs 黑名单判定与 URL Overrides
//! 模板改写。
//!
//! 契约（见 `lib.rs`「url_match」节）：匹配模式经条目自定义字段 `url-match-mode`
//! 承载（[`MODE_FIELD`]），模型零改动；`matches_with_mode` 的 `BaseDomain` 语义
//! 与 `browser-bridge::matcher` 现行实现完全一致（接线后由后者委托本模块）。

use crate::config::UrlOverride;
use crate::model::VaultItem;
use url::Url;

#[path = "url_match_domain.rs"]
mod domain;

use domain::parse_url_lenient;
pub use domain::registrable_domain;

/// 承载条目匹配模式的自定义字段名。
pub const MODE_FIELD: &str = "url-match-mode";

/// 条目级 URL 匹配模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MatchMode {
    /// 基础域名（默认；scheme http/https 等价、子域命中、端口对齐）。
    #[default]
    BaseDomain,
    /// 仅 host 完全相等。
    Host,
    /// 字符串完全相等。
    Exact,
    /// 页面 URL 以条目 URL 为前缀。
    StartsWith,
    /// 条目 URL 作为正则匹配页面 URL。
    Regex,
    /// 永不匹配。
    Never,
}

impl MatchMode {
    /// 从持久化名解析（大小写不敏感；未知 → `None`）。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "base-domain" | "basedomain" => Some(Self::BaseDomain),
            "host" => Some(Self::Host),
            "exact" => Some(Self::Exact),
            "starts-with" | "startswith" => Some(Self::StartsWith),
            "regex" => Some(Self::Regex),
            "never" => Some(Self::Never),
            _ => None,
        }
    }

    /// 中文显示名。
    pub const fn label(self) -> &'static str {
        match self {
            Self::BaseDomain => "基础域名",
            Self::Host => "主机名",
            Self::Exact => "完全匹配",
            Self::StartsWith => "前缀匹配",
            Self::Regex => "正则匹配",
            Self::Never => "永不匹配",
        }
    }

    /// 持久化名（[`Self::parse`] 的输入形态）。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseDomain => "base-domain",
            Self::Host => "host",
            Self::Exact => "exact",
            Self::StartsWith => "starts-with",
            Self::Regex => "regex",
            Self::Never => "never",
        }
    }

    /// Bitwarden `UriMatchType` 数码解析（Wave 10 Track B P1-1；
    /// `0=Domain 1=Host 2=StartsWith 3=Exact 4=Regex 5=Never`；未知 → `None`）。
    pub const fn from_bw_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::BaseDomain),
            1 => Some(Self::Host),
            2 => Some(Self::StartsWith),
            3 => Some(Self::Exact),
            4 => Some(Self::Regex),
            5 => Some(Self::Never),
            _ => None,
        }
    }

    /// 对应的 Bitwarden 数码（[`Self::from_bw_code`] 的逆映射）。
    pub const fn bw_code(self) -> u8 {
        match self {
            Self::BaseDomain => 0,
            Self::Host => 1,
            Self::StartsWith => 2,
            Self::Exact => 3,
            Self::Regex => 4,
            Self::Never => 5,
        }
    }
}

/// 读条目匹配模式（`url-match-mode` 字段；缺省 / 未知值 → `BaseDomain`）。
pub fn item_match_mode(item: &VaultItem) -> MatchMode {
    item.fields
        .iter()
        .find(|f| f.label == MODE_FIELD)
        .and_then(|f| MatchMode::parse(f.value.as_str()))
        .unwrap_or_default()
}

use domain::canonical_host;

/// 主机名归一（等价域名比较用）：小写 + 去掉 `www.` 前缀 + 剥尾点。
fn normalize_host(host: &str) -> String {
    let canon = canonical_host(host);
    canon
        .strip_prefix("www.")
        .unwrap_or(&canon)
        .to_owned()
}

/// 等价域名判定（Wave 10 Track B P1-1）：两 host 归一后相等，或同属
/// `equivalent_domains` 中某一组（组内域名互为等价站点）。
///
/// 组内成员同样做归一比较；空组 / 无法归一的输入不命中。
pub fn equivalent_host_hit(host_a: &str, host_b: &str, groups: &[Vec<String>]) -> bool {
    let a = normalize_host(host_a);
    let b = normalize_host(host_b);
    if a.is_empty() || b.is_empty() {
        return false;
    }
    if a == b {
        return true;
    }
    groups.iter().any(|group| {
        let hits_a = group.iter().any(|m| normalize_host(m) == a);
        let hits_b = group.iter().any(|m| normalize_host(m) == b);
        hits_a && hits_b
    })
}

/// 带等价域名的模式匹配（Wave 10）：`BaseDomain` / `Host` 在原语义之上，
/// 等价域名组内主机也算命中；其余模式与 [`matches_with_mode`] 完全一致。
///
/// P1-10：`Exact` / `StartsWith` **不再**套用等价域名放宽——精确 / 前缀
/// 语义下把命中面扩大到整组等价域等于放大凭据暴露面（用户选精确匹配的
/// 意图就是锁死单一 URL）；`BaseDomain` 的等价命中保留 scheme / 端口校验
/// 与子域匹配（见 [`base_domain_equivalent`]）。
pub fn matches_with_mode_domains(
    mode: MatchMode,
    item_url: &str,
    page_url: &str,
    equivalent_domains: &[Vec<String>],
) -> bool {
    if equivalent_domains.is_empty() {
        return matches_with_mode(mode, item_url, page_url);
    }
    match mode {
        MatchMode::BaseDomain => {
            base_domain_match(item_url, page_url)
                || base_domain_equivalent(item_url, page_url, equivalent_domains)
        }
        MatchMode::Host => {
            host_match(item_url, page_url)
                || host_pair_equivalent(item_url, page_url, equivalent_domains)
        }
        _ => matches_with_mode(mode, item_url, page_url),
    }
}

/// `BaseDomain` 语义下的等价域名命中：保留 scheme（http/https 等价）与端口
/// 校验，host 相等扩展为同组等价，且两侧提取 eTLD+1 后同组等价同样命中
///（条目 `passport.example.com`、组含 `example.org` → 页面 `mail.example.org`）。
fn base_domain_equivalent(
    item_url: &str,
    page_url: &str,
    equivalent_domains: &[Vec<String>],
) -> bool {
    let (Some(item), Some(page)) = (parse_url_lenient(item_url), parse_url_lenient(page_url))
    else {
        return false;
    };
    let both_web =
        matches!(item.scheme(), "http" | "https") && matches!(page.scheme(), "http" | "https");
    if !both_web && item.scheme() != page.scheme() {
        return false;
    }
    if !ports_match(&item, &page) {
        return false;
    }
    let (Some(item_host), Some(page_host)) = (item.host_str(), page.host_str()) else {
        return false;
    };
    if equivalent_host_hit(item_host, page_host, equivalent_domains) {
        return true;
    }
    let item_base = registrable_domain(item_host);
    let page_base = registrable_domain(page_host);
    if let (Some(ib), Some(pb)) = (item_base.as_deref(), page_base.as_deref())
        && equivalent_host_hit(ib, pb, equivalent_domains)
    {
        return true;
    }
    let page_canon = canonical_host(page_host);
    equivalent_domains.iter().any(|group| {
        let item_in_group = group.iter().any(|m| {
            let nm = normalize_host(m);
            registrable_domain(&nm).is_some()
                && (nm == normalize_host(item_host) || item_base.as_deref() == Some(nm.as_str()))
        });
        item_in_group
            && group.iter().any(|m| {
                let member = canonical_host(m);
                registrable_domain(&member).is_some()
                    && (page_canon == member || page_canon.ends_with(&format!(".{member}")))
            })
    })
}

/// 解析两 URL 的 host 并做等价域名判定（任一解析失败 → `false`）。
fn host_pair_equivalent(
    item_url: &str,
    page_url: &str,
    equivalent_domains: &[Vec<String>],
) -> bool {
    let (Some(item), Some(page)) = (parse_url_lenient(item_url), parse_url_lenient(page_url))
    else {
        return false;
    };
    match (item.host_str(), page.host_str()) {
        (Some(a), Some(b)) => equivalent_host_hit(a, b, equivalent_domains),
        _ => false,
    }
}

/// 条目 URL 与页面 URL 的统一匹配入口（Wave 10 Track B P1-1）。
///
/// 逐 URL 模式解析优先级：`item.uri_match_modes`（BW 数码，见
/// [`MatchMode::from_bw_code`]）→ 遗留条目级 `url-match-mode` 自定义字段
/// （[`item_match_mode`]）→ 默认 `BaseDomain`。任一 URL 命中即 `true`。
pub fn matches_uri(
    item: &VaultItem,
    page_url: &str,
    equivalent_domains: &[Vec<String>],
) -> bool {
    let legacy = item_match_mode(item);
    item.urls.iter().any(|url| {
        let mode = effective_mode_opt(item, url).unwrap_or(legacy);
        matches_with_mode_domains(mode, url, page_url, equivalent_domains)
    })
}

/// 逐 URL 生效模式（Wave 10 Track 3 P1-9：watchtower / 浏览器桥接共用）：
/// `uri_match_modes` 按条目 URL 精确键（BW 数码）优先，无逐 URL 模式时
/// 回退条目级遗留字段 [`item_match_mode`]。
pub fn effective_mode(item: &VaultItem, url: &str) -> MatchMode {
    effective_mode_opt(item, url).unwrap_or_else(|| item_match_mode(item))
}

/// 逐 URL 模式的窄化查找（仅 `uri_match_modes` 命中时返回 `Some`）。
fn effective_mode_opt(item: &VaultItem, url: &str) -> Option<MatchMode> {
    item.uri_match_mode(url)
        .and_then(MatchMode::from_bw_code)
}

/// 按模式判定条目 URL 与页面 URL 是否命中。
///
/// 各模式语义见 `lib.rs` 契约；任一解析失败 → `false`（保守不命中）。
pub fn matches_with_mode(mode: MatchMode, item_url: &str, page_url: &str) -> bool {
    match mode {
        MatchMode::BaseDomain => base_domain_match(item_url, page_url),
        MatchMode::Host => host_match(item_url, page_url),
        MatchMode::Exact => item_url.trim() == page_url.trim(),
        MatchMode::StartsWith => page_url.starts_with(item_url),
        MatchMode::Regex => regex::Regex::new(item_url)
            .map(|re| re.is_match(page_url))
            .unwrap_or(false),
        MatchMode::Never => false,
    }
}

/// BaseDomain 语义（对齐 Bitwarden eTLD+1 可注册域名）：
/// 宽松解析裸主机（默认 https）、scheme http/https 等价（其余须相等）、
/// 端口对齐；host 小写剥尾点相等或可注册域名（eTLD+1）相等即命中；
/// IP / localhost / `.local` / 公共后缀自身退回精确 host 匹配。
fn base_domain_match(item_url: &str, page_url: &str) -> bool {
    let (Some(item), Some(page)) = (parse_url_lenient(item_url), parse_url_lenient(page_url))
    else {
        return false;
    };
    let both_web =
        matches!(item.scheme(), "http" | "https") && matches!(page.scheme(), "http" | "https");
    if !both_web && item.scheme() != page.scheme() {
        return false;
    }
    let (Some(item_host), Some(page_host)) = (item.host_str(), page.host_str()) else {
        return false;
    };
    let item_host = canonical_host(item_host);
    let page_host = canonical_host(page_host);
    if item_host != page_host {
        let same_base = matches!(
            (registrable_domain(&item_host), registrable_domain(&page_host)),
            (Some(a), Some(b)) if a == b
        );
        if !same_base {
            return false;
        }
    }
    ports_match(&item, &page)
}

/// 端口匹配：双方均未显式指定 → 相等；其余按 `port_or_known_default()` 对齐。
fn ports_match(item: &Url, page: &Url) -> bool {
    match (item.port(), page.port()) {
        (Some(a), Some(b)) => a == b,
        (Some(a), None) => Some(a) == page.port_or_known_default(),
        (None, Some(b)) => Some(b) == item.port_or_known_default(),
        (None, None) => true,
    }
}

/// Host 语义：仅 host 完全相等（小写 + 剥尾点），scheme / 端口 / 路径全忽略。
fn host_match(item_url: &str, page_url: &str) -> bool {
    let (Some(item), Some(page)) = (parse_url_lenient(item_url), parse_url_lenient(page_url))
    else {
        return false;
    };
    match (item.host_str(), page.host_str()) {
        (Some(a), Some(b)) => canonical_host(a) == canonical_host(b),
        _ => false,
    }
}

/// 黑名单判定：`url` 命中 `blocked` 中任一 pattern → `true`。
///
/// 语义见 `lib.rs` 契约（精确相等 / URL host 及子域 / 裸 host 后缀）。
/// P1-10：host 比较统一剥 FQDN 尾点——`https://evil.com.`（绝对形式）与
/// `https://evil.com` 同站，尾点不剥会被用于绕过黑名单。
pub fn is_blocked(blocked: &[String], url: &str) -> bool {
    if blocked.is_empty() || url.is_empty() {
        return false;
    }
    let page_host = parse_url_lenient(url)
        .and_then(|u| u.host_str().map(canonical_host));
    blocked.iter().any(|pattern| {
        if pattern == url {
            return true;
        }
        // 与匹配侧同构使用 parse_url_lenient（防止裸主机如 `evil.com` 绕过黑名单）。
        let pattern_host = match parse_url_lenient(pattern) {
            Some(p) => p.host_str().map(canonical_host),
            None if !pattern.contains("://")
                && !pattern.chars().any(|c| c.is_control() || c.is_whitespace()) =>
            {
                Some(canonical_host(pattern))
            }
            None => None,
        };
        match (&page_host, &pattern_host) {
            (Some(page), Some(pat)) => page == pat || page.ends_with(&format!(".{pat}")),
            _ => false,
        }
    })
}

/// 模板改写：把 `url` 的各部分代入 `template` 占位（`{url}`/`{scheme}`/…）。
///
/// 未知占位原样保留（含花括号）；单次线性扫描逐段替换。
pub fn apply_override(template: &str, url: &Url) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(rel) = after.find('}') else {
            // 无配对 '}'：剩余部分原样收尾。
            out.push_str(&rest[start..]);
            return out;
        };
        let name = &after[..rel];
        rest = &after[rel + 1..];
        match name {
            "url" => out.push_str(url.as_str()),
            "scheme" => out.push_str(url.scheme()),
            "host" => out.push_str(url.host_str().unwrap_or("")),
            "port" => {
                if let Some(port) = url.port().or_else(|| url.port_or_known_default()) {
                    out.push_str(&port.to_string());
                }
            }
            "path" => {
                let path = url.path();
                out.push_str(if path.is_empty() { "/" } else { path });
            }
            "query" => {
                if let Some(query) = url.query() {
                    out.push('?');
                    out.push_str(query);
                }
            }
            _ => {
                out.push('{');
                out.push_str(name);
                out.push('}');
            }
        }
    }
    out.push_str(rest);
    out
}

/// 逐条规则解析 URL 覆盖：首个 `pattern` 以 BaseDomain 语义命中者套用其模板。
///
/// `url` 无法解析 → `None`（BaseDomain 语义下任何 pattern 都不会命中）。
pub fn resolve_override(overrides: &[UrlOverride], url: &str) -> Option<String> {
    let parsed = Url::parse(url).ok()?;
    overrides
        .iter()
        .find(|o| matches_with_mode(MatchMode::BaseDomain, &o.pattern, url))
        .map(|o| apply_override(&o.template, &parsed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CustomField, ItemKind, LoginData, SecretString};
    use chrono::Utc;

    /// 最小登录条目（可选自定义字段）。
    fn item(fields: Vec<CustomField>) -> VaultItem {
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
            created_at: Utc::now(),
            updated_at: Utc::now(),
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    fn field(label: &str, value: &str) -> CustomField {
        CustomField {
            label: label.to_owned(),
            value: SecretString::new(value),
            hidden: false,
        kind: Default::default(),
        }
    }

    #[test]
    fn mode_parse_roundtrip() {
        for mode in [
            MatchMode::BaseDomain,
            MatchMode::Host,
            MatchMode::Exact,
            MatchMode::StartsWith,
            MatchMode::Regex,
            MatchMode::Never,
        ] {
            assert_eq!(MatchMode::parse(mode.as_str()), Some(mode));
            // 大小写不敏感。
            let upper = mode.as_str().to_ascii_uppercase();
            assert_eq!(MatchMode::parse(&upper), Some(mode));
        }
        assert_eq!(MatchMode::parse("nonsense"), None);
        assert_eq!(MatchMode::parse(""), None);
    }

    /// BW `UriMatchType` 数码 ↔ `MatchMode` 往返（0-5；未知数码 → `None`）。
    #[test]
    fn bw_code_roundtrip() {
        for code in 0..=5u8 {
            let mode = MatchMode::from_bw_code(code).expect("0-5 必须可解析");
            assert_eq!(mode.bw_code(), code);
        }
        assert_eq!(MatchMode::from_bw_code(6), None);
        assert_eq!(MatchMode::from_bw_code(255), None);
    }

    /// 等价域名：归一（小写 / 去 www）相等或同组命中。
    #[test]
    fn equivalent_host_hit_normalizes_and_groups() {
        let groups = vec![
            vec!["Example.com".to_owned(), "example.org".to_owned()],
            vec!["a.de".to_owned(), "b.de".to_owned()],
        ];
        // 归一相等。
        assert!(equivalent_host_hit("WWW.Example.com", "example.com", &groups));
        assert!(equivalent_host_hit("example.com", "example.COM", &[]));
        // 同组等价。
        assert!(equivalent_host_hit("example.com", "example.org", &groups));
        assert!(equivalent_host_hit("www.a.de", "b.de", &groups));
        // 跨组 / 无组不相干。
        assert!(!equivalent_host_hit("example.com", "a.de", &groups));
        assert!(!equivalent_host_hit("example.com", "example.org", &[]));
        // 子域不因等价组放大（BaseDomain 语义负责子域）。
        assert!(!equivalent_host_hit("sub.example.com", "example.org", &groups));
        // 空串不命中。
        assert!(!equivalent_host_hit("", "example.com", &groups));
    }

    /// 等价域名接入 BaseDomain / Host；Exact / StartsWith 不受影响。
    #[test]
    fn matches_with_mode_domains_applies_equivalences() {
        let groups = vec![vec!["example.com".to_owned(), "example.org".to_owned()]];
        // BaseDomain：等价域名命中。
        assert!(matches_with_mode_domains(
            MatchMode::BaseDomain,
            "https://example.com",
            "https://example.org/login",
            &groups
        ));
        // Host：等价域名命中（原本 host 不等）。
        assert!(matches_with_mode_domains(
            MatchMode::Host,
            "https://example.com",
            "https://example.org",
            &groups
        ));
        // 无组时回退原语义。
        assert!(!matches_with_mode_domains(
            MatchMode::Host,
            "https://example.com",
            "https://example.org",
            &[]
        ));
        // Exact / StartsWith 不参与等价域名。
        assert!(!matches_with_mode_domains(
            MatchMode::Exact,
            "https://example.com",
            "https://example.org",
            &groups
        ));
    }

    /// 统一入口：逐 URL 模式（uri_match_modes）优先于条目级遗留字段。
    #[test]
    fn matches_uri_prefers_per_url_mode() {
        let mut it = item(vec![]);
        it.urls = vec![
            "https://a.example.com".to_owned(),
            "https://b.example.com".to_owned(),
        ];
        // 无任何模式 → 默认 BaseDomain（eTLD+1 兄弟子域互通）。
        assert!(matches_uri(&it, "https://a.example.com/x", &[]));
        assert!(matches_uri(&it, "https://c.example.com", &[]));
        assert!(!matches_uri(&it, "https://other.org", &[]));
        // 逐 URL 模式：b 走 Never、a 走 Host。
        it.uri_match_modes
            .insert("https://b.example.com".to_owned(), 5);
        it.uri_match_modes
            .insert("https://a.example.com".to_owned(), 1);
        assert!(!matches_uri(&it, "https://b.example.com", &[]));
        // Host 模式：子域不命中。
        assert!(!matches_uri(&it, "https://sub.a.example.com", &[]));
        assert!(matches_uri(&it, "https://a.example.com/deep", &[]));
        // 遗留条目级字段兜底（无逐 URL 模式的 URL）。
        let mut legacy = item(vec![field(MODE_FIELD, "starts-with")]);
        legacy.urls = vec!["https://example.com/app/".to_owned()];
        assert!(matches_uri(&legacy, "https://example.com/app/deep", &[]));
        assert!(!matches_uri(&legacy, "https://example.com/other", &[]));
        // P1-10：StartsWith 不再套用等价域名放宽（等价域命中面扩大违反
        // 精确 / 前缀语义的意图）；BaseDomain 模式下等价域照常生效
        //（正例见 url_match_track3_tests）。
        let groups = vec![vec!["example.com".to_owned(), "example.org".to_owned()]];
        assert!(
            !matches_uri(&legacy, "https://example.org/app/x", &groups),
            "StartsWith 不得经等价域名放宽"
        );
    }

    #[test]
    fn item_match_mode_reads_custom_field() {
        assert_eq!(item_match_mode(&item(vec![])), MatchMode::BaseDomain);
        // 未知值 → 默认。
        assert_eq!(
            item_match_mode(&item(vec![field(MODE_FIELD, "bogus")])),
            MatchMode::BaseDomain
        );
        // 正常读取 + 大小写不敏感。
        assert_eq!(
            item_match_mode(&item(vec![field(MODE_FIELD, "host")])),
            MatchMode::Host
        );
        assert_eq!(
            item_match_mode(&item(vec![field(MODE_FIELD, "REGEX")])),
            MatchMode::Regex
        );
        // 无关字段不影响。
        assert_eq!(
            item_match_mode(&item(vec![field("other", "never")])),
            MatchMode::BaseDomain
        );
    }

    /// BaseDomain 对齐 Bitwarden eTLD+1 语义（兄弟子域 / 裸域 / PSL 隔离 / 端口）。
    #[test]
    fn base_domain_mode_matches_bridge_semantics() {
        let m = |i: &str, p: &str| matches_with_mode(MatchMode::BaseDomain, i, p);
        assert!(m("https://example.com/a?x=1", "https://example.com"));
        // 父子域双向 + 兄弟子域互通（passport ↔ mail）。
        assert!(m("https://example.com", "https://sub.example.com"));
        assert!(m("https://sub.example.com", "https://example.com"));
        assert!(m("https://passport.isstech.com/", "https://mail.isstech.com/owa/auth/logon.aspx"));
        assert!(m("isstech.com", "https://mail.isstech.com/"));
        // 伪后缀与公共后缀/多租户托管严格隔离。
        assert!(!m("https://example.com", "https://badexample.com"));
        assert!(!m("https://a.com.cn", "https://b.com.cn"));
        assert!(m("https://login.foo.com.cn", "https://mail.foo.com.cn"));
        assert!(!m("https://alice.github.io", "https://bob.github.io"));
        // IP / 内网保留 TLD 仅精确匹配。
        assert!(!m("http://192.168.1.1", "http://192.168.1.2"));
        assert!(!m("http://nas.local", "http://router.local"));
        // scheme / 端口语义保留。
        assert!(m("http://example.com", "https://example.com"));
        assert!(m("https://example.com:443", "https://example.com"));
        assert!(!m("https://example.com:8443", "https://example.com"));
        assert!(m("ftp://example.com/x", "ftp://example.com/y"));
        assert!(!m("ftp://example.com", "https://example.com"));
        assert!(!m("not a url", "https://example.com"));
        assert!(!m("https://example.com", "not a url"));
    }

    #[test]
    fn host_mode_ignores_scheme_port_path() {
        let m = |i: &str, p: &str| matches_with_mode(MatchMode::Host, i, p);
        // host 相等：scheme / 端口 / 路径全忽略。
        assert!(m("ftp://Example.com:9999/deep", "https://example.com/"));
        assert!(m("https://example.com", "http://EXAMPLE.com:80/x"));
        // host 不同（子域不算）。
        assert!(!m("https://example.com", "https://sub.example.com"));
        assert!(!m("https://example.com", "https://badexample.com"));
        // 解析失败 / 无 host → false。
        assert!(!m("not a url", "https://example.com"));
        assert!(!m("mailto:a@b.com", "mailto:a@b.com"));
    }

    #[test]
    fn exact_mode_compares_trimmed_strings() {
        let m = |i: &str, p: &str| matches_with_mode(MatchMode::Exact, i, p);
        assert!(m("  https://example.com ", "https://example.com"));
        assert!(m("https://example.com/a", "https://example.com/a"));
        // 不做 URL 归一化：大小写 / 尾斜杠差异都算不同。
        assert!(!m("https://example.com", "https://EXAMPLE.com"));
        assert!(!m("https://example.com", "https://example.com/"));
        assert!(!m("https://example.com/a", "https://example.com/b"));
    }

    #[test]
    fn starts_with_mode_is_case_sensitive() {
        let m = |i: &str, p: &str| matches_with_mode(MatchMode::StartsWith, i, p);
        assert!(m("https://example.com/app/", "https://example.com/app/deep/page"));
        assert!(!m("https://example.com/app/", "https://example.com/other"));
        // 区分大小写。
        assert!(!m("https://EXAMPLE.com", "https://example.com"));
        assert!(m("https://EXAMPLE.com", "https://EXAMPLE.com/x"));
    }

    #[test]
    fn regex_mode_compiles_or_fails() {
        let m = |i: &str, p: &str| matches_with_mode(MatchMode::Regex, i, p);
        assert!(m(r"example\.com/(login|signin)", "https://example.com/login?x=1"));
        assert!(!m(r"example\.com/login", "https://example.com/home"));
        // 子串语义（非锚定）。
        assert!(m(r"git", "https://github.com"));
        // 非法正则 → false。
        assert!(!m("([invalid", "https://example.com"));
        assert!(!m("*", "https://example.com"));
    }

    #[test]
    fn never_mode_always_false() {
        assert!(!matches_with_mode(MatchMode::Never, "https://a.com", "https://a.com"));
        assert!(!matches_with_mode(MatchMode::Never, "", ""));
    }

    #[test]
    fn is_blocked_exact_and_domain_patterns() {
        // 精确字符串相等。
        assert!(is_blocked(
            &["https://exact.example/entry".to_owned()],
            "https://exact.example/entry"
        ));
        // URL pattern：host 相等或子域（scheme / 路径不参与）。
        let blocked = vec!["https://evil.com".to_owned()];
        assert!(is_blocked(&blocked, "https://evil.com/login"));
        assert!(is_blocked(&blocked, "https://sub.evil.com/x"));
        assert!(is_blocked(&blocked, "http://evil.com"));
        assert!(!is_blocked(&blocked, "https://notevil.com"));
        assert!(!is_blocked(&blocked, "https://good.example.org"));
    }

    #[test]
    fn is_blocked_bare_host_and_empties() {
        // 裸 host（无 scheme，解析失败）：相等或 ".{pattern}" 后缀。
        let blocked = vec!["evil.com".to_owned()];
        assert!(is_blocked(&blocked, "https://evil.com"));
        assert!(is_blocked(&blocked, "https://a.evil.com/deep"));
        assert!(!is_blocked(&blocked, "https://notevil.com"));
        // 空 url / 空列表恒 false。
        assert!(!is_blocked(&blocked, ""));
        assert!(!is_blocked(&[], "https://evil.com"));
        // pattern 带 scheme 但 url 解析失败 → false。
        assert!(!is_blocked(&["https://evil.com".to_owned()], "not a url"));
    }

    #[test]
    fn apply_override_substitutes_all_placeholders() {
        let url = Url::parse("https://example.com:8443/a/b?q=1&r=2").unwrap();
        assert_eq!(
            apply_override("{scheme}://{host}:{port}{path}{query}", &url),
            "https://example.com:8443/a/b?q=1&r=2"
        );
        assert_eq!(apply_override("{url}", &url), url.as_str());
    }

    #[test]
    fn apply_override_defaults_and_unknown_kept() {
        // 无显式端口 → 已知缺省端口数字；无 query → 空串。
        let url = Url::parse("https://example.com/x").unwrap();
        assert_eq!(apply_override("{scheme}://{host}:{port}{path}{query}", &url), "https://example.com:443/x");
        // 未知占位原样保留；未配对 '{' 原样收尾。
        assert_eq!(apply_override("{foo}://{host}|{USERNAME}", &url), "{foo}://example.com|{USERNAME}");
        assert_eq!(apply_override("{host}{", &url), "example.com{");
        // 无 host / 无已知缺省端口 → 空串；空路径 → "/"。
        // （注：非特殊 scheme `foo://example.com` 的 host 仍会被解析出来。）
        let opaque = Url::parse("foo://example.com").unwrap();
        assert_eq!(apply_override("[{host}][{port}][{path}]", &opaque), "[example.com][][/]");
        let mailto = Url::parse("mailto:a@b.example").unwrap();
        assert_eq!(apply_override("[{host}][{port}][{path}]", &mailto), "[][][a@b.example]");
    }

    #[test]
    fn resolve_override_first_hit_wins() {
        let rules = vec![
            UrlOverride {
                pattern: "https://example.com".to_owned(),
                template: "https://proxy.one{path}".to_owned(),
            },
            UrlOverride {
                pattern: "https://sub.example.com".to_owned(),
                template: "https://proxy.two{path}".to_owned(),
            },
        ];
        // 两条都命中（sub 是 example.com 子域）→ 取第一条。
        assert_eq!(
            resolve_override(&rules, "https://sub.example.com/a"),
            Some("https://proxy.one/a".to_owned())
        );
        // 无命中 → None。
        assert_eq!(resolve_override(&rules, "https://other.org"), None);
        // url 解析失败 → None。
        assert_eq!(resolve_override(&rules, "not a url"), None);
    }

    // Track 3（P1-10）回归测试整体拆分至独立文件（行数红线）。
}

// Wave 10 Track 3 审查修复（P1-10 尾点 / 等价域名收紧）的回归测试
//（独立挂载文件，`use super::*` 语义与内联 mod 一致）。
#[cfg(test)]
#[path = "url_match_track3_tests.rs"]
mod track3_tests;

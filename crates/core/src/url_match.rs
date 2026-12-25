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
}

/// 读条目匹配模式（`url-match-mode` 字段；缺省 / 未知值 → `BaseDomain`）。
pub fn item_match_mode(item: &VaultItem) -> MatchMode {
    item.fields
        .iter()
        .find(|f| f.label == MODE_FIELD)
        .and_then(|f| MatchMode::parse(f.value.as_str()))
        .unwrap_or_default()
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

/// BaseDomain 语义（与 `browser-bridge::matcher::url_matches` 完全一致）：
/// scheme http/https 等价（其他须完全相等）、host 小写相等或页面 host 以
/// `.{条目 host}` 结尾（反向不算）、端口双方未显式视为相等 / 其余按
/// `port_or_known_default` 对齐、路径查询忽略、任一解析失败 → `false`。
fn base_domain_match(item_url: &str, page_url: &str) -> bool {
    let (Ok(item), Ok(page)) = (Url::parse(item_url), Url::parse(page_url)) else {
        return false;
    };

    // scheme：http/https 等价；其他须完全相等。
    let both_web =
        matches!(item.scheme(), "http" | "https") && matches!(page.scheme(), "http" | "https");
    if !both_web && item.scheme() != page.scheme() {
        return false;
    }

    // host（小写比较）。
    let (Some(item_host), Some(page_host)) = (item.host_str(), page.host_str()) else {
        return false;
    };
    let item_host = item_host.to_ascii_lowercase();
    let page_host = page_host.to_ascii_lowercase();
    if page_host != item_host && !page_host.ends_with(&format!(".{item_host}")) {
        return false;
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

/// Host 语义：仅 host 完全相等（小写），scheme / 端口 / 路径全忽略。
fn host_match(item_url: &str, page_url: &str) -> bool {
    let (Ok(item), Ok(page)) = (Url::parse(item_url), Url::parse(page_url)) else {
        return false;
    };
    match (item.host_str(), page.host_str()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// 黑名单判定：`url` 命中 `blocked` 中任一 pattern → `true`。
///
/// 语义见 `lib.rs` 契约（精确相等 / URL host 及子域 / 裸 host 后缀）。
pub fn is_blocked(blocked: &[String], url: &str) -> bool {
    if blocked.is_empty() || url.is_empty() {
        return false;
    }
    let page_host = Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()));
    blocked.iter().any(|pattern| {
        if pattern == url {
            return true;
        }
        // pattern 可解析为 URL → 取其 host 比较（页面 host 相等或子域）。
        // pattern 带 scheme 而 url 解析失败 / 无 host → 不命中该条。
        let pattern_host = match Url::parse(pattern) {
            Ok(p) => p.host_str().map(|h| h.to_ascii_lowercase()),
            // 裸 host（无 scheme）：整串按 host 语义比较（相等或 ".{pattern}" 后缀）。
            Err(_) => Some(pattern.to_ascii_lowercase()),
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
        }
    }

    fn field(label: &str, value: &str) -> CustomField {
        CustomField {
            label: label.to_owned(),
            value: SecretString::new(value),
            hidden: false,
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

    /// BaseDomain 与 browser-bridge matcher 语义一致（命中 / 不命中 / 解析失败）。
    #[test]
    fn base_domain_mode_matches_bridge_semantics() {
        let m = |i: &str, p: &str| matches_with_mode(MatchMode::BaseDomain, i, p);
        // 相等域名 + 路径查询忽略。
        assert!(m("https://example.com/a?x=1", "https://example.com"));
        // 子域命中（单向）。
        assert!(m("https://example.com", "https://sub.example.com"));
        assert!(!m("https://sub.example.com", "https://example.com"));
        // 伪后缀不算。
        assert!(!m("https://example.com", "https://badexample.com"));
        // http/https 等价。
        assert!(m("http://example.com", "https://example.com"));
        // 端口：显式 443 = 缺省；不同端口不命中。
        assert!(m("https://example.com:443", "https://example.com"));
        assert!(!m("https://example.com:8443", "https://example.com"));
        // 其他 scheme 须完全相等。
        assert!(m("ftp://example.com/x", "ftp://example.com/y"));
        assert!(!m("ftp://example.com", "https://example.com"));
        // 解析失败 → false。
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
}

//! 条目 URL 与页面 URL 的域名匹配（KeePassXC-Browser 语义）。
//!
//! Wave 4 起匹配引擎收敛到 `keyvault_core::url_match`（六种条目级匹配模式，
//! 经条目自定义字段 `url-match-mode` 选择，缺省 `BaseDomain`）；本模块只保留
//! 浏览器桥接侧的薄适配与既有语义测试：
//!
//! - [`url_matches`]：`BaseDomain` 模式的直通；
//! - [`item_matches`]：按条目自身模式匹配（回收站条目恒 `false`）。
//!
//! `BaseDomain` 语义（与 `url_match::matches_with_mode` 一致，对齐 Bitwarden
//! eTLD+1）：宽松解析裸主机（默认 `https://`）、scheme `http`/`https` 等价
//! （其他须完全相等）、host 大小写不敏感剥尾点、端口对齐、可注册域名相等
//! 即命中（支持兄弟子域如 `passport.isstech.com` ↔ `mail.isstech.com`），
//! 公共后缀 / 多租户托管与 IP / `.local` 严格隔离；路径 / 查询忽略。

use keyvault_core::model::VaultItem;
use keyvault_core::url_match::{effective_mode, matches_with_mode, matches_with_mode_domains, MatchMode};

/// 条目 URL 与页面 URL 是否域名匹配（`BaseDomain` 模式）。
///
/// 任一 URL 解析失败 → `false`。
pub fn url_matches(item_url: &str, page_url: &str) -> bool {
    matches_with_mode(MatchMode::BaseDomain, item_url, page_url)
}

/// 条目是否命中页面：按条目级匹配模式（`url-match-mode` 字段，缺省
/// `BaseDomain`）判定任一条目 URL 命中页面 URL **或** 表单提交 URL，
/// 且非回收站（`deleted` → 恒 `false`）。
pub fn item_matches(item: &VaultItem, page_url: &str, submit_url: Option<&str>) -> bool {
    item_matches_domains(item, page_url, submit_url, &[])
}

/// [`item_matches`] 的等价域名版本（Wave 10 Track 3 P1-9）：
///
/// - **逐 URL 模式**：`item.uri_match_modes`（BW 数码，`url_match::effective_mode`
///   优先于条目级遗留 `url-match-mode` 字段）——同一条件目各 URL 可有各自
///   匹配模式；
/// - **等价域名**：经 `url_match::matches_with_mode_domains` 按 `BaseDomain` /
///   `Host` 语义生效（调用方从保险库配置 `sync_state.equivalent_domains` 注入）。
pub fn item_matches_domains(
    item: &VaultItem,
    page_url: &str,
    submit_url: Option<&str>,
    equivalent_domains: &[Vec<String>],
) -> bool {
    if item.deleted {
        return false;
    }
    item.urls.iter().any(|url| {
        // 逐 URL 生效模式：`uri_match_modes`（BW 数码）优先，回退条目级
        // 遗留 `url-match-mode` 字段（`url_match::effective_mode`）。
        let mode = effective_mode(item, url);
        matches_with_mode_domains(mode, url, page_url, equivalent_domains)
            || submit_url.is_some_and(|s| {
                matches_with_mode_domains(mode, url, s, equivalent_domains)
            })
    })
}

/// 对 `get-logins` 命中条目做稳定优先排序：未过期 → 带 TOTP → 原有顺序。
///
/// 不丢弃任何条目（全部仍可在浏览器扩展弹窗列表中切换）；把带 TOTP 的
/// 未过期条目提前，避免扩展在未选定账户时默认取 `credentials[0]` 误报
/// 「未找到 TOTP」。
pub fn sort_login_entries(entries: &mut [crate::protocol::LoginEntry]) {
    entries.sort_by_key(|entry| (entry.expired.as_deref() == Some("true"), entry.totp.is_none()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use keyvault_core::model::{CustomField, ItemKind, LoginData, SecretString};

    /// 构造带 URL 列表的最小条目。
    fn item(urls: &[&str], deleted: bool) -> VaultItem {
        VaultItem {
            id: "uuid-1".to_owned(),
            account_id: "acc".to_owned(),
            name: "name".to_owned(),
            username: "user".to_owned(),
            password: SecretString::new("pw"),
            urls: urls.iter().map(|u| (*u).to_owned()).collect(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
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

    /// 带匹配模式字段的条目（Wave 4：`url-match-mode` 自定义字段）。
    fn item_with_mode(urls: &[&str], mode: &str) -> VaultItem {
        let mut base = item(urls, false);
        base.fields = vec![CustomField {
            label: keyvault_core::url_match::MODE_FIELD.to_owned(),
            value: SecretString::new(mode),
            hidden: false,
        kind: Default::default(),
        }];
        base
    }

    /// 等价域名：完全一致 + 路径 / 查询差异不影响。
    #[test]
    fn equal_domains_match() {
        assert!(url_matches("https://example.com/a?x=1", "https://example.com"));
        assert!(url_matches("https://example.com", "https://example.com/deep/path"));
    }

    /// host 大小写不敏感（url crate 本身已归一小写）。
    #[test]
    fn host_case_insensitive() {
        assert!(url_matches("https://EXAMPLE.com/", "https://example.com"));
        assert!(url_matches("https://example.com", "https://ExAmPlE.CoM/"));
    }

    /// 子域与兄弟子域命中（对齐 Bitwarden eTLD+1 可注册域名）。
    #[test]
    fn subdomain_and_sibling_subdomains_match() {
        assert!(url_matches("https://example.com", "https://sub.example.com"));
        assert!(url_matches("https://example.com", "https://a.b.example.com"));
        assert!(url_matches("https://sub.example.com", "https://example.com"));
        assert!(url_matches(
            "https://passport.isstech.com/",
            "https://mail.isstech.com/owa/auth/logon.aspx"
        ));
        assert!(url_matches("https://mail.isstech.com/", "https://passport.isstech.com/"));
        // 裸主机自动按 https 补齐。
        assert!(url_matches("isstech.com", "https://mail.isstech.com/"));
        assert!(url_matches("passport.isstech.com", "https://mail.isstech.com/"));
        // 公共后缀 / 多租户平台隔离。
        assert!(!url_matches("https://a.com.cn", "https://b.com.cn"));
        assert!(!url_matches("https://alice.github.io", "https://bob.github.io"));
        assert!(url_matches("https://sso.corp.com.cn", "https://mail.corp.com.cn"));
        // IP / 内网保留 TLD 仅精确匹配。
        assert!(!url_matches("http://192.168.1.1", "http://192.168.1.2"));
        assert!(!url_matches("http://nas.local", "http://router.local"));
    }

    /// 伪后缀不算命中：badexample.com ≠ example.com。
    #[test]
    fn pseudo_suffix_does_not_match() {
        assert!(!url_matches("https://example.com", "https://badexample.com"));
        assert!(!url_matches("https://example.com", "https://notexample.com"));
        // 真子域仍命中。
        assert!(url_matches("https://example.com", "https://good.example.com"));
    }

    /// http 与 https 视为等价（双向）。
    #[test]
    fn http_https_scheme_equivalent() {
        assert!(url_matches("http://example.com", "https://example.com"));
        assert!(url_matches("https://example.com", "http://example.com"));
    }

    /// 其他 scheme 须完全相等。
    #[test]
    fn other_schemes_require_exact_match() {
        assert!(url_matches("ftp://example.com/x", "ftp://example.com/y"));
        assert!(!url_matches("ftp://example.com", "http://example.com"));
        assert!(!url_matches("ftp://example.com", "sftp://example.com"));
        // http/https 与非 web scheme 不等价。
        assert!(!url_matches("ftp://example.com", "https://example.com"));
    }

    /// 端口：显式端口与缺省端口等价；不同端口不命中；双方未指定 → 相等。
    #[test]
    fn port_equivalence() {
        // 显式 443 = https 缺省 443。
        assert!(url_matches("https://example.com:443", "https://example.com"));
        assert!(url_matches("https://example.com", "https://example.com:443"));
        // 不同端口不命中。
        assert!(!url_matches("https://example.com:8443", "https://example.com"));
        assert!(!url_matches("https://example.com:8080", "https://example.com:8081"));
        // 显式相同端口命中。
        assert!(url_matches("https://example.com:8080", "https://example.com:8080"));
        // 双方均未显式指定：http/https 缺省端口差异不构成差异。
        assert!(url_matches("http://example.com", "https://example.com"));
    }

    /// 任一 URL 解析失败 → 不命中。
    #[test]
    fn parse_failure_never_matches() {
        assert!(!url_matches("not a url", "https://example.com"));
        assert!(!url_matches("https://example.com", "not a url"));
        assert!(!url_matches("", "https://example.com"));
        assert!(!url_matches("singleword", "https://example.com"));
        assert!(!url_matches("mailto:a@b.com", "https://example.com"));
        // 裸域可解析并匹配（对齐 Bitwarden 默认补 https）。
        assert!(url_matches("example.com", "https://example.com"));
        // 条目 URL 为空字符串在 item_matches 中同样安全。
        assert!(!item_matches(&item(&[""], false), "https://example.com", None));
    }

    /// 条目任一 URL 命中页面或表单 URL；回收站条目恒不命中。
    #[test]
    fn item_matches_any_url_and_filters_deleted() {
        let github = item(&["https://github.com/x", "https://gitlab.com"], false);
        // 命中第一个 URL。
        assert!(item_matches(&github, "https://github.com", None));
        // 命中第二个 URL。
        assert!(item_matches(&github, "https://gitlab.com", None));
        // 通过 submit_url 命中。
        assert!(item_matches(&github, "https://unrelated.example.org", Some("https://github.com/login")));
        // 全不命中。
        assert!(!item_matches(&github, "https://badexample.com", None));
        // 回收站条目即使 URL 命中也恒为 false。
        let trash = item(&["https://example.com"], true);
        assert!(!item_matches(&trash, "https://example.com", Some("https://example.com")));
        // 多 URL 列表：任一命中即可。
        let multi = item(&["https://nope.org", "https://good.example.com"], false);
        assert!(item_matches(&multi, "https://good.example.com", None));
    }

    /// 条目级匹配模式（Wave 4）：`url-match-mode` 字段改变命中行为。
    #[test]
    fn item_match_mode_field_switches_semantics() {
        // Host 模式：只比 host，端口 / 路径 / scheme 差异全部忽略。
        let host_item = item_with_mode(&["https://example.com:8080"], "host");
        assert!(item_matches(&host_item, "https://example.com", None));
        // Never 模式：恒不命中。
        let never = item_with_mode(&["https://example.com"], "never");
        assert!(!item_matches(&never, "https://example.com", None));
        // Exact 模式：字符串全等。
        let exact = item_with_mode(&["https://example.com/login"], "exact");
        assert!(item_matches(&exact, "https://example.com/login", None));
        assert!(!item_matches(&exact, "https://example.com/other", None));
        // 未知模式值 → 回退 BaseDomain（子域命中照常）。
        let fallback = item_with_mode(&["https://example.com"], "nonsense");
        assert!(item_matches(&fallback, "https://sub.example.com", None));
    }

    /// P1-9：逐 URL `uri_match_modes`（BW 数码）优先于条目级遗留字段，
    /// 且逐 URL 生效（同一条件目两个 URL 各自模式独立）。
    #[test]
    fn per_url_match_modes_take_priority() {
        let mut mixed = item(&["https://a.example.com", "https://b.example.com"], false);
        // 条目级遗留字段 = Never，但 a URL 单独声明 Host（数码 1）。
        mixed.fields = vec![CustomField {
            label: keyvault_core::url_match::MODE_FIELD.to_owned(),
            value: SecretString::new("never"),
            hidden: false,
            kind: Default::default(),
        }];
        mixed.uri_match_modes.insert("https://a.example.com".to_owned(), 1);
        assert!(
            item_matches(&mixed, "https://a.example.com", None),
            "逐 URL Host 模式必须覆盖条目级 Never"
        );
        assert!(
            !item_matches(&mixed, "https://b.example.com", None),
            "无逐 URL 模式的 URL 仍走条目级 Never"
        );
    }

    /// P1-9：等价域名经 `item_matches_domains` 生效（BaseDomain 语义下
    /// 等价组命中；空组 = 原语义）。
    #[test]
    fn item_matches_domains_applies_equivalences() {
        let base = item(&["https://example.com"], false);
        let groups = vec![vec!["example.com".to_owned(), "example.org".to_owned()]];
        assert!(item_matches_domains(&base, "https://example.org/login", None, &groups));
        assert!(!item_matches_domains(&base, "https://example.org/login", None, &[]));
        // 端口差异不被等价域名放宽。
        assert!(!item_matches_domains(&base, "https://example.org:8443", None, &groups));
    }

    #[test]
    fn sort_login_entries_prioritizes_active_totp_stably() {
        use crate::protocol::LoginEntry;
        let mk = |id: &str, totp: Option<&str>, expired: bool| LoginEntry {
            login: id.to_owned(),
            password: "p".to_owned(),
            name: id.to_owned(),
            uuid: id.to_owned(),
            group: String::new(),
            totp: totp.map(str::to_owned),
            string_fields: vec![],
            expired: expired.then(|| "true".to_owned()),
        };
        let mut list = vec![
            mk("no-totp-1", None, false),
            mk("expired-totp", Some("111111"), true),
            mk("no-totp-2", None, false),
            mk("totp-a", Some("222222"), false),
            mk("totp-b", Some("333333"), false),
        ];
        sort_login_entries(&mut list);
        let ids: Vec<&str> = list.iter().map(|e| e.uuid.as_str()).collect();
        assert_eq!(ids, vec!["totp-a", "totp-b", "no-totp-1", "no-totp-2", "expired-totp"]);
    }
}

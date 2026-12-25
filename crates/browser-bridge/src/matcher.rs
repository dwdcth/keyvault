//! 条目 URL 与页面 URL 的域名匹配（KeePassXC-Browser 语义）。
//!
//! Wave 4 起匹配引擎收敛到 `keyvault_core::url_match`（六种条目级匹配模式，
//! 经条目自定义字段 `url-match-mode` 选择，缺省 `BaseDomain`）；本模块只保留
//! 浏览器桥接侧的薄适配与既有语义测试：
//!
//! - [`url_matches`]：`BaseDomain` 模式的直通；
//! - [`item_matches`]：按条目自身模式匹配（回收站条目恒 `false`）。
//!
//! `BaseDomain` 语义（与 `url_match::matches_with_mode` 一致）：scheme
//! `http`/`https` 等价、其他 scheme 须完全相等；host 大小写不敏感；端口双方
//! 均未显式时视为相等（其余按已知缺省对齐）；子域单向（页面是条目 host 的
//! 子域才命中）；路径 / 查询忽略；任一 URL 解析失败 → 不命中。

use keyvault_core::model::VaultItem;
use keyvault_core::url_match::{item_match_mode, matches_with_mode, MatchMode};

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
    if item.deleted {
        return false;
    }
    let mode = item_match_mode(item);
    item.urls.iter().any(|u| {
        matches_with_mode(mode, u, page_url)
            || submit_url.is_some_and(|s| matches_with_mode(mode, u, s))
    })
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
        }
    }

    /// 带匹配模式字段的条目（Wave 4：`url-match-mode` 自定义字段）。
    fn item_with_mode(urls: &[&str], mode: &str) -> VaultItem {
        let mut base = item(urls, false);
        base.fields = vec![CustomField {
            label: keyvault_core::url_match::MODE_FIELD.to_owned(),
            value: SecretString::new(mode),
            hidden: false,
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

    /// 子域命中：条目是可注册后缀、页面是其子域。
    #[test]
    fn subdomain_matches_one_way() {
        assert!(url_matches("https://example.com", "https://sub.example.com"));
        assert!(url_matches("https://example.com", "https://a.b.example.com"));
        // 反向不算：条目是子域、页面是裸父域 → 不命中（安全保守）。
        assert!(!url_matches("https://sub.example.com", "https://example.com"));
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
        assert!(!url_matches("example.com", "https://example.com"));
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
}

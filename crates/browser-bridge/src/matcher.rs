//! 条目 URL 与页面 URL 的域名匹配（KeePassXC-Browser 语义）：
//!
//! - scheme：`http` / `https` 视为等价（双向兼容），其他 scheme 须完全相等；
//! - host：大小写不敏感（`url` crate 解析时已归一为小写，双保险处理）；
//! - 端口：双方均未显式指定端口时视为相等（http/https 的缺省端口 80/443
//!   在 scheme 等价语义下**不构成差异**）；其余情况按
//!   `port_or_known_default()` 比较；
//! - 子域：页面 host 等于条目 host，或以 `.{条目 host}` 结尾才算命中
//!   （条目是可注册后缀、页面是其子域；**反向不算**，安全保守）；
//! - 路径 / 查询字符串忽略；任一 URL 解析失败 → 不命中。

use keyvault_core::model::VaultItem;
use url::Url;

/// 条目 URL 与页面 URL 是否域名匹配。
///
/// 任一 URL 解析失败 → `false`。
pub fn url_matches(item_url: &str, page_url: &str) -> bool {
    let Ok(item) = Url::parse(item_url) else {
        return false;
    };
    let Ok(page) = Url::parse(page_url) else {
        return false;
    };

    // scheme：http/https 等价；其他须完全相等。
    let both_web = matches!(item.scheme(), "http" | "https")
        && matches!(page.scheme(), "http" | "https");
    if !both_web && item.scheme() != page.scheme() {
        return false;
    }

    // host（小写比较）。
    let (Some(item_host), Some(page_host)) = (item.host_str(), page.host_str()) else {
        return false;
    };
    let item_host = item_host.to_ascii_lowercase();
    let page_host = page_host.to_ascii_lowercase();

    // 子域：相等，或页面以 ".{条目 host}" 结尾（反向不算——条目是子域、页面
    // 是裸后缀时不命中，防钓鱼条目放大授权范围）。
    if page_host != item_host && !page_host.ends_with(&format!(".{item_host}")) {
        return false;
    }
    // 端口（双方未显式指定视为相等；显式端口按已知缺省值对齐比较）。
    ports_match(&item, &page)
}

/// 端口匹配：
/// - 双方均未显式指定端口 → 相等（http/https 的缺省 80/443 在 scheme
///   等价语义下不构成差异，这也是「http 条目 ↔ https 页面」能命中的前提）；
/// - 其余情况按 `port_or_known_default()` 显式比较。
fn ports_match(item: &Url, page: &Url) -> bool {
    match (item.port(), page.port()) {
        (Some(a), Some(b)) => a == b,
        (Some(a), None) => Some(a) == page.port_or_known_default(),
        (None, Some(b)) => Some(b) == item.port_or_known_default(),
        (None, None) => true,
    }
}

/// 条目是否命中页面：任一条目 URL 命中页面 URL **或** 表单提交 URL，
/// 且非回收站（`deleted` → 恒 `false`）。
pub fn item_matches(item: &VaultItem, page_url: &str, submit_url: Option<&str>) -> bool {
    if item.deleted {
        return false;
    }
    item.urls.iter().any(|u| {
        url_matches(u, page_url) || submit_url.is_some_and(|s| url_matches(u, s))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use keyvault_core::model::{ItemKind, LoginData, SecretString};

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
}
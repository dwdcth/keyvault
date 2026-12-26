//! 域名规范化、宽松 URL 解析与基于 Mozilla PSL 的 eTLD+1 可注册域名提取。
//!
//! 使用官方公共后缀列表（`psl` crate，纯 Rust、`#![no_std]`、零 unsafe）：
//! - 同站兄弟子域对齐 Bitwarden `BaseDomain` 语义（如 `passport.isstech.com`
//!   ↔ `mail.isstech.com` 均归为 `isstech.com`）；
//! - 全部 ICANN 与 Private 多标签公共后缀严格隔离（`a.sd.cn` ≠ `b.sd.cn`、
//!   `a.com.co` ≠ `b.com.co`、`ec2-1.compute-1.amazonaws.com` ≠
//!   `ec2-2.compute-1.amazonaws.com`、`alice.github.io` ≠ `bob.github.io`）；
//! - 未知 / 内网后缀（`.local`、`.internal`、`.corp`、`.lan`）、IP 字面量、
//!   `localhost` 及单标签主机统一 **fail-closed** 返回 `None`，退回精确主机匹配。

use std::net::IpAddr;

use url::Url;

/// 比较 / 索引用 host 规范形（P1-10）：trim + 小写 + 剥 FQDN 绝对形式尾点
/// （`https://evil.com.` 与 `https://evil.com` 同一站点，防止绕过黑名单与匹配）。
pub(super) fn canonical_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// 宽松 URL 解析（用于 `BaseDomain` / `Host` / `is_blocked`）：
/// - 若已带合法 scheme 且能解析出 host，直接返回；
/// - 若无 `://` 且不含空白/控制字符，允许裸主机或裸主机+端口/路径（如
///   `isstech.com`、`passport.isstech.com/login`、`isstech.com:8443/owa`）
///   自动补 `https://` 解析；
/// - 拒绝 `mailto:`/`javascript:` 等带冒号非端口写法、以及无点号单词。
pub(super) fn parse_url_lenient(raw: &str) -> Option<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if let Ok(u) = Url::parse(trimmed)
        && u.host_str().is_some()
    {
        return Some(u);
    }
    if trimmed.contains("://") {
        return None;
    }
    // 校验 authority（首个 `/`、`?`、`#` 之前）：若含 `:`，仅当为
    // `host:digits` 形态（如 `isstech.com:8443` 或 `[::1]:8080`）才允许补 scheme。
    let authority_end = trimmed.find(['/', '?', '#']).unwrap_or(trimmed.len());
    let authority = &trimmed[..authority_end];
    if let Some(colon_idx) = authority.rfind(':') {
        let before = &authority[..colon_idx];
        let after = &authority[colon_idx + 1..];
        let host_looks_valid = before.contains('.')
            || before.eq_ignore_ascii_case("localhost")
            || (before.starts_with('[') && before.ends_with(']'));
        let port_starts_digit = after.bytes().next().is_some_and(|b| b.is_ascii_digit());
        if !host_looks_valid || !port_starts_digit {
            return None;
        }
    }
    let parsed = Url::parse(&format!("https://{trimmed}")).ok()?;
    let host = parsed.host_str()?;
    if host.contains('.')
        || host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok()
        || host.starts_with('[')
    {
        Some(parsed)
    } else {
        None
    }
}

/// 基于 Mozilla Public Suffix List（`psl` crate）提取 eTLD+1 可注册域名。
///
/// 返回 `None` 的情形（调用方 fail-closed 退回精确主机匹配）：
/// - 空串、含空白/控制字符、首尾为 `.` 或含 `..`；
/// - IPv4 / IPv6 字面量；
/// - 单标签主机（如 `localhost` / `intranet`）；
/// - 末标签全数字；
/// - 主机本身即公共后缀（如 `com.cn` / `sd.cn` / `github.io` / `compute-1.amazonaws.com`）；
/// - 后缀不在官方 PSL 中（`!dom.suffix().is_known()`，覆盖 `.local`/`.internal`/`.corp`/`.lan` 等）。
pub fn registrable_domain(host: &str) -> Option<String> {
    let canon = canonical_host(host);
    if canon.is_empty()
        || canon.starts_with('.')
        || canon.ends_with('.')
        || canon.contains("..")
        || canon.starts_with('[')
        || canon.chars().any(|c| c.is_control() || c.is_whitespace())
        || canon.parse::<IpAddr>().is_ok()
        || !canon.contains('.')
    {
        return None;
    }
    let last_label = canon.rsplit('.').next()?;
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let dom = psl::domain(canon.as_bytes())?;
    if !dom.suffix().is_known() {
        return None;
    }
    std::str::from_utf8(dom.as_bytes()).ok().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_extracts_standard_and_psl_domains() {
        // 标准域名及兄弟子域。
        assert_eq!(registrable_domain("passport.isstech.com").as_deref(), Some("isstech.com"));
        assert_eq!(registrable_domain("mail.isstech.com").as_deref(), Some("isstech.com"));
        assert_eq!(registrable_domain("isstech.com.").as_deref(), Some("isstech.com"));
        assert_eq!(registrable_domain("A.B.EXAMPLE.COM").as_deref(), Some("example.com"));

        // 中国省级二级 .cn 与多标签 ccTLD 严格隔离。
        assert_eq!(registrable_domain("a.sd.cn").as_deref(), Some("a.sd.cn"));
        assert_eq!(registrable_domain("b.sd.cn").as_deref(), Some("b.sd.cn"));
        assert_ne!(registrable_domain("a.ah.cn"), registrable_domain("b.ah.cn"));
        assert_ne!(registrable_domain("a.yn.cn"), registrable_domain("b.yn.cn"));
        assert_eq!(registrable_domain("sd.cn"), None);
        assert_eq!(registrable_domain("a.foo.com.cn").as_deref(), Some("foo.com.cn"));
        assert_eq!(registrable_domain("b.foo.com.cn").as_deref(), Some("foo.com.cn"));
        assert_eq!(registrable_domain("b.bar.com.cn").as_deref(), Some("bar.com.cn"));
        assert_eq!(registrable_domain("com.cn"), None);

        // 全球易漏 ccTLD 二级域。
        assert_ne!(registrable_domain("a.com.co"), registrable_domain("b.com.co"));
        assert_ne!(registrable_domain("a.com.pe"), registrable_domain("b.com.pe"));
        assert_ne!(registrable_domain("a.pe.kr"), registrable_domain("b.pe.kr"));
        assert_ne!(registrable_domain("a.seoul.kr"), registrable_domain("b.seoul.kr"));

        // 多租户 AWS（官方 PSL 通配后缀：`compute-1.amazonaws.com` 经 `*.compute-1.amazonaws.com`
        // 隔离，`*.elb.amazonaws.com` 使 `<lb>.<region>.elb.amazonaws.com` 为独立可注册域）。
        assert_eq!(registrable_domain("ec2-1.compute-1.amazonaws.com"), None);
        assert_eq!(registrable_domain("ec2-2.compute-1.amazonaws.com"), None);
        assert_eq!(registrable_domain("us-east-1.elb.amazonaws.com"), None);
        assert_eq!(
            registrable_domain("my-lb.us-east-1.elb.amazonaws.com").as_deref(),
            Some("my-lb.us-east-1.elb.amazonaws.com")
        );
        assert_eq!(
            registrable_domain("other-lb.us-east-1.elb.amazonaws.com").as_deref(),
            Some("other-lb.us-east-1.elb.amazonaws.com")
        );
        assert_eq!(registrable_domain("alice.github.io").as_deref(), Some("alice.github.io"));
        assert_eq!(registrable_domain("docs.alice.github.io").as_deref(), Some("alice.github.io"));
        assert_eq!(registrable_domain("bob.github.io").as_deref(), Some("bob.github.io"));
        assert_eq!(registrable_domain("github.io"), None);
        assert_eq!(registrable_domain("bucket.s3.amazonaws.com").as_deref(), Some("bucket.s3.amazonaws.com"));
        assert_eq!(registrable_domain("s3.amazonaws.com"), None);

        // IP / localhost / 未知内网 TLD（fail-closed）/ 单标签 / 畸形串 → None。
        assert_eq!(registrable_domain("127.0.0.1"), None);
        assert_eq!(registrable_domain("192.168.1.1"), None);
        assert_eq!(registrable_domain("[::1]"), None);
        assert_eq!(registrable_domain("::1"), None);
        assert_eq!(registrable_domain("localhost"), None);
        assert_eq!(registrable_domain("nas.local"), None);
        assert_eq!(registrable_domain("wiki.internal"), None);
        assert_eq!(registrable_domain("app.corp"), None);
        assert_eq!(registrable_domain("router.lan"), None);
        assert_eq!(registrable_domain("intranet"), None);
        assert_eq!(registrable_domain("a..b.com"), None);
        assert_eq!(registrable_domain("1.2.3.4"), None);
        assert_eq!(registrable_domain("123.456"), None);
        assert_eq!(registrable_domain(""), None);
    }

    #[test]
    fn parse_url_lenient_accepts_bare_hosts_and_rejects_invalid() {
        assert_eq!(
            parse_url_lenient("isstech.com").and_then(|u| u.host_str().map(str::to_owned)),
            Some("isstech.com".to_owned())
        );
        assert_eq!(
            parse_url_lenient("passport.isstech.com/login")
                .and_then(|u| u.host_str().map(str::to_owned)),
            Some("passport.isstech.com".to_owned())
        );
        let with_port = parse_url_lenient("isstech.com:8443/owa").expect("bare host with port");
        assert_eq!(with_port.host_str(), Some("isstech.com"));
        assert_eq!(with_port.port(), Some(8443));
        assert_eq!(
            parse_url_lenient("https://mail.isstech.com/")
                .and_then(|u| u.host_str().map(str::to_owned)),
            Some("mail.isstech.com".to_owned())
        );

        assert!(parse_url_lenient("").is_none());
        assert!(parse_url_lenient("not a url").is_none());
        assert!(parse_url_lenient("singleword").is_none());
        assert!(parse_url_lenient("mailto:a@b.com").is_none());
        assert!(parse_url_lenient("javascript:alert(1)").is_none());
        assert!(parse_url_lenient("foo://").is_none());
    }
}

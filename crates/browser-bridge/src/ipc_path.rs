//! IPC 路径纯字符串辅助（Wave 6；跨平台编译、零 FFI——Linux 宿主可完整单测）。
//!
//! Windows 命名管道路径遵循 KeePassXC 官方约定：
//! `\\.\pipe\{base}_{USERNAME}`（用户名清洗形式）。纯逻辑集中于此处
//! 而非 `win_pipe`（后者整体 `#[cfg(windows)]`），保证宿主 `cargo test`
//! 直接覆盖单测；`win_pipe` re-export 供单一入口消费。

/// 命名管道命名空间前缀（`\\.\pipe\`）。
pub const PIPE_NS_PREFIX: &str = r"\\.\pipe\";

/// 用户名清洗：仅保留 `[A-Za-z0-9._-]`，空 / 全非法回退 `default`，
/// 最长 64 字符。
///
/// Windows 用户名可能含域名反斜杠（`DOMAIN\user`）或管道名不允许的
/// 字符——只放行安全子集；超长截断（防超长路径 / 管道名注入）。
pub fn sanitize_username(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "default".to_owned()
    } else {
        cleaned
    }
}

/// 当前用户名清洗形式：Windows 读 `USERNAME`、Unix 读 `USER`
///（读取失败回退空串 → `default`）。
pub fn current_username_sanitized() -> String {
    let raw = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    sanitize_username(&raw)
}

/// 组装用户专属管道路径：`\\.\pipe\{base}_{username}`
///（`username` 内部再清洗一次，双保险）。
/// 入参 `base` 已带 `\\.\pipe\` 前缀 → 原样返回（幂等）。
pub fn format_user_pipe_path(base: &str, username: &str) -> String {
    if base.starts_with(PIPE_NS_PREFIX) {
        return base.to_owned();
    }
    format!("{PIPE_NS_PREFIX}{base}_{}", sanitize_username(username))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_keeps_only_safe_charset() {
        assert_eq!(sanitize_username("tester"), "tester");
        assert_eq!(sanitize_username("a.b-c_d"), "a.b-c_d");
        // 域名反斜杠等非法字符剔除。
        assert_eq!(sanitize_username(r"DOMAIN\user"), "DOMAINuser");
        // 全非法（含全非 ASCII）→ 回退 default。
        assert_eq!(sanitize_username("中文用户"), "default");
        assert_eq!(sanitize_username("!@#$"), "default");
        assert_eq!(sanitize_username(""), "default");
        // 超长截断到 64。
        let long = "x".repeat(100);
        assert_eq!(sanitize_username(&long).len(), 64);
    }

    #[test]
    fn format_joins_namespace_and_sanitizes() {
        assert_eq!(
            format_user_pipe_path("keyvaultd", "tester"),
            r"\\.\pipe\keyvaultd_tester"
        );
        // username 清洗生效。
        assert_eq!(
            format_user_pipe_path("keyvaultd", r"DOMAIN\tester"),
            r"\\.\pipe\keyvaultd_DOMAINtester"
        );
        // 空用户名回退 default。
        assert_eq!(format_user_pipe_path("x", ""), r"\\.\pipe\x_default");
        // 已带前缀 → 原样返回。
        assert_eq!(
            format_user_pipe_path(r"\\.\pipe\keyvaultd_tester", "someone"),
            r"\\.\pipe\keyvaultd_tester"
        );
    }

    #[test]
    fn current_username_is_always_sanitized() {
        // 环境相关：无论 USER 为何，输出必为安全字符集且非空、不超长。
        let name = current_username_sanitized();
        assert!(!name.is_empty());
        assert!(name.len() <= 64);
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        );
    }
}
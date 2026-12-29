//! 应用内存日志环形缓冲区、自动脱敏与安全导出（P2-17）。
//!
//! - 线程安全 `Mutex<VecDeque<LogEntry>>`，上限 [`MAX_ENTRIES`] = 500 条；
//! - [`record`] 在入队前强制执行 [`redact`]（屏蔽 Bearer、Authorization、
//!   password / secret / token / api_key / key 等敏感字段）并截断超长消息（> 512 字符）；
//! - [`export_to_file`] 以同目录临时文件 + `0o600`（Unix）+ `sync_all` + 原子 `rename` 写出。

use std::collections::VecDeque;
use std::io::Write as _;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Local;

/// 环形缓冲区最大保留条数。
pub const MAX_ENTRIES: usize = 500;
/// 单条日志消息最大保留字符数（先脱敏后截断）。
const MAX_MESSAGE_CHARS: usize = 512;
/// 日志 target 最大保留字符数。
const MAX_TARGET_CHARS: usize = 64;
/// 导出临时文件序号（避免并发导出冲突）。
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
/// 全局环形缓冲区（按时间顺序存放：队头最旧，队尾最新）。
static BUFFER: Mutex<VecDeque<LogEntry>> = Mutex::new(VecDeque::new());

/// 日志级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// 一般信息。
    Info,
    /// 警告。
    Warn,
    /// 错误。
    Error,
}

impl LogLevel {
    /// 大写级别标签。
    pub const fn as_str(self) -> &'static str {
        match self {
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

/// 单条已脱敏的内存日志记录。
#[derive(Debug, Clone)]
pub struct LogEntry {
    /// 本地时间戳（`YYYY-MM-DD HH:MM:SS.mmm`）。
    pub ts: String,
    /// 日志级别。
    pub level: LogLevel,
    /// 模块 / 来源标识。
    pub target: String,
    /// 脱敏且截断后的单行日志正文。
    pub message: String,
}

/// 记录一条日志（自动脱敏 + 换行折叠 + 长度截断 + 环形淘汰）。
pub fn record(level: LogLevel, target: &str, message: impl AsRef<str>) {
    let ts = Local::now().format("%Y-%m-%d %H:%M:%S%.3f").to_string();
    let entry = LogEntry {
        ts,
        level,
        target: sanitize_target(target),
        message: collapse_newlines(&redact(message.as_ref())),
    };
    let mut guard = BUFFER.lock().unwrap_or_else(|e| e.into_inner());
    while guard.len() >= MAX_ENTRIES {
        guard.pop_front();
    }
    guard.push_back(entry);
}

/// 读取日志条目（按**最新优先**返回；`filter` 为 `None` 时返回全部）。
pub fn entries(filter: Option<LogLevel>) -> Vec<LogEntry> {
    let guard = BUFFER.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .rev()
        .filter(|e| filter.is_none_or(|lv| e.level == lv))
        .cloned()
        .collect()
}

/// 当前缓冲区总条数。
pub fn len() -> usize {
    BUFFER.lock().unwrap_or_else(|e| e.into_inner()).len()
}

/// 清空全部内存日志。
pub fn clear() {
    BUFFER.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// 格式化为可导出纯文本（按**时间正序**排列：旧 → 新）。
#[cfg(test)]
pub fn format_export() -> String {
    let guard = BUFFER.lock().unwrap_or_else(|e| e.into_inner());
    format_entries(guard.iter())
}

/// 原子导出日志到 `path`（Unix 下强制 `0o600`），返回导出的日志条数。
pub fn export_to_file(path: &Path) -> std::io::Result<usize> {
    let (content, count) = {
        let guard = BUFFER.lock().unwrap_or_else(|e| e.into_inner());
        (format_entries(guard.iter()), guard.len())
    };
    write_atomic_private(path, content.as_bytes())?;
    Ok(count)
}

/// 对日志文本执行敏感信息脱敏，并截断超过 [`MAX_MESSAGE_CHARS`] 字符的内容。
///
/// 始终**先脱敏、后截断**，避免长消息末尾的密钥前缀被截断残留。
/// 未加引号的敏感值不以 `,` 作为终止符，防止逗号拼接绕过脱敏。
pub fn redact(msg: &str) -> String {
    let redacted = redact_secrets(msg);
    truncate_chars(&redacted, MAX_MESSAGE_CHARS)
}

fn format_entries<'a>(iter: impl Iterator<Item = &'a LogEntry>) -> String {
    let mut out = String::new();
    for entry in iter {
        out.push('[');
        out.push_str(&entry.ts);
        out.push_str("] [");
        out.push_str(entry.level.as_str());
        out.push_str("] ");
        out.push_str(&entry.target);
        out.push_str(": ");
        out.push_str(&entry.message);
        out.push('\n');
    }
    out
}

fn sanitize_target(target: &str) -> String {
    let collapsed = collapse_newlines(target.trim());
    if collapsed.is_empty() {
        return "app".to_owned();
    }
    truncate_chars(&collapsed, MAX_TARGET_CHARS)
}

fn collapse_newlines(s: &str) -> String {
    if !s.contains(['\r', '\n']) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut prev_nl = false;
    for ch in s.chars() {
        if matches!(ch, '\r' | '\n') {
            if !prev_nl {
                out.push(' ');
                prev_nl = true;
            }
        } else {
            prev_nl = false;
            out.push(ch);
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn redact_secrets(msg: &str) -> String {
    let bytes = msg.as_bytes();
    let mut out = String::with_capacity(msg.len());
    let mut i = 0;

    while i < bytes.len() {
        let prev_is_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();

        // 1. Authorization header（可选引号包裹的键名 + 冒号/等号 + 整段值）
        if !prev_is_alnum && let Some(next) = try_redact_key_value(msg, i, &mut out, true) {
            i = next;
            continue;
        }

        // 2. Bearer <token>（大小写不敏感；支持 `Bearer <tok>` 与 `Bearer: <tok>`）
        if !prev_is_alnum && let Some(next) = try_redact_bearer(msg, i, &mut out) {
            i = next;
            continue;
        }

        // 3. 通用敏感键 `password=` / `secret=` / `token=` / `api_key=` / `key=`（兼容 `:` 与引号）
        if !prev_is_alnum && let Some(next) = try_redact_key_value(msg, i, &mut out, false) {
            i = next;
            continue;
        }

        let ch = msg[i..].chars().next().expect("valid char boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn try_redact_bearer(msg: &str, start: usize, out: &mut String) -> Option<usize> {
    let bytes = msg.as_bytes();
    let word = b"bearer";
    if start + word.len() > bytes.len()
        || !bytes[start..start + word.len()].eq_ignore_ascii_case(word)
    {
        return None;
    }
    let mut j = start + word.len();
    if j < bytes.len() && bytes[j] == b':' {
        j += 1;
        while j < bytes.len() && is_hspace(bytes[j]) {
            j += 1;
        }
    } else if j < bytes.len() && is_hspace(bytes[j]) {
        while j < bytes.len() && is_hspace(bytes[j]) {
            j += 1;
        }
    } else {
        return None;
    }
    out.push_str(&msg[start..j]);
    let next = skip_secret_value(bytes, j, false, out);
    Some(next)
}

fn try_redact_key_value(
    msg: &str,
    start: usize,
    out: &mut String,
    only_auth: bool,
) -> Option<usize> {
    let bytes = msg.as_bytes();
    let mut pos = start;
    let key_quote = match bytes.get(pos).copied() {
        Some(q @ (b'"' | b'\'')) => {
            pos += 1;
            Some(q)
        }
        _ => None,
    };

    let key_start = pos;
    while pos < bytes.len() && is_key_char(bytes[pos]) {
        pos += 1;
    }
    if pos == key_start {
        return None;
    }
    let key_end = pos;
    if let Some(q) = key_quote {
        if bytes.get(pos).copied() != Some(q) {
            return None;
        }
        pos += 1;
    }

    let mut sep_pos = pos;
    while sep_pos < bytes.len() && is_hspace(bytes[sep_pos]) {
        sep_pos += 1;
    }
    let sep = bytes.get(sep_pos).copied()?;
    if sep != b'=' && sep != b':' {
        return None;
    }

    let lower = msg[key_start..key_end].to_ascii_lowercase();
    let is_auth = lower == "authorization";
    if only_auth {
        if !is_auth {
            return None;
        }
    } else if is_auth || !is_secret_key(&lower) {
        return None;
    }

    let mut val_start = sep_pos + 1;
    while val_start < bytes.len() && is_hspace(bytes[val_start]) {
        val_start += 1;
    }

    out.push_str(&msg[start..val_start]);
    let next = skip_secret_value(bytes, val_start, is_auth, out);
    Some(next)
}

fn is_secret_key(lower: &str) -> bool {
    if matches!(
        lower,
        "password"
            | "passwd"
            | "pwd"
            | "passphrase"
            | "secret"
            | "token"
            | "api_key"
            | "api-key"
            | "apikey"
            | "key"
    ) {
        return true;
    }
    let mut parts = lower.split(['_', '-']).filter(|p| !p.is_empty()).rev();
    let Some(last) = parts.next() else {
        return false;
    };
    let prev = parts.next();
    matches!(
        last,
        "password" | "passwd" | "passphrase" | "secret" | "token" | "apikey"
    ) || (last == "key" && !matches!(prev, Some("public" | "sort" | "cache" | "hot")))
}

/// 跳过敏感值并输出掩码 `***`（保留外层引号；未加引号的值不以 `,` 终止）。
fn skip_secret_value(bytes: &[u8], start: usize, whole_header: bool, out: &mut String) -> usize {
    if start >= bytes.len() {
        return start;
    }
    let first = bytes[start];
    if first == b'"' || first == b'\'' {
        let mut j = start + 1;
        let mut closed = false;
        while j < bytes.len() {
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            if bytes[j] == first {
                j += 1;
                closed = true;
                break;
            }
            j += 1;
        }
        out.push(first as char);
        out.push_str("***");
        if closed {
            out.push(first as char);
        }
        return j;
    }

    let mut j = start;
    while j < bytes.len() {
        let b = bytes[j];
        let stop = if whole_header {
            matches!(b, b'\r' | b'\n' | b';')
        } else {
            matches!(
                b,
                b' ' | b'\t' | b'\r' | b'\n' | b'&' | b';' | b')' | b']' | b'}' | b'"' | b'\''
            )
        };
        if stop {
            break;
        }
        j += 1;
    }
    if j > start {
        out.push_str("***");
    }
    j
}

const fn is_hspace(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

const fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn write_atomic_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "keyvault.log".to_owned());
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{stem}.tmp-{}-{seq}", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = open_private_new(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        tighten_permissions(&tmp_path)?;
        std::fs::rename(&tmp_path, path)
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(unix)]
fn open_private_new(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_new(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(unix)]
fn tighten_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn tighten_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 全局 BUFFER 互斥测试锁，避免并行单测互相干扰。
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn ring_buffer_caps_at_500_newest_first() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear();
        for i in 0..550 {
            record(LogLevel::Info, "cap", format!("msg-{i}"));
        }
        assert_eq!(len(), MAX_ENTRIES);
        let all = entries(None);
        assert_eq!(all.len(), MAX_ENTRIES);
        assert_eq!(all.first().map(|e| e.message.as_str()), Some("msg-549"));
        assert_eq!(all.last().map(|e| e.message.as_str()), Some("msg-50"));
        clear();
    }

    #[test]
    fn level_filter_and_clear() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear();
        record(LogLevel::Info, "ui", "started");
        record(LogLevel::Warn, "sync", "retrying");
        record(LogLevel::Error, "vault", "failed");
        record(LogLevel::Warn, "sync", "slow");

        assert_eq!(len(), 4);
        assert_eq!(entries(Some(LogLevel::Info)).len(), 1);
        assert_eq!(entries(Some(LogLevel::Warn)).len(), 2);
        assert_eq!(entries(Some(LogLevel::Error)).len(), 1);
        assert_eq!(entries(Some(LogLevel::Warn))[0].message, "slow");
        assert_eq!(entries(Some(LogLevel::Warn))[1].message, "retrying");

        clear();
        assert_eq!(len(), 0);
        assert!(entries(None).is_empty());
    }

    #[test]
    fn redacts_secrets_without_comma_bypass() {
        assert_eq!(redact("Bearer eyJhbGciOiJIUzI1NiJ9.a.b"), "Bearer ***");
        assert_eq!(
            redact("Authorization: Bearer topsecret123; X-Ok: 1"),
            "Authorization: ***; X-Ok: 1"
        );
        assert_eq!(
            redact("Authorization: Basic dXNlcjpwYXNz"),
            "Authorization: ***"
        );
        assert_eq!(redact("password=foo,bar next=ok"), "password=*** next=ok");
        assert_eq!(
            redact(r#"password="my secret pw", user=alice"#),
            r#"password="***", user=alice"#
        );
        assert_eq!(redact("password='it\\'s secret'"), "password='***'");
        assert_eq!(redact("secret=s3cr3t&ok=1"), "secret=***&ok=1");
        assert_eq!(
            redact("access_token=tok_abc&expires=3600"),
            "access_token=***&expires=3600"
        );
        assert_eq!(
            redact(r#"{"api_key": "sk-live-12345", "ok": true}"#),
            r#"{"api_key": "***", "ok": true}"#
        );
        assert_eq!(redact("x-api-key: sk-999"), "x-api-key: ***");
        assert_eq!(redact("key=rawkeyval"), "key=***");
        assert_eq!(redact("hotkey=ctrl-alt-t"), "hotkey=ctrl-alt-t");
        assert_eq!(redact("token_count=42"), "token_count=42");
        assert_eq!(redact("monkey=banana"), "monkey=banana");
        assert_eq!(
            redact("http://example.com:8080/login"),
            "http://example.com:8080/login"
        );
    }

    #[test]
    fn truncates_long_messages_after_redaction() {
        let long = format!("{} password=supersecretvalue", "a".repeat(505));
        let out = redact(&long);
        assert!(!out.contains("supersecret"));
        assert!(out.chars().count() <= MAX_MESSAGE_CHARS + 1);
        assert!(out.ends_with('…'));

        let unicode_long = "日志".repeat(400);
        let uout = redact(&unicode_long);
        assert_eq!(uout.chars().count(), MAX_MESSAGE_CHARS + 1);
        assert!(uout.ends_with('…'));
    }

    #[test]
    fn export_writes_chronological_0600_file() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear();
        record(LogLevel::Info, "boot", "first line\nsecond line");
        record(LogLevel::Error, "auth", "Authorization: Bearer leakme");

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("app.log");
        let count = export_to_file(&path).expect("export");
        assert_eq!(count, 2);

        let content = std::fs::read_to_string(&path).expect("read");
        assert_eq!(content, format_export());
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("[INFO] boot: first line second line"));
        assert!(lines[1].contains("[ERROR] auth: Authorization: ***"));
        assert!(!content.contains("leakme"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        clear();
    }
}

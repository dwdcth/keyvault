//! `.env` 解析 / 导出与安全子进程环境变量注入（Wave 4）。
//!
//! 契约见 `lib.rs`「env_export`」节：解析支持 `"双引号"`（内部 `\"` / `\\`
//! 转义、未知转义原样保留）/ `'单引号'`（内部无转义）/ `export` 前缀 /
//! `#` 注释行 / 空行忽略 / 无 `=` 行忽略；行内 `#` 属于值不截断。
//! [`run_with_env`] 经 `std::process::Command` 注入变量并等待退出——明文
//! 仅存于本进程与子进程内存，**不落盘**。

use std::process::Command;

use crate::error::CoreError;
use crate::model::{EnvVar, SecretString};

/// 解析 `.env` 文本为键值列表（坏行忽略，绝不报错）。
pub fn parse_env(text: &str) -> Vec<EnvVar> {
    let mut vars = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = strip_export(line);
        let Some(eq) = line.find('=') else {
            continue;
        };
        let key = line[..eq].trim();
        if key.is_empty() {
            continue;
        }
        let value = parse_value(line[eq + 1..].trim());
        vars.push(EnvVar {
            key: key.to_owned(),
            value: SecretString::new(value),
        });
    }
    vars
}

/// 把键值列表写回 `.env` 文本（保持输入顺序；特殊值双引号包裹并转义）。
pub fn to_env_text(vars: &[EnvVar]) -> String {
    let mut out = String::new();
    for var in vars {
        let value = var.value.as_str();
        out.push_str(&var.key);
        out.push('=');
        if needs_quotes(value) {
            out.push('"');
            for ch in value.chars() {
                match ch {
                    '\\' => out.push_str("\\\\"),
                    '"' => out.push_str("\\\""),
                    _ => out.push(ch),
                }
            }
            out.push('"');
        } else {
            out.push_str(value);
        }
        out.push('\n');
    }
    out
}

/// 以注入的环境变量运行子进程，返回其退出码。
///
/// 继承父进程环境并**覆盖**同名变量；子进程被信号终止 → `Err(Other)`。
pub fn run_with_env(vars: &[EnvVar], program: &str, args: &[&str]) -> Result<i32, CoreError> {
    let mut command = Command::new(program);
    command.args(args);
    for var in vars {
        command.env(&var.key, var.value.as_str());
    }
    let status = command.status()?;
    status.code().ok_or_else(|| {
        CoreError::Other("子进程被信号终止，无退出码".to_owned())
    })
}

/// 剥掉可选的 `export ` 前缀（单词边界：后随空白才算前缀）。
fn strip_export(line: &str) -> &str {
    match line.strip_prefix("export") {
        Some(rest) if rest.starts_with(char::is_whitespace) => rest.trim_start(),
        _ => line,
    }
}

/// 解析值：双引号 → 剥引号并反转义；单引号 → 内部原样；其余裸值整体保留。
fn parse_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"' {
        return unescape_double_quoted(&raw[1..raw.len() - 1]);
    }
    if bytes.len() >= 2 && bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'' {
        return raw[1..raw.len() - 1].to_owned();
    }
    raw.to_owned()
}

/// 双引号内部反转义（单遍扫描）：`\"` → `"`、`\\` → `\`；
/// 未知转义原样保留（`\x` → `\x`）；末尾孤立 `\` 原样保留。
fn unescape_double_quoted(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// 值需要双引号包裹的条件：为空，或含空白 / `=` / `#` / `"` / `'`。
fn needs_quotes(value: &str) -> bool {
    value.is_empty()
        || value
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '=' | '#' | '"' | '\''))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn var(key: &str, value: &str) -> EnvVar {
        EnvVar {
            key: key.to_owned(),
            value: SecretString::new(value),
        }
    }

    #[test]
    fn parse_bare_values() {
        let vars = parse_env("DATABASE_URL=postgres://localhost/db\nPORT=5432\n语言=中文值");
        assert_eq!(vars, vec![var("DATABASE_URL", "postgres://localhost/db"), var("PORT", "5432"), var("语言", "中文值")]);
    }

    #[test]
    fn parse_double_quotes_with_escapes() {
        let vars = parse_env(
            r#"MSG="含 \"引号\" 与 反斜杠 \\ 结尾"
JSON={"a": "b"}"#,
        );
        // \" → "，\\ → \
        assert_eq!(
            vars[0].value.as_str(),
            r#"含 "引号" 与 反斜杠 \ 结尾"#
        );
        // 未知转义 \x 原样保留
        let unknown = parse_env(r#"PATH="C:\new\tools""#);
        assert_eq!(unknown[0].value.as_str(), r"C:\new\tools");
    }

    #[test]
    fn unknown_escape_is_kept_verbatim() {
        let vars = parse_env(r#"A="\n\t\d""#);
        // \n 等未知转义保留字面 \n（不做解释展开）
        assert_eq!(vars[0].value.as_str(), r"\n\t\d");
    }

    #[test]
    fn parse_single_quotes_verbatim() {
        // 单引号内无任何转义：反斜杠、双引号、# 全部原样。
        let vars = parse_env("REGEX='a\\d+\"x\" #不是注释'");
        assert_eq!(vars[0].value.as_str(), r#"a\d+"x" #不是注释"#);
    }

    #[test]
    fn parse_export_prefix() {
        let vars = parse_env("export API_KEY=secret-value\nexported=不是前缀\nexport\tTABBED=1");
        assert_eq!(vars.len(), 3);
        assert_eq!(vars[0].key, "API_KEY");
        assert_eq!(vars[0].value.as_str(), "secret-value");
        // export 后无空白（exported）不是前缀，是完整变量名。
        assert_eq!(vars[1].key, "exported");
        assert_eq!(vars[2].key, "TABBED");
    }

    #[test]
    fn parse_skips_comments_blank_and_bad_lines() {
        let vars = parse_env(
            "# 整行注释\n\
             \n\
             不是赋值行\n\
             \t \n\
             =空键被忽略\n\
             GOOD=1",
        );
        assert_eq!(vars, vec![var("GOOD", "1")]);
    }

    #[test]
    fn inline_hash_belongs_to_value() {
        let vars = parse_env("COLOR=#ff8800\nURL=https://example.com#fragment");
        assert_eq!(vars[0].value.as_str(), "#ff8800");
        assert_eq!(vars[1].value.as_str(), "https://example.com#fragment");
    }

    #[test]
    fn parse_accepts_keys_with_spaces() {
        let vars = parse_env("MY KEY=some value");
        assert_eq!(vars, vec![var("MY KEY", "some value")]);
    }

    #[test]
    fn asymmetric_quotes_stay_verbatim() {
        // 引号不成对 → 整体当裸值保留（含引号字符本身）。
        let vars = parse_env("A=\"unterminated\nB='also");
        assert_eq!(vars[0].value.as_str(), "\"unterminated");
        assert_eq!(vars[1].value.as_str(), "'also");
    }

    #[test]
    fn to_env_text_quotes_only_when_needed() {
        let text = to_env_text(&[
            var("PLAIN", "plain-value"),
            var("EMPTY", ""),
            var("EQ", "a=b"),
            var("HASH", "a#b"),
            var("SPACE", "a b"),
            var("DQUOTE", "say \"hi\""),
            var("SQUOTE", "it's"),
            var("BACKSLASH", r"C:\path"),
        ]);
        assert_eq!(
            text,
            "PLAIN=plain-value\n\
             EMPTY=\"\"\n\
             EQ=\"a=b\"\n\
             HASH=\"a#b\"\n\
             SPACE=\"a b\"\n\
             DQUOTE=\"say \\\"hi\\\"\"\n\
             SQUOTE=\"it's\"\n\
             BACKSLASH=C:\\path\n"
        );
    }

    #[test]
    fn to_env_text_preserves_order_and_trailing_newline() {
        let text = to_env_text(&[var("Z_LAST", "1"), var("A_FIRST", "2")]);
        assert_eq!(text, "Z_LAST=1\nA_FIRST=2\n");
        assert!(text.ends_with('\n'), "末行也要有换行");
    }

    #[test]
    fn roundtrip_parse_then_write() {
        let vars = vec![
            var("BARE", "value-123"),
            var("CHINESE", "中文值！"),
            var("SPACED", "hello world"),
            var("EMPTY", ""),
            var("EQ_IN_VALUE", "k=v"),
            var("HASH_IN_VALUE", "#comment-ish"),
            var("QUOTED", "contains \"both\" 'kinds'"),
            var("BACKSLASH", r"a\b\c"),
            var("TRICKY", "ends with backslash\\"),
            var("KEY WITH SPACE", "v"),
        ];
        let text = to_env_text(&vars);
        let parsed = parse_env(&text);
        assert_eq!(parsed, vars, "往返应无损");
    }

    #[test]
    fn roundtrip_realistic_env_file() {
        let text = "# 项目配置\n\
                    export DATABASE_URL=\"postgres://user:p@ss@localhost:5432/app\"\n\
                    REDIS_URL=redis://localhost\n\
                    # 下面的空行与坏行被忽略\n\
                    \n\
                   broken line without equals\n\
                    PRIVATE_KEY='-----BEGIN-----\\nABC\\n-----END-----'\n";
        let vars = parse_env(text);
        assert_eq!(vars.len(), 3);
        assert_eq!(
            vars[0].value.as_str(),
            "postgres://user:p@ss@localhost:5432/app"
        );
        assert_eq!(vars[2].value.as_str(), r"-----BEGIN-----\nABC\n-----END-----");
        // 再写回再解析，仍然无损。
        assert_eq!(parse_env(&to_env_text(&vars)), vars);
    }

    #[test]
    fn run_with_env_injects_and_returns_exit_code() {
        // /bin/sh 存在于所有 Linux；打印注入变量并显式返回 7。
        let code = run_with_env(
            &[var("KV_TEST_VAR", "hello-值")],
            "/bin/sh",
            &["-c", "printf '%s' \"$KV_TEST_VAR\" >/dev/null; exit 7"],
        )
        .expect("子进程运行失败");
        assert_eq!(code, 7);
    }

    #[test]
    fn run_with_env_missing_program_is_io_error() {
        assert!(run_with_env(&[], "/nonexistent/keyvault-test-prog", &[]).is_err());
    }
}

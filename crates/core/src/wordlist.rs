//! 自定义助记词词表管理（Wave C P2-10）。
//!
//! 词表存放在 `<data_dir>/wordlists/<name>.txt`（Unix `0o600` 原子写盘）。
//! 每行一词：去除首尾空白、跳过空行与 `#` 注释、统一转小写并去重；
//! 有效词数要求 `256..=50_000`，拒绝路径穿越字符。

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::CoreError;

/// 词表子目录名（位于 `<data_dir>/wordlists/`）。
pub const WORDLISTS_DIR_NAME: &str = "wordlists";
/// 词表最小有效词数（8 bit/词 下限）。
pub const MIN_WORDLIST_WORDS: usize = 256;
/// 词表最大有效词数（防超大文件占用过多内存）。
pub const MAX_WORDLIST_WORDS: usize = 50_000;
/// 词表名称最大字符数。
const MAX_NAME_CHARS: usize = 64;

/// 返回 `<data_dir>/wordlists` 目录路径。
pub fn wordlists_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(WORDLISTS_DIR_NAME)
}

/// 清洗词表名称：剥离 `.txt` 后缀，空白转 `-`，仅保留字母/数字/`_`/`-`，
/// 统一转小写并截断至 64 字符（防止非法文件名与跨平台大小写冲突）。
pub fn sanitize_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let stem = trimmed
        .strip_suffix(".txt")
        .or_else(|| trimmed.strip_suffix(".TXT"))
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(stem.len().min(MAX_NAME_CHARS));
    let mut last_dash = false;
    for ch in stem.chars() {
        if out.chars().count() >= MAX_NAME_CHARS {
            break;
        }
        if ch.is_alphanumeric() || ch == '_' {
            for lower in ch.to_lowercase() {
                if out.chars().count() >= MAX_NAME_CHARS {
                    break;
                }
                out.push(lower);
            }
            last_dash = false;
        } else if (ch == '-' || ch.is_whitespace()) && !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_matches(|c| c == '-' || c == '_').to_owned()
}

/// 校验名称不含路径穿越字符并解析到 `dir/<clean>.txt`。
fn resolve_path(dir: &Path, name: &str) -> Result<(String, PathBuf), CoreError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains(['/', '\\', '\0'])
        || trimmed.contains("..")
    {
        return Err(CoreError::Format(format!("词表名称非法：{name:?}")));
    }
    let clean = sanitize_name(trimmed);
    if clean.is_empty() {
        return Err(CoreError::Format(format!("词表名称不含有效字符：{name:?}")));
    }
    let path = dir.join(format!("{clean}.txt"));
    if path.parent() != Some(dir) {
        return Err(CoreError::Format(format!("词表路径越界：{name:?}")));
    }
    Ok((clean, path))
}

/// 解析词表文本：去 BOM / 空白 / `#` 注释，转小写并保持顺序去重。
fn parse_words(content: &str) -> Vec<String> {
    let text = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut seen = HashSet::new();
    let mut words = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_lowercase();
        if seen.insert(lower.clone()) {
            words.push(lower);
        }
    }
    words
}

/// 原子写入 UTF-8 词表文件（Unix 强制 `0o600`）。
fn write_atomic_private(dir: &Path, clean: &str, target: &Path, text: &str) -> Result<(), CoreError> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    fs::create_dir_all(dir)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{clean}.txt.tmp.{}.{}", std::process::id(), seq));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoreError::Io(err));
    }
    Ok(())
}

/// 导入自定义词表到 `dir/<sanitized>.txt`，成功返回有效去重词数。
pub fn import_wordlist(dir: &Path, name: &str, content: &str) -> Result<usize, CoreError> {
    let (clean, target) = resolve_path(dir, name)?;
    let words = parse_words(content);
    if words.len() < MIN_WORDLIST_WORDS {
        return Err(CoreError::Format(format!(
            "词表有效词数不足（当前 {}，至少需要 {MIN_WORDLIST_WORDS} 词）",
            words.len()
        )));
    }
    if words.len() > MAX_WORDLIST_WORDS {
        return Err(CoreError::Format(format!(
            "词表有效词数超过上限（当前 {}，最多 {MAX_WORDLIST_WORDS} 词）",
            words.len()
        )));
    }
    let mut payload = words.join("\n");
    payload.push('\n');
    write_atomic_private(dir, &clean, &target, &payload)?;
    Ok(words.len())
}

/// 列出 `dir` 下所有可用自定义词表名（不含 `.txt` 后缀，字典序）。
pub fn list_wordlists(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("txt") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if stem.is_empty() || stem.starts_with('.') {
            continue;
        }
        names.push(stem.to_owned());
    }
    names.sort();
    names
}

/// 加载指定自定义词表。
pub fn load_wordlist(dir: &Path, name: &str) -> Result<Vec<String>, CoreError> {
    let (_, path) = resolve_path(dir, name)?;
    let content = fs::read_to_string(&path)?;
    let words = parse_words(&content);
    if words.is_empty() {
        return Err(CoreError::Format("词表为空".into()));
    }
    Ok(words)
}

/// 删除指定自定义词表。
pub fn delete_wordlist(dir: &Path, name: &str) -> Result<(), CoreError> {
    let (_, path) = resolve_path(dir, name)?;
    fs::remove_file(&path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_words(count: usize) -> String {
        (0..count)
            .map(|i| format!("word{i}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn sanitize_name_cleans_invalid_chars() {
        assert_eq!(sanitize_name("my_list.txt"), "my_list");
        assert_eq!(sanitize_name("  My  Custom!! List.TXT "), "my-custom-list");
        assert_eq!(sanitize_name("../evil"), "evil");
        assert_eq!(sanitize_name("中文 词表"), "中文-词表");
        assert!(sanitize_name("!!!").is_empty());
        assert_eq!(sanitize_name(&"a".repeat(100)).chars().count(), MAX_NAME_CHARS);
    }

    #[test]
    fn import_rejects_under_min_and_over_max() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = wordlists_dir(tmp.path());
        let err = import_wordlist(&dir, "tiny", &sample_words(MIN_WORDLIST_WORDS - 1))
            .expect_err("少于 256 词应拒绝");
        assert!(err.to_string().contains("不足"), "{err}");
        assert!(list_wordlists(&dir).is_empty());

        let too_big = sample_words(MAX_WORDLIST_WORDS + 1);
        let err = import_wordlist(&dir, "huge", &too_big).expect_err("超过上限应拒绝");
        assert!(err.to_string().contains("超过上限"), "{err}");
    }

    #[test]
    fn import_dedup_list_load_delete_and_mode_0600() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = wordlists_dir(tmp.path());
        let mut content = String::from("\u{feff}# 注释行\n\n  Alpha \nalpha\nBETA\n");
        content.push_str(&sample_words(MIN_WORDLIST_WORDS));
        content.push_str("\nword0\n# 尾注\n");
        let count = import_wordlist(&dir, "custom_words", &content).expect("导入应成功");
        assert_eq!(count, MIN_WORDLIST_WORDS + 2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(dir.join("custom_words.txt"))
                .expect("stat")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "词表文件权限必须为 0o600: {mode:o}");
        }

        assert_eq!(list_wordlists(&dir), vec!["custom_words".to_owned()]);
        let loaded = load_wordlist(&dir, "custom_words").expect("加载应成功");
        assert_eq!(loaded.len(), MIN_WORDLIST_WORDS + 2);
        assert_eq!(loaded[0], "alpha");
        assert_eq!(loaded[1], "beta");

        delete_wordlist(&dir, "custom_words").expect("删除应成功");
        assert!(list_wordlists(&dir).is_empty());
        assert!(load_wordlist(&dir, "custom_words").is_err());
    }

    #[test]
    fn path_traversal_rejected() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = wordlists_dir(tmp.path());
        let valid = sample_words(MIN_WORDLIST_WORDS);
        for bad in ["", "  ", ".", "..", ".hidden", "../evil", "a/b", "a\\b", "x\0y", "a..b"] {
            assert!(import_wordlist(&dir, bad, &valid).is_err(), "import 应拒绝 {bad:?}");
            assert!(load_wordlist(&dir, bad).is_err(), "load 应拒绝 {bad:?}");
            assert!(delete_wordlist(&dir, bad).is_err(), "delete 应拒绝 {bad:?}");
        }
    }
}

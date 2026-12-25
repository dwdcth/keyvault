//! 自动备份策略（Wave 4）：定期快照、保留份数轮换、备份列表与一键恢复。
//!
//! 契约见 `lib.rs`「backup」节：快照名 `keyvault-<YYYYmmdd-HHMMSS>.kvlt.bak`
//! （同名追加 `-2`/`-3` 序号）；成功后按文件名降序只保留最新 `keep` 份；
//! 恢复走 `.tmp` + `rename` 原子替换。备份文件本体就是加密保险库字节
//! （`fs::copy` 整文件复制，无需重新加密）。

use std::path::{Path, PathBuf};

use chrono::{DateTime, NaiveDateTime, Utc};

use crate::error::CoreError;

/// 备份文件名前缀。
const NAME_PREFIX: &str = "keyvault-";
/// 备份文件名后缀。
const NAME_SUFFIX: &str = ".kvlt.bak";

/// 一份备份的元信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    /// 备份文件路径。
    pub path: PathBuf,
    /// 字节数。
    pub size_bytes: u64,
    /// 从文件名解析的快照时间（解析失败 → `None`）。
    pub at: Option<DateTime<Utc>>,
}

/// 制作一份快照并按保留份数轮换，返回新备份路径。
///
/// `keep` 为 0 时视为 1（至少保留刚制作的这份）。
pub fn snapshot(
    vault_path: &Path,
    dir: &Path,
    keep: u32,
    now: DateTime<Utc>,
) -> Result<PathBuf, CoreError> {
    std::fs::create_dir_all(dir)?;
    let ts = now.format("%Y%m%d-%H%M%S");
    let target = unique_snapshot_path(dir, &ts.to_string());
    std::fs::copy(vault_path, &target)?;
    prune(dir, keep.max(1) as usize);
    Ok(target)
}

/// 列出 `dir` 下的备份（按时间降序；目录不存在 → 空表）。
pub fn list_backups(dir: &Path) -> Vec<BackupInfo> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut infos: Vec<BackupInfo> = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if !is_backup_name(&name) {
                return None;
            }
            let size_bytes = entry.metadata().ok()?.len();
            Some(BackupInfo {
                path: entry.path(),
                size_bytes,
                at: parse_backup_time(&name),
            })
        })
        .collect();
    // 按（时间, 文件名）降序；None 时间排最后。
    infos.sort_by(|a, b| {
        b.at.cmp(&a.at).then_with(|| {
            let name_a = a.path.file_name();
            let name_b = b.path.file_name();
            name_b.cmp(&name_a)
        })
    });
    infos
}

/// 把备份原子恢复为当前保险库文件（同目录 `.tmp` + `rename`）。
pub fn restore(backup: &Path, vault_path: &Path) -> Result<(), CoreError> {
    let file_name = vault_path.file_name().ok_or_else(|| {
        CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "目标保险库路径没有文件名",
        ))
    })?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(".tmp");
    let tmp = vault_path.with_file_name(tmp_name);
    std::fs::copy(backup, &tmp)?;
    if let Err(err) = std::fs::rename(&tmp, vault_path) {
        // 恢复失败时清理半成品临时文件。
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

/// 是否到了下一次快照时间。
pub fn due_for_snapshot(
    last: Option<DateTime<Utc>>,
    interval_hours: u32,
    now: DateTime<Utc>,
) -> bool {
    let Some(last) = last else {
        return true;
    };
    if interval_hours == 0 {
        return false;
    }
    now - last >= chrono::Duration::hours(interval_hours as i64)
}

/// 计算不冲突的快照路径：基准名已存在则追加 `-2`/`-3`… 序号。
fn unique_snapshot_path(dir: &Path, ts: &str) -> PathBuf {
    let mut candidate = dir.join(format!("{NAME_PREFIX}{ts}{NAME_SUFFIX}"));
    let mut seq = 2u32;
    while candidate.exists() {
        candidate = dir.join(format!("{NAME_PREFIX}{ts}-{seq}{NAME_SUFFIX}"));
        seq += 1;
    }
    candidate
}

/// 按文件名（字典序即时间序）降序保留最新 `keep` 份，其余删除（失败忽略）。
fn prune(dir: &Path, keep: usize) {
    let mut names: Vec<String> = match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| is_backup_name(name))
            .collect(),
        Err(_) => return,
    };
    names.sort();
    for name in names.iter().rev().skip(keep) {
        let _ = std::fs::remove_file(dir.join(name));
    }
}

/// 是否为本模块的备份文件名（`keyvault-*.kvlt.bak`）。
fn is_backup_name(name: &str) -> bool {
    name.starts_with(NAME_PREFIX) && name.ends_with(NAME_SUFFIX)
}

/// 从文件名解析快照时间：主体 `YYYYMMDD-HHMMSS`；带 `-2` 序号形态取主体
/// 再试；解析失败 → `None`。
fn parse_backup_time(name: &str) -> Option<DateTime<Utc>> {
    let stem = name
        .strip_prefix(NAME_PREFIX)?
        .strip_suffix(NAME_SUFFIX)?;
    let main = match stem.rsplit_once('-') {
        // 尾段为 1~2 位纯数字（同秒序号 -2/-10…）→ 剥掉取主体。
        Some((head, tail)) if (1..=2).contains(&tail.len()) && tail.parse::<u32>().is_ok() => head,
        _ => stem,
    };
    NaiveDateTime::parse_from_str(main, "%Y%m%d-%H%M%S")
        .ok()
        .map(|naive| naive.and_utc())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use tempfile::TempDir;

    /// 固定时间 2026-01-01 00:00:00 UTC + 偏移小时。
    fn at(hour_offset: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
            + chrono::Duration::hours(hour_offset)
    }

    /// 在临时目录里造一个假保险库文件（返回的 TempDir 保活到测试结束）。
    fn fake_vault(bytes: &[u8]) -> (TempDir, PathBuf) {
        let dir = TempDir::new().expect("临时目录创建失败");
        let path = dir.path().join("vault.kvlt");
        std::fs::write(&path, bytes).expect("写入失败");
        (dir, path)
    }

    #[test]
    fn snapshot_creates_named_file_with_same_bytes() {
        let (dir, vault) = fake_vault(b"vault-bytes-v1");
        let backups = dir.path().join("backups");
        let target = snapshot(&vault, &backups, 3, at(0)).expect("快照应成功");
        assert_eq!(
            target.file_name().and_then(|n| n.to_str()),
            Some("keyvault-20260101-000000.kvlt.bak")
        );
        let copied = std::fs::read(&target).expect("备份文件应存在");
        assert_eq!(copied, b"vault-bytes-v1");
        assert!(backups.is_dir(), "备份目录应被自动创建");
    }

    #[test]
    fn snapshot_same_second_gets_sequence_suffix() {
        let (dir, vault) = fake_vault(b"v1");
        let backups = dir.path().join("backups");
        let first = snapshot(&vault, &backups, 10, at(0)).expect("第一次快照应成功");
        std::fs::write(&vault, b"v2-longer").expect("写入失败");
        let second = snapshot(&vault, &backups, 10, at(0)).expect("同秒第二次快照应成功");
        assert_eq!(
            first.file_name().and_then(|n| n.to_str()),
            Some("keyvault-20260101-000000.kvlt.bak")
        );
        assert_eq!(
            second.file_name().and_then(|n| n.to_str()),
            Some("keyvault-20260101-000000-2.kvlt.bak")
        );
        assert_eq!(std::fs::read(&first).unwrap(), b"v1");
        assert_eq!(std::fs::read(&second).unwrap(), b"v2-longer");
    }

    #[test]
    fn snapshot_missing_vault_is_io_error() {
        let dir = TempDir::new().expect("临时目录创建失败");
        let result = snapshot(Path::new("/nonexistent/keyvault.vault"), dir.path(), 3, at(0));
        assert!(matches!(result, Err(CoreError::Io(_))));
    }

    #[test]
    fn prune_keeps_only_newest_n() {
        let (dir, vault) = fake_vault(b"seed");
        let backups = dir.path().join("backups");
        snapshot(&vault, &backups, 2, at(0)).expect("快照 1");
        snapshot(&vault, &backups, 2, at(1)).expect("快照 2");
        snapshot(&vault, &backups, 2, at(2)).expect("快照 3");
        let listed = list_backups(&backups);
        assert_eq!(listed.len(), 2, "keep=2 应只剩两份");
        // 降序：最新在前，最旧的 000000 已被轮换删除。
        assert!(listed[0].path.to_string_lossy().contains("keyvault-20260101-020000"));
        assert!(listed[1].path.to_string_lossy().contains("keyvault-20260101-010000"));
        assert!(!backups.join("keyvault-20260101-000000.kvlt.bak").exists());
    }

    #[test]
    fn keep_zero_still_keeps_the_fresh_one() {
        let (dir, vault) = fake_vault(b"seed");
        let backups = dir.path().join("backups");
        let target = snapshot(&vault, &backups, 0, at(0)).expect("快照应成功");
        assert!(target.exists(), "keep=0 视为 1，刚制作的备份必须保留");
    }

    #[test]
    fn list_backups_orders_and_parses_timestamps() {
        let dir = TempDir::new().expect("临时目录创建失败");
        let backups = dir.path().join("backups");
        std::fs::create_dir_all(&backups).unwrap();
        std::fs::write(backups.join("keyvault-20260102-030405.kvlt.bak"), b"12345").unwrap();
        std::fs::write(backups.join("keyvault-20260101-000000-2.kvlt.bak"), b"ab").unwrap();
        std::fs::write(backups.join("keyvault-garbage.kvlt.bak"), b"x").unwrap();
        std::fs::write(backups.join("not-a-backup.txt"), b"x").unwrap();

        let listed = list_backups(&backups);
        assert_eq!(listed.len(), 3, "非备份名（not-a-backup.txt）应被过滤");
        // 降序：20260102 > 20260101 > None（garbage 排最后）。
        let jan2 = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(listed[0].size_bytes, 5);
        assert_eq!(listed[0].at, Some(jan2));
        assert_eq!(listed[1].size_bytes, 2);
        // -2 序号形态：时间取主体部分。
        assert_eq!(listed[1].at, Some(at(0)));
        assert_eq!(listed[2].at, None);

        // 目录不存在 → 空表。
        assert!(list_backups(Path::new("/nonexistent/keyvault-backups")).is_empty());
    }

    #[test]
    fn restore_replaces_vault_bytes_atomically() {
        let (dir, vault) = fake_vault(b"original-v1");
        let backups = dir.path().join("backups");
        let target = snapshot(&vault, &backups, 3, at(0)).expect("快照应成功");
        // 之后保险库被改成别的内容，再恢复。
        std::fs::write(&vault, b"changed-v2").unwrap();
        restore(&target, &vault).expect("恢复应成功");
        assert_eq!(std::fs::read(&vault).unwrap(), b"original-v1");
        // 恢复不留 .tmp 残留。
        assert!(!vault.with_file_name("vault.kvlt.tmp").exists());
        // 备份本体保持不动。
        assert_eq!(std::fs::read(&target).unwrap(), b"original-v1");
    }

    #[test]
    fn restore_missing_backup_is_io_error() {
        let dir = TempDir::new().expect("临时目录创建失败");
        let vault = dir.path().join("vault.kvlt");
        std::fs::write(&vault, b"x").unwrap();
        let result = restore(&dir.path().join("nope.kvlt.bak"), &vault);
        assert!(matches!(result, Err(CoreError::Io(_))));
    }

    #[test]
    fn due_for_snapshot_rules() {
        let now = Utc::now();
        // 从未快照 → 立即该做。
        assert!(due_for_snapshot(None, 24, now));
        // interval 0 = 关闭。
        assert!(!due_for_snapshot(Some(now), 0, now));
        // 超过间隔 → 该做；不足 → 不该。
        assert!(due_for_snapshot(Some(now - chrono::Duration::hours(25)), 24, now));
        assert!(!due_for_snapshot(Some(now - chrono::Duration::hours(23)), 24, now));
        // 恰好到达间隔（>=）→ 该做。
        let past = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
        let now2 = past + chrono::Duration::hours(24);
        assert!(due_for_snapshot(Some(past), 24, now2));
    }
}

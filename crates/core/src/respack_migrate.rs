//! 旧散落资源目录（`.kvlt.attachments/`、`custom_icons/`、`favicons/`）自动无损迁移至 `.kvres`。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Utc;

use crate::attachments;
use crate::kdbx::custom_icons_dir;
use crate::model::Vault;

use super::{NS_ATTACHMENTS, NS_CUSTOM_ICONS, NS_FAVICONS, ResPack};

const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
const MAX_CUSTOM_ICON_BYTES: u64 = 2 * 1024 * 1024;
const MAX_FAVICON_BYTES: u64 = 512 * 1024;

/// 迁移汇总报告（零数据丢失：失败项保留在原目录不动）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub attachments: usize,
    pub custom_icons: usize,
    pub favicons: usize,
    pub skipped: usize,
}

impl MigrationReport {
    pub const fn total(self) -> usize {
        self.attachments + self.custom_icons + self.favicons
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn remove_dir_if_empty(dir: &Path) {
    let Ok(mut it) = fs::read_dir(dir) else {
        return;
    };
    if it.next().is_none() {
        let _ = fs::remove_dir(dir);
    }
}

fn has_valid_png_ihdr(bytes: &[u8]) -> bool {
    bytes.len() >= 24 && bytes.starts_with(PNG_SIG) && &bytes[12..16] == b"IHDR"
}

fn file_mtime_secs(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|| Utc::now().timestamp())
}

/// 将旧目录中的加密附件、自定义图标与未过期网站图标无损迁入 `pack`。
///
/// 顺序安全：先批量加密写入 `pack` 并落盘成功后，再删除已确认迁移的旧文件，
/// 最后尝试删除空目录；任何校验或解密失败的文件一律原样保留在旧目录。
pub fn migrate_legacy_resources(
    vault_path: &Path,
    vault: &Vault,
    master_key: &[u8; 32],
    pack: &ResPack,
    legacy_favicons_dir: Option<&Path>,
    favicon_ttl: Duration,
) -> MigrationReport {
    let mut report = MigrationReport::default();
    let mut batch: Vec<(String, Vec<u8>, i64)> = Vec::new();
    let mut to_remove: Vec<PathBuf> = Vec::new();
    let now_ts = Utc::now().timestamp();

    // 1) 加密附件（仅迁移保险库仍引用的条目，旧钥解密后以资源密钥重封）。
    let att_dir = attachments::attachments_dir(vault_path);
    if att_dir.is_dir() {
        let mut seen = BTreeSet::new();
        for item in &vault.items {
            for meta in &item.attachments {
                if !seen.insert(meta.id.clone()) || uuid::Uuid::parse_str(&meta.id).is_err() {
                    continue;
                }
                let vpath = format!("{NS_ATTACHMENTS}{}", meta.id);
                let src = att_dir.join(&meta.id);
                if !src.is_file() {
                    continue;
                }
                if pack.contains(&vpath) {
                    to_remove.push(src);
                    continue;
                }
                match attachments::read(vault_path, master_key, meta) {
                    Ok(plain) => {
                        let ts = fs::metadata(&src)
                            .ok()
                            .map(|m| file_mtime_secs(&m))
                            .unwrap_or(now_ts);
                        batch.push((vpath, plain, ts));
                        to_remove.push(src);
                        report.attachments += 1;
                    }
                    Err(_) => report.skipped += 1,
                }
            }
        }
    }

    // 2) 自定义图标与 KDBX 图标（<sha256>.png 或 <uuid>.png）。
    let icons_dir = custom_icons_dir(vault_path);
    if icons_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&icons_dir)
    {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let src = entry.path();
            let Some(fname) = src.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = fname.strip_suffix(".png") else {
                continue;
            };
            if !is_hex64(stem) && uuid::Uuid::parse_str(stem).is_err() {
                report.skipped += 1;
                continue;
            }
            let Ok(meta) = fs::metadata(&src) else {
                report.skipped += 1;
                continue;
            };
            if meta.len() == 0 || meta.len() > MAX_CUSTOM_ICON_BYTES {
                report.skipped += 1;
                continue;
            }
            let vpath = format!("{NS_CUSTOM_ICONS}{stem}");
            if pack.contains(&vpath) {
                to_remove.push(src);
                continue;
            }
            match fs::read(&src) {
                Ok(bytes) if has_valid_png_ihdr(&bytes) => {
                    batch.push((vpath, bytes, file_mtime_secs(&meta)));
                    to_remove.push(src);
                    report.custom_icons += 1;
                }
                _ => report.skipped += 1,
            }
        }
    }

    // 3) 网站 Favicon 缓存（仅迁移未过期合法 PNG，保留原始 mtime）。
    if let Some(fav_dir) = legacy_favicons_dir
        && fav_dir.is_dir()
        && let Ok(entries) = fs::read_dir(fav_dir)
    {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            let src = entry.path();
            let Some(fname) = src.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = fname.strip_suffix(".png") else {
                continue;
            };
            if !is_hex64(stem) {
                continue;
            }
            let Ok(meta) = fs::metadata(&src) else {
                continue;
            };
            if meta.len() == 0 || meta.len() > MAX_FAVICON_BYTES {
                report.skipped += 1;
                continue;
            }
            let expired = meta
                .modified()
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .is_some_and(|age| age > favicon_ttl);
            if expired {
                let _ = fs::remove_file(&src);
                continue;
            }
            let vpath = format!("{NS_FAVICONS}{stem}");
            if pack.contains(&vpath) {
                to_remove.push(src);
                continue;
            }
            match fs::read(&src) {
                Ok(bytes) if has_valid_png_ihdr(&bytes) => {
                    batch.push((vpath, bytes, file_mtime_secs(&meta)));
                    to_remove.push(src);
                    report.favicons += 1;
                }
                _ => report.skipped += 1,
            }
        }
    }

    if !batch.is_empty() {
        let refs: Vec<(&str, &[u8], i64)> = batch
            .iter()
            .map(|(k, v, ts)| (k.as_str(), v.as_slice(), *ts))
            .collect();
        if pack.put_batch(&refs).is_err() {
            return MigrationReport {
                skipped: report.skipped + report.total(),
                ..Default::default()
            };
        }
    }

    for path in to_remove {
        let _ = fs::remove_file(&path);
    }
    remove_dir_if_empty(&att_dir);
    remove_dir_if_empty(&icons_dir);
    if let Some(fav_dir) = legacy_favicons_dir {
        remove_dir_if_empty(fav_dir);
    }
    if report.total() > 0 {
        let _ = pack.compact();
    }
    report
}

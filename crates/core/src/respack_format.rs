//! `KVRES` v1 底层二进制格式、崩溃恢复扫描与持久化原子替换辅助。

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::CoreError;
use crate::model::Vault;

const HEADER_MAGIC: [u8; 5] = *b"KVRES";
const FOOTER_MAGIC: [u8; 8] = *b"KVRESEND";
const FORMAT_VERSION: u8 = 1;
const INDEX_VERSION: u32 = 1;
pub(super) const HEADER_LEN: u64 = 8;
pub(super) const FOOTER_LEN: u64 = 32;
const MAX_VPATH_LEN: usize = 256;
const MAX_RECOVERY_SCAN: u64 = 16 * 1024 * 1024;
const MAX_INDEX_BYTES: u32 = 64 * 1024 * 1024;

/// 校验虚拟路径合法性（防空段、穿越与分隔符注入）。
pub fn validate_vpath(vpath: &str) -> Result<&str, CoreError> {
    if !vpath.starts_with('/')
        || vpath.len() < 2
        || vpath.len() > MAX_VPATH_LEN
        || vpath.ends_with('/')
        || vpath.contains('\0')
        || vpath.contains('\\')
    {
        return Err(CoreError::Format(format!("非法资源虚拟路径: {vpath:?}")));
    }
    for seg in vpath[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CoreError::Format(format!("非法资源虚拟路径: {vpath:?}")));
        }
    }
    Ok(vpath)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct IndexEntry {
    pub offset: u64,
    pub sealed_len: u32,
    pub plain_len: u64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct IndexDoc {
    pub version: u32,
    pub entries: BTreeMap<String, IndexEntry>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Footer {
    pub index_offset: u64,
    pub index_len: u32,
    pub dead_bytes: u64,
}

pub(super) fn derive_subkey(master: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(master);
    let digest: [u8; 32] = hasher.finalize().into();
    Zeroizing::new(digest)
}

pub(super) fn encode_header() -> [u8; HEADER_LEN as usize] {
    let mut buf = [0u8; HEADER_LEN as usize];
    buf[0..5].copy_from_slice(&HEADER_MAGIC);
    buf[5] = FORMAT_VERSION;
    buf
}

pub(super) fn validate_header(buf: &[u8; HEADER_LEN as usize]) -> Result<(), CoreError> {
    if buf[0..5] != HEADER_MAGIC {
        return Err(CoreError::Format("KVRES 文件魔数不匹配".into()));
    }
    if buf[5] != FORMAT_VERSION {
        return Err(CoreError::Format(format!("不支持的 KVRES 版本：{}", buf[5])));
    }
    Ok(())
}

fn encode_footer(footer: Footer) -> [u8; FOOTER_LEN as usize] {
    let mut buf = [0u8; FOOTER_LEN as usize];
    buf[0..8].copy_from_slice(&footer.index_offset.to_le_bytes());
    buf[8..12].copy_from_slice(&footer.index_len.to_le_bytes());
    buf[16..24].copy_from_slice(&footer.dead_bytes.to_le_bytes());
    buf[24..32].copy_from_slice(&FOOTER_MAGIC);
    buf
}

fn parse_footer(buf: &[u8; FOOTER_LEN as usize]) -> Option<Footer> {
    if buf[24..32] != FOOTER_MAGIC {
        return None;
    }
    let index_offset = u64::from_le_bytes(buf[0..8].try_into().ok()?);
    let index_len = u32::from_le_bytes(buf[8..12].try_into().ok()?);
    let dead_bytes = u64::from_le_bytes(buf[16..24].try_into().ok()?);
    if index_offset < HEADER_LEN || index_len == 0 || index_len > MAX_INDEX_BYTES {
        return None;
    }
    Some(Footer { index_offset, index_len, dead_bytes })
}

fn validate_entries(doc: &IndexDoc, index_offset: u64) -> Result<(), CoreError> {
    if doc.version != INDEX_VERSION {
        return Err(CoreError::Format(format!("不支持的 KVRES 索引版本：{}", doc.version)));
    }
    for (k, e) in &doc.entries {
        validate_vpath(k)?;
        let end = e
            .offset
            .checked_add(4)
            .and_then(|v| v.checked_add(u64::from(e.sealed_len)))
            .ok_or_else(|| CoreError::Format("KVRES 条目偏移溢出".into()))?;
        if e.offset < HEADER_LEN || end > index_offset || (e.sealed_len as usize) < crypto::NONCE_LEN + crypto::TAG_LEN {
            return Err(CoreError::Format(format!("KVRES 条目越界：{k}")));
        }
    }
    Ok(())
}

pub(super) fn read_index_at(file: &mut File, end_pos: u64, index_key: &[u8; 32]) -> Result<(Footer, IndexDoc), CoreError> {
    if end_pos < HEADER_LEN + FOOTER_LEN {
        return Err(CoreError::Format("KVRES 文件过短".into()));
    }
    let mut fbuf = [0u8; FOOTER_LEN as usize];
    file.seek(SeekFrom::Start(end_pos - FOOTER_LEN))?;
    file.read_exact(&mut fbuf)?;
    let footer = parse_footer(&fbuf).ok_or_else(|| CoreError::Format("KVRES Footer 无效".into()))?;
    let expected_end = footer
        .index_offset
        .checked_add(u64::from(footer.index_len))
        .and_then(|v| v.checked_add(FOOTER_LEN))
        .ok_or_else(|| CoreError::Format("KVRES Footer 长度溢出".into()))?;
    if expected_end != end_pos {
        return Err(CoreError::Format("KVRES Footer 与文件长度不一致".into()));
    }
    let mut sealed = vec![0u8; footer.index_len as usize];
    file.seek(SeekFrom::Start(footer.index_offset))?;
    file.read_exact(&mut sealed)?;
    let plain = Zeroizing::new(crypto::open(index_key, &sealed)?);
    let doc: IndexDoc = serde_json::from_slice(&plain)?;
    validate_entries(&doc, footer.index_offset)?;
    Ok((footer, doc))
}

/// 崩溃恢复：从文件末尾向前扫描最近一个合法且可解密的 `KVRESEND` Footer。
pub(super) fn scan_recovery_footer(
    file: &mut File,
    file_len: u64,
    index_key: &[u8; 32],
) -> Option<(u64, Footer, IndexDoc)> {
    let min_pos = file_len.saturating_sub(MAX_RECOVERY_SCAN).max(HEADER_LEN);
    let mut end = file_len;
    const CHUNK: u64 = 64 * 1024;
    while end > min_pos {
        let start = end.saturating_sub(CHUNK).max(min_pos);
        let read_len = (end - start).min(file_len - start) as usize;
        if read_len < FOOTER_MAGIC.len() {
            break;
        }
        let mut buf = vec![0u8; read_len];
        if file.seek(SeekFrom::Start(start)).is_err() || file.read_exact(&mut buf).is_err() {
            return None;
        }
        let mut pos = buf.len();
        while pos >= FOOTER_MAGIC.len() {
            if buf[pos - FOOTER_MAGIC.len()..pos] == FOOTER_MAGIC {
                let candidate_end = start + pos as u64;
                if candidate_end < file_len
                    && let Ok((footer, doc)) = read_index_at(file, candidate_end, index_key)
                {
                    return Some((candidate_end, footer, doc));
                }
            }
            pos -= 1;
        }
        if start == min_pos {
            break;
        }
        end = start.saturating_add((FOOTER_MAGIC.len() - 1) as u64);
    }
    None
}

pub(super) fn open_private_rw_new(path: &Path) -> Result<File, CoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let file = OpenOptions::new().write(true).create_new(true).open(path)?;
    Ok(file)
}

pub(crate) fn unique_tmp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.kvres".to_owned());
    path.with_file_name(format!(".{name}.{}.tmp", Vault::new_uuid()))
}

pub(super) fn write_index_and_footer(
    file: &mut File,
    index_offset: u64,
    dead_bytes: u64,
    entries: &BTreeMap<String, IndexEntry>,
    index_key: &[u8; 32],
) -> Result<u64, CoreError> {
    let doc = IndexDoc { version: INDEX_VERSION, entries: entries.clone() };
    let plain = Zeroizing::new(serde_json::to_vec(&doc)?);
    let sealed = crypto::seal(index_key, &plain)?;
    let index_len = u32::try_from(sealed.len())
        .map_err(|_| CoreError::Format("KVRES 索引超过 4 GiB 上限".into()))?;
    let footer = Footer { index_offset, index_len, dead_bytes };
    file.write_all(&sealed)?;
    file.write_all(&encode_footer(footer))?;
    Ok(index_offset + sealed.len() as u64 + FOOTER_LEN)
}

/// 原子 rename 后同步父目录项（Unix 尽力而为；与 `.kvlt` 落盘语义对齐）。
pub(crate) fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// 跨平台原子替换：Windows 下遇杀软/备份句柄占用时退避重试，完成后同步父目录。
pub(crate) fn rename_with_retry(src: &Path, dst: &Path) -> Result<(), CoreError> {
    #[cfg(windows)]
    {
        const BACKOFF_MS: [u64; 5] = [20, 40, 80, 120, 160];
        let mut last_err = None;
        for delay in BACKOFF_MS.into_iter().map(Some).chain(std::iter::once(None)) {
            match fs::rename(src, dst) {
                Ok(()) => {
                    sync_parent_dir(dst);
                    return Ok(());
                }
                Err(e)
                    if delay.is_some()
                        && (e.kind() == std::io::ErrorKind::PermissionDenied
                            || matches!(e.raw_os_error(), Some(5 | 32))) =>
                {
                    last_err = Some(e);
                    if let Some(ms) = delay {
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                    }
                }
                Err(e) => return Err(CoreError::Io(e)),
            }
        }
        return Err(CoreError::Io(
            last_err.unwrap_or_else(|| std::io::Error::other("rename failed")),
        ));
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)?;
        sync_parent_dir(dst);
        Ok(())
    }
}

/// 以 64 KiB 固定缓冲流式计算文件 SHA-256 小写 hex（避免大资源库整文件入内存）。
pub(crate) fn sha256_file(path: &Path) -> Result<String, CoreError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

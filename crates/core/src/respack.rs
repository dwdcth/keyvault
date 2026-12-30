//! 单文件加密虚拟文件系统（`KVRES` v1）：将网站图标、自定义图标与加密附件
//! 收敛到与 `.kvlt` 同级的单个 `.kvres` 文件中（零外部数据库依赖、无 `-wal`/`-shm` 副文件）。
//!
//! 布局：
//! - Header（8B）：`b"KVRES"[5] | version u8 = 1 | flags u16 LE = 0`
//! - Record：`sealed_len u32 LE | crypto::seal(data_key, plaintext)`
//! - 尾部加密索引：`crypto::seal(index_key, JSON(IndexDoc))`
//! - 固定 Footer（32B）：`index_offset u64 LE | index_len u32 LE | flags u32 LE = 0 | dead_bytes u64 LE | b"KVRESEND"[8]`
//!
//! 安全与可靠性：
//! - 数据块与尾部索引使用从 `Vault.resource_key` 经域分离 SHA-256 派生的独立 256-bit 密钥；
//! - 所有修改均顺序追加到旧文件末尾之后（绝不破坏已提交区段），`sync_all()` 后更新索引；
//! - 若写入中途断电造成尾部残缺，打开时向前回扫最近一个合法解密的 `KVRESEND` Footer 并自动截断恢复；
//! - `delete_and_compact` / `clear_prefix` 会立即原子重写 `.tmp` 并 `rename`，物理抹除已删机密密文。

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::CoreError;
use crate::model::Vault;

#[path = "respack_migrate.rs"]
pub mod migrate;
pub use migrate::{MigrationReport, migrate_legacy_resources};

/// 网站图标虚拟目录前缀。
pub const NS_FAVICONS: &str = "/favicons/";
/// 自定义 / KDBX 图标虚拟目录前缀。
pub const NS_CUSTOM_ICONS: &str = "/custom_icons/";
/// 条目加密附件虚拟目录前缀。
pub const NS_ATTACHMENTS: &str = "/attachments/";

const HEADER_MAGIC: [u8; 5] = *b"KVRES";
const FOOTER_MAGIC: [u8; 8] = *b"KVRESEND";
const FORMAT_VERSION: u8 = 1;
const INDEX_VERSION: u32 = 1;
const HEADER_LEN: u64 = 8;
const FOOTER_LEN: u64 = 32;
const MAX_VPATH_LEN: usize = 256;
const MAX_RECOVERY_SCAN: u64 = 16 * 1024 * 1024;
const AUTO_COMPACT_MIN_DEAD: u64 = 2 * 1024 * 1024;
const AUTO_COMPACT_FORCE_DEAD: u64 = 8 * 1024 * 1024;
const MAX_INDEX_BYTES: u32 = 64 * 1024 * 1024;

/// 推导资源库默认路径（`<vault>.kvlt` → `<vault>.kvres`）。
pub fn respack_path(vault_path: &Path) -> PathBuf {
    if vault_path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("kvlt"))
    {
        vault_path.with_extension("kvres")
    } else {
        let mut name = vault_path
            .file_name()
            .map(|n| n.to_os_string())
            .unwrap_or_else(|| "vault".into());
        name.push(".kvres");
        vault_path.with_file_name(name)
    }
}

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
struct IndexEntry {
    offset: u64,
    sealed_len: u32,
    plain_len: u64,
    updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IndexDoc {
    version: u32,
    entries: BTreeMap<String, IndexEntry>,
}

#[derive(Debug, Clone, Copy)]
struct Footer {
    index_offset: u64,
    index_len: u32,
    dead_bytes: u64,
}

/// 资源库统计快照（供设置页展示与单测断言）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResPackStats {
    pub total_entries: usize,
    pub favicons: usize,
    pub custom_icons: usize,
    pub attachments: usize,
    pub live_bytes: u64,
    pub file_bytes: u64,
    pub dead_bytes: u64,
}

struct ResPackInner {
    exists: bool,
    file_len: u64,
    index_offset: u64,
    dead_bytes: u64,
    entries: BTreeMap<String, IndexEntry>,
    data_key: Zeroizing<[u8; crypto::KEY_LEN]>,
    index_key: Zeroizing<[u8; crypto::KEY_LEN]>,
}

/// 线程安全的单文件加密资源库句柄（Drop 时自动擦除派生子密钥）。
pub struct ResPack {
    path: PathBuf,
    inner: Mutex<ResPackInner>,
}

fn derive_subkey(master: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(master);
    let digest: [u8; 32] = hasher.finalize().into();
    Zeroizing::new(digest)
}

fn encode_header() -> [u8; HEADER_LEN as usize] {
    let mut buf = [0u8; HEADER_LEN as usize];
    buf[0..5].copy_from_slice(&HEADER_MAGIC);
    buf[5] = FORMAT_VERSION;
    buf
}

fn validate_header(buf: &[u8; HEADER_LEN as usize]) -> Result<(), CoreError> {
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

fn read_index_at(file: &mut File, end_pos: u64, index_key: &[u8; 32]) -> Result<(Footer, IndexDoc), CoreError> {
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
fn scan_recovery_footer(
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

fn open_private_rw_new(path: &Path) -> Result<File, CoreError> {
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

fn unique_tmp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.kvres".to_owned());
    path.with_file_name(format!(".{name}.{}.tmp", Vault::new_uuid()))
}

fn write_index_and_footer(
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

impl ResPack {
    /// 打开既有 `.kvres` 文件，若不存在则惰性初始化空索引（首次写入时建盘）。
    pub fn open_or_create(path: &Path, key: [u8; 32]) -> Result<Self, CoreError> {
        let data_key = derive_subkey(&key, b"kvres-v1-data\0");
        let index_key = derive_subkey(&key, b"kvres-v1-index\0");
        let mut inner = ResPackInner {
            exists: false,
            file_len: 0,
            index_offset: HEADER_LEN,
            dead_bytes: 0,
            entries: BTreeMap::new(),
            data_key,
            index_key,
        };
        if path.exists() {
            let mut file = File::open(path)?;
            let file_len = file.metadata()?.len();
            if file_len < HEADER_LEN + FOOTER_LEN {
                return Err(CoreError::Format("KVRES 文件过短或已损坏".into()));
            }
            let mut hbuf = [0u8; HEADER_LEN as usize];
            file.read_exact(&mut hbuf)?;
            validate_header(&hbuf)?;
            match read_index_at(&mut file, file_len, &inner.index_key) {
                Ok((footer, doc)) => {
                    inner.exists = true;
                    inner.file_len = file_len;
                    inner.index_offset = footer.index_offset;
                    inner.dead_bytes = footer.dead_bytes;
                    inner.entries = doc.entries;
                }
                Err(eof_err) => {
                    if let Some((valid_end, footer, doc)) =
                        scan_recovery_footer(&mut file, file_len, &inner.index_key)
                    {
                        drop(file);
                        let rw = OpenOptions::new().read(true).write(true).open(path)?;
                        rw.set_len(valid_end)?;
                        rw.sync_all()?;
                        inner.exists = true;
                        inner.file_len = valid_end;
                        inner.index_offset = footer.index_offset;
                        inner.dead_bytes = footer.dead_bytes;
                        inner.entries = doc.entries;
                    } else {
                        return Err(eof_err);
                    }
                }
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
            inner: Mutex::new(inner),
        })
    }

    /// 资源库文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 虚拟路径是否存在于索引中。
    pub fn contains(&self, vpath: &str) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .contains_key(vpath)
    }

    /// 列举指定前缀下的全部虚拟路径（按字典序）。
    pub fn list_prefix(&self, prefix: &str) -> Vec<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect()
    }

    /// 查询资源库当前统计快照。
    pub fn stats(&self) -> ResPackStats {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::stats_locked(&inner)
    }

    fn stats_locked(inner: &ResPackInner) -> ResPackStats {
        let mut st = ResPackStats {
            total_entries: inner.entries.len(),
            file_bytes: inner.file_len,
            dead_bytes: inner.dead_bytes,
            ..Default::default()
        };
        for (k, e) in &inner.entries {
            st.live_bytes = st.live_bytes.saturating_add(e.plain_len);
            if k.starts_with(NS_FAVICONS) {
                st.favicons += 1;
            } else if k.starts_with(NS_CUSTOM_ICONS) {
                st.custom_icons += 1;
            } else if k.starts_with(NS_ATTACHMENTS) {
                st.attachments += 1;
            }
        }
        st
    }

    /// 列举全部存活条目的 `(vpath, updated_at)` 元数据快照。
    pub fn list_entries_meta(&self) -> Vec<(String, i64)> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .iter()
            .map(|(k, e)| (k.clone(), e.updated_at))
            .collect()
    }

    /// 在锁内读取当前 `.kvres` 完整字节（不存在返回 `Ok(None)`，与并发写/压缩一致）。
    pub fn read_file_bytes(&self) -> Result<Option<Vec<u8>>, CoreError> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner.exists {
            return Ok(None);
        }
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CoreError::Io(e)),
        }
    }

    /// 校验并原子热切换 `staged_path` 至本资源库（支持跨设备 `resource_key` 收敛）。
    pub fn swap_from_staged(&self, staged_path: &Path, key: [u8; 32]) -> Result<(), CoreError> {
        let verified = Self::open_or_create(staged_path, key)?;
        let staged_inner = verified.inner.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() && !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(staged_path, &self.path)?;
        *inner = staged_inner;
        Ok(())
    }

    /// 读取并解密指定虚拟路径的明文（锁内完成读盘并释放文件句柄，再锁外解密）。
    pub fn get(&self, vpath: &str) -> Result<Option<Vec<u8>>, CoreError> {
        validate_vpath(vpath)?;
        let (entry, sealed, data_key) = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(e) = inner.entries.get(vpath).cloned() else {
                return Ok(None);
            };
            let mut file = File::open(&self.path)?;
            file.seek(SeekFrom::Start(e.offset + 4))?;
            let mut sealed = vec![0u8; e.sealed_len as usize];
            file.read_exact(&mut sealed)?;
            (e, sealed, inner.data_key.clone())
        };
        let plain = crypto::open(&data_key, &sealed)?;
        if plain.len() as u64 != entry.plain_len {
            return Err(CoreError::Format(format!("KVRES 条目长度不匹配：{vpath}")));
        }
        Ok(Some(plain))
    }

    /// 读取带 TTL 校验的资源（过期自动删除并返回 `Ok(None)`）。
    pub fn get_if_fresh(&self, vpath: &str, max_age: Duration) -> Result<Option<Vec<u8>>, CoreError> {
        validate_vpath(vpath)?;
        let expired = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = inner.entries.get(vpath) else {
                return Ok(None);
            };
            Utc::now().timestamp().saturating_sub(entry.updated_at) > max_age.as_secs() as i64
        };
        if expired {
            let _ = self.delete(vpath);
            return Ok(None);
        }
        self.get(vpath)
    }

    /// 新增或覆盖写入单条资源。
    pub fn put(&self, vpath: &str, data: &[u8]) -> Result<(), CoreError> {
        self.put_with_ts(vpath, data, Utc::now().timestamp())
    }

    /// 以指定时间戳（Unix 秒）写入单条资源。
    pub fn put_with_ts(&self, vpath: &str, data: &[u8], updated_at: i64) -> Result<(), CoreError> {
        self.put_batch(&[(vpath, data, updated_at)])
    }

    /// 批量原子追加写入多条资源（仅重写一次尾部索引与 Footer）。
    pub fn put_batch(&self, items: &[(&str, &[u8], i64)]) -> Result<(), CoreError> {
        if items.is_empty() {
            return Ok(());
        }
        for &(vpath, _, _) in items {
            validate_vpath(vpath)?;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut sealed_items = Vec::with_capacity(items.len());
        for &(vpath, data, ts) in items {
            let sealed = crypto::seal(&inner.data_key, data)?;
            let sealed_len = u32::try_from(sealed.len())
                .map_err(|_| CoreError::Format("KVRES 单条密文超过 4 GiB 上限".into()))?;
            sealed_items.push((vpath.to_owned(), sealed, sealed_len, data.len() as u64, ts));
        }
        if !inner.exists {
            let tmp = unique_tmp_path(&self.path);
            let res = (|| -> Result<(u64, u64, BTreeMap<String, IndexEntry>), CoreError> {
                let mut file = open_private_rw_new(&tmp)?;
                file.write_all(&encode_header())?;
                let mut cursor = HEADER_LEN;
                let mut entries = BTreeMap::new();
                for (vpath, sealed, sealed_len, plain_len, ts) in &sealed_items {
                    file.write_all(&sealed_len.to_le_bytes())?;
                    file.write_all(sealed)?;
                    entries.insert(
                        vpath.clone(),
                        IndexEntry {
                            offset: cursor,
                            sealed_len: *sealed_len,
                            plain_len: *plain_len,
                            updated_at: *ts,
                        },
                    );
                    cursor += 4 + u64::from(*sealed_len);
                }
                let new_len = write_index_and_footer(&mut file, cursor, 0, &entries, &inner.index_key)?;
                file.sync_all()?;
                drop(file);
                fs::rename(&tmp, &self.path)?;
                Ok((cursor, new_len, entries))
            })();
            match res {
                Ok((index_offset, file_len, entries)) => {
                    inner.exists = true;
                    inner.index_offset = index_offset;
                    inner.file_len = file_len;
                    inner.dead_bytes = 0;
                    inner.entries = entries;
                    return Ok(());
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
            }
        }

        let prev_len = inner.file_len;
        let prev_index_size = prev_len.saturating_sub(inner.index_offset);
        let mut next_entries = inner.entries.clone();
        let mut added_dead = prev_index_size;

        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let write_res = (|| -> Result<(u64, u64), CoreError> {
            file.seek(SeekFrom::Start(prev_len))?;
            let mut cursor = prev_len;
            for (vpath, sealed, sealed_len, plain_len, ts) in &sealed_items {
                file.write_all(&sealed_len.to_le_bytes())?;
                file.write_all(sealed)?;
                if let Some(old) = next_entries.insert(
                    vpath.clone(),
                    IndexEntry {
                        offset: cursor,
                        sealed_len: *sealed_len,
                        plain_len: *plain_len,
                        updated_at: *ts,
                    },
                ) {
                    added_dead = added_dead.saturating_add(4 + u64::from(old.sealed_len));
                }
                cursor += 4 + u64::from(*sealed_len);
            }
            let new_dead = inner.dead_bytes.saturating_add(added_dead);
            let new_len =
                write_index_and_footer(&mut file, cursor, new_dead, &next_entries, &inner.index_key)?;
            file.sync_all()?;
            Ok((cursor, new_len))
        })();
        let (new_index_offset, new_len) = match write_res {
            Ok(v) => v,
            Err(e) => {
                let _ = file.set_len(prev_len);
                let _ = file.sync_all();
                return Err(e);
            }
        };
        inner.entries = next_entries;
        inner.index_offset = new_index_offset;
        inner.file_len = new_len;
        inner.dead_bytes = inner.dead_bytes.saturating_add(added_dead);
        drop(file);
        if should_auto_compact(inner.dead_bytes, inner.file_len) {
            let _ = self.compact_locked(&mut inner);
        }
        Ok(())
    }

    /// 逻辑删除单条资源（仅追加新索引 + Footer；超碎片阈值自动压缩）。
    pub fn delete(&self, vpath: &str) -> Result<bool, CoreError> {
        validate_vpath(vpath)?;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(old) = inner.entries.remove(vpath) else {
            return Ok(false);
        };
        let added_dead = inner
            .file_len
            .saturating_sub(inner.index_offset)
            .saturating_add(4 + u64::from(old.sealed_len));
        self.append_index_locked(&mut inner, added_dead, true)?;
        Ok(true)
    }

    /// 删除指定资源并立即原子压缩，物理抹除已删条目密文。
    pub fn delete_and_compact(&self, vpaths: &[&str]) -> Result<usize, CoreError> {
        for &vpath in vpaths {
            validate_vpath(vpath)?;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut removed = 0usize;
        for &vpath in vpaths {
            if inner.entries.remove(vpath).is_some() {
                removed += 1;
            }
        }
        if removed > 0 && inner.exists {
            self.compact_locked(&mut inner)?;
        }
        Ok(removed)
    }

    /// 清空指定前缀下的全部资源并立即原子压缩回收空间。
    pub fn clear_prefix(&self, prefix: &str) -> Result<usize, CoreError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let before = inner.entries.len();
        inner.entries.retain(|k, _| !k.starts_with(prefix));
        let removed = before - inner.entries.len();
        if removed > 0 && inner.exists {
            self.compact_locked(&mut inner)?;
        }
        Ok(removed)
    }

    /// 手动执行原子压缩（重写存活记录到 `.tmp` 后 `rename`）。
    pub fn compact(&self) -> Result<ResPackStats, CoreError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.exists {
            self.compact_locked(&mut inner)?;
        }
        Ok(Self::stats_locked(&inner))
    }

    fn append_index_locked(
        &self,
        inner: &mut ResPackInner,
        added_dead: u64,
        allow_auto_compact: bool,
    ) -> Result<(), CoreError> {
        let prev_len = inner.file_len;
        let new_dead = inner.dead_bytes.saturating_add(added_dead);
        let mut file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let res = (|| -> Result<u64, CoreError> {
            file.seek(SeekFrom::Start(prev_len))?;
            let new_len =
                write_index_and_footer(&mut file, prev_len, new_dead, &inner.entries, &inner.index_key)?;
            file.sync_all()?;
            Ok(new_len)
        })();
        match res {
            Ok(new_len) => {
                inner.index_offset = prev_len;
                inner.file_len = new_len;
                inner.dead_bytes = new_dead;
                drop(file);
                if allow_auto_compact && should_auto_compact(inner.dead_bytes, inner.file_len) {
                    let _ = self.compact_locked(inner);
                }
                Ok(())
            }
            Err(e) => {
                let _ = file.set_len(prev_len);
                let _ = file.sync_all();
                Err(e)
            }
        }
    }

    fn compact_locked(&self, inner: &mut ResPackInner) -> Result<(), CoreError> {
        let mut src = File::open(&self.path)?;
        let tmp = unique_tmp_path(&self.path);
        let res = (|| -> Result<(u64, u64, BTreeMap<String, IndexEntry>), CoreError> {
            let mut dst = open_private_rw_new(&tmp)?;
            dst.write_all(&encode_header())?;
            let mut cursor = HEADER_LEN;
            let mut new_entries = BTreeMap::new();
            let mut buf = Vec::new();
            for (k, entry) in &inner.entries {
                src.seek(SeekFrom::Start(entry.offset + 4))?;
                buf.resize(entry.sealed_len as usize, 0);
                src.read_exact(&mut buf)?;
                dst.write_all(&entry.sealed_len.to_le_bytes())?;
                dst.write_all(&buf)?;
                new_entries.insert(
                    k.clone(),
                    IndexEntry {
                        offset: cursor,
                        sealed_len: entry.sealed_len,
                        plain_len: entry.plain_len,
                        updated_at: entry.updated_at,
                    },
                );
                cursor += 4 + u64::from(entry.sealed_len);
            }
            let new_len = write_index_and_footer(&mut dst, cursor, 0, &new_entries, &inner.index_key)?;
            dst.sync_all()?;
            drop(dst);
            drop(src);
            fs::rename(&tmp, &self.path)?;
            Ok((cursor, new_len, new_entries))
        })();
        match res {
            Ok((index_offset, file_len, new_entries)) => {
                inner.entries = new_entries;
                inner.index_offset = index_offset;
                inner.file_len = file_len;
                inner.dead_bytes = 0;
                inner.exists = true;
                Ok(())
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
}

fn should_auto_compact(dead_bytes: u64, file_bytes: u64) -> bool {
    dead_bytes >= AUTO_COMPACT_FORCE_DEAD
        || (dead_bytes >= AUTO_COMPACT_MIN_DEAD && dead_bytes.saturating_mul(3) >= file_bytes)
}

#[cfg(test)]
#[path = "respack_tests.rs"]
mod tests;

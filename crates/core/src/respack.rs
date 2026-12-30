//! 单文件加密虚拟文件系统（`KVRES` v1）：将网站图标、自定义图标与加密附件
//! 收敛到与 `.kvlt` 同级的单个 `.kvres` 文件中（零外部数据库依赖、无 `-wal`/`-shm` 副文件）。
//!
//! 布局与恢复实现位于 `respack_format.rs`；旧目录自动迁移位于 `respack_migrate.rs`。

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::Utc;
use zeroize::Zeroizing;

use crate::crypto;
use crate::error::CoreError;

#[path = "respack_format.rs"]
mod format;
#[path = "respack_migrate.rs"]
pub mod migrate;

pub use format::validate_vpath;
pub(crate) use format::{rename_with_retry, sha256_file};
pub use migrate::{MigrationReport, migrate_legacy_resources};

use format::{
    FOOTER_LEN, HEADER_LEN, IndexEntry, derive_subkey, encode_header, open_private_rw_new,
    read_index_at, scan_recovery_footer, unique_tmp_path, validate_header, write_index_and_footer,
};

/// 网站图标虚拟目录前缀。
pub const NS_FAVICONS: &str = "/favicons/";
/// 自定义 / KDBX 图标虚拟目录前缀。
pub const NS_CUSTOM_ICONS: &str = "/custom_icons/";
/// 条目加密附件虚拟目录前缀。
pub const NS_ATTACHMENTS: &str = "/attachments/";

const AUTO_COMPACT_MIN_DEAD: u64 = 2 * 1024 * 1024;
const AUTO_COMPACT_FORCE_DEAD: u64 = 8 * 1024 * 1024;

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
    epoch: AtomicU64,
    inner: Mutex<ResPackInner>,
}

impl ResPack {
    /// 打开既有 `.kvres` 文件，若不存在则惰性初始化空索引（首次写入时建盘）。
    pub fn open_or_create(path: &Path, key: [u8; 32]) -> Result<Self, CoreError> {
        let key = Zeroizing::new(key);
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
            epoch: AtomicU64::new(0),
            inner: Mutex::new(inner),
        })
    }

    /// 资源库文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 当前会话代际（锁库或切换活跃句柄时递增，拦截旧后台线程迟到 `swap`）。
    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// 递增会话代际并返回新值。
    pub fn bump_epoch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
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

    /// 读取当前 `.kvres` 完整字节（超过 `max_bytes` 直接拒绝；不存在返回 `Ok(None)`）。
    /// Unix 下在锁内打开文件描述符后即刻放锁再读盘，避免大文件同步阻塞 UI 线程。
    pub fn read_file_bytes_capped(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, CoreError> {
        #[cfg(unix)]
        {
            let (file, len) = {
                let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !inner.exists {
                    return Ok(None);
                }
                if inner.file_len > max_bytes as u64 {
                    return Err(CoreError::Format(format!(
                        "本地资源库 (.kvres) 超过 {} MiB 同步上限",
                        max_bytes / (1024 * 1024)
                    )));
                }
                let file = match File::open(&self.path) {
                    Ok(f) => f,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(CoreError::Io(e)),
                };
                (file, inner.file_len)
            };
            let mut buf = Vec::new();
            file.take(len).read_to_end(&mut buf)?;
            Ok(Some(buf))
        }
        #[cfg(not(unix))]
        {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !inner.exists {
                return Ok(None);
            }
            if inner.file_len > max_bytes as u64 {
                return Err(CoreError::Format(format!(
                    "本地资源库 (.kvres) 超过 {} MiB 同步上限",
                    max_bytes / (1024 * 1024)
                )));
            }
            match fs::read(&self.path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(CoreError::Io(e)),
            }
        }
    }

    /// 在锁语义一致下读取当前 `.kvres` 完整字节（不存在返回 `Ok(None)`）。
    pub fn read_file_bytes(&self) -> Result<Option<Vec<u8>>, CoreError> {
        self.read_file_bytes_capped(usize::MAX)
    }

    /// 校验并原子热切换 `staged_path` 至本资源库（支持跨设备 `resource_key` 收敛）。
    pub fn swap_from_staged(&self, staged_path: &Path, key: [u8; 32]) -> Result<(), CoreError> {
        let verified = Self::open_or_create(staged_path, key)?;
        let staged_inner = verified.inner.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        rename_with_retry(staged_path, &self.path)?;
        *inner = staged_inner;
        Ok(())
    }

    /// 带代际与期望文件 SHA-256 守卫的原子热切换（防后台同步覆盖同步窗口内用户写入或旧会话）。
    pub fn swap_from_staged_if_unchanged(
        &self,
        staged_path: &Path,
        key: [u8; 32],
        expected_sha: Option<&str>,
        expected_epoch: u64,
    ) -> Result<(), CoreError> {
        if self.epoch() != expected_epoch {
            return Err(CoreError::Conflict("资源库会话已变更，已取消覆盖本地 .kvres".into()));
        }
        let verified = Self::open_or_create(staged_path, key)?;
        let staged_inner = verified.inner.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.epoch() != expected_epoch {
            return Err(CoreError::Conflict("资源库会话已变更，已取消覆盖本地 .kvres".into()));
        }
        let current_sha = if inner.exists || self.path.exists() {
            match sha256_file(&self.path) {
                Ok(s) => Some(s),
                Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        if current_sha.as_deref() != expected_sha {
            return Err(CoreError::Conflict(
                "本地资源库在同步期间被修改，已保留本地写入，请再次同步".into(),
            ));
        }
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        rename_with_retry(staged_path, &self.path)?;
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
                rename_with_retry(&tmp, &self.path)?;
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
            rename_with_retry(&tmp, &self.path)?;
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

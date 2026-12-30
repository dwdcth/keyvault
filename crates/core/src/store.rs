//! 本地加密保险库（KVLT 文件格式）：Argon2id 派生密钥 + XChaCha20-Poly1305 / AES-256-GCM
//! 整体加密，原子写入（`<file>.tmp` 后 `rename`）与最多 3 份的滚动备份（`.1.bak`…`.3.bak`）。
//!
//! 文件头（小端序）：
//! - v1（兼容只读/原位保存，固定映射 [`VaultCipher::XChaCha20Poly1305`]）：
//!   `magic b"KVLT"[4] | version u32 = 1 | m_kib u32 | t_cost u32 | p_cost u32 |
//!    salt[16] | nonce[24] | ciphertext(ct+tag)`
//! - v2（新建与 [`VaultFile::rekey_with_options`] 默认写入）：
//!   `magic b"KVLT"[4] | version u32 = 2 | cipher u8 | reserved[3] | m_kib u32 | t_cost u32 |
//!    p_cost u32 | salt[16] | nonce[24] | ciphertext(ct+tag)`
//!
//! 安全语义：口令不落盘、不参与任何比较；解密失败一律表现为 tag 校验失败
//! （→ [`CoreError::BadPassword`]），不泄露具体原因。

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::to_vec;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams, VaultCipher, ARGON2_DEFAULT};
use crate::error::CoreError;
use crate::model::Vault;

/// 文件魔数。
pub const FILE_MAGIC: [u8; 4] = *b"KVLT";

/// 旧版文件格式版本（兼容读取）。
pub const FILE_VERSION: u32 = 1;

/// 当前文件格式版本（携带加密算法标识字节）。
pub const FILE_VERSION_V2: u32 = 2;

/// 备份最多保留份数。
const MAX_BACKUPS: u8 = 3;

/// v1 固定文件头长度（magic + version + 3×KDF 参数 + salt + nonce = 60B）。
const HEADER_LEN_V1: usize = 4 + 4 + 4 + 4 + 4 + crypto::SALT_LEN + crypto::NONCE_LEN;

/// v2 固定文件头长度（magic + version + cipher + reserved[3] + 3×KDF 参数 + salt + nonce = 64B）。
const HEADER_LEN_V2: usize = 4 + 4 + 1 + 3 + 4 + 4 + 4 + crypto::SALT_LEN + crypto::NONCE_LEN;

/// 已解析的保险库文件：密文驻留内存（解锁前不派生密钥）。
#[derive(Debug, Clone)]
pub struct VaultFile {
    /// 文件路径。
    pub path: PathBuf,
    /// 文件格式版本号（1 或 2）。
    pub version: u32,
    /// 对称加密算法（v1 固定映射为 [`VaultCipher::XChaCha20Poly1305`]）。
    pub cipher: VaultCipher,
    /// KDF 盐（16 字节）。
    pub salt: [u8; crypto::SALT_LEN],
    /// KDF 参数。
    pub kdf: KdfParams,
    /// AEAD nonce 槽位（24 字节；`Aes256Gcm` 仅使用前 12 字节）。
    pub nonce: [u8; crypto::NONCE_LEN],
    /// 密文（`ct+tag`）。
    pub ciphertext: Vec<u8>,
    /// 打开或最近一次校验保存时的完整磁盘文件 SHA-256（用于写前外部冲突检测）。
    pub disk_sha256: [u8; 32],
}

/// 用主密码在 `path` 创建新的加密保险库文件（覆盖已有文件，不产生备份）。
///
/// 写入 KVLT v2 文件头；算法取 [`VaultCipher::XChaCha20Poly1305`]，
/// KDF 参数取 [`ARGON2_DEFAULT`]。
pub fn create(path: &Path, password: &str, vault: &Vault) -> Result<VaultFile, CoreError> {
    create_with_options(
        path,
        password,
        vault,
        VaultCipher::XChaCha20Poly1305,
        ARGON2_DEFAULT,
    )
}

/// 按指定加密算法与 Argon2id KDF 参数在 `path` 创建 KVLT v2 保险库文件。
pub fn create_with_options(
    path: &Path,
    password: &str,
    vault: &Vault,
    cipher: VaultCipher,
    kdf: KdfParams,
) -> Result<VaultFile, CoreError> {
    let salt = crypto::random_salt();
    let key = crypto::derive_key(password, &salt, &kdf)?;
    let nonce = crypto::random_nonce_for(cipher);
    let plaintext = Zeroizing::new(to_vec(vault)?);
    let ciphertext = crypto::ciphertext_with_cipher(cipher, &key, &nonce, &plaintext)?;
    let bytes = file_bytes_v2(cipher, &kdf, &salt, &nonce, &ciphertext);
    let disk_sha256 = sha256_of(&bytes);
    write_tmp_synced(path, &bytes)?;
    if let Err(e) = fs::rename(tmp_path(path), path) {
        let _ = fs::remove_file(tmp_path(path));
        return Err(CoreError::Io(e));
    }
    sync_parent_dir(path);
    verify_written_file(path, bytes.len(), FILE_VERSION_V2)?;
    Ok(VaultFile {
        path: path.to_path_buf(),
        version: FILE_VERSION_V2,
        cipher,
        salt,
        kdf,
        nonce,
        ciphertext,
        disk_sha256,
    })
}

/// 修改主密码（Wave 10 冻结契约，P1-18；Wave 10.1 P0-6 修复附件变砖）：
/// 验旧口令 → 新盐新钥 → **保持当前 cipher 与 KDF 档位**重封 →
/// 附件全量重封 → 原子落盘。
///
/// - 旧口令错误 → [`CoreError::BadPassword`]，原文件与附件分毫未动；
/// - 新旧密钥均以 [`crypto::MasterKey::derive`] 派生（`ZeroizeOnDrop`
///   自动擦除，不驻留裸数组）；
/// - **附件重封（P0-6）**：`<vault>.kvlt.attachments/` 内全部被引用附件
///   blob 用旧钥解密 → 新钥重封 → 写 `<id>.tmp`（不动原件）；全部成功、
///   新 `.kvlt` 提交后才逐个原子 `rename` 替换附件。重封阶段任一失败 →
///   清理全部 `.tmp` 后原样返回（库与附件均为旧口令态，无变砖窗口）；
/// - `rotate_backups` 以**复制**方式降级备份（主文件原地保留），最后
///   `rename(tmp, path)` 原子覆盖——任一步失败磁盘上主文件恒存在。
pub fn change_password(path: &Path, old_password: &str, new_password: &str) -> Result<(), CoreError> {
    if new_password.is_empty() {
        return Err(CoreError::other("新主密码不能为空"));
    }
    let file = open(path)?;
    // P0-6：旧钥 MasterKey 派生（自动擦除），一次派生同时供解锁与附件解密。
    let old_key = crypto::MasterKey::derive(old_password, &file.salt, &file.kdf)?;
    let vault = file.unlock_with_key(&old_key)?;
    // 新盐 + 新钥（同 KDF 档位、同 cipher；MasterKey 自动擦除）；
    // v1 文件顺带升级为 v2 头形态。
    let cipher = file.cipher;
    let kdf = file.kdf;
    let salt = crypto::random_salt();
    let new_key = crypto::MasterKey::derive(new_password, &salt, &kdf)?;
    let nonce = crypto::random_nonce_for(cipher);
    let plaintext = Zeroizing::new(to_vec(&vault)?);
    let ciphertext = crypto::ciphertext_with_cipher(cipher, new_key.as_array(), &nonce, &plaintext)?;
    let bytes = file_bytes_v2(cipher, &kdf, &salt, &nonce, &ciphertext);
    write_tmp_synced(path, &bytes)?;
    // P0-6：附件重封（全部写 <id>.tmp，不动原件）；失败 → 清理残留
    // .kvlt.tmp 与附件 .tmp 后传播（磁盘仍为完整旧口令态）。
    let pending = rekey_attachments(path, &vault, old_key.as_array(), new_key.as_array());
    let sealed = pending
        .and_then(|tmps| file.rotate_backups().map(|_| tmps))
        .and_then(|tmps| fs::rename(tmp_path(path), path).map_err(CoreError::from).map(|_| tmps));
    match sealed {
        Ok(tmps) => {
            // 新库已提交；逐个原子替换附件密文（同目录 rename）。
            // 极端 IO 故障下尽力替换其余并汇总报错（此时库为新口令态，
            // 未及替换的附件仍保留旧密文与 .tmp，供人工恢复）。
            let mut failures = Vec::new();
            for (tmp, target) in &tmps {
                if let Err(e) = fs::rename(tmp, target) {
                    failures.push(format!("{}: {e}", target.display()));
                }
            }
            if !failures.is_empty() {
                return Err(CoreError::Other(format!(
                    "主密码已变更，但部分附件重封失败（建议重试或重新上传）：{}",
                    failures.join("; ")
                )));
            }
            Ok(())
        }
        Err(e) => {
            let _ = fs::remove_file(tmp_path(path));
            Err(e)
        }
    }
}

/// 附件全量重封（P0-6）：旧钥解密（AEAD 校验 + 元数据长度核对）→ 新钥
/// 重封 → 写 `<id>.tmp`（0600 + sync；**不动原件**）。返回待提交的
/// `(tmp, target)` 列表，由调用方在新库提交后统一 `rename`。
///
/// 任一附件处理失败 → 清理本函数已写的全部 `.tmp` 后传播（磁盘附件与
/// 主库均为旧口令态，无变砖窗口）。
fn rekey_attachments(
    path: &Path,
    vault: &Vault,
    old_key: &[u8; crypto::KEY_LEN],
    new_key: &[u8; crypto::KEY_LEN],
) -> Result<Vec<(PathBuf, PathBuf)>, CoreError> {
    let dir = crate::attachments::attachments_dir(path);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut pending: Vec<(PathBuf, PathBuf)> = Vec::new();
    let outcome = (|| -> Result<(), CoreError> {
        for item in &vault.items {
            for meta in &item.attachments {
                if !seen.insert(meta.id.clone()) {
                    continue;
                }
                // 与 attachments::read 同语义：密文读取 + AEAD 校验 + 长度核对。
                let sealed = fs::read(dir.join(&meta.id))?;
                let plain = Zeroizing::new(crypto::open(old_key, &sealed)?);
                if plain.len() as u64 != meta.size_bytes {
                    return Err(CoreError::Format(format!(
                        "附件 {} 大小不一致：元数据 {} 字节，实际 {} 字节（已中止改密，附件未动）",
                        meta.id,
                        meta.size_bytes,
                        plain.len()
                    )));
                }
                let resealed = crypto::seal(new_key, &plain)?;
                let tmp = dir.join(format!("{}.tmp", meta.id));
                crate::attachments::write_sealed(&tmp, &resealed)?;
                pending.push((tmp, dir.join(&meta.id)));
            }
        }
        Ok(())
    })();
    match outcome {
        Ok(()) => Ok(pending),
        Err(e) => {
            for (tmp, _) in &pending {
                let _ = fs::remove_file(tmp);
            }
            Err(e)
        }
    }
}

/// 解析 `path` 的保险库文件头（不解密；同时支持 KVLT v1 与 v2）。
///
/// 魔数 / 版本 / 算法编号 / 长度不合法 → [`CoreError::Format`]。
pub fn open(path: &Path) -> Result<VaultFile, CoreError> {
    let bytes = fs::read(path)?;
    if bytes.len() < HEADER_LEN_V1 + crypto::TAG_LEN {
        return Err(CoreError::Format(format!(
            "保险库文件过短（{} 字节，最少 {} 字节）",
            bytes.len(),
            HEADER_LEN_V1 + crypto::TAG_LEN
        )));
    }
    if bytes[0..4] != FILE_MAGIC {
        return Err(CoreError::Format(format!(
            "文件头魔数不匹配：{:?}（期望 {:?}）",
            &bytes[0..4],
            FILE_MAGIC
        )));
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("长度已保证 4"));
    let disk_sha256 = sha256_of(&bytes);
    match version {
        FILE_VERSION => {
            let (header, ciphertext) = bytes.split_at(HEADER_LEN_V1);
            let kdf = KdfParams {
                m_kib: u32::from_le_bytes(header[8..12].try_into().expect("长度已保证 4")),
                t_cost: u32::from_le_bytes(header[12..16].try_into().expect("长度已保证 4")),
                p_cost: u32::from_le_bytes(header[16..20].try_into().expect("长度已保证 4")),
            };
            let salt: [u8; crypto::SALT_LEN] = header[20..36].try_into().expect("长度已保证 16");
            let nonce: [u8; crypto::NONCE_LEN] = header[36..60].try_into().expect("长度已保证 24");
            Ok(VaultFile {
                path: path.to_path_buf(),
                version,
                cipher: VaultCipher::XChaCha20Poly1305,
                salt,
                kdf,
                nonce,
                ciphertext: ciphertext.to_vec(),
                disk_sha256,
            })
        }
        FILE_VERSION_V2 => {
            if bytes.len() < HEADER_LEN_V2 + crypto::TAG_LEN {
                return Err(CoreError::Format(format!(
                    "保险库 v2 文件过短（{} 字节，最少 {} 字节）",
                    bytes.len(),
                    HEADER_LEN_V2 + crypto::TAG_LEN
                )));
            }
            let (header, ciphertext) = bytes.split_at(HEADER_LEN_V2);
            let cipher = VaultCipher::from_code(header[8])?;
            let kdf = KdfParams {
                m_kib: u32::from_le_bytes(header[12..16].try_into().expect("长度已保证 4")),
                t_cost: u32::from_le_bytes(header[16..20].try_into().expect("长度已保证 4")),
                p_cost: u32::from_le_bytes(header[20..24].try_into().expect("长度已保证 4")),
            };
            let salt: [u8; crypto::SALT_LEN] = header[24..40].try_into().expect("长度已保证 16");
            let nonce: [u8; crypto::NONCE_LEN] = header[40..64].try_into().expect("长度已保证 24");
            Ok(VaultFile {
                path: path.to_path_buf(),
                version,
                cipher,
                salt,
                kdf,
                nonce,
                ciphertext: ciphertext.to_vec(),
                disk_sha256,
            })
        }
        other => Err(CoreError::Format(format!(
            "不支持的保险库文件版本：{other}（当前支持 {FILE_VERSION} 或 {FILE_VERSION_V2}）"
        ))),
    }
}

/// 默认保险库文件路径（Unix：`$XDG_DATA_HOME/keyvault/vault.kvlt`；
/// Windows：`%APPDATA%\keyvault\vault.kvlt`）。
pub fn vault_default_path() -> PathBuf {
    vault_path_for(&data_home())
}

/// 保险库默认路径的纯函数形式（给定数据目录基，便于单测）。
pub fn vault_path_for(data_home: &Path) -> PathBuf {
    data_home.join("keyvault").join("vault.kvlt")
}

/// 从候选环境变量值中取第一个非空者（平台目录解析的纯函数核心，便于单测）。
fn first_nonempty_dir(candidates: impl IntoIterator<Item = Option<std::ffi::OsString>>) -> Option<PathBuf> {
    candidates
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// 数据目录基：Unix 读 `$XDG_DATA_HOME`，回退 `$HOME/.local/share`；
/// Windows 依次读 `%APPDATA%` → `%LOCALAPPDATA%` → `%USERPROFILE%`。
#[cfg(not(windows))]
fn data_home() -> PathBuf {
    if let Some(dir) = first_nonempty_dir([std::env::var_os("XDG_DATA_HOME")]) {
        return dir;
    }
    let home = first_nonempty_dir([std::env::var_os("HOME")]).unwrap_or_default();
    home.join(".local").join("share")
}

/// Windows 数据目录基（见 [`first_nonempty_dir`]）。
#[cfg(windows)]
fn data_home() -> PathBuf {
    first_nonempty_dir([
        std::env::var_os("APPDATA"),
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("USERPROFILE"),
    ])
    .unwrap_or_default()
}

impl VaultFile {
    /// 用主密码解密并反序列化保险库。
    ///
    /// tag 校验失败（口令错误 / 密文损坏）→ [`CoreError::BadPassword`]。
    pub fn unlock(&self, password: &str) -> Result<Vault, CoreError> {
        let key =
            crypto::MasterKey::from_array(crypto::derive_key(password, &self.salt, &self.kdf)?);
        self.unlock_with_key(&key)
    }

    /// 释放内存中的密文缓冲（解锁后保留头部元数据，需要时 `unlock_with_key` 自动重读磁盘）。
    pub fn drop_ciphertext(&mut self) {
        self.ciphertext.clear();
        self.ciphertext.shrink_to_fit();
    }

    /// 用已派生的主密钥解密并反序列化（Wave 8 daemon 契约：解锁与缓存
    /// 同一把密钥，免二次 Argon2id；若密文已被 [`Self::drop_ciphertext`]
    /// 释放则透明重读磁盘并校验盐/KDF 未漂移）。
    pub fn unlock_with_key(&self, key: &crypto::MasterKey) -> Result<Vault, CoreError> {
        let plain_bytes = if self.ciphertext.is_empty() {
            let fresh = open(&self.path)?;
            if fresh.salt != self.salt || fresh.kdf != self.kdf || fresh.cipher != self.cipher {
                return Err(CoreError::other("保险库文件已被外部修改，请重新解锁"));
            }
            crypto::decrypt_with_cipher(fresh.cipher, key.as_array(), &fresh.nonce, &fresh.ciphertext)
        } else {
            crypto::decrypt_with_cipher(self.cipher, key.as_array(), &self.nonce, &self.ciphertext)
        };
        let plain = Zeroizing::new(plain_bytes.map_err(|e| match e {
            CoreError::Crypto(_) => CoreError::BadPassword,
            other => other,
        })?);
        serde_json::from_slice(&plain).map_err(CoreError::from)
    }

    /// 用（可能已修改的）保险库与主密码重新加密写回：
    /// 委托 [`VaultFile::relock_with_key`]（先写 `.tmp` 落盘，再轮换备份，最后改名）。
    ///
    /// 注意：本 `VaultFile` 实例的字段（nonce/密文）写回后即过期，
    /// 调用方应重新 [`open`] 获取最新文件句柄。
    pub fn relock(&self, vault: &Vault, password: &str) -> Result<(), CoreError> {
        let key = crypto::MasterKey::derive(password, &self.salt, &self.kdf)?;
        self.relock_with_key(vault, &key)
    }

    /// 用已派生的主密钥重新加密写回（Wave 8 冻结契约；免二次 Argon2id）：
    ///
    /// 1. 加密得到新密文（新随机 nonce，KDF 盐 / 参数不变）；
    /// 2. 写 `<主文件>.tmp`（Unix `0o600`）并 `sync_all` 落盘；
    /// 3. **然后**才轮换备份（旧主文件降级 `.1.bak`）；
    /// 4. 最后 `rename` 覆盖主文件。
    ///
    /// 顺序保证：任何一步失败时磁盘上要么是完整旧主文件（备份未动），
    /// 要么是完整新 `.tmp`（主文件已降级为备份，可恢复），不存在半写状态。
    pub fn relock_with_key(
        &self,
        vault: &Vault,
        key: &crypto::MasterKey,
    ) -> Result<(), CoreError> {
        let nonce = crypto::random_nonce_for(self.cipher);
        let plaintext = Zeroizing::new(to_vec(vault)?);
        let ciphertext = crypto::ciphertext_with_cipher(self.cipher, key.as_array(), &nonce, &plaintext)?;
        let bytes = if self.version == FILE_VERSION {
            file_bytes_v1(&self.kdf, &self.salt, &nonce, &ciphertext)
        } else {
            file_bytes_v2(self.cipher, &self.kdf, &self.salt, &nonce, &ciphertext)
        };
        write_tmp_synced(&self.path, &bytes)?;
        self.rotate_backups()?;
        fs::rename(tmp_path(&self.path), &self.path)?;
        sync_parent_dir(&self.path);
        verify_written_file(&self.path, bytes.len(), self.version)?;
        Ok(())
    }

    /// 写前外部修改冲突检测 + 强刷盘（macOS `F_FULLFSYNC`）+ 写后头校验 + 更新 `disk_sha256`。
    pub fn relock_with_key_verified(
        &mut self,
        vault: &Vault,
        key: &crypto::MasterKey,
    ) -> Result<(), CoreError> {
        if self.disk_sha256 != [0u8; 32] && self.path.is_file() {
            let current = fs::read(&self.path)?;
            if sha256_of(&current) != self.disk_sha256 {
                let _ = write_conflict_backup(&self.path, &current);
                return Err(CoreError::Other(
                    "检测到保险库文件已被外部修改（已自动备份外部副本），为防数据丢失已中止写入；请重新解锁后再保存"
                        .to_owned(),
                ));
            }
        }
        let nonce = crypto::random_nonce_for(self.cipher);
        let plaintext = Zeroizing::new(to_vec(vault)?);
        let ciphertext = crypto::ciphertext_with_cipher(self.cipher, key.as_array(), &nonce, &plaintext)?;
        let bytes = if self.version == FILE_VERSION {
            file_bytes_v1(&self.kdf, &self.salt, &nonce, &ciphertext)
        } else {
            file_bytes_v2(self.cipher, &self.kdf, &self.salt, &nonce, &ciphertext)
        };
        write_tmp_synced(&self.path, &bytes)?;
        self.rotate_backups()?;
        fs::rename(tmp_path(&self.path), &self.path)?;
        sync_parent_dir(&self.path);
        verify_written_file(&self.path, bytes.len(), self.version)?;
        self.disk_sha256 = sha256_of(&bytes);
        Ok(())
    }

    /// 切换加密算法、KDF 参数或主密码并重写为 KVLT v2 文件：
    /// 生成全新随机盐与 nonce，原子写 `.tmp` 并 `sync_all` → 轮换备份 → `rename`。
    ///
    /// 返回新的 [`VaultFile`] 与新派生的 [`crypto::MasterKey`]，免上层二次 Argon2id。
    pub fn rekey_with_options(
        &self,
        vault: &Vault,
        password: &str,
        cipher: VaultCipher,
        kdf: KdfParams,
    ) -> Result<(VaultFile, crypto::MasterKey), CoreError> {
        let salt = crypto::random_salt();
        let key = crypto::MasterKey::derive(password, &salt, &kdf)?;
        let nonce = crypto::random_nonce_for(cipher);
        let plaintext = Zeroizing::new(to_vec(vault)?);
        let ciphertext =
            crypto::ciphertext_with_cipher(cipher, key.as_array(), &nonce, &plaintext)?;
        let bytes = file_bytes_v2(cipher, &kdf, &salt, &nonce, &ciphertext);
        let disk_sha256 = sha256_of(&bytes);
        write_tmp_synced(&self.path, &bytes)?;
        self.rotate_backups()?;
        fs::rename(tmp_path(&self.path), &self.path)?;
        sync_parent_dir(&self.path);
        verify_written_file(&self.path, bytes.len(), FILE_VERSION_V2)?;
        Ok((
            VaultFile {
                path: self.path.clone(),
                version: FILE_VERSION_V2,
                cipher,
                salt,
                kdf,
                nonce,
                ciphertext,
                disk_sha256,
            },
            key,
        ))
    }

    /// 备份轮换：`.2.bak`→`.3.bak`、`.1.bak`→`.2.bak`（`<=3` 份），
    /// 随后把当前主文件**复制**一份为 `.1.bak`。
    ///
    /// 返回轮换后磁盘上的备份总数（0..=3）。写新主文件前调用。
    ///
    /// Wave 10.1 P0-6：主文件降级改为 `fs::copy`（此前 `rename` 会把唯一
    /// 在线主文件移走——后续 `rename(tmp, path)` 失败时主文件路径缺位、
    /// 失败清理还会把 `.tmp` 删掉，等于自毁）。复制保留主文件原样，
    /// `rename` 原子覆盖后旧内容仍在 `.1.bak`。
    pub fn rotate_backups(&self) -> Result<usize, CoreError> {        // 从高到低顺移（先删最旧备份腾出 .3 位，再 .2→.3、.1→.2），
        // 降序保证移入的槽位已被腾空，不会覆盖仍有价值的备份。
        for slot in (1..MAX_BACKUPS).rev() {
            let from = backup_path(&self.path, slot);
            if from.exists() {
                let to = backup_path(&self.path, slot + 1);
                if to.exists() {
                    fs::remove_file(&to)?;
                }
                fs::rename(&from, &to)?;
            }
        }
        // 主文件降级为最新备份（P0-6：复制而非移动，主文件原地保留）。
        if self.path.exists() {
            fs::copy(&self.path, backup_path(&self.path, 1))?;
        }
        let mut count = 0;
        for slot in 1..=MAX_BACKUPS {
            if backup_path(&self.path, slot).exists() {
                count += 1;
            }
        }
        Ok(count)
    }
}

/// 备份路径：`<主文件>.<n>.bak`。
fn backup_path(path: &Path, slot: u8) -> PathBuf {
    let mut name = match path.file_name() {
        Some(name) => name.to_os_string(),
        None => return path.with_extension(format!("{slot}.bak")),
    };
    name.push(format!(".{slot}.bak"));
    path.with_file_name(name)
}

/// 组装 KVLT v1 完整文件字节（头部小端序 + 密文）。
fn file_bytes_v1(kdf: &KdfParams, salt: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN_V1 + ciphertext.len());
    out.extend_from_slice(&FILE_MAGIC);
    out.extend_from_slice(&FILE_VERSION.to_le_bytes());
    out.extend_from_slice(&kdf.m_kib.to_le_bytes());
    out.extend_from_slice(&kdf.t_cost.to_le_bytes());
    out.extend_from_slice(&kdf.p_cost.to_le_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    out
}

/// 组装 KVLT v2 完整文件字节（头部小端序，含 `cipher u8 | reserved[3]` + 密文）。
fn file_bytes_v2(
    cipher: VaultCipher,
    kdf: &KdfParams,
    salt: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN_V2 + ciphertext.len());
    out.extend_from_slice(&FILE_MAGIC);
    out.extend_from_slice(&FILE_VERSION_V2.to_le_bytes());
    out.push(cipher.code());
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&kdf.m_kib.to_le_bytes());
    out.extend_from_slice(&kdf.t_cost.to_le_bytes());
    out.extend_from_slice(&kdf.p_cost.to_le_bytes());
    out.extend_from_slice(salt);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    out
}

/// 持久化写 `<file>.tmp`：Unix 下权限 `0o600`，写完 `sync_all` 落盘
/// （`relock_with_key` 第 2 步；失败清理残留 `.tmp`）。
fn write_tmp_synced(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let tmp = tmp_path(path);
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        std::io::Write::write_all(&mut file, bytes)?;
        sync_file_durable(&file)
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Io(e));
    }
    Ok(())
}

/// 计算字节流 SHA-256 摘要。
fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// 强刷盘：macOS 优先 `F_FULLFSYNC`（不支持时回退 `sync_all`），其余平台走 `sync_all`（Linux `fsync` / Windows `FlushFileBuffers`）。
fn sync_file_durable(file: &fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd as _;
        // SAFETY: 传入有效文件描述符执行无指针参数的 F_FULLFSYNC。
        let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::ENOTSUP) | Some(libc::EINVAL)) {
            return Err(err);
        }
    }
    file.sync_all()
}

/// 原子 rename 后同步父目录项（Unix 尽力而为；忽略不支持目录 fsync 的文件系统）。
fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// 写后复核磁盘文件长度、魔数与版本号（拦截静默截断/损坏）。
fn verify_written_file(path: &Path, expected_len: usize, expected_version: u32) -> Result<(), CoreError> {
    use std::io::Read as _;
    let meta = fs::metadata(path)?;
    if meta.len() as usize != expected_len {
        return Err(CoreError::Format(format!(
            "写入校验失败：期望 {expected_len} 字节，实际 {} 字节",
            meta.len()
        )));
    }
    let mut head = [0u8; 8];
    let mut f = fs::File::open(path)?;
    f.read_exact(&mut head)?;
    if head[0..4] != FILE_MAGIC {
        return Err(CoreError::Format("写入校验失败：文件魔数不匹配".to_owned()));
    }
    let ver = u32::from_le_bytes(head[4..8].try_into().expect("长度 4"));
    if ver != expected_version {
        return Err(CoreError::Format(format!(
            "写入校验失败：期望版本 {expected_version}，实际 {ver}"
        )));
    }
    Ok(())
}

/// 冲突备份最大保留份数（防长期累积占用磁盘）。
const MAX_CONFLICT_BACKUPS: usize = 5;

/// 外部冲突备份路径：`<主文件>.conflict-<unix_ms>.kvlt.bak`。
fn conflict_backup_path(path: &Path) -> PathBuf {
    let ts = chrono::Utc::now().timestamp_millis();
    let mut name = match path.file_name() {
        Some(name) => name.to_os_string(),
        None => return path.with_extension(format!("conflict-{ts}.kvlt.bak")),
    };
    name.push(format!(".conflict-{ts}.kvlt.bak"));
    path.with_file_name(name)
}

/// 原子写入 `0o600` 冲突备份并裁剪超出 [`MAX_CONFLICT_BACKUPS`] 的最旧副本。
fn write_conflict_backup(vault_path: &Path, bytes: &[u8]) -> Result<PathBuf, CoreError> {
    let conflict = conflict_backup_path(vault_path);
    write_tmp_synced(&conflict, bytes)?;
    fs::rename(tmp_path(&conflict), &conflict)?;
    sync_parent_dir(&conflict);
    prune_conflict_backups(vault_path, MAX_CONFLICT_BACKUPS);
    Ok(conflict)
}

/// 仅保留最近 `keep` 份 `<主文件>.conflict-*.kvlt.bak` 备份。
fn prune_conflict_backups(vault_path: &Path, keep: usize) {
    let Some(base_name) = vault_path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let parent = vault_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let prefix = format!("{base_name}.conflict-");
    let suffix = ".kvlt.bak";
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    let mut matches: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_owned();
            if name.starts_with(&prefix) && name.ends_with(suffix) {
                Some((name, e.path()))
            } else {
                None
            }
        })
        .collect();
    if matches.len() <= keep {
        return;
    }
    matches.sort_by(|a, b| a.0.cmp(&b.0));
    let drop_n = matches.len() - keep;
    for (_, old_path) in matches.into_iter().take(drop_n) {
        let _ = fs::remove_file(old_path);
    }
}

/// `<file>.tmp` 路径。
fn tmp_path(path: &Path) -> PathBuf {
    let mut name = match path.file_name() {
        Some(name) => name.to_os_string(),
        None => return path.with_extension("tmp"),
    };
    name.push(".tmp");
    path.with_file_name(name)
}

/// 列出目录中与主文件相关的临时文件（测试断言用）。
#[cfg(test)]
fn sibling_files(path: &Path) -> std::collections::BTreeSet<String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut out = std::collections::BTreeSet::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                out.insert(name.to_owned());
            }
        }
    }
    let _ = path; // 仅用于定位父目录。
    out
}

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `store::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
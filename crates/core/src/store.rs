//! 本地加密保险库（KVLT 文件格式）：Argon2id 派生密钥 + XChaCha20-Poly1305 整体加密，
//! 原子写入（`<file>.tmp` 后 `rename`）与最多 3 份的滚动备份（`.1.bak`…`.3.bak`）。
//!
//! 文件头（小端序）：
//! `magic b"KVLT"[4] | version u32 = 1 | m_kib u32 | t_cost u32 | p_cost u32 |
//!  salt[16] | nonce[24] | ciphertext(ct+tag)`
//!
//! 安全语义：口令不落盘、不参与任何比较；解密失败一律表现为 tag 校验失败
//! （→ [`CoreError::BadPassword`]），不泄露具体原因。

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::to_vec;
use zeroize::Zeroizing;

use crate::crypto::{self, KdfParams, ARGON2_DEFAULT};
use crate::error::CoreError;
use crate::model::Vault;

/// 文件魔数。
pub const FILE_MAGIC: [u8; 4] = *b"KVLT";

/// 文件格式版本。
pub const FILE_VERSION: u32 = 1;

/// 备份最多保留份数。
const MAX_BACKUPS: u8 = 3;

/// 固定文件头长度（magic + version + 3×KDF 参数 + salt + nonce）。
const HEADER_LEN: usize = 4 + 4 + 4 + 4 + 4 + crypto::SALT_LEN + crypto::NONCE_LEN;

/// 已解析的保险库文件：密文驻留内存（解锁前不派生密钥）。
#[derive(Debug, Clone)]
pub struct VaultFile {
    /// 文件路径。
    pub path: PathBuf,
    /// KDF 盐（16 字节）。
    pub salt: [u8; crypto::SALT_LEN],
    /// KDF 参数。
    pub kdf: KdfParams,
    /// AEAD nonce（24 字节）。
    pub nonce: [u8; crypto::NONCE_LEN],
    /// 密文（`ct+tag`）。
    pub ciphertext: Vec<u8>,
}

/// 用主密码在 `path` 创建新的加密保险库文件（覆盖已有文件，不产生备份）。
///
/// KDF 参数取 [`ARGON2_DEFAULT`]；盐与 nonce 均为随机生成。
pub fn create(path: &Path, password: &str, vault: &Vault) -> Result<VaultFile, CoreError> {
    let salt = crypto::random_salt();
    let kdf = ARGON2_DEFAULT;
    let key = crypto::derive_key(password, &salt, &kdf)?;
    let nonce = crypto::random_nonce();
    // P0-8：明文 JSON 序列化缓冲以 Zeroizing 包裹（Drop 擦除）。
    let plaintext = Zeroizing::new(to_vec(vault)?);
    let ciphertext = crypto::ciphertext_with_nonce(&key, &nonce, &plaintext)?;
    atomic_write(path, &file_bytes(&kdf, &salt, &nonce, &ciphertext))?;
    Ok(VaultFile {
        path: path.to_path_buf(),
        salt,
        kdf,
        nonce,
        ciphertext,
    })
}

/// 解析 `path` 的保险库文件头（不解密）。
///
/// 魔数 / 版本 / 长度不合法 → [`CoreError::Format`]。
pub fn open(path: &Path) -> Result<VaultFile, CoreError> {
    let bytes = fs::read(path)?;
    if bytes.len() < HEADER_LEN + crypto::TAG_LEN {
        return Err(CoreError::Format(format!(
            "保险库文件过短（{} 字节，最少 {} 字节）",
            bytes.len(),
            HEADER_LEN + crypto::TAG_LEN
        )));
    }
    let (header, ciphertext) = bytes.split_at(HEADER_LEN);
    if header[0..4] != FILE_MAGIC {
        return Err(CoreError::Format(format!(
            "文件头魔数不匹配：{:?}（期望 {:?}）",
            &header[0..4],
            FILE_MAGIC
        )));
    }
    let version = u32::from_le_bytes(header[4..8].try_into().expect("长度已保证 4"));
    if version != FILE_VERSION {
        return Err(CoreError::Format(format!(
            "不支持的保险库文件版本：{version}（当前支持 {FILE_VERSION}）"
        )));
    }
    let kdf = KdfParams {
        m_kib: u32::from_le_bytes(header[8..12].try_into().expect("长度已保证 4")),
        t_cost: u32::from_le_bytes(header[12..16].try_into().expect("长度已保证 4")),
        p_cost: u32::from_le_bytes(header[16..20].try_into().expect("长度已保证 4")),
    };
    let salt: [u8; crypto::SALT_LEN] = header[20..36].try_into().expect("长度已保证 16");
    let nonce: [u8; crypto::NONCE_LEN] = header[36..60].try_into().expect("长度已保证 24");
    Ok(VaultFile {
        path: path.to_path_buf(),
        salt,
        kdf,
        nonce,
        ciphertext: ciphertext.to_vec(),
    })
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

    /// 用已派生的主密钥解密并反序列化（Wave 8 daemon 契约：解锁与缓存
    /// 同一把密钥，免二次 Argon2id；明文缓冲以 [`zeroize::Zeroizing`]
    /// 包裹，Drop 擦除）。
    pub fn unlock_with_key(&self, key: &crypto::MasterKey) -> Result<Vault, CoreError> {
        let plain = Zeroizing::new(
            crypto::decrypt(key.as_array(), &self.nonce, &self.ciphertext).map_err(|e| match e {
                CoreError::Crypto(_) => CoreError::BadPassword,
                other => other,
            })?,
        );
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
        let nonce = crypto::random_nonce();
        // P0-8：明文 JSON 序列化缓冲以 Zeroizing 包裹（Drop 擦除）。
        let plaintext = Zeroizing::new(to_vec(vault)?);
        let ciphertext = crypto::ciphertext_with_nonce(key.as_array(), &nonce, &plaintext)?;
        write_tmp_synced(&self.path, &file_bytes(&self.kdf, &self.salt, &nonce, &ciphertext))?;
        self.rotate_backups()?;
        fs::rename(tmp_path(&self.path), &self.path)?;
        Ok(())
    }

    /// 备份轮换：`.2.bak`→`.3.bak`、`.1.bak`→`.2.bak`（`<=3` 份），
    /// 随后把当前主文件更名为 `.1.bak`。
    ///
    /// 返回轮换后磁盘上的备份总数（0..=3）。写新主文件前调用。
    pub fn rotate_backups(&self) -> Result<usize, CoreError> {
        // 从高到低顺移（先删最旧备份腾出 .3 位，再 .2→.3、.1→.2），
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
        // 主文件降级为最新备份。
        if self.path.exists() {
            fs::rename(&self.path, backup_path(&self.path, 1))?;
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

/// 组装完整文件字节（头部小端序 + 密文）。
fn file_bytes(kdf: &KdfParams, salt: &[u8], nonce: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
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

/// 原子写：先写 `<file>.tmp`，再 `rename` 覆盖主文件（失败清理残留 `.tmp`）。
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let tmp = tmp_path(path);
    if let Err(e) = fs::write(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Io(e));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Io(e));
    }
    Ok(())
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
        file.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Io(e));
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Account, AccountKind, VaultItem};
    use chrono::Utc;

    fn test_vault() -> Vault {
        let now = Utc::now();
        let account = Account {
            id: "acc-local".into(),
            label: "本地保险库".into(),
            kind: AccountKind::Local,
            color_seed: 0,
            locked: false,
            created_at: now,
            updated_at: now,
            last_sync_at: None,
        };
        let item = VaultItem {
            id: "item-1".into(),
            account_id: account.id.clone(),
            name: "GitHub".into(),
            username: "octocat".into(),
            password: crate::model::SecretString::new("hunter2"),
            urls: vec!["https://github.com".into()],
            totp: None,
            notes: "工作账号".into(),
            tags: vec!["dev".into()],
            fields: vec![],
            attachments: vec![],
            kind: crate::model::ItemKind::Login(crate::model::LoginData::default()),
            folder_id: None,
            favorite: true,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: now,
            updated_at: now,
        };
        Vault {
            accounts: vec![account],
            folders: vec![],
            items: vec![item],
            sends: vec![],
            sync_state: Default::default(),
            passkeys: Vec::new(),
        }
    }

    #[test]
    fn create_open_unlock_roundtrip() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        let vault = test_vault();

        create(&path, "主密码123", &vault).expect("创建失败");
        assert!(path.exists());

        let file = open(&path).expect("打开失败");
        assert_eq!(file.kdf, ARGON2_DEFAULT);
        let unlocked = file.unlock("主密码123").expect("解锁失败");
        assert_eq!(unlocked, vault);
        assert_eq!(unlocked.items.len(), 1);
        assert_eq!(unlocked.items[0].name, "GitHub");
    }

    #[test]
    fn wrong_password_is_bad_password() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        let vault = test_vault();
        create(&path, "correct horse", &vault).expect("创建失败");

        let file = open(&path).expect("打开失败");
        let err = file.unlock("wrong horse").unwrap_err();
        assert!(matches!(err, CoreError::BadPassword), "实际错误: {err:?}");
        // 密文被篡改同样归一化为 BadPassword（不区分错误原因）。
        let mut tampered = file.clone();
        let last = tampered.ciphertext.len() - 1;
        tampered.ciphertext[last] ^= 0x01;
        assert!(matches!(tampered.unlock("correct horse").unwrap_err(), CoreError::BadPassword));
    }

    #[test]
    fn open_rejects_bad_files() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        // 不存在的文件 → Io 错误。
        assert!(matches!(
            open(&dir.path().join("nope.kvlt")),
            Err(CoreError::Io(_))
        ));
        // 垃圾字节 → Format 错误（魔数不匹配 / 过短）。
        let garbage = dir.path().join("garbage.kvlt");
        fs::write(&garbage, b"not a vault at all............").expect("写入失败");
        assert!(matches!(open(&garbage), Err(CoreError::Format(_))));
        // 正确魔数但版本错误。
        let mut bad = Vec::new();
        bad.extend_from_slice(&FILE_MAGIC);
        bad.extend_from_slice(&9u32.to_le_bytes());
        bad.extend_from_slice(&[0u8; HEADER_LEN - 8 + crypto::TAG_LEN]);
        fs::write(dir.path().join("badver.kvlt"), &bad).expect("写入失败");
        assert!(matches!(
            open(&dir.path().join("badver.kvlt")),
            Err(CoreError::Format(_))
        ));
    }

    #[test]
    fn relock_persists_modifications() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        let vault = test_vault();
        create(&path, "pw1", &vault).expect("创建失败");

        // 修改保险库：新增条目 + 改口令。
        let mut modified = vault.clone();
        modified.items.push(VaultItem {
            id: "item-2".into(),
            account_id: "acc-local".into(),
            name: "第二个条目".into(),
            username: String::new(),
            password: crate::model::SecretString::new(""),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: crate::model::ItemKind::Note,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        });

        let file = open(&path).expect("打开失败");
        file.relock(&modified, "pw2").expect("relock 失败");

        // 重新 open + unlock：读到修改后的数据 + 新口令。
        let file2 = open(&path).expect("重新打开失败");
        let unlocked = file2.unlock("pw2").expect("新口令解锁失败");
        assert_eq!(unlocked, modified);
        assert_eq!(unlocked.items.len(), 2);
        // 旧口令失效。
        assert!(matches!(file2.unlock("pw1").unwrap_err(), CoreError::BadPassword));
    }

    #[test]
    fn relock_with_key_orders_tmp_rotate_rename() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        let vault = test_vault();
        create(&path, "pw", &vault).expect("创建失败");
        let file = open(&path).expect("打开失败");
        let key = crypto::MasterKey::derive("pw", &file.salt, &file.kdf).expect("派生失败");

        // 修改后用缓存密钥 relock（免二次 Argon2id 路径）。
        let mut modified = vault.clone();
        modified.items[0].username = "changed".into();
        file.relock_with_key(&modified, &key).expect("relock_with_key 失败");

        let names = sibling_files(&path);
        // 成功后：主文件在、旧主文件已降级为 .1.bak、无 .tmp 残留。
        assert!(names.contains("vault.kvlt"), "主文件缺失: {names:?}");
        assert!(names.contains("vault.kvlt.1.bak"), "备份未轮换: {names:?}");
        assert!(
            !names.iter().any(|n| n.ends_with(".tmp")),
            "存在 .tmp 残留: {names:?}"
        );
        // 主文件 Unix 权限 0o600（umask 无关，显式指定）。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("读取主文件元数据失败").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "主文件权限过宽: {mode:o}");
        }
        // 内容与口令可正常解锁。
        let file2 = open(&path).expect("重新打开失败");
        assert_eq!(file2.unlock("pw").expect("解锁失败"), modified);
        // relock(password) 走同一条委托路径。
        file2.relock(&vault, "pw").expect("relock 失败");
        assert!(open(&path).unwrap().unlock("pw").is_ok());
    }

    #[test]
    fn no_tmp_residue_after_writes() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        create(&path, "pw", &test_vault()).expect("创建失败");
        let file = open(&path).expect("打开失败");
        file.relock(&test_vault(), "pw").expect("relock 失败");

        let names = sibling_files(&path);
        assert!(
            !names.iter().any(|n| n.ends_with(".tmp")),
            "存在 .tmp 残留: {names:?}"
        );
        assert!(names.contains("vault.kvlt"));
    }

    /// 缓存密钥解锁路径（免二次 Argon2id）：与口令解锁同结果；
    /// 错误密钥同样归一化为 BadPassword。
    #[test]
    fn unlock_with_key_matches_password_unlock() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        let vault = test_vault();
        create(&path, "pw", &vault).expect("创建失败");
        let file = open(&path).expect("打开失败");

        let key = crypto::MasterKey::derive("pw", &file.salt, &file.kdf).expect("派生失败");
        assert_eq!(file.unlock_with_key(&key).expect("缓存密钥解锁失败"), vault);
        // 缓存密钥 + relock_with_key 的完整链路（daemon 用法）。
        file.relock_with_key(&vault, &key).expect("relock_with_key 失败");
        let file2 = open(&path).expect("重新打开失败");
        assert_eq!(file2.unlock_with_key(&key).expect("再次解锁失败"), vault);

        // 派生自错误口令的密钥 → BadPassword。
        let bad = crypto::MasterKey::derive("wrong", &file2.salt, &file2.kdf).expect("派生失败");
        assert!(matches!(
            file2.unlock_with_key(&bad).unwrap_err(),
            CoreError::BadPassword
        ));
    }

    #[test]
    fn backup_rotation_keeps_at_most_three() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        let vault = test_vault();
        create(&path, "pw", &vault).expect("创建失败");

        // 依次 relock 4 次：主文件不断降级为 .1.bak，链路最长 3 份。
        for round in 0..4u32 {
            let mut v = vault.clone();
            v.items[0].notes = std::format!("round {round}");
            let file = open(&path).expect("打开失败");
            file.relock(&v, "pw").expect("relock 失败");
        }

        for slot in 1..=3 {
            assert!(backup_path(&path, slot).exists(), "缺少 .{slot}.bak");
        }
        assert!(!backup_path(&path, MAX_BACKUPS + 1).exists(), "超出 3 份备份");
        let names = sibling_files(&path);
        assert!(
            !names.iter().any(|n| n.ends_with(".4.bak")),
            "存在第 4 份备份: {names:?}"
        );

        // 每份备份都仍是合法的 KVLT 文件（头部可解析、可解锁）。
        for slot in 1..=3 {
            let backup = backup_path(&path, slot);
            let file = open(&backup).expect("备份解析失败");
            let restored = file.unlock("pw").expect("备份解锁失败");
            assert_eq!(restored.items.len(), 1);
        }

        // 轮换顺序：.1.bak 最新（上次写入前的主文件），.3.bak 最旧。
        let notes_of = |slot: u8| {
            let file = open(&backup_path(&path, slot)).expect("备份解析失败");
            file.unlock("pw").expect("备份解锁失败").items[0].notes.clone()
        };
        assert_eq!(notes_of(1), "round 2");
        assert_eq!(notes_of(2), "round 1");
        assert_eq!(notes_of(3), "round 0");
        // 当前主文件为最后一次写入的版本。
        let file = open(&path).expect("打开失败");
        assert_eq!(file.unlock("pw").expect("解锁失败").items[0].notes, "round 3");
    }

    #[test]
    fn rotate_backups_returns_count() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("v.kvlt");
        let vault = test_vault();
        create(&path, "pw", &vault).expect("创建失败");
        let file = open(&path).expect("打开失败");
        // 无既有备份：主文件降级为 .1.bak → 1 份。
        assert_eq!(file.rotate_backups().expect("轮换失败"), 1);
        assert!(backup_path(&path, 1).exists());
        assert!(!path.exists());
    }

    #[test]
    fn default_path_is_xdg_aware() {
        // 不强设环境变量，仅断言路径结构。
        let p = vault_default_path();
        assert!(p.ends_with(Path::new("keyvault/vault.kvlt")) || p.ends_with("vault.kvlt"));
    }

    #[test]
    fn vault_path_for_is_pure() {
        assert_eq!(
            vault_path_for(Path::new("/data")),
            Path::new("/data").join("keyvault").join("vault.kvlt")
        );
        assert_eq!(
            vault_path_for(Path::new(r"C:\Users\a\AppData\Roaming")),
            Path::new(r"C:\Users\a\AppData\Roaming").join("keyvault").join("vault.kvlt")
        );
    }

    #[test]
    fn first_nonempty_dir_skips_missing_and_empty() {
        use std::ffi::OsString;
        // 全缺失 / 空串 → None。
        assert_eq!(first_nonempty_dir([None, Some(OsString::from(""))]), None);
        // 取第一个非空值（优先序由调用方决定）。
        assert_eq!(
            first_nonempty_dir([
                None,
                Some(OsString::from("")),
                Some(OsString::from(r"C:\Roaming")),
                Some(OsString::from(r"C:\Local")),
            ]),
            Some(PathBuf::from(r"C:\Roaming"))
        );
    }
}
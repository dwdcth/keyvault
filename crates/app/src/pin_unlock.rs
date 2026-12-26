//! 本地 PIN 码快捷解锁：Argon2id + XChaCha20-Poly1305 加密保护主密码 + 5 次失败自动清除。
//!
//! 安全模型：
//! - 绝不把主密码或 PIN 明文落盘：本地 `pin-unlock.json`（Unix `0o600`，原子写入）
//!   仅保存随机盐、Argon2id 参数、`XChaCha20-Poly1305` 加密后的主密码密文以及失败计数；
//! - 按保险库 canonical 路径分槽隔离（A 库 PIN 绝不能解 B 库）；
//! - 连续输错 5 次（`MAX_FAILED_ATTEMPTS`）立即删除该库 PIN 条目并强制回退主密码解锁；
//! - 保险库主密码变更导致 `CoreError::BadPassword` 时自动清除过期 PIN 条目。

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use keyvault_core::crypto::{self, ARGON2_DEFAULT, KdfParams};
use keyvault_core::error::CoreError;
use keyvault_core::model::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::app::KeyVaultApp;

/// PIN 最短长度（字符数）。
pub const MIN_PIN_LEN: usize = 4;
/// PIN 最长长度（字符数）。
pub const MAX_PIN_LEN: usize = 12;
/// 连续输错上限（达到后自动清除 PIN 并回退主密码）。
pub const MAX_FAILED_ATTEMPTS: u32 = 5;

/// 单个保险库的 PIN 加密信封。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinEntry {
    salt_hex: String,
    kdf: KdfParams,
    sealed_password_hex: String,
    #[serde(default)]
    failed_attempts: u32,
    #[serde(default = "default_max_attempts")]
    max_attempts: u32,
}

const fn default_max_attempts() -> u32 {
    MAX_FAILED_ATTEMPTS
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PinStore {
    entries: BTreeMap<String, PinEntry>,
}

/// 内存中缓存已加载的 `pin-unlock.json`（纯重绘帧零磁盘 IO）。
static CACHE: Mutex<Option<(PathBuf, PinStore)>> = Mutex::new(None);

/// PIN 解锁结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinUnlockOutcome {
    /// 成功解锁保险库。
    Unlocked,
    /// PIN 错误，返回剩余可尝试次数。
    WrongPin {
        /// 剩余容错次数（>= 1）。
        remaining: u32,
    },
    /// 连续错误达到上限，已清除 PIN。
    LockedOut,
    /// PIN 可解开信封，但主密码已变更或打开库失败。
    Failed {
        /// 中文错误提示。
        message: String,
        /// 是否已清除过期 PIN 条目。
        cleared: bool,
    },
    /// 当前保险库未启用 PIN。
    NotEnabled,
}

#[cfg(test)]
thread_local! {
    static TEST_STORE_OVERRIDE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// 仅测试用：把当前线程的默认 PIN 存储路径重定向到临时目录（零污染真实数据目录）。
#[cfg(test)]
pub(crate) fn set_test_store_path(path: Option<PathBuf>) {
    TEST_STORE_OVERRIDE.with(|cell| *cell.borrow_mut() = path);
}

/// 默认 PIN 存储路径（与 `vault.kvlt` 同数据目录，独立 `pin-unlock.json`）。
pub fn default_store_path() -> PathBuf {
    #[cfg(test)]
    if let Some(path) = TEST_STORE_OVERRIDE.with(|cell| cell.borrow().clone()) {
        return path;
    }
    keyvault_core::store::vault_default_path().with_file_name("pin-unlock.json")
}

fn vault_key(vault_path: &Path) -> String {
    std::fs::canonicalize(vault_path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| vault_path.to_string_lossy().into_owned())
}

/// 校验 PIN 合法性（4..=12 字符，禁止全空白或首尾空白）。
pub fn validate_pin(pin: &str) -> Result<(), String> {
    if pin.is_empty() || pin.trim().is_empty() {
        return Err("PIN 码不能为空".to_owned());
    }
    if pin.trim() != pin {
        return Err("PIN 码首尾不能包含空白字符".to_owned());
    }
    let len = pin.chars().count();
    if !(MIN_PIN_LEN..=MAX_PIN_LEN).contains(&len) {
        return Err(format!("PIN 码长度需在 {MIN_PIN_LEN}–{MAX_PIN_LEN} 位之间"));
    }
    Ok(())
}

fn load_store_cached(store_path: &Path) -> PinStore {
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((cached_path, store)) = guard.as_ref()
        && cached_path == store_path
    {
        return store.clone();
    }
    let store = read_store_disk(store_path);
    *guard = Some((store_path.to_path_buf(), store.clone()));
    store
}

fn read_store_disk(store_path: &Path) -> PinStore {
    let Ok(bytes) = fs::read(store_path) else {
        return PinStore::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_store(store_path: &Path, store: &PinStore) -> Result<(), String> {
    if let Some(parent) = store_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败：{e}"))?;
    }
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| format!("序列化 PIN 数据失败：{e}"))?;
    let mut tmp_name = store_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "pin-unlock.json".into());
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp = store_path.with_file_name(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt as _;
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("写入 PIN 文件失败：{e}"));
    }
    if let Err(e) = fs::rename(&tmp, store_path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("保存 PIN 文件失败：{e}"));
    }
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some((store_path.to_path_buf(), store.clone()));
    Ok(())
}

/// 当前保险库是否已启用 PIN 解锁。
pub fn is_enabled(vault_path: &Path) -> bool {
    is_enabled_in(&default_store_path(), vault_path)
}

fn is_enabled_in(store_path: &Path, vault_path: &Path) -> bool {
    let store = load_store_cached(store_path);
    store.entries.contains_key(&vault_key(vault_path))
}

/// 返回当前保险库剩余可尝试 PIN 次数（未启用返回 `None`）。
pub fn remaining_attempts(vault_path: &Path) -> Option<u32> {
    remaining_attempts_in(&default_store_path(), vault_path)
}

fn remaining_attempts_in(store_path: &Path, vault_path: &Path) -> Option<u32> {
    let store = load_store_cached(store_path);
    let entry = store.entries.get(&vault_key(vault_path))?;
    Some(entry.max_attempts.saturating_sub(entry.failed_attempts))
}

/// 启用或更新某保险库的 PIN 解锁（使用 `ARGON2_DEFAULT` + `XChaCha20-Poly1305`）。
pub fn enable(vault_path: &Path, pin: &str, master_password: &str) -> Result<(), String> {
    enable_in(&default_store_path(), vault_path, pin, master_password, ARGON2_DEFAULT)
}

fn enable_in(
    store_path: &Path,
    vault_path: &Path,
    pin: &str,
    master_password: &str,
    kdf: KdfParams,
) -> Result<(), String> {
    validate_pin(pin)?;
    if master_password.is_empty() {
        return Err("主密码不可为空".to_owned());
    }
    let salt = crypto::random_salt();
    let key = crypto::derive_key(pin, &salt, &kdf).map_err(|e| e.to_string())?;
    let sealed = crypto::seal(&key, master_password.as_bytes()).map_err(|e| e.to_string())?;
    let mut store = read_store_disk(store_path);
    store.entries.insert(
        vault_key(vault_path),
        PinEntry {
            salt_hex: hex::encode(salt),
            kdf,
            sealed_password_hex: hex::encode(sealed),
            failed_attempts: 0,
            max_attempts: MAX_FAILED_ATTEMPTS,
        },
    );
    save_store(store_path, &store)
}

/// 清除某保险库的 PIN 解锁条目（幂等）。
pub fn clear(vault_path: &Path) -> Result<(), String> {
    clear_in(&default_store_path(), vault_path)
}

fn clear_in(store_path: &Path, vault_path: &Path) -> Result<(), String> {
    let mut store = read_store_disk(store_path);
    let key = vault_key(vault_path);
    if store.entries.remove(&key).is_some() {
        save_store(store_path, &store)?;
    } else {
        let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((store_path.to_path_buf(), store));
    }
    Ok(())
}

/// 验证 PIN 并尝试解封主密码（失败递增计数，达上限即清除条目）。
fn unseal_in(
    store_path: &Path,
    vault_path: &Path,
    pin: &str,
) -> Result<SecretString, PinUnlockOutcome> {
    let mut store = read_store_disk(store_path);
    let vkey = vault_key(vault_path);
    let Some(entry) = store.entries.get_mut(&vkey) else {
        return Err(PinUnlockOutcome::NotEnabled);
    };
    let salt = hex::decode(&entry.salt_hex).unwrap_or_default();
    let sealed = hex::decode(&entry.sealed_password_hex).unwrap_or_default();
    let opened = crypto::derive_key(pin, &salt, &entry.kdf)
        .and_then(|key| crypto::open(&key, &sealed))
        .ok()
        .map(Zeroizing::new)
        .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
        .map(SecretString::new);

    if let Some(secret) = opened {
        if entry.failed_attempts > 0 {
            entry.failed_attempts = 0;
            let _ = save_store(store_path, &store);
        }
        return Ok(secret);
    }

    entry.failed_attempts = entry.failed_attempts.saturating_add(1);
    let max_attempts = entry.max_attempts.max(1);
    if entry.failed_attempts >= max_attempts {
        store.entries.remove(&vkey);
        let _ = save_store(store_path, &store);
        Err(PinUnlockOutcome::LockedOut)
    } else {
        let remaining = max_attempts - entry.failed_attempts;
        let _ = save_store(store_path, &store);
        Err(PinUnlockOutcome::WrongPin { remaining })
    }
}

/// 使用 PIN 尝试解锁当前保险库。
pub fn try_unlock(app: &mut KeyVaultApp, pin: &str) -> PinUnlockOutcome {
    let store_path = default_store_path();
    let secret = match unseal_in(&store_path, &app.vault_path, pin) {
        Ok(s) => s,
        Err(outcome) => return outcome,
    };
    match app.try_unlock(secret.as_str()) {
        Ok(()) => PinUnlockOutcome::Unlocked,
        Err(CoreError::BadPassword) => {
            let _ = clear_in(&store_path, &app.vault_path);
            PinUnlockOutcome::Failed {
                message: "保险库主密码已变更，已自动清除旧 PIN，请使用主密码解锁并重新设置 PIN"
                    .to_owned(),
                cleared: true,
            }
        }
        Err(e) => PinUnlockOutcome::Failed {
            message: e.to_string(),
            cleared: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 }
    }

    #[test]
    fn validate_pin_enforces_length_and_whitespace() {
        assert!(validate_pin("").is_err());
        assert!(validate_pin("   ").is_err());
        assert!(validate_pin("123").is_err());
        assert!(validate_pin(" 1234").is_err());
        assert!(validate_pin("1234 ").is_err());
        assert!(validate_pin("1234567890123").is_err());
        assert!(validate_pin("1234").is_ok());
        assert!(validate_pin("246810").is_ok());
        assert!(validate_pin("aB3$99").is_ok());
    }

    #[test]
    fn enable_unseal_wrong_pin_and_five_strike_lockout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = dir.path().join("pin-unlock.json");
        let vault = dir.path().join("demo.kvlt");
        fs::write(&vault, b"kvlt").expect("write vault");

        assert!(!is_enabled_in(&store, &vault));
        enable_in(&store, &vault, "2580", "Super-Secret-Master-Pw!", fast_kdf())
            .expect("enable pin");
        assert!(is_enabled_in(&store, &vault));
        assert_eq!(remaining_attempts_in(&store, &vault), Some(5));

        // 磁盘文件绝不包含明文主密码或 PIN。
        let raw = fs::read_to_string(&store).expect("read pin file");
        assert!(!raw.contains("Super-Secret-Master-Pw!"));
        assert!(!raw.contains("2580"));

        // 错误 PIN 递减容错，第 5 次自动清除。
        for expected_rem in [4, 3, 2, 1] {
            let res = unseal_in(&store, &vault, "0000");
            assert_eq!(res.unwrap_err(), PinUnlockOutcome::WrongPin { remaining: expected_rem });
            assert_eq!(remaining_attempts_in(&store, &vault), Some(expected_rem));
        }
        assert_eq!(unseal_in(&store, &vault, "0000").unwrap_err(), PinUnlockOutcome::LockedOut);
        assert!(!is_enabled_in(&store, &vault));
        assert_eq!(unseal_in(&store, &vault, "2580").unwrap_err(), PinUnlockOutcome::NotEnabled);
    }

    #[test]
    fn correct_pin_resets_failures_and_clear_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = dir.path().join("pin-unlock.json");
        let vault = dir.path().join("work.kvlt");
        fs::write(&vault, b"kvlt").expect("write vault");

        enable_in(&store, &vault, "13579", "VaultMasterPw#99", fast_kdf()).expect("enable");
        assert_eq!(
            unseal_in(&store, &vault, "99999").unwrap_err(),
            PinUnlockOutcome::WrongPin { remaining: 4 }
        );
        let recovered = unseal_in(&store, &vault, "13579").expect("correct pin");
        assert_eq!(recovered.as_str(), "VaultMasterPw#99");
        assert_eq!(remaining_attempts_in(&store, &vault), Some(5));

        clear_in(&store, &vault).expect("clear");
        clear_in(&store, &vault).expect("clear idempotent");
        assert!(!is_enabled_in(&store, &vault));
    }
}

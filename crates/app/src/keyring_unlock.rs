//! OS 密钥环快捷解锁（Wave 3）：默认关闭，用户显式启用才存取。
//!
//! ## 冻结契约（子代理 B 实现时保持签名）
//! ```ignore
//! pub fn has_stored(vault_path: &Path) -> bool;   // 探测条目存在（任何错误 → false）
//! pub fn store(vault_path: &Path, password: &str) -> Result<(), String>;
//! // 写入系统密钥环（keyring 4.2 v1 API：Entry::new(service, account)）。
//! // Linux 无 Secret Service 守护 → Err（UI 提示降级，绝不 panic）。
//! pub fn load(vault_path: &Path) -> Option<SecretString>;  // 读出主密码（缺失/错误 → None）
//! pub fn clear(vault_path: &Path) -> Result<(), String>;   // 删除条目（不存在 → Ok）
//! pub fn try_auto_unlock(app: &mut KeyVaultApp);
//! // 启动一次性（app_run 引导块调用）：已存凭据 + 未解锁 + 库文件存在 →
//! // load → app.try_unlock；成功 toast「已通过系统密钥环解锁」；失败静默
//! // （坏凭据自动清除，回退手动输密码）。
//! ```
//! service 名固定 `"keyvault"`；account = vault 文件绝对路径字符串。
//!
//! ## 实现结构（可测性）
//! 真实 Secret Service 在 CI / 测试机不可用，故所有 keyring 交互收敛到内部
//! trait [`KeyringOps`]：生产走 [`SystemEntry`]（keyring 4.2 v1 兼容层），测试
//! 注入内存 mock（条目级语义：空槽 = `NoEntry`，与 Secret Service 实测行为
//! 一致）。公开函数只做「条目寻址 → 委托」；mock 决不泄漏为公共 API。
//!
//! keyring 4.2 错误分类（实读 v1.rs + keyring-core 1.1 error.rs 得出）：
//! `Entry::new` 在 store 初始化失败时返回 `Error::NoDefaultStore`；条目不存在
//! 的 `get_password` / `delete_credential` 返回 `Error::NoEntry`（枚举
//! `#[non_exhaustive]`，匹配需留通配）。
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use keyvault_core::model::SecretString;

use crate::app::KeyVaultApp;

/// 密钥环 service 名（固定，同一应用全部条目共用）。
const SERVICE: &str = "keyvault";

/// 非敏感存在性标记文件名（与默认库同目录：`<data_home>/keyvault/keyring-markers.json`）。
const MARKERS_FILE: &str = "keyring-markers.json";

/// 标记文件默认路径（复用 core 的跨平台 `data_home` 语义）。
fn markers_path() -> PathBuf {
    keyvault_core::store::vault_default_path().with_file_name(MARKERS_FILE)
}

/// 读取存在性标记集合（缺失或损坏时视为空集，绝不 panic）。
fn read_markers(marker_file: &Path) -> BTreeSet<String> {
    let Ok(bytes) = std::fs::read(marker_file) else {
        return BTreeSet::new();
    };
    serde_json::from_slice::<Vec<String>>(&bytes)
        .map(|list| list.into_iter().collect())
        .unwrap_or_default()
}

/// 原子写回存在性标记集合（Unix 0o600；失败静默忽略，不影响密钥环主操作）。
fn write_markers(marker_file: &Path, markers: &BTreeSet<String>) {
    let Ok(json) = serde_json::to_vec(markers) else {
        return;
    };
    if let Some(parent) = marker_file.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = marker_file.with_extension("json.tmp");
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
        std::io::Write::write_all(&mut file, &json)?;
        file.sync_all()
    })();
    if write_res.is_ok() {
        if std::fs::rename(&tmp, marker_file).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn marker_contains(marker_file: &Path, vault_path: &Path) -> bool {
    read_markers(marker_file).contains(&account_for(vault_path))
}

fn marker_insert(marker_file: &Path, vault_path: &Path) {
    let mut markers = read_markers(marker_file);
    if markers.insert(account_for(vault_path)) {
        write_markers(marker_file, &markers);
    }
}

fn marker_remove(marker_file: &Path, vault_path: &Path) {
    let mut markers = read_markers(marker_file);
    if markers.remove(&account_for(vault_path)) {
        write_markers(marker_file, &markers);
    }
}

/// account = vault 文件绝对路径；`canonicalize` 失败（如文件尚未创建）时
/// 退回原路径的 lossy 字符串——保证 store / load / clear 寻址一致。
fn account_for(vault_path: &Path) -> String {
    match std::fs::canonicalize(vault_path) {
        Ok(abs) => abs.to_string_lossy().into_owned(),
        Err(_) => vault_path.to_string_lossy().into_owned(),
    }
}

/// keyring 错误 → 用户可读文案；「密钥环服务不可用」类附加 Linux 降级提示。
fn describe_error(err: &keyring::Error) -> String {
    let base = err.to_string();
    match err {
        keyring::Error::NoDefaultStore | keyring::Error::NoStorageAccess(_) => format!(
            "{base}（Linux 需安装并运行 gnome-keyring 等 Secret Service 守护后重试）"
        ),
        _ => base,
    }
}

/// 单个密钥环条目的最小操作集（生产 = 系统密钥环；测试 = 内存 mock）。
trait KeyringOps {
    fn set_password(&self, password: &str) -> Result<(), keyring::Error>;
    fn get_password(&self) -> Result<String, keyring::Error>;
    fn delete_credential(&self) -> Result<(), keyring::Error>;
}

/// 生产实现：系统密钥环条目（Linux Secret Service / macOS Keychain /
/// Windows Credential Manager，由 keyring 4.2 v1 层自动选择）。
struct SystemEntry(keyring::Entry);

impl KeyringOps for SystemEntry {
    fn set_password(&self, password: &str) -> Result<(), keyring::Error> {
        self.0.set_password(password)
    }
    fn get_password(&self) -> Result<String, keyring::Error> {
        self.0.get_password()
    }
    fn delete_credential(&self) -> Result<(), keyring::Error> {
        self.0.delete_credential()
    }
}

/// 打开（或创建占位）系统密钥环条目；store 初始化失败——如 Linux 无
/// Secret Service——返回 `Err`（含 `NoDefaultStore`）。
fn system_entry(vault_path: &Path) -> Result<SystemEntry, keyring::Error> {
    Ok(SystemEntry(keyring::Entry::new(
        SERVICE,
        &account_for(vault_path),
    )?))
}

// ===== 核心逻辑（针对 &dyn KeyringOps，测试可注入 mock） =====

fn store_on(entry: &dyn KeyringOps, password: &str) -> Result<(), String> {
    entry
        .set_password(password)
        .map_err(|e| describe_error(&e))
}

/// 读出凭据：任何 Err（条目缺失 / 服务不可用）一律降级为 `None`。
fn load_on(entry: &dyn KeyringOps) -> Option<SecretString> {
    entry.get_password().ok().map(SecretString::new)
}

/// 条目探测（load 语义）：`Ok(_)` 即已存——空串也算（set 空密码是调用方错误），
/// 错误一律按「未存」。生产侧 `has_stored` 已改查非敏感标记文件，本函数仅保留给单测。
#[cfg(test)]
fn has_stored_on(entry: &dyn KeyringOps) -> bool {
    entry.get_password().is_ok()
}

/// 清除条目；本就不存在（`NoEntry`）视为成功（幂等），其余错误上抛。
fn clear_on(entry: &dyn KeyringOps) -> Result<(), String> {
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(describe_error(&e)),
    }
}

/// 启动一次性自动解锁（`app.locked && !app.first_run` 由调用方保证；
/// 此处防御性再校验）。成功 toast 并补写存在性标记；坏凭据静默清除回退手动输入。
fn try_auto_unlock_with_marker(
    app: &mut KeyVaultApp,
    entry: &dyn KeyringOps,
    marker_file: Option<&Path>,
) {
    if !app.locked || app.first_run {
        return;
    }
    let Some(password) = load_on(entry) else {
        return; // 未启用 / 密钥环不可用：静默 no-op
    };
    match app.try_unlock(password.as_str()) {
        Ok(()) => {
            if let Some(mf) = marker_file {
                marker_insert(mf, &app.vault_path);
            }
            app.toast_ok("已通过系统密钥环解锁", "快捷解锁生效，无需手动输入主密码");
        }
        Err(keyvault_core::error::CoreError::BadPassword) => {
            // 坏凭据（库文件已换密码等）：静默清除存储，回退手动输密码，不 toast
            // 错误避免启动骚扰。
            let _ = clear_on(entry);
            if let Some(mf) = marker_file {
                marker_remove(mf, &app.vault_path);
            }
        }
        Err(_) => {
            // 瞬态 IO / 格式错误：保留已存凭据，避免误删。
        }
    }
}

#[cfg(test)]
fn try_auto_unlock_on(app: &mut KeyVaultApp, entry: &dyn KeyringOps) {
    try_auto_unlock_with_marker(app, entry, None);
}

// ===== 公开 API（冻结契约） =====

/// 密钥环条目是否存在（仅查非敏感标记文件，**绝不**在启动/锁定页探测时
/// 调用 `entry.get_password()`，避免 macOS Keychain 提前弹窗）。
pub fn has_stored(vault_path: &Path) -> bool {
    marker_contains(&markers_path(), vault_path)
}

/// 补写非敏感存在性标记（如升级前已存凭据在自动解锁 / 生物识别成功后调用）。
pub fn mark_present(vault_path: &Path) {
    marker_insert(&markers_path(), vault_path);
}

/// 把主密码存入系统密钥环，并写入非敏感存在性标记。
pub fn store(vault_path: &Path, password: &str) -> Result<(), String> {
    match system_entry(vault_path) {
        Ok(entry) => {
            store_on(&entry, password)?;
            marker_insert(&markers_path(), vault_path);
            Ok(())
        }
        Err(e) => Err(describe_error(&e)),
    }
}

/// 从系统密钥环读出主密码（不存在 / 无 Secret Service → `None`）。
pub fn load(vault_path: &Path) -> Option<SecretString> {
    let entry = system_entry(vault_path).ok()?;
    load_on(&entry)
}

/// 清除系统密钥环中的快捷解锁凭据并移除标记（条目本就不存在 → `Ok`）。
pub fn clear(vault_path: &Path) -> Result<(), String> {
    match system_entry(vault_path) {
        Ok(entry) => {
            clear_on(&entry)?;
            marker_remove(&markers_path(), vault_path);
            Ok(())
        }
        Err(e) => Err(describe_error(&e)),
    }
}

/// 启动时的一次性自动解锁尝试（见文件头契约；成功后自动补写标记兼容旧用户）。
pub fn try_auto_unlock(app: &mut KeyVaultApp) {
    let Ok(entry) = system_entry(&app.vault_path) else {
        return; // 密钥环不可用：静默降级（UI 文案已说明）
    };
    let mf = markers_path();
    try_auto_unlock_with_marker(app, &entry, Some(&mf));
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;

    use keyvault_core::config::AppConfig;

    use super::*;
    use crate::toast_state::ToastTone;

    /// 内存 mock 条目：`None` 槽 = 条目不存在（get / delete → `NoEntry`），
    /// 与 Secret Service 实测行为一致。
    #[derive(Default)]
    struct MockEntry(RefCell<Option<String>>);

    impl KeyringOps for MockEntry {
        fn set_password(&self, password: &str) -> Result<(), keyring::Error> {
            *self.0.borrow_mut() = Some(password.to_owned());
            Ok(())
        }
        fn get_password(&self) -> Result<String, keyring::Error> {
            self.0.borrow().clone().ok_or(keyring::Error::NoEntry)
        }
        fn delete_credential(&self) -> Result<(), keyring::Error> {
            let mut slot = self.0.borrow_mut();
            if slot.take().is_some() {
                Ok(())
            } else {
                Err(keyring::Error::NoEntry)
            }
        }
    }

    /// 构造「服务不可用」错误（Linux 无 Secret Service 场景同型）。
    fn unavailable() -> keyring::Error {
        keyring::Error::NoStorageAccess(Box::new(std::io::Error::other(
            "mock: Secret Service 不可达",
        )))
    }

    /// 永远「服务不可用」的 mock 条目。
    struct UnavailableEntry;

    impl KeyringOps for UnavailableEntry {
        fn set_password(&self, _password: &str) -> Result<(), keyring::Error> {
            Err(unavailable())
        }
        fn get_password(&self) -> Result<String, keyring::Error> {
            Err(unavailable())
        }
        fn delete_credential(&self) -> Result<(), keyring::Error> {
            Err(unavailable())
        }
    }

    // ===== account_for：条目寻址 =====

    #[test]
    fn account_for_canonicalizes_existing_path() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("vault.kvlt");
        std::fs::write(&path, b"stub").expect("写入失败");
        let account = account_for(&path);
        let canon = std::fs::canonicalize(&path).expect("canonicalize 失败");
        assert_eq!(account.as_str(), canon.to_string_lossy().as_ref());
        // 带冗余分量的输入也归一到同一条目。
        let messy = dir.path().join(".").join("vault.kvlt");
        assert_eq!(account_for(&messy), account);
    }

    #[test]
    fn account_for_falls_back_to_lossy_for_missing_path() {
        let missing = PathBuf::from("./definitely-missing.kvlt");
        assert_eq!(
            account_for(&missing).as_str(),
            missing.to_string_lossy().as_ref()
        );
    }

    // ===== describe_error：错误文案分类 =====

    #[test]
    fn describe_error_appends_hint_only_for_unavailable_class() {
        assert!(!describe_error(&keyring::Error::NoEntry).contains("Secret Service"));
        assert!(
            describe_error(&keyring::Error::NoDefaultStore).contains("Secret Service"),
            "NoDefaultStore 应附带 Linux 降级提示"
        );
        assert!(
            describe_error(&unavailable()).contains("Secret Service"),
            "NoStorageAccess 应附带 Linux 降级提示"
        );
        assert!(!describe_error(&keyring::Error::BadEncoding(vec![0xFF]))
            .contains("Secret Service"));
    }

    // ===== mock 语义：store / load / clear / has_stored =====

    #[test]
    fn store_load_roundtrip_via_mock() {
        let entry = MockEntry::default();
        store_on(&entry, "correct-horse-battery").expect("内存 mock 存入不应失败");
        assert!(has_stored_on(&entry));
        let loaded = load_on(&entry).expect("存入后应能读出");
        assert_eq!(loaded.as_str(), "correct-horse-battery");
    }

    #[test]
    fn load_missing_returns_none_and_not_stored() {
        let entry = MockEntry::default();
        assert!(load_on(&entry).is_none());
        assert!(!has_stored_on(&entry));
    }

    #[test]
    fn clear_is_idempotent_and_swallows_noentry() {
        let entry = MockEntry::default();
        // 未存即清：mock 报 NoEntry，契约要求 Ok（幂等）。
        clear_on(&entry).expect("清除不存在的条目应为 Ok");
        store_on(&entry, "pw").expect("存入失败");
        clear_on(&entry).expect("清除失败");
        assert!(load_on(&entry).is_none());
        clear_on(&entry).expect("二次清除应为 Ok（NoEntry 已吞）");
    }

    #[test]
    fn empty_string_still_counts_as_stored() {
        // set 空密码是调用方错误，但探测语义上「已存条目」成立。
        let entry = MockEntry::default();
        store_on(&entry, "").expect("存入失败");
        assert!(has_stored_on(&entry));
        assert_eq!(load_on(&entry).expect("应读出").as_str(), "");
    }

    #[test]
    fn unavailable_service_degrades_but_clear_errors() {
        let entry = UnavailableEntry;
        // load / has_stored：服务不可用同路降级为 None / false。
        assert!(load_on(&entry).is_none());
        assert!(!has_stored_on(&entry));
        // store / clear：Err（UI toast 降级提示），文案含 Linux 守护提示。
        let err = store_on(&entry, "pw").expect_err("不可用时 store 应失败");
        assert!(err.contains("Secret Service"), "store 错误：{err}");
        let err = clear_on(&entry).expect_err("不可用时 clear 应失败（NoEntry 除外）");
        assert!(err.contains("Secret Service"), "clear 错误：{err}");
    }

    // ===== try_auto_unlock（真实 KeyVaultApp + 真实临时库文件 + mock 密钥环） =====

    /// 构建锁定态应用 + 真实落盘保险库（`try_unlock` 走 `store::open` 真路径）。
    fn make_locked_app(dir: &std::path::Path, password: &str) -> KeyVaultApp {
        let vault_path = dir.join("vault.kvlt");
        keyvault_core::store::create(&vault_path, password, &crate::demo::demo_vault())
            .expect("创建测试保险库失败");
        let mut app = KeyVaultApp::new(
            None,
            AppConfig::default(),
            dir.join("config.toml"),
            vault_path,
        );
        // new() 已按库文件存在置 first_run=false、locked=true；显式固定语义。
        app.locked = true;
        app.first_run = false;
        app
    }

    #[test]
    fn try_auto_unlock_succeeds_with_stored_password() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mut app = make_locked_app(dir.path(), "right-pw");
        let entry = MockEntry::default();
        store_on(&entry, "right-pw").expect("存入失败");
        try_auto_unlock_on(&mut app, &entry);
        assert!(!app.locked, "应以正确凭据解锁");
        assert!(app.master_password.is_some());
        assert_eq!(app.toasts.len(), 1, "应恰好弹一条成功 toast");
        let toast = app.toasts.front().expect("toast 缺失");
        assert_eq!(toast.tone, ToastTone::Success);
        assert_eq!(toast.title, "已通过系统密钥环解锁");
    }

    #[test]
    fn try_auto_unlock_bad_credential_clears_silently() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mut app = make_locked_app(dir.path(), "right-pw");
        let entry = MockEntry::default();
        store_on(&entry, "wrong-pw").expect("存入失败");
        try_auto_unlock_on(&mut app, &entry);
        assert!(app.locked, "坏凭据应保持锁定");
        assert!(app.master_password.is_none());
        assert!(app.toasts.is_empty(), "失败路径不应 toast（避免启动骚扰）");
        // 坏凭据被静默清除（回退手动输密码）。
        assert!(load_on(&entry).is_none(), "坏凭据应已从密钥环清除");
    }

    #[test]
    fn try_auto_unlock_transient_io_error_preserves_credential() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let missing_vault = dir.path().join("temporarily-missing.kvlt");
        let mut app = KeyVaultApp::new(
            None,
            AppConfig::default(),
            dir.path().join("config.toml"),
            missing_vault,
        );
        app.locked = true;
        app.first_run = false;
        let entry = MockEntry::default();
        store_on(&entry, "right-pw").expect("存入失败");
        try_auto_unlock_on(&mut app, &entry);
        assert!(app.locked);
        assert!(app.toasts.is_empty());
        assert_eq!(
            load_on(&entry).expect("瞬态 IO 错误不应清除已存凭据").as_str(),
            "right-pw"
        );
    }

    #[test]
    fn try_auto_unlock_noop_without_stored_credential() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mut app = make_locked_app(dir.path(), "right-pw");
        try_auto_unlock_on(&mut app, &MockEntry::default());
        assert!(app.locked);
        assert!(app.toasts.is_empty());
    }

    #[test]
    fn try_auto_unlock_skipped_when_unlocked_or_first_run() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let entry = MockEntry::default();
        store_on(&entry, "right-pw").expect("存入失败");
        // 已解锁：跳过（防御性校验，正常由调用方保证）。
        let mut app = make_locked_app(dir.path(), "right-pw");
        app.locked = false;
        try_auto_unlock_on(&mut app, &entry);
        assert!(app.toasts.is_empty());
        // 首次运行：跳过。
        let mut app = make_locked_app(dir.path(), "right-pw");
        app.first_run = true;
        try_auto_unlock_on(&mut app, &entry);
        assert!(app.locked);
        assert!(app.toasts.is_empty());
    }

    // ===== 非敏感存在性标记文件 =====

    #[test]
    fn markers_roundtrip_and_corrupt_json_fallback() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mf = dir.path().join("keyring-markers.json");
        let v1 = dir.path().join("v1.kvlt");
        let v2 = dir.path().join("v2.kvlt");
        std::fs::write(&v1, b"stub").expect("write v1");
        std::fs::write(&v2, b"stub").expect("write v2");

        assert!(!marker_contains(&mf, &v1));
        marker_insert(&mf, &v1);
        marker_insert(&mf, &v2);
        marker_insert(&mf, &v1); // 幂等去重。
        assert!(marker_contains(&mf, &v1));
        assert!(marker_contains(&mf, &v2));

        marker_remove(&mf, &v1);
        assert!(!marker_contains(&mf, &v1));
        assert!(marker_contains(&mf, &v2));

        // 损坏 JSON 降级为空集合，不 panic。
        std::fs::write(&mf, b"{not json").expect("write corrupt");
        assert!(!marker_contains(&mf, &v2));
        marker_insert(&mf, &v2);
        assert!(marker_contains(&mf, &v2));
    }

    #[test]
    fn try_auto_unlock_seeds_and_clears_marker() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mf = dir.path().join("keyring-markers.json");
        let mut app = make_locked_app(dir.path(), "right-pw");
        let entry = MockEntry::default();
        store_on(&entry, "right-pw").expect("存入失败");
        assert!(!marker_contains(&mf, &app.vault_path));
        try_auto_unlock_with_marker(&mut app, &entry, Some(&mf));
        assert!(!app.locked);
        assert!(marker_contains(&mf, &app.vault_path), "解锁成功应补写标记");

        let mut app2 = make_locked_app(dir.path(), "right-pw");
        let bad_entry = MockEntry::default();
        store_on(&bad_entry, "wrong-pw").expect("存入失败");
        marker_insert(&mf, &app2.vault_path);
        try_auto_unlock_with_marker(&mut app2, &bad_entry, Some(&mf));
        assert!(app2.locked);
        assert!(!marker_contains(&mf, &app2.vault_path), "坏凭据应清除标记");
    }
}

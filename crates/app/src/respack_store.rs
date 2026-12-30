//! 应用层单文件资源库（`.kvres`）会话管理与读写门面。
//!
//! - 解锁 / 新建保险库后激活对应 `<vault>.kvres`，并自动无损迁移旧目录
//!   （`.kvlt.attachments/`、`custom_icons/`、`favicons/`）；
//! - 修改主密码（`change_password`）或重加密主库时仅推进 `lock_epoch`，调用
//!   [`sync_epoch`] 即可无缝保持 `.kvres` 打开，无需重写大文件；
//! - 锁库时调用 [`clear_on_lock`] 释放句柄，派生子密钥由 `Zeroizing` 自动擦除。

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use keyvault_core::attachments;
use keyvault_core::error::CoreError;
use keyvault_core::model::{AttachmentMeta, Vault};
use keyvault_core::respack::{
    NS_CUSTOM_ICONS, NS_FAVICONS, ResPack, ResPackStats, migrate_legacy_resources, respack_path,
};
use sha2::{Digest, Sha256};

const DEFAULT_FAVICON_TTL: Duration = Duration::from_secs(14 * 24 * 60 * 60);

struct ActivePack {
    vault_path: PathBuf,
    canonical_path: Option<PathBuf>,
    lock_epoch: u64,
    pack: Arc<ResPack>,
}

static ACTIVE: LazyLock<Mutex<Option<ActivePack>>> = LazyLock::new(|| Mutex::new(None));

#[cfg(test)]
pub(crate) static TEST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn same_vault_path(slot: &ActivePack, vault_path: &Path) -> bool {
    if slot.vault_path == vault_path {
        return true;
    }
    if let (Some(a), Ok(b)) = (slot.canonical_path.as_deref(), fs::canonicalize(vault_path)) {
        return a == b;
    }
    false
}

fn favicon_vpath(host: &str) -> String {
    format!("{NS_FAVICONS}{}", hex::encode(Sha256::digest(host.as_bytes())))
}

fn custom_icon_vpath(icon_id: &str) -> Option<String> {
    let id = icon_id.trim();
    let is_sha256 =
        id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if is_sha256 || uuid::Uuid::parse_str(id).is_ok() {
        Some(format!("{NS_CUSTOM_ICONS}{id}"))
    } else {
        None
    }
}

/// 在解锁或创建保险库后激活 `.kvres` 并自动迁移旧目录散落资源。
///
/// 安全红线：若 `vault.resource_key` 为首次补生，必须先通过 `save_vault_fn` 持久化进
/// `vault.kvlt` 成功后，才允许打开/创建 `.kvres`（防生成不可解密的孤立资源库）。
pub fn activate_for_vault(
    vault_path: &Path,
    lock_epoch: u64,
    vault: &mut Vault,
    master_key: &[u8; 32],
    has_vault_file: bool,
    save_vault_fn: impl FnOnce(&Vault) -> Result<(), CoreError>,
) {
    let (res_key, created) = vault.ensure_resource_key();
    if created && has_vault_file && let Err(e) = save_vault_fn(vault) {
        crate::log_buf::record(
            crate::log_buf::LogLevel::Warn,
            "respack",
            format!("持久化资源库密钥失败，暂不启用 .kvres: {e}"),
        );
        return;
    }
    let path = respack_path(vault_path);
    let pack = match ResPack::open_or_create(&path, *res_key) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            crate::log_buf::record(
                crate::log_buf::LogLevel::Warn,
                "respack",
                format!("打开资源库失败 ({}): {e}", path.display()),
            );
            return;
        }
    };

    let legacy_fav_dir = keyvault_core::store::vault_default_path()
        .parent()
        .filter(|def_dir| vault_path.parent() == Some(*def_dir))
        .map(|def_dir| def_dir.join("favicons"));
    let report = migrate_legacy_resources(
        vault_path,
        vault,
        master_key,
        &pack,
        legacy_fav_dir.as_deref(),
        DEFAULT_FAVICON_TTL,
    );
    if report.total() > 0 || report.skipped > 0 {
        crate::log_buf::record(
            crate::log_buf::LogLevel::Info,
            "respack",
            format!(
                "已自动迁移资源至 {}: 附件 {} / 自定义图标 {} / 网站图标 {} / 保留跳过 {}",
                path.display(),
                report.attachments,
                report.custom_icons,
                report.favicons,
                report.skipped
            ),
        );
        crate::favicons::bump_epoch();
    }

    let old = {
        let mut slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        slot.replace(ActivePack {
            vault_path: vault_path.to_path_buf(),
            canonical_path: fs::canonicalize(vault_path).ok(),
            lock_epoch,
            pack,
        })
    };
    if let Some(old) = old {
        old.pack.bump_epoch();
    }
}

/// 主密码修改或主库重加密后同步 `lock_epoch`（`resource_key` 未变，`.kvres` 保持打开）。
pub fn sync_epoch(new_epoch: u64) {
    let mut slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(active) = slot.as_mut() {
        active.lock_epoch = new_epoch;
    }
}

/// 远端同步拉取 `.kvres` 后确保活跃句柄已挂载并同步 `lock_epoch`（全新设备无旧句柄时自动打开）。
pub fn reload_for_vault(vault_path: &Path, lock_epoch: u64, key: [u8; 32]) {
    let old = {
        let mut slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = slot.as_mut()
            && same_vault_path(active, vault_path)
        {
            active.lock_epoch = lock_epoch;
            return;
        }
        let path = respack_path(vault_path);
        if !path.is_file() {
            return;
        }
        match ResPack::open_or_create(&path, key) {
            Ok(pack) => slot.replace(ActivePack {
                vault_path: vault_path.to_path_buf(),
                canonical_path: fs::canonicalize(vault_path).ok(),
                lock_epoch,
                pack: Arc::new(pack),
            }),
            Err(_) => None,
        }
    };
    if let Some(old) = old {
        old.pack.bump_epoch();
    }
}

/// 锁定时释放活跃资源库句柄并递增代际（先释放 `ACTIVE` 再拿 `ResPack` 内锁，杜绝锁嵌套）。
pub fn clear_on_lock() {
    let old = ACTIVE.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(old) = old {
        old.pack.bump_epoch();
    }
}

/// 获取当前已解锁保险库的资源库句柄。
pub fn active() -> Option<Arc<ResPack>> {
    ACTIVE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|a| Arc::clone(&a.pack))
}

/// 获取指定保险库路径对应的资源库句柄（匹配精确路径或 canonicalize 路径）。
pub fn for_vault(vault_path: &Path) -> Option<Arc<ResPack>> {
    let slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    slot.as_ref()
        .filter(|a| same_vault_path(a, vault_path))
        .map(|a| Arc::clone(&a.pack))
}

/// 读取网站图标 PNG 字节。
/// 返回 `None` 表示当前无活跃资源库（调用方应回退旧目录）；`Some(opt)` 表示已由 `.kvres` 处理。
pub fn read_favicon(host: &str, ttl: Duration) -> Option<Option<Vec<u8>>> {
    let pack = active()?;
    let vpath = favicon_vpath(host);
    Some(pack.get_if_fresh(&vpath, ttl).ok().flatten())
}

/// 写入网站图标 PNG 字节。
/// 返回 `None` 表示无活跃资源库（调用方回退旧目录）；`Some(ok)` 表示已由 `.kvres` 接管。
pub fn write_favicon(host: &str, png_bytes: &[u8]) -> Option<bool> {
    let pack = active()?;
    let vpath = favicon_vpath(host);
    Some(pack.put(&vpath, png_bytes).is_ok())
}

/// 清空活跃资源库中的全部网站图标并立即压缩回收。返回 `true` 表示已由 `.kvres` 处理。
pub fn clear_favicons() -> bool {
    let Some(pack) = active() else {
        return false;
    };
    let _ = pack.clear_prefix(NS_FAVICONS);
    true
}

/// 读取自定义 / KDBX 图标 PNG 字节（仅从 `.kvres` 查；未命中返回 `None` 供调用方回退旧目录）。
pub fn read_custom_icon(vault_path: &Path, icon_id: &str) -> Option<Vec<u8>> {
    let pack = for_vault(vault_path)?;
    let vpath = custom_icon_vpath(icon_id)?;
    pack.get(&vpath).ok().flatten()
}

/// 写入自定义 / KDBX 图标 PNG 字节。
/// 返回 `None` 表示无匹配活跃资源库（调用方回退旧目录）；`Some(res)` 表示已由 `.kvres` 接管。
pub fn write_custom_icon(vault_path: &Path, icon_id: &str, png_bytes: &[u8]) -> Option<Result<(), String>> {
    let pack = for_vault(vault_path)?;
    let Some(vpath) = custom_icon_vpath(icon_id) else {
        return Some(Err("无效的图标标识".to_owned()));
    };
    if pack.contains(&vpath) {
        return Some(Ok(()));
    }
    Some(pack.put(&vpath, png_bytes).map_err(|e| format!("写入资源库失败：{e}")))
}

/// 彻底删除落盘后同步从 `.kvres`（立即原子压缩物理抹除）与旧目录清理附件及孤儿。
pub fn cleanup_purged_attachments(
    vault_path: &Path,
    vault: Option<&Vault>,
    metas: &[AttachmentMeta],
) {
    let pack = for_vault(vault_path);
    if !metas.is_empty() {
        let _ = attachments::delete_pack_and_legacy(pack.as_deref(), vault_path, metas);
    }
    if let Some(v) = vault {
        if let Some(p) = pack.as_deref() {
            let _ = attachments::prune_pack_orphans(p, v);
        }
        let _ = attachments::prune_orphans(vault_path, v);
    }
}

/// 获取活跃资源库路径与统计信息（供设置页展示）。
pub fn active_stats() -> Option<(PathBuf, ResPackStats)> {
    let slot = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
    let active = slot.as_ref()?;
    Some((active.pack.path().to_path_buf(), active.pack.stats()))
}

/// 手动整理压缩当前活跃资源库。
pub fn compact_active() -> Result<Option<ResPackStats>, CoreError> {
    let Some(pack) = active() else {
        return Ok(None);
    };
    pack.compact().map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{ItemKind, SecretString, VaultItem};

    #[test]
    fn pack_backed_activate_cleanup_and_compact() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let vp = dir.path().join("vault.kvlt");
        let master = keyvault_core::crypto::random_key();
        let mut vault = Vault::default();
        let mut saved = false;
        activate_for_vault(&vp, 1, &mut vault, &master, true, |v| {
            assert!(v.resource_key.is_some());
            saved = true;
            Ok(())
        });
        assert!(saved);

        let pack = for_vault(&vp).expect("active pack");
        let meta = attachments::upload_pack(&pack, 1024 * 1024, "a.txt", "text/plain", b"top-secret")
            .unwrap();
        vault.items.push(VaultItem {
            id: "i1".to_owned(),
            account_id: "a1".to_owned(),
            name: "A".to_owned(),
            username: String::new(),
            password: SecretString::new(""),
            urls: Vec::new(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: vec![meta.clone()],
            kind: ItemKind::Note,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        });
        assert_eq!(
            attachments::read_pack_or_legacy(Some(&pack), &vp, &master, &meta).unwrap(),
            b"top-secret"
        );
        vault.items.clear();
        cleanup_purged_attachments(&vp, Some(&vault), std::slice::from_ref(&meta));
        assert!(!pack.contains(&attachments::attachment_vpath(&meta.id).unwrap()));
        assert_eq!(pack.stats().dead_bytes, 0);
        assert!(write_favicon("example.com", b"\x89PNG\r\n\x1a\n0000000000000000").unwrap_or(false));
        assert!(clear_favicons());
        clear_on_lock();
        assert!(active().is_none());
    }
}

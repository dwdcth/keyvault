//! KDBX 私有落盘辅助（Wave 8 Core P0-8）。
//!
//! `.kdbx` 文件承载全部条目明文（仅受口令派生密钥保护），落盘一律
//! 强制 `0o600`（Unix）：创建时带 mode（umask 无关），已存在文件再显式
//! `set_permissions` 收紧（`OpenOptions::mode` 仅在创建时生效）。

use std::path::Path;

use crate::error::CoreError;

/// 私有写：完整写出 `bytes` 并强制 `0o600`（Unix）+ `sync_all` 落盘。
///
/// Windows 无 POSIX mode 语义，退化为普通写。
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        // 已存在文件：mode 仅创建时生效，显式收紧（幂等）。
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)?;
    }
    Ok(())
}

/// 私有原子写（Wave 10.1 P1-10）：写同目录 `<file>.tmp`（`0o600` +
/// `sync_all`，复用 [`write_private`] 纪律）→ `rename` 原子替换主文件。
///
/// 同目录保证 `rename` 的原子性（不跨文件系统）；失败时清理残留 `.tmp`，
/// 主文件保持完整旧内容。
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let tmp = sibling_tmp_path(path);
    if let Err(e) = write_private(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CoreError::Io(e));
    }
    Ok(())
}

/// 同目录临时路径：`/x/vault.kdbx` → `/x/vault.kdbx.tmp`。
fn sibling_tmp_path(path: &Path) -> std::path::PathBuf {
    let mut name = match path.file_name() {
        Some(name) => name.to_os_string(),
        None => return path.with_extension("tmp"),
    };
    name.push(".tmp");
    path.with_file_name(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 新建文件：创建即 0o600（umask 无关）。
    #[test]
    fn write_private_creates_with_0600() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("new.kdbx");
        write_private(&path, b"kdbx-bytes").expect("写入失败");
        assert_eq!(std::fs::read(&path).unwrap(), b"kdbx-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "新建文件权限应为 0600: {mode:o}");
        }
    }

    /// 已存在的宽权限文件：覆写后强制收紧回 0o600。
    #[test]
    fn write_private_tightens_existing_file() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("existing.kdbx");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(&path, b"old").expect("预写失败");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
                .expect("放宽权限失败");
            write_private(&path, b"new").expect("覆写失败");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "已存在文件应被收紧到 0600: {mode:o}");
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
        }
        #[cfg(not(unix))]
        {
            write_private(&path, b"new").expect("覆写失败");
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
        }
    }
}

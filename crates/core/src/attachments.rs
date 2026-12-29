//! 加密附件独立存储（冻结契约见 `lib.rs`）。
//!
//! `.kvlt.attachments/` 目录 + XChaCha20-Poly1305（`crypto::seal`）+ UUID 文件名；
//! 元数据记录在 `VaultItem.attachments`（`AttachmentMeta`，model.rs 冻结类型）。
//!
//! - 目录布局：`<vault 同级>/<vault 基名>.kvlt.attachments/`（如
//!   `/x/y/vault.kvlt` → `/x/y/vault.kvlt.attachments`），与库文件同基名；
//! - 附件密文文件名为上传时生成的随机 UUID，无扩展名；明文文件名 / MIME /
//!   原始长度只存于 `AttachmentMeta`（随保险库加密落盘）；
//! - 加解密直接复用 [`crate::crypto`]（与库文件同一密钥派生源：主密码 +
//!   库文件 salt/kdf），主密码变更后旧附件密钥失效（v1 已知边界）。
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::crypto;
use crate::error::CoreError;
use crate::model::{AttachmentMeta, Vault};

/// 附件目录后缀（与保险库文件同基名同级）。
pub const ATTACHMENTS_DIR_NAME: &str = ".kvlt.attachments";

/// 文本预览大小上限（256 KiB；超限或二进制 → 预览返回 `None`）。
pub const PREVIEW_MAX_BYTES: u64 = 256 * 1024;

/// 上传大小默认上限（16 MiB；P2-19 防 OOM，app 侧可从
/// `AppConfig.attachment_max_mb` 读取后经 [`upload_with_limit`] 覆盖）。
pub const DEFAULT_MAX_ATTACHMENT_MIB: u64 = 16;

/// MiB → 字节数（饱和乘法）。
pub fn max_attachment_bytes(max_mib: u64) -> u64 {
    max_mib.saturating_mul(1024 * 1024)
}

/// 附件存储目录（`<vault>.kvlt.attachments/`）。
///
/// 以 `/x/y/vault.kvlt` 为例：先去扩展名得到基名 `vault`，再在同级父目录
/// 拼接 `vault.kvlt.attachments`。
pub fn attachments_dir(vault_path: &Path) -> PathBuf {
    let mut p = vault_path.to_path_buf();
    p.set_extension(""); // 去掉 .kvlt
    let base = p.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    let mut dir = vault_path.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut name = base;
    name.push(ATTACHMENTS_DIR_NAME);
    dir.push(name);
    dir
}

/// 校验附件 ID 仅为本目录内纯基名（防路径穿越）。
///
/// 拒绝：空串、`.` / `..`、含路径分隔符或 NUL、`Path::file_name` 与输入不等的
/// 任何字符串（如 `"../evil"`、`"a/b"`、`"/etc/passwd"`）。
fn validate_id(id: &str) -> Result<&str, CoreError> {
    let safe = !id.is_empty()
        && id != "."
        && id != ".."
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains('\0')
        && Path::new(id).file_name() == Some(OsStr::new(id));
    if !safe {
        return Err(CoreError::Format(format!("非法附件文件名: {id:?}")));
    }
    Ok(id)
}

/// 附件密文文件完整路径（`<attachments_dir>/<id>`）。
fn attachment_path(vault_path: &Path, id: &str) -> Result<PathBuf, CoreError> {
    let name = validate_id(id)?;
    Ok(attachments_dir(vault_path).join(name))
}

/// 写入密文文件（Unix 下以 0600 权限创建，避免先落盘后 chmod 的暴露窗口）。
///
/// `pub(crate)`：`store::change_password` 附件重封的 `.tmp` 写入复用同一
/// 私有写纪律（P0-6）。
pub(crate) fn write_sealed(path: &Path, sealed: &[u8]) -> Result<(), CoreError> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::File::create(path)?;
    file.write_all(sealed)?;
    #[cfg(unix)]
    {
        // 若目标文件此前已存在且权限更宽，收紧到 0600。
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 上传附件：加密写盘，返回元数据（调用方写入 `VaultItem.attachments`）。
///
/// `item_id` 不参与目录分区（单目录 + 全局唯一 UUID 文件名），仅为调用方
/// 记录归属提供上下文。**强制默认 16 MiB 上限**（P2-19；超限 →
/// `Err(Format)`，不读入不落盘）；自定义上限走 [`upload_with_limit`]。
pub fn upload(
    vault_path: &Path,
    key: &[u8; 32],
    item_id: &str,
    name: &str,
    mime: &str,
    data: &[u8],
) -> Result<AttachmentMeta, CoreError> {
    upload_with_limit(
        vault_path,
        key,
        item_id,
        name,
        mime,
        data,
        max_attachment_bytes(DEFAULT_MAX_ATTACHMENT_MIB),
    )
}

/// 带自定义上限的上传（`max_mib` 传 [`DEFAULT_MAX_ATTACHMENT_MIB`] 与
/// [`upload`] 等价；app 侧从 `cfg.attachment_max_mb` 读入后调用）。
pub fn upload_with_limit(
    vault_path: &Path,
    key: &[u8; 32],
    item_id: &str,
    name: &str,
    mime: &str,
    data: &[u8],
    max_bytes: u64,
) -> Result<AttachmentMeta, CoreError> {
    if data.len() as u64 > max_bytes {
        return Err(CoreError::Format(format!(
            "附件超过大小上限：{} 字节 > {} 字节（上限 {} MiB）",
            data.len(),
            max_bytes,
            max_bytes / (1024 * 1024)
        )));
    }
    let _ = item_id;
    let dir = attachments_dir(vault_path);
    std::fs::create_dir_all(&dir)?;
    let id = Vault::new_uuid();
    let sealed = crypto::seal(key, data)?;
    write_sealed(&dir.join(&id), &sealed)?;
    Ok(AttachmentMeta {
        id,
        name: name.to_owned(),
        mime: mime.to_owned(),
        size_bytes: data.len() as u64,
    })
}

/// 解密读取附件全文。
///
/// 密文缺失 / IO 失败 → `Io`；AEAD 校验失败 → `Crypto`；明文长度与
/// `meta.size_bytes` 不一致 → `Format`（元数据与密文不匹配）。
pub fn read(vault_path: &Path, key: &[u8; 32], meta: &AttachmentMeta) -> Result<Vec<u8>, CoreError> {
    let path = attachment_path(vault_path, &meta.id)?;
    let sealed = std::fs::read(&path)?;
    let plain = crypto::open(key, &sealed)?;
    if plain.len() as u64 != meta.size_bytes {
        return Err(CoreError::Format(format!(
            "附件大小不一致：元数据 {} 字节，实际 {} 字节",
            meta.size_bytes,
            plain.len()
        )));
    }
    Ok(plain)
}

/// 删除附件密文文件（幂等：文件不存在 → `Ok`）。
///
/// 仅接受本目录内安全基名（拒绝路径穿越，返回 `Format`）。
pub fn delete(vault_path: &Path, meta: &AttachmentMeta) -> Result<(), CoreError> {
    let path = attachment_path(vault_path, &meta.id)?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// 附件在 `.kvres` 资源库中的虚拟路径（`/attachments/<id>`，复用安全基名校验）。
pub fn attachment_vpath(id: &str) -> Result<String, CoreError> {
    let name = validate_id(id)?;
    Ok(format!("{}{name}", crate::respack::NS_ATTACHMENTS))
}

/// 上传附件至 `.kvres` 资源库（强制大小上限；不创建 `.kvlt.attachments/` 目录）。
pub fn upload_pack(
    pack: &crate::respack::ResPack,
    max_bytes: u64,
    name: &str,
    mime: &str,
    data: &[u8],
) -> Result<AttachmentMeta, CoreError> {
    if data.len() as u64 > max_bytes {
        return Err(CoreError::Format(format!(
            "附件超过大小上限：{} 字节 > {} 字节（上限 {} MiB）",
            data.len(),
            max_bytes,
            max_bytes / (1024 * 1024)
        )));
    }
    let id = Vault::new_uuid();
    let vpath = attachment_vpath(&id)?;
    pack.put(&vpath, data)?;
    Ok(AttachmentMeta {
        id,
        name: name.to_owned(),
        mime: mime.to_owned(),
        size_bytes: data.len() as u64,
    })
}

/// 读取附件明文：优先查 `.kvres` 资源库，缺失时回退旧 `.kvlt.attachments/` 目录。
pub fn read_pack_or_legacy(
    pack: Option<&crate::respack::ResPack>,
    vault_path: &Path,
    key: &[u8; 32],
    meta: &AttachmentMeta,
) -> Result<Vec<u8>, CoreError> {
    if let Some(pack) = pack {
        let vpath = attachment_vpath(&meta.id)?;
        if let Some(plain) = pack.get(&vpath)? {
            if plain.len() as u64 != meta.size_bytes {
                return Err(CoreError::Format(format!(
                    "附件大小不一致：元数据 {} 字节，实际 {} 字节",
                    meta.size_bytes,
                    plain.len()
                )));
            }
            return Ok(plain);
        }
    }
    read(vault_path, key, meta)
}

/// 同时从 `.kvres` 资源库（立即原子压缩物理抹除）与旧目录清理指定附件。
pub fn delete_pack_and_legacy(
    pack: Option<&crate::respack::ResPack>,
    vault_path: &Path,
    metas: &[AttachmentMeta],
) -> Result<usize, CoreError> {
    let mut removed = 0usize;
    if let Some(pack) = pack && !metas.is_empty() {
        let vpaths: Vec<String> = metas
            .iter()
            .filter_map(|m| attachment_vpath(&m.id).ok())
            .collect();
        let refs: Vec<&str> = vpaths.iter().map(String::as_str).collect();
        if !refs.is_empty() {
            removed += pack.delete_and_compact(&refs)?;
        }
    }
    removed += delete_many(vault_path, metas);
    Ok(removed)
}

/// 清理 `.kvres` 资源库中不再被任何条目引用的孤儿附件并立即压缩回收。
pub fn prune_pack_orphans(pack: &crate::respack::ResPack, vault: &Vault) -> Result<usize, CoreError> {
    let live: std::collections::HashSet<&str> = vault
        .items
        .iter()
        .flat_map(|item| item.attachments.iter().map(|att| att.id.as_str()))
        .collect();
    let orphans: Vec<String> = pack
        .list_prefix(crate::respack::NS_ATTACHMENTS)
        .into_iter()
        .filter(|vp| {
            vp.strip_prefix(crate::respack::NS_ATTACHMENTS)
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok() && !live.contains(id))
        })
        .collect();
    if orphans.is_empty() {
        return Ok(0);
    }
    let refs: Vec<&str> = orphans.iter().map(String::as_str).collect();
    pack.delete_and_compact(&refs)
}

/// 尽力批量删除附件密文文件，返回成功（含幂等不存在）的条数。
pub fn delete_many(vault_path: &Path, metas: &[AttachmentMeta]) -> usize {
    let mut removed = 0usize;
    for meta in metas {
        if delete(vault_path, meta).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 清理附件目录中不再被任何条目引用的孤儿 UUID 密文文件。
///
/// 安全红线：仅删除文件名合法为 UUID 的常规文件，跳过 `.tmp` 与任何非 UUID 文件。
pub fn prune_orphans(vault_path: &Path, vault: &Vault) -> Result<usize, CoreError> {
    let dir = attachments_dir(vault_path);
    if !dir.is_dir() {
        return Ok(0);
    }
    let live: std::collections::HashSet<&str> = vault
        .items
        .iter()
        .flat_map(|item| item.attachments.iter().map(|att| att.id.as_str()))
        .collect();
    let mut removed = 0usize;
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with(".tmp") || uuid::Uuid::parse_str(name_str).is_err() {
            continue;
        }
        if !live.contains(name_str) && std::fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// 文本预览：≤256 KiB 且 UTF-8 合法 → `Some(text)`；否则 `None`。
///
/// 超限或二进制不视为错误（`Ok(None)`）；密文缺失 / 解密失败仍按 [`read`]
/// 的错误语义上抛。
pub fn read_preview(
    vault_path: &Path,
    key: &[u8; 32],
    meta: &AttachmentMeta,
) -> Result<Option<String>, CoreError> {
    let data = read(vault_path, key, meta)?;
    if data.len() as u64 > PREVIEW_MAX_BYTES {
        return Ok(None);
    }
    Ok(String::from_utf8(data).ok())
}

/// SHA-256 校验哈希（hex 小写；测试与 UI 展示用）。
pub fn sha256_hex(data: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(data).into();
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{self, KdfParams};
    use tempfile::tempdir;

    /// 测试固定盐（模拟库文件 salt）。
    const TEST_SALT: &[u8; 16] = b"0123456789abcdef";
    /// 快速 KDF 参数（测试用，避免 64 MiB Argon2 拖慢单测）。
    const TEST_KDF: KdfParams = KdfParams {
        m_kib: 8 * 1024,
        t_cost: 1,
        p_cost: 1,
    };

    fn test_key() -> [u8; 32] {
        crypto::derive_key("附件测试口令", TEST_SALT, &TEST_KDF).expect("派生必须成功")
    }

    #[test]
    fn attachments_dir_matches_vault_basename() {
        let dir = attachments_dir(Path::new("/x/y/vault.kvlt"));
        assert_eq!(dir, PathBuf::from("/x/y/vault.kvlt.attachments"));
        let dir2 = attachments_dir(Path::new("/x/y/my.vault.kvlt"));
        assert_eq!(dir2, PathBuf::from("/x/y/my.vault.kvlt.attachments"));
    }

    #[test]
    fn upload_read_roundtrip_and_metadata() {
        let tmp = tempdir().expect("临时目录");
        let vault = tmp.path().join("vault.kvlt");
        let key = test_key();
        let plaintext = "密钥恢复码: ABCD-EFGH-1234\n第二行\n".as_bytes().to_vec();

        assert!(!attachments_dir(&vault).exists());
        let meta = upload(&vault, &key, "item-1", "恢复码.txt", "text/plain", &plaintext)
            .expect("上传必须成功");

        // 元数据字段。
        assert_eq!(meta.name, "恢复码.txt");
        assert_eq!(meta.mime, "text/plain");
        assert_eq!(meta.size_bytes, plaintext.len() as u64);
        assert!(uuid::Uuid::parse_str(&meta.id).is_ok(), "id 必须是 UUID: {}", meta.id);

        // 目录与密文文件存在；磁盘内容为密文（非明文、长度 = 明文 + nonce + tag）。
        let dir = attachments_dir(&vault);
        assert!(dir.is_dir());
        let path = dir.join(&meta.id);
        assert!(path.is_file());
        let on_disk = std::fs::read(&path).expect("读取密文");
        assert_ne!(on_disk, plaintext);
        assert_eq!(on_disk.len(), plaintext.len() + crypto::NONCE_LEN + crypto::TAG_LEN);

        // Unix 权限 0600。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("元数据").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "附件密文必须为 0600");
        }

        // 读取明文一致 + SHA-256 校验。
        let read_back = read(&vault, &key, &meta).expect("读取必须成功");
        assert_eq!(read_back, plaintext);
        assert_eq!(sha256_hex(&read_back), sha256_hex(&plaintext));
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // 模拟重开保险库：同口令 + 同 salt/kdf 再派生 → 确定性同 key，仍可读取。
        let reopened = crypto::derive_key("附件测试口令", TEST_SALT, &TEST_KDF)
            .expect("重新派生必须成功");
        assert_eq!(reopened, key, "同输入派生必须确定性一致");
        assert_eq!(read(&vault, &reopened, &meta).expect("重开读取"), plaintext);
    }

    #[test]
    fn wrong_key_and_tamper_rejected() {
        let tmp = tempdir().expect("临时目录");
        let vault = tmp.path().join("vault.kvlt");
        let key = test_key();
        let meta = upload(&vault, &key, "i", "a.bin", "application/octet-stream", b"secret")
            .expect("上传");

        let wrong = crypto::derive_key("另一个口令", TEST_SALT, &TEST_KDF).expect("派生");
        let err = read(&vault, &wrong, &meta).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际错误: {err:?}");

        // 密文被篡改 → Crypto。
        let path = attachments_dir(&vault).join(&meta.id);
        let mut sealed = std::fs::read(&path).expect("读密文");
        let last = sealed.len() - 1;
        sealed[last] ^= 0xFF;
        std::fs::write(&path, &sealed).expect("写回篡改密文");
        assert!(matches!(read(&vault, &key, &meta), Err(CoreError::Crypto(_))));
    }

    #[test]
    fn size_mismatch_is_format_error() {
        let tmp = tempdir().expect("临时目录");
        let vault = tmp.path().join("vault.kvlt");
        let key = test_key();
        let mut meta = upload(&vault, &key, "i", "a.txt", "text/plain", b"12345").expect("上传");
        meta.size_bytes = 6; // 与明文长度 5 不符
        let err = read(&vault, &key, &meta).unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际错误: {err:?}");
    }

    #[test]
    fn preview_small_text_binary_and_oversize() {
        let tmp = tempdir().expect("临时目录");
        let vault = tmp.path().join("vault.kvlt");
        let key = test_key();

        // 小文本 → Some。
        let text = "第一行\nhello preview\n";
        let m_text = upload(&vault, &key, "i", "a.txt", "text/plain", text.as_bytes()).expect("上传");
        assert_eq!(
            read_preview(&vault, &key, &m_text).expect("预览"),
            Some(text.to_owned())
        );

        // 恰好 256 KiB 合法 UTF-8 → Some。
        let edge = vec![b'a'; PREVIEW_MAX_BYTES as usize];
        let m_edge = upload(&vault, &key, "i", "edge.txt", "text/plain", &edge).expect("上传");
        assert!(read_preview(&vault, &key, &m_edge).expect("预览").is_some());

        // 300 KiB 文本 → None（超限不报错）。
        let big = vec![b'b'; 300 * 1024];
        let m_big = upload(&vault, &key, "i", "big.txt", "text/plain", &big).expect("上传");
        assert_eq!(read_preview(&vault, &key, &m_big).expect("预览"), None);

        // 二进制（含非法 UTF-8）→ None。
        let bin = vec![0xFF, 0xFE, 0x00, 0x01, 0x80];
        let m_bin = upload(&vault, &key, "i", "a.bin", "application/octet-stream", &bin).expect("上传");
        assert_eq!(read_preview(&vault, &key, &m_bin).expect("预览"), None);

        // 空文件是合法 UTF-8 且不超限 → Some("")。
        let m_empty = upload(&vault, &key, "i", "empty.txt", "text/plain", b"").expect("上传");
        assert_eq!(read_preview(&vault, &key, &m_empty).expect("预览"), Some(String::new()));
    }

    #[test]
    fn upload_enforces_size_limit() {
        let tmp = tempdir().expect("临时目录");
        let vault = tmp.path().join("vault.kvlt");
        let key = test_key();
        // 自定义 1 MiB 上限：2 MiB 数据拒绝（不落盘）。
        let big = vec![b'x'; 2 * 1024 * 1024];
        let err = upload_with_limit(
            &vault,
            &key,
            "i",
            "big.bin",
            "application/octet-stream",
            &big,
            max_attachment_bytes(1),
        )
        .expect_err("超限应拒绝");
        assert!(matches!(err, CoreError::Format(ref m) if m.contains("上限")), "{err}");
        assert!(!attachments_dir(&vault).exists(), "超限上传不得落盘");
        // 恰好在限内成功。
        let ok = vec![b'y'; 1024 * 1024];
        let meta =
            upload_with_limit(&vault, &key, "i", "ok.bin", "a/b", &ok, max_attachment_bytes(1))
                .expect("限内应成功");
        assert_eq!(meta.size_bytes, ok.len() as u64);
    }

    #[test]
    fn delete_is_idempotent_and_read_fails_afterward() {
        let tmp = tempdir().expect("临时目录");
        let vault = tmp.path().join("vault.kvlt");
        let key = test_key();
        let meta = upload(&vault, &key, "i", "a.txt", "text/plain", b"bye").expect("上传");
        let path = attachments_dir(&vault).join(&meta.id);
        assert!(path.is_file());

        delete(&vault, &meta).expect("第一次删除必须成功");
        assert!(!path.exists());
        assert!(read(&vault, &key, &meta).is_err(), "删除后读取必须报错");
        delete(&vault, &meta).expect("重复删除必须幂等成功");
    }

    #[test]
    fn traversal_names_are_rejected() {
        let tmp = tempdir().expect("临时目录");
        let vault = tmp.path().join("vault.kvlt");
        let key = test_key();
        let _ = upload(&vault, &key, "i", "a.txt", "text/plain", b"x").expect("上传");

        // 目录外诱饵文件：穿越删除绝不可命中它。
        let decoy = tmp.path().join("evil");
        std::fs::write(&decoy, b"decoy").expect("写诱饵");
        for bad in ["../evil", "a/b", "..", ".", "/etc/passwd", "", "..\\evil"] {
            let meta = AttachmentMeta {
                id: bad.to_owned(),
                name: "x".to_owned(),
                mime: "text/plain".to_owned(),
                size_bytes: 1,
            };
            assert!(delete(&vault, &meta).is_err(), "delete 应拒绝 {bad:?}");
            assert!(read(&vault, &key, &meta).is_err(), "read 应拒绝 {bad:?}");
        }
        assert!(decoy.is_file(), "目录外文件不得被删除");
        assert_eq!(std::fs::read(&decoy).expect("读诱饵"), b"decoy");
    }

    #[test]
    fn delete_many_and_prune_orphans_preserve_live_and_non_uuid_files() {
        let tmp = tempdir().expect("临时目录");
        let vault_path = tmp.path().join("vault.kvlt");
        let key = test_key();
        let live_meta = upload(&vault_path, &key, "i1", "live.txt", "text/plain", b"live").unwrap();
        let dead_meta = upload(&vault_path, &key, "i2", "dead.txt", "text/plain", b"dead").unwrap();
        let orphan_meta = upload(&vault_path, &key, "i3", "orphan.txt", "text/plain", b"orp").unwrap();
        let dir = attachments_dir(&vault_path);
        let user_file = dir.join("README.txt");
        let tmp_file = dir.join(format!("{}.tmp", Vault::new_uuid()));
        std::fs::write(&user_file, b"keep").unwrap();
        std::fs::write(&tmp_file, b"inflight").unwrap();

        let bad_meta = AttachmentMeta {
            id: "../escape".to_owned(),
            name: "bad".to_owned(),
            mime: "text/plain".to_owned(),
            size_bytes: 1,
        };
        assert_eq!(delete_many(&vault_path, &[dead_meta.clone(), bad_meta]), 1);
        assert!(!dir.join(&dead_meta.id).exists());
        assert!(dir.join(&live_meta.id).is_file());
        assert!(dir.join(&orphan_meta.id).is_file());

        let mut vault = Vault::default();
        let item = crate::model::VaultItem {
            id: "i1".to_owned(),
            account_id: "a1".to_owned(),
            name: "item".to_owned(),
            username: String::new(),
            password: crate::model::SecretString::new(""),
            urls: Vec::new(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: vec![live_meta.clone()],
            kind: crate::model::ItemKind::Note,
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
        };
        vault.items.push(item);

        assert_eq!(prune_orphans(&vault_path, &vault).unwrap(), 1);
        assert!(dir.join(&live_meta.id).is_file(), "被引用附件必须保留");
        assert!(!dir.join(&orphan_meta.id).exists(), "孤儿 UUID 附件应被清理");
        assert!(user_file.is_file(), "非 UUID 文件不得删除");
        assert!(tmp_file.is_file(), ".tmp 文件不得删除");
    }
}

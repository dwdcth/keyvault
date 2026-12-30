//! 远端 `.kvlt` 端到端加密同步引擎：WebDAV（RFC 4918）、S3（AWS SigV4，[`s3`]）
//! 与本地/云盘同步文件夹三后端统一编排，配合条目级 3-way 内容哈希合并实现零静默覆盖。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::{Method, StatusCode, header};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::bitwarden::ConflictPair;
use crate::error::CoreError;
use crate::model::{
    CipherMapping, CustomField, ItemKind, RemoteSyncConfig, RemoteSyncKind, SecretString,
    TotpConfig, Vault, VaultItem,
};

#[path = "remote_sync_s3.rs"]
pub(crate) mod s3;
#[path = "remote_sync_respack.rs"]
pub mod respack_sync;

const HTTP_TIMEOUT_SECS: u64 = 20;

// ===== 内容哈希与快照 =====

/// 计算字节切片的 SHA-256 小写十六进制摘要。
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    hex::encode(digest)
}

#[derive(Serialize)]
struct CanonicalItemContent<'a> {
    name: &'a str, username: &'a str, password: &'a str, urls: &'a [String],
    totp: &'a Option<TotpConfig>, notes: &'a str, tags: &'a [String], fields: &'a [CustomField],
    attachments: &'a [crate::model::AttachmentMeta], custom_icon: &'a Option<String>,
    kind: &'a ItemKind, folder_id: &'a Option<String>, favorite: bool, deleted: bool,
}

/// 计算单条 [`VaultItem`] 的确定性内容 SHA-256 hex。
pub fn item_content_hash(item: &VaultItem) -> String {
    let payload = CanonicalItemContent {
        name: &item.name, username: &item.username, password: item.password.as_str(),
        urls: &item.urls, totp: &item.totp, notes: &item.notes, tags: &item.tags,
        fields: &item.fields, attachments: &item.attachments, custom_icon: &item.custom_icon,
        kind: &item.kind, folder_id: &item.folder_id, favorite: item.favorite, deleted: item.deleted,
    };
    serde_json::to_vec(&payload)
        .map(|raw| sha256_hex(Zeroizing::new(raw).as_slice()))
        .unwrap_or_else(|_| sha256_hex(b""))
}

/// 快照保险库内全部条目的 `id -> content_hash` 基线映射。
pub fn snapshot_item_hashes(vault: &Vault) -> BTreeMap<String, String> {
    vault.items.iter().map(|i| (i.id.clone(), item_content_hash(i))).collect()
}

// ===== 输出类型 =====

/// 一次远端同步的方向结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncDirection { UpToDate, Uploaded, Downloaded, Merged, Conflict }

/// 3-way 合并统计与冲突列表。
#[derive(Debug, Clone, Default)]
pub struct MergeOutcome { pub added: usize, pub updated: usize, pub deleted: usize, pub conflicts: Vec<ConflictPair> }

/// 一次端到端远端同步的完整报告。
#[derive(Debug, Clone)]
pub struct RemoteSyncReport {
    pub direction: SyncDirection, pub added: usize, pub updated: usize, pub deleted: usize,
    pub conflicts: Vec<ConflictPair>, pub merged_vault: Option<Vault>, pub uploaded: bool,
    pub updated_config: RemoteSyncConfig,
    pub respack: respack_sync::ResPackSyncReport,
}

// ===== HTTP / 文件 / 临时密文辅助 =====

fn build_client() -> Result<Client, CoreError> {
    Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build()
        .map_err(|e| CoreError::Io(std::io::Error::other(format!("HTTP 客户端初始化失败: {e}"))))
}

fn validate_http_url(endpoint: &str, label: &str) -> Result<url::Url, CoreError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Format(format!("请输入 {label} 文件地址")));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| CoreError::Format(format!("{label} 地址格式无效")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CoreError::Format(format!("{label} 地址仅支持 http:// 或 https://")));
    }
    if !parsed.has_host() {
        return Err(CoreError::Format(format!("{label} 地址缺少主机名")));
    }
    if parsed.path().is_empty() || parsed.path().ends_with('/') {
        return Err(CoreError::Format(format!("{label} 地址应指向具体的 .kvlt 文件路径，而非目录")));
    }
    Ok(parsed)
}

fn sanitize_secret(text: &str, secret: Option<&str>) -> String {
    let mut out = text.to_owned();
    if let Some(pw) = secret.filter(|s| !s.is_empty()) {
        out = out.replace(pw, "***");
    }
    let mut pos = 0;
    while let Some(rel) = out[pos..].find("://") {
        let start = pos + rel + 3;
        let rest = &out[start..];
        let end = rest.find(['/', '?', '#', ' ']).unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@')
            && let Some(colon) = rest[..at].find(':')
        {
            out.replace_range(start + colon + 1..start + at, "***");
            pos = start + colon + 4;
            continue;
        }
        pos = start + end;
    }
    out
}

fn reqwest_err(prefix: &str, err: reqwest::Error, cfg: &RemoteSyncConfig) -> CoreError {
    let detail = sanitize_secret(&err.to_string(), cfg.password.as_ref().map(SecretString::as_str));
    CoreError::Io(std::io::Error::other(format!("{prefix}: {detail}")))
}

fn apply_auth(req: RequestBuilder, cfg: &RemoteSyncConfig) -> RequestBuilder {
    let has_pw = cfg.password.as_ref().is_some_and(|p| !p.is_empty());
    if !cfg.username.is_empty() || has_pw {
        req.basic_auth(&cfg.username, cfg.password.as_ref().map(SecretString::as_str))
    } else {
        req
    }
}

fn extract_etag(headers: &header::HeaderMap) -> Option<String> {
    headers
        .get(header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn check_dav_status(status: StatusCode, action: &str) -> Result<(), CoreError> {
    if status.is_success() {
        return Ok(());
    }
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Err(CoreError::Other(format!(
            "WebDAV 认证失败（HTTP {}），请检查用户名和应用专用密码",
            status.as_u16()
        )));
    }
    Err(CoreError::Other(format!("{action}（HTTP {}）", status.as_u16())))
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn tmp_path(path: &Path) -> PathBuf {
    let Some(mut name) = path.file_name().map(|n| n.to_os_string()) else {
        return path.with_extension("tmp");
    };
    name.push(".tmp");
    path.with_file_name(name)
}

fn unique_tmp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.kvlt".to_owned());
    path.with_file_name(format!(".{name}.{}.tmp", Vault::new_uuid()))
}

fn cas_conflict_err() -> CoreError {
    CoreError::Other("远端同步文件已被其他设备更新（CAS 冲突），请重新同步合并".into())
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temp_sync_path() -> PathBuf {
    std::env::temp_dir().join(format!("keyvault-remote-sync-{}.kvlt", Vault::new_uuid()))
}

fn open_and_unlock_bytes(bytes: &[u8], pw: &str) -> Result<(crate::store::VaultFile, Vault), CoreError> {
    let guard = TempFileGuard(temp_sync_path());
    write_file_0600(&guard.0, bytes)?;
    let file = crate::store::open(&guard.0)?;
    let vault = file.unlock(pw)?;
    Ok((file, vault))
}

fn encrypt_vault_like(src: &crate::store::VaultFile, vault: &Vault, pw: &str) -> Result<Vec<u8>, CoreError> {
    let guard = TempFileGuard(temp_sync_path());
    crate::store::create_with_options(&guard.0, pw, vault, src.cipher, src.kdf)?;
    Ok(fs::read(&guard.0)?)
}

// ===== 连接测试与传输层 =====

/// 测试远端同步连接与权限，成功返回面向用户的中文状态文案。
pub fn test_connection(cfg: &RemoteSyncConfig) -> Result<String, CoreError> {
    match cfg.kind {
        RemoteSyncKind::Disabled => Err(CoreError::Other("请先选择同步方式".into())),
        RemoteSyncKind::Folder => test_folder_connection(&cfg.endpoint),
        RemoteSyncKind::WebDav => test_webdav_connection(cfg),
        RemoteSyncKind::S3 => {
            let url = validate_http_url(&cfg.endpoint, "S3")?;
            match s3::s3_head(&build_client()?, &url, cfg)? {
                Some(_) => Ok("S3 连接正常（远端文件已存在）".into()),
                None => Ok("S3 连接正常（远端尚无文件，首次同步将上传）".into()),
            }
        }
    }
}

fn test_folder_connection(endpoint: &str) -> Result<String, CoreError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Format("请先选择同步文件夹路径".into()));
    }
    let path = Path::new(trimmed);
    if path.is_dir() {
        return Err(CoreError::Format("同步路径指向目录，请填写具体的 .kvlt 文件路径".into()));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }
    let probe = parent.join(format!(".keyvault-write-probe-{}", Vault::new_uuid()));
    fs::OpenOptions::new().write(true).create_new(true).open(&probe)?;
    let _ = fs::remove_file(&probe);
    Ok(if path.exists() {
        "同步文件夹连接正常（远端文件已存在）".into()
    } else {
        "同步文件夹连接正常（远端尚无文件，首次同步将上传）".into()
    })
}

fn test_webdav_connection(cfg: &RemoteSyncConfig) -> Result<String, CoreError> {
    let url = validate_http_url(&cfg.endpoint, "WebDAV")?;
    let client = build_client()?;
    let propfind = Method::from_bytes(b"PROPFIND")
        .map_err(|e| CoreError::Other(format!("构造 PROPFIND 方法失败: {e}")))?;
    let mut resp = apply_auth(client.request(propfind, url.as_str()).header("Depth", "0"), cfg)
        .send()
        .map_err(|e| reqwest_err("WebDAV 连接失败", e, cfg))?;
    if matches!(resp.status(), StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED) {
        resp = apply_auth(client.head(url.as_str()), cfg)
            .send()
            .map_err(|e| reqwest_err("WebDAV 连接失败", e, cfg))?;
    }
    if resp.status() == StatusCode::NOT_FOUND {
        return Ok("WebDAV 连接正常（远端尚无文件，首次同步将上传）".into());
    }
    check_dav_status(resp.status(), "WebDAV 连接失败")?;
    Ok("WebDAV 连接正常（远端文件已存在）".into())
}

/// 逐级创建 WebDAV 父集合（忽略 `201`/`405`/`301`/`302`）。
pub(crate) fn webdav_mkcol_parents(client: &Client, url: &url::Url, cfg: &RemoteSyncConfig) -> Result<(), CoreError> {
    let segs: Vec<&str> = url
        .path_segments()
        .map(|it| it.filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    if segs.len() <= 1 {
        return Ok(());
    }
    let mkcol = Method::from_bytes(b"MKCOL")
        .map_err(|e| CoreError::Other(format!("构造 MKCOL 方法失败: {e}")))?;
    for i in 1..segs.len() {
        let mut col = url.clone();
        col.set_path(&format!("/{}/", segs[..i].join("/")));
        col.set_query(None);
        col.set_fragment(None);
        let status = apply_auth(client.request(mkcol.clone(), col.as_str()), cfg)
            .send()
            .map_err(|e| reqwest_err("WebDAV 创建目录失败", e, cfg))?
            .status();
        if matches!(status, StatusCode::METHOD_NOT_ALLOWED | StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND) {
            continue;
        }
        check_dav_status(status, "WebDAV 创建父目录失败")?;
    }
    Ok(())
}

/// 远端拉取返回值：`(文件字节, 可选 ETag)`。
pub(crate) type RemoteObject = (Vec<u8>, Option<String>);

/// 拉取远端 WebDAV 文件；`404` 返回 `Ok(None)`，否则返回 `(bytes, etag)`。
pub(crate) fn webdav_get(client: &Client, url: &url::Url, cfg: &RemoteSyncConfig) -> Result<Option<RemoteObject>, CoreError> {
    let resp = apply_auth(client.get(url.as_str()), cfg)
        .send()
        .map_err(|e| reqwest_err("WebDAV 拉取失败", e, cfg))?;
    if resp.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    check_dav_status(resp.status(), "WebDAV 拉取失败")?;
    let etag = extract_etag(resp.headers());
    let bytes = resp.bytes().map_err(|e| reqwest_err("WebDAV 响应读取失败", e, cfg))?.to_vec();
    Ok(Some((bytes, etag)))
}

fn send_webdav_put(client: &Client, url: &url::Url, cfg: &RemoteSyncConfig, bytes: &[u8], if_match: Option<&str>) -> Result<Response, CoreError> {
    let mut req = apply_auth(client.put(url.as_str()), cfg)
        .header(header::CONTENT_TYPE, "application/octet-stream");
    if let Some(etag) = if_match.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(val) = header::HeaderValue::from_str(etag)
    {
        req = req.header(header::IF_MATCH, val);
    }
    req.body(bytes.to_vec()).send().map_err(|e| reqwest_err("WebDAV 上传失败", e, cfg))
}

/// 上传远端 WebDAV 文件（`404`/`409` 自动建父集合重试一次；`412` 报冲突）。
pub(crate) fn webdav_put(client: &Client, url: &url::Url, cfg: &RemoteSyncConfig, bytes: &[u8], if_match: Option<&str>) -> Result<Option<String>, CoreError> {
    let mut resp = send_webdav_put(client, url, cfg, bytes, if_match)?;
    if matches!(resp.status(), StatusCode::NOT_FOUND | StatusCode::CONFLICT) {
        webdav_mkcol_parents(client, url, cfg)?;
        resp = send_webdav_put(client, url, cfg, bytes, if_match)?;
    }
    if resp.status() == StatusCode::PRECONDITION_FAILED {
        return Err(CoreError::Other("远端文件已被其他设备更新（HTTP 412），请重新同步合并".into()));
    }
    check_dav_status(resp.status(), "WebDAV 上传失败")?;
    let mut etag = extract_etag(resp.headers());
    if etag.is_none()
        && let Ok(head_resp) = apply_auth(client.head(url.as_str()), cfg).send()
        && head_resp.status().is_success()
    {
        etag = extract_etag(head_resp.headers());
    }
    Ok(etag)
}

/// 读取同步文件夹密文（不存在返回 `Ok(None)`）。
pub fn folder_get(path: &Path) -> Result<Option<Vec<u8>>, CoreError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CoreError::Io(e)),
    }
}

/// 原子写入同步文件夹（`.tmp` + `sync_all` + `rename`，Unix 权限 `0o600`）。
pub fn folder_put(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = tmp_path(path);
    if let Err(err) = write_file_0600(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Io(err));
    }
    Ok(())
}

/// 带 CAS 校验的同步文件夹原子写入（防多端云盘目录并发静默覆盖）。
///
/// - `expected_sha == None`（首次创建）：优先以 `hard_link` 原子独占创建；目标已存在即返回 CAS 冲突。
///   文件系统不支持硬链接（`Unsupported` / `PermissionDenied`）时退化为 `exists` 检查 + `rename`。
/// - `expected_sha == Some(sha)`（更新已有）：写入临时文件前与 `rename` 前两次比对远端 SHA-256，
///   任一时刻缺失或不匹配均删除临时文件并返回 CAS 冲突。
pub fn folder_put_cas(
    path: &Path,
    bytes: &[u8],
    expected_sha: Option<&str>,
) -> Result<Option<String>, CoreError> {
    let check_expected = |want: &str| -> Result<(), CoreError> {
        match folder_get(path)? {
            Some(cur) if sha256_hex(&cur) == want => Ok(()),
            _ => Err(cas_conflict_err()),
        }
    };
    if let Some(want) = expected_sha {
        check_expected(want)?;
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_tmp_path(path);
    if let Err(err) = write_file_0600(&tmp, bytes) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    match expected_sha {
        None => match fs::hard_link(&tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                Ok(Some(sha256_hex(bytes)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp);
                Err(cas_conflict_err())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
                ) =>
            {
                if path.exists() {
                    let _ = fs::remove_file(&tmp);
                    return Err(cas_conflict_err());
                }
                if let Err(err) = fs::rename(&tmp, path) {
                    let _ = fs::remove_file(&tmp);
                    return Err(CoreError::Io(err));
                }
                Ok(Some(sha256_hex(bytes)))
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(CoreError::Io(e))
            }
        },
        Some(want) => {
            if let Err(err) = check_expected(want) {
                let _ = fs::remove_file(&tmp);
                return Err(err);
            }
            if let Err(err) = fs::rename(&tmp, path) {
                let _ = fs::remove_file(&tmp);
                return Err(CoreError::Io(err));
            }
            Ok(Some(sha256_hex(bytes)))
        }
    }
}

// ===== 3-way 条目级合并 =====

fn overwrite_item_fields(local: &mut VaultItem, remote: &VaultItem) {
    local.name = remote.name.clone(); local.username = remote.username.clone();
    local.password = remote.password.clone(); local.urls = remote.urls.clone();
    local.totp = remote.totp.clone(); local.notes = remote.notes.clone();
    local.tags = remote.tags.clone(); local.fields = remote.fields.clone();
    local.attachments = remote.attachments.clone(); local.custom_icon = remote.custom_icon.clone();
    local.kind = remote.kind.clone(); local.folder_id = remote.folder_id.clone();
    local.favorite = remote.favorite; local.deleted = remote.deleted;
    local.deleted_at = remote.deleted_at; local.expires_at = remote.expires_at;
    local.password_changed_at = remote.password_changed_at; local.updated_at = remote.updated_at;
}

/// 以 `base_hashes` 为基线执行 3-way 条目级合并（零静默覆盖，保留 `account_prefs`/`remote_sync`）。
pub fn merge_vaults(local: &mut Vault, remote: &Vault, base_hashes: &BTreeMap<String, String>) -> MergeOutcome {
    merge_vaults_inner(local, remote, base_hashes).0
}

fn merge_vaults_inner(local: &mut Vault, remote: &Vault, base_hashes: &BTreeMap<String, String>) -> (MergeOutcome, bool) {
    let mut outcome = MergeOutcome::default();
    let mut extras_changed = false;
    let mut local_idx: HashMap<String, usize> =
        local.items.iter().enumerate().map(|(i, it)| (it.id.clone(), i)).collect();
    let mut remote_ids = HashSet::with_capacity(remote.items.len());
    let mut added_accounts = HashSet::new();

    for remote_item in &remote.items {
        remote_ids.insert(remote_item.id.as_str());
        let remote_hash = item_content_hash(remote_item);
        let base_hash = base_hashes.get(&remote_item.id).map(String::as_str);
        match local_idx.get(&remote_item.id).copied() {
            None => {
                if base_hash.is_some_and(|b| b == remote_hash) {
                    continue;
                }
                added_accounts.insert(remote_item.account_id.clone());
                if !local.sync_state.mappings.contains_key(&remote_item.id)
                    && let Some(m) = remote.sync_state.mappings.get(&remote_item.id)
                {
                    local.sync_state.mappings.insert(remote_item.id.clone(), m.clone());
                }
                local_idx.insert(remote_item.id.clone(), local.items.len());
                local.items.push(remote_item.clone());
                outcome.added += 1;
            }
            Some(idx) => {
                let local_hash = item_content_hash(&local.items[idx]);
                if local_hash == remote_hash {
                    continue;
                }
                if base_hash == Some(local_hash.as_str()) {
                    overwrite_item_fields(&mut local.items[idx], remote_item);
                    outcome.updated += 1;
                } else if base_hash != Some(remote_hash.as_str()) {
                    let mapping = local.sync_state.mappings.get(&remote_item.id).cloned().unwrap_or(CipherMapping {
                        cipher_id: remote_item.id.clone(),
                        revision_date: remote_item.updated_at,
                        dirty: true,
                    });
                    outcome.conflicts.push(ConflictPair {
                        local: local.items[idx].clone(),
                        remote: remote_item.clone(),
                        mapping,
                        remote_revision: remote_item.updated_at,
                    });
                }
            }
        }
    }

    for item in &mut local.items {
        if !remote_ids.contains(item.id.as_str())
            && let Some(base) = base_hashes.get(&item.id)
            && item_content_hash(item) == *base
            && !item.deleted
        {
            let now = Utc::now();
            item.deleted = true;
            item.deleted_at = Some(now);
            item.updated_at = now;
            outcome.deleted += 1;
        }
    }

    for acc in &remote.accounts {
        if added_accounts.contains(&acc.id) && !local.accounts.iter().any(|a| a.id == acc.id) {
            local.accounts.push(acc.clone());
            extras_changed = true;
        }
    }
    for folder in &remote.folders {
        if !local.folders.iter().any(|f| f.id == folder.id) {
            local.folders.push(folder.clone());
            extras_changed = true;
        }
    }
    let prev_tombs = local.sync_state.deleted_passkey_ids.len();
    local.sync_state.deleted_passkey_ids.extend(remote.sync_state.deleted_passkey_ids.iter().cloned());
    extras_changed |= local.sync_state.deleted_passkey_ids.len() != prev_tombs;
    let prev_pks = local.passkeys.len();
    local.passkeys.retain(|p| !local.sync_state.deleted_passkey_ids.contains(&p.id));
    extras_changed |= local.passkeys.len() != prev_pks;
    // 两台设备各自初始化过不同 resource_key 时统一收敛采纳远端密钥，交由 respack_sync 解密合并重写。
    if remote.resource_key.is_some() && local.resource_key != remote.resource_key {
        local.resource_key = remote.resource_key.clone();
        extras_changed = true;
    }
    for cred in &remote.passkeys {
        if local.sync_state.deleted_passkey_ids.contains(&cred.id) {
            continue;
        }
        match local.passkeys.iter_mut().find(|p| p.id == cred.id) {
            Some(ex) if cred.sign_count > ex.sign_count => {
                ex.sign_count = cred.sign_count;
                extras_changed = true;
            }
            Some(_) => {}
            None => {
                local.passkeys.push(cred.clone());
                extras_changed = true;
            }
        }
    }
    (outcome, extras_changed)
}

fn count_item_diff(local: &Vault, remote: &Vault) -> (usize, usize, usize) {
    let local_map: HashMap<&str, &VaultItem> = local.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let mut remote_ids = HashSet::with_capacity(remote.items.len());
    let (mut added, mut updated, mut deleted) = (0, 0, 0);
    for r in &remote.items {
        remote_ids.insert(r.id.as_str());
        match local_map.get(r.id.as_str()) {
            None => added += 1,
            Some(l) if item_content_hash(l) != item_content_hash(r) => {
                if r.deleted && !l.deleted { deleted += 1 } else { updated += 1 }
            }
            Some(_) => {}
        }
    }
    deleted += local.items.iter().filter(|l| !remote_ids.contains(l.id.as_str()) && !l.deleted).count();
    (added, updated, deleted)
}

fn remote_covers_local(local: &Vault, remote: &Vault) -> bool {
    snapshot_item_hashes(local) == snapshot_item_hashes(remote)
        && local.folders.len() == remote.folders.len()
        && local.folders.iter().all(|f| remote.folders.iter().any(|rf| rf.id == f.id))
        && local.passkeys.len() == remote.passkeys.len()
        && local.passkeys.iter().all(|p| remote.passkeys.iter().any(|rp| rp.id == p.id && rp.sign_count >= p.sign_count))
        && local.sync_state.deleted_passkey_ids == remote.sync_state.deleted_passkey_ids
}

// ===== 端到端同步编排 =====

enum Transport {
    WebDav(Client, url::Url),
    S3(Client, url::Url),
    Folder(PathBuf),
}

impl Transport {
    fn from_config(cfg: &RemoteSyncConfig) -> Result<Self, CoreError> {
        match cfg.kind {
            RemoteSyncKind::Disabled => Err(CoreError::Other("请先选择同步方式".into())),
            RemoteSyncKind::Folder => {
                let p = cfg.endpoint.trim();
                if p.is_empty() { return Err(CoreError::Format("请先选择同步文件夹路径".into())); }
                Ok(Self::Folder(PathBuf::from(p)))
            }
            RemoteSyncKind::WebDav => Ok(Self::WebDav(build_client()?, validate_http_url(&cfg.endpoint, "WebDAV")?)),
            RemoteSyncKind::S3 => Ok(Self::S3(build_client()?, validate_http_url(&cfg.endpoint, "S3")?)),
        }
    }

    fn get(&self, cfg: &RemoteSyncConfig) -> Result<Option<RemoteObject>, CoreError> {
        match self {
            Self::WebDav(c, u) => webdav_get(c, u, cfg),
            Self::S3(c, u) => s3::s3_get(c, u, cfg),
            Self::Folder(p) => Ok(folder_get(p)?.map(|b| {
                let etag = sha256_hex(&b);
                (b, Some(etag))
            })),
        }
    }

    fn put(&self, cfg: &RemoteSyncConfig, bytes: &[u8], if_match: Option<&str>) -> Result<Option<String>, CoreError> {
        match self {
            Self::WebDav(c, u) => webdav_put(c, u, cfg, bytes, if_match),
            Self::S3(c, u) => s3::s3_put(c, u, cfg, bytes, if_match),
            Self::Folder(p) => folder_put_cas(p, bytes, if_match),
        }
    }
}

fn finish_cfg(
    cfg: &mut RemoteSyncConfig, etag: Option<String>, remote_sha: String,
    local_sha: String, now: DateTime<Utc>, base_hashes: BTreeMap<String, String>,
) {
    cfg.last_etag = etag;
    cfg.last_remote_sha256 = Some(remote_sha);
    cfg.last_local_sha256 = Some(local_sha);
    cfg.last_sync_at = Some(now);
    cfg.base_item_hashes = base_hashes;
}

fn make_report(
    direction: SyncDirection, counts: (usize, usize, usize), conflicts: Vec<ConflictPair>,
    merged_vault: Option<Vault>, uploaded: bool, updated_config: RemoteSyncConfig,
    respack: respack_sync::ResPackSyncReport,
) -> RemoteSyncReport {
    RemoteSyncReport { direction, added: counts.0, updated: counts.1, deleted: counts.2, conflicts, merged_vault, uploaded, updated_config, respack }
}

fn unlock_remote(bytes: &[u8], master_password: &str) -> Result<Vault, CoreError> {
    open_and_unlock_bytes(bytes, master_password).map(|(_, v)| v).map_err(|e| match e {
        CoreError::BadPassword => CoreError::Other("远端保险库解密失败：主密码与本地不一致，或远端文件已损坏".into()),
        other => other,
    })
}

/// 执行一次完整的远端加密同步（不含活跃 `.kvres` 句柄；保留兼容入口）。
pub fn run_remote_sync(vault_path: &Path, master_password: &str, cfg: &RemoteSyncConfig) -> Result<RemoteSyncReport, CoreError> {
    run_remote_sync_with_respack(vault_path, master_password, cfg, None)
}

/// 执行一次完整的远端加密同步（`.kvlt` 主库 + 旁侧 `.kvres` 加密资源库）。
pub fn run_remote_sync_with_respack(
    vault_path: &Path,
    master_password: &str,
    cfg: &RemoteSyncConfig,
    active_pack: Option<&crate::respack::ResPack>,
) -> Result<RemoteSyncReport, CoreError> {
    let done = |dir, counts, conflicts, merged, uploaded, mut upd_cfg, fv: &Vault, lk, rk, fk, keep| {
        let allow_fast_path = dir == SyncDirection::UpToDate;
        let rp = respack_sync::sync_respack(cfg, &mut upd_cfg, respack_sync::ResPackSyncCtx {
            vault_path, final_vault: fv, local_key: lk, remote_key: rk, final_key: fk, keep_unreferenced: keep, allow_fast_path, active_pack,
        });
        Ok(make_report(dir, counts, conflicts, merged, uploaded, upd_cfg, rp))
    };
    let transport = Transport::from_config(cfg)?;
    let local_bytes = fs::read(vault_path)?;
    let local_sha = sha256_hex(&local_bytes);
    let now = Utc::now();
    let mut updated_config = cfg.clone();

    let Some((remote_bytes, remote_etag)) = transport.get(cfg)? else {
        let (_, lv) = open_and_unlock_bytes(&local_bytes, master_password)?;
        let new_etag = transport.put(cfg, &local_bytes, None)?;
        finish_cfg(&mut updated_config, new_etag, local_sha.clone(), local_sha, now, snapshot_item_hashes(&lv));
        let lk = lv.resource_key_bytes();
        return done(SyncDirection::Uploaded, (0, 0, 0), Vec::new(), None, true, updated_config, &lv, lk, None, lk, false);
    };

    let remote_sha = sha256_hex(&remote_bytes);
    if local_sha == remote_sha {
        let (_, lv) = open_and_unlock_bytes(&local_bytes, master_password)?;
        let base = if updated_config.base_item_hashes.is_empty() { snapshot_item_hashes(&lv) } else { updated_config.base_item_hashes.clone() };
        let keep_etag = remote_etag.or_else(|| updated_config.last_etag.clone());
        finish_cfg(&mut updated_config, keep_etag, remote_sha, local_sha, now, base);
        let lk = lv.resource_key_bytes();
        return done(SyncDirection::UpToDate, (0, 0, 0), Vec::new(), None, false, updated_config, &lv, lk, lk, lk, false);
    }

    let local_changed = cfg.last_local_sha256.as_deref() != Some(local_sha.as_str());
    let remote_changed = cfg.last_remote_sha256.as_deref() != Some(remote_sha.as_str());
    let (local_file, mut local_vault) = open_and_unlock_bytes(&local_bytes, master_password)?;
    let local_key = local_vault.resource_key_bytes();

    if local_changed && !remote_changed {
        let new_etag = transport.put(cfg, &local_bytes, remote_etag.as_deref().or(cfg.last_etag.as_deref()))?;
        finish_cfg(&mut updated_config, new_etag, local_sha.clone(), local_sha, now, snapshot_item_hashes(&local_vault));
        return done(SyncDirection::Uploaded, (0, 0, 0), Vec::new(), None, true, updated_config, &local_vault, local_key, local_key, local_key, false);
    }

    let mut remote_vault = unlock_remote(&remote_bytes, master_password)?;
    let remote_key = remote_vault.resource_key_bytes();
    if !local_changed && remote_changed {
        let counts = count_item_diff(&local_vault, &remote_vault);
        remote_vault.sync_state.account_prefs = local_vault.sync_state.account_prefs;
        remote_vault.sync_state.remote_sync = local_vault.sync_state.remote_sync;
        if remote_vault.resource_key.is_none() && local_vault.resource_key.is_some() {
            remote_vault.resource_key = local_vault.resource_key.clone();
        }
        let fk = remote_vault.resource_key_bytes();
        finish_cfg(&mut updated_config, remote_etag, remote_sha.clone(), remote_sha, now, snapshot_item_hashes(&remote_vault));
        let rv_ref = remote_vault.clone();
        return done(SyncDirection::Downloaded, counts, Vec::new(), Some(remote_vault), false, updated_config, &rv_ref, local_key, remote_key, fk, false);
    }

    let (outcome, extras_changed) = merge_vaults_inner(&mut local_vault, &remote_vault, &cfg.base_item_hashes);
    let counts = (outcome.added, outcome.updated, outcome.deleted);
    let fk = local_vault.resource_key_bytes();
    if !outcome.conflicts.is_empty() {
        updated_config.last_etag = remote_etag.or_else(|| updated_config.last_etag.clone());
        let lv_ref = local_vault.clone();
        return done(SyncDirection::Conflict, counts, outcome.conflicts, Some(local_vault), false, updated_config, &lv_ref, local_key, remote_key, fk, true);
    }

    let remote_contributed = outcome.added > 0 || outcome.updated > 0 || outcome.deleted > 0 || extras_changed;
    let base_snapshot = snapshot_item_hashes(&local_vault);
    if remote_covers_local(&local_vault, &remote_vault) {
        let new_local_sha = if remote_contributed { remote_sha.clone() } else { local_sha };
        finish_cfg(&mut updated_config, remote_etag, remote_sha, new_local_sha, now, base_snapshot);
        let dir = if remote_contributed { SyncDirection::Downloaded } else { SyncDirection::UpToDate };
        let lv_ref = local_vault.clone();
        return done(dir, counts, Vec::new(), remote_contributed.then_some(local_vault), false, updated_config, &lv_ref, local_key, remote_key, fk, false);
    }

    let merged_bytes = encrypt_vault_like(&local_file, &local_vault, master_password)?;
    let merged_sha = sha256_hex(&merged_bytes);
    let new_etag = transport.put(cfg, &merged_bytes, remote_etag.as_deref().or(cfg.last_etag.as_deref()))?;
    finish_cfg(&mut updated_config, new_etag, merged_sha.clone(), merged_sha, now, base_snapshot);
    let dir = if remote_contributed { SyncDirection::Merged } else { SyncDirection::Uploaded };
    let lv_ref = local_vault.clone();
    done(dir, counts, Vec::new(), remote_contributed.then_some(local_vault), true, updated_config, &lv_ref, local_key, remote_key, fk, false)
}

#[cfg(test)]
#[path = "remote_sync_tests.rs"]
mod tests;

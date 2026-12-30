//! 远端 `.kvres` 加密资源库（附件与图标）双向同步与无损条目级合并。
//!
//! 职责边界：
//! - 跟随 `.kvlt` 主库共用 WebDAV / S3 / 同步文件夹后端与凭据（仅改文件扩展名）；
//! - 独立 120s HTTP 超时与 256 MiB 体积上限（流式 `take` 防 OOM）；
//! - 支持 `HEAD` + `ETag` 0 字节快路径、HTTP `412` / CAS 冲突自动重拉合并重试 1 次；
//! - 支持两台设备离线各自生成不同 `resource_key` 后的无损解密合并与密钥统一收敛；
//! - 任意 `.kvres` 传输/解密错误均仅记入 `report.warning`，绝不回滚已完成的 `.kvlt` 同步。

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use reqwest::blocking::{Client, Response};
use reqwest::{Method, StatusCode};

use crate::error::CoreError;
use crate::model::{RemoteSyncConfig, RemoteSyncKind, Vault};
use crate::respack::{self, NS_ATTACHMENTS, NS_CUSTOM_ICONS, NS_FAVICONS, ResPack};

use super::{
    TempFileGuard, apply_auth, check_dav_status, extract_etag, folder_get, folder_put_cas,
    reqwest_err, s3, sha256_hex, validate_http_url, webdav_put, write_file_0600,
};

const RESPACK_HTTP_TIMEOUT_SECS: u64 = 120;
const MAX_REMOTE_RESPACK_BYTES: usize = 256 * 1024 * 1024;
const FAVICON_TTL_SECS: i64 = 14 * 24 * 60 * 60;

/// `.kvres` 资源库同步结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResPackSyncState {
    #[default]
    Skipped,
    UpToDate,
    Uploaded,
    Downloaded,
    Merged,
}

/// 一次 `.kvres` 远端同步摘要（随 [`super::RemoteSyncReport`] 返回）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResPackSyncReport {
    pub state: ResPackSyncState,
    pub pulled_entries: usize,
    pub pushed_entries: usize,
    pub warning: Option<String>,
    /// 若本次同步已确认有效资源密钥，返回给上层用于在新设备上立即激活 `.kvres`。
    pub final_resource_key: Option<[u8; 32]>,
}

/// 一次 `.kvres` 同步所需的密钥快照与上下文。
pub(crate) struct ResPackSyncCtx<'a> {
    pub vault_path: &'a Path,
    pub final_vault: &'a Vault,
    pub local_key: Option<[u8; 32]>,
    pub remote_key: Option<[u8; 32]>,
    pub final_key: Option<[u8; 32]>,
    pub keep_unreferenced: bool,
    /// 为 `false` 时（主库 `.kvlt` 发生变更）跳过 0 字节快路径与同哈希短路，确保孤儿附件及时裁剪。
    pub allow_fast_path: bool,
    pub active_pack: Option<&'a ResPack>,
}

/// 推导与 `.kvlt` 主库同级的远端 `.kvres` 地址或路径。
pub fn respack_endpoint(kind: RemoteSyncKind, endpoint: &str) -> Result<String, CoreError> {
    let trimmed = endpoint.trim();
    match kind {
        RemoteSyncKind::Disabled => Err(CoreError::Other("请先选择同步方式".into())),
        RemoteSyncKind::Folder => {
            if trimmed.is_empty() {
                return Err(CoreError::Format("请先选择同步文件夹路径".into()));
            }
            Ok(respack::respack_path(Path::new(trimmed))
                .to_string_lossy()
                .into_owned())
        }
        RemoteSyncKind::WebDav | RemoteSyncKind::S3 => {
            let label = if kind == RemoteSyncKind::S3 { "S3" } else { "WebDAV" };
            let mut url = validate_http_url(trimmed, label)?;
            let path = url.path().to_owned();
            let next_path = if path.len() >= 5 && path[path.len() - 5..].eq_ignore_ascii_case(".kvlt")
            {
                format!("{}.kvres", &path[..path.len() - 5])
            } else {
                format!("{path}.kvres")
            };
            url.set_path(&next_path);
            Ok(url.into())
        }
    }
}

fn build_respack_client() -> Result<Client, CoreError> {
    Client::builder()
        .timeout(Duration::from_secs(RESPACK_HTTP_TIMEOUT_SECS))
        .build()
        .map_err(|e| CoreError::Io(std::io::Error::other(format!("HTTP 客户端初始化失败: {e}"))))
}

fn read_capped_bytes(
    resp: Response,
    max_bytes: usize,
    action: &str,
    cfg: &RemoteSyncConfig,
) -> Result<Vec<u8>, CoreError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(CoreError::Format(format!(
            "远端资源库 (.kvres) 超过 {} MiB 安全上限",
            max_bytes / (1024 * 1024)
        )));
    }
    let mut buf = Vec::new();
    resp.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            let detail = super::sanitize_secret(
                &e.to_string(),
                cfg.password.as_ref().map(crate::model::SecretString::as_str),
            );
            CoreError::Io(std::io::Error::other(format!("{action}: {detail}")))
        })?;
    if buf.len() > max_bytes {
        return Err(CoreError::Format(format!(
            "远端资源库 (.kvres) 超过 {} MiB 安全上限",
            max_bytes / (1024 * 1024)
        )));
    }
    Ok(buf)
}

enum ResPackTransport {
    WebDav(Client, url::Url),
    S3(Client, url::Url),
    Folder(PathBuf),
}

impl ResPackTransport {
    fn from_config(cfg: &RemoteSyncConfig) -> Result<Self, CoreError> {
        let ep = respack_endpoint(cfg.kind, &cfg.endpoint)?;
        match cfg.kind {
            RemoteSyncKind::Disabled => Err(CoreError::Other("请先选择同步方式".into())),
            RemoteSyncKind::Folder => Ok(Self::Folder(PathBuf::from(ep))),
            RemoteSyncKind::WebDav => Ok(Self::WebDav(
                build_respack_client()?,
                url::Url::parse(&ep).map_err(|_| CoreError::Format("WebDAV 资源地址无效".into()))?,
            )),
            RemoteSyncKind::S3 => Ok(Self::S3(
                build_respack_client()?,
                url::Url::parse(&ep).map_err(|_| CoreError::Format("S3 资源地址无效".into()))?,
            )),
        }
    }

    fn head(&self, cfg: &RemoteSyncConfig) -> Result<Option<Option<String>>, CoreError> {
        match self {
            Self::S3(c, u) => s3::s3_head(c, u, cfg),
            Self::WebDav(c, u) => {
                let mut resp = apply_auth(c.head(u.as_str()), cfg)
                    .send()
                    .map_err(|e| reqwest_err("WebDAV 资源 HEAD 失败", e, cfg))?;
                if matches!(resp.status(), StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED)
                {
                    let propfind = Method::from_bytes(b"PROPFIND")
                        .map_err(|e| CoreError::Other(format!("构造 PROPFIND 方法失败: {e}")))?;
                    resp = apply_auth(c.request(propfind, u.as_str()).header("Depth", "0"), cfg)
                        .send()
                        .map_err(|e| reqwest_err("WebDAV 资源 PROPFIND 失败", e, cfg))?;
                }
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                check_dav_status(resp.status(), "WebDAV 资源检查失败")?;
                Ok(Some(extract_etag(resp.headers())))
            }
            Self::Folder(p) => match fs::read(p) {
                Ok(bytes) => Ok(Some(Some(sha256_hex(&bytes)))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(CoreError::Io(e)),
            },
        }
    }

    fn get(&self, cfg: &RemoteSyncConfig) -> Result<Option<super::RemoteObject>, CoreError> {
        match self {
            Self::WebDav(c, u) => {
                // 带上限流式拉取，避免超大异常响应导致 OOM。
                let resp = apply_auth(c.get(u.as_str()), cfg)
                    .send()
                    .map_err(|e| reqwest_err("WebDAV 资源拉取失败", e, cfg))?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                check_dav_status(resp.status(), "WebDAV 资源拉取失败")?;
                let etag = extract_etag(resp.headers());
                let bytes = read_capped_bytes(resp, MAX_REMOTE_RESPACK_BYTES, "WebDAV 资源读取失败", cfg)?;
                Ok(Some((bytes, etag)))
            }
            Self::S3(c, u) => {
                let resp = s3::send_signed(c, Method::GET, u, cfg, b"", &[], "S3 资源拉取失败", |r| r)?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    return Err(s3::s3_status_error("S3 资源拉取失败", resp.status()));
                }
                let etag = extract_etag(resp.headers());
                let bytes = read_capped_bytes(resp, MAX_REMOTE_RESPACK_BYTES, "S3 资源读取失败", cfg)?;
                Ok(Some((bytes, etag)))
            }
            Self::Folder(p) => Ok(folder_get(p)?.map(|b| {
                let etag = sha256_hex(&b);
                (b, Some(etag))
            })),
        }
    }

    fn put(
        &self,
        cfg: &RemoteSyncConfig,
        bytes: &[u8],
        if_match: Option<&str>,
    ) -> Result<Option<String>, CoreError> {
        match self {
            Self::WebDav(c, u) => webdav_put(c, u, cfg, bytes, if_match),
            Self::S3(c, u) => s3::s3_put(c, u, cfg, bytes, if_match),
            Self::Folder(p) => folder_put_cas(p, bytes, if_match),
        }
    }
}

fn is_cas_conflict(err: &CoreError) -> bool {
    let msg = err.to_string();
    msg.contains("412") || msg.contains("CAS 冲突")
}

fn sibling_temp_respack(local_res_path: &Path) -> PathBuf {
    let name = local_res_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.kvres".to_owned());
    local_res_path.with_file_name(format!(".{name}.{}.sync.tmp", Vault::new_uuid()))
}

fn read_local_respack(local_res_path: &Path, active_pack: Option<&ResPack>) -> Result<Option<Vec<u8>>, CoreError> {
    if let Some(pack) = active_pack {
        pack.read_file_bytes()
    } else {
        folder_get(local_res_path)
    }
}

fn install_local_respack(
    local_res_path: &Path,
    active_pack: Option<&ResPack>,
    bytes: &[u8],
    key: [u8; 32],
) -> Result<(), CoreError> {
    let staged = TempFileGuard(sibling_temp_respack(local_res_path));
    if let Some(parent) = local_res_path.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    write_file_0600(&staged.0, bytes)?;
    if let Some(pack) = active_pack {
        pack.swap_from_staged(&staged.0, key)?;
    } else {
        let _ = ResPack::open_or_create(&staged.0, key)?;
        fs::rename(&staged.0, local_res_path)?;
    }
    Ok(())
}

fn collect_referenced_vpaths(vault: &Vault) -> HashSet<String> {
    let mut refs = HashSet::new();
    for item in &vault.items {
        for att in &item.attachments {
            let id = att.id.trim();
            if !id.is_empty() {
                refs.insert(format!("{NS_ATTACHMENTS}{id}"));
            }
        }
        if let Some(icon) = item.custom_icon.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            refs.insert(format!("{NS_CUSTOM_ICONS}{icon}"));
        }
    }
    refs
}

fn decrypt_remote_temp(remote_bytes: &[u8], remote_key: [u8; 32], local_res_path: &Path) -> Result<(TempFileGuard, ResPack), CoreError> {
    let guard = TempFileGuard(sibling_temp_respack(local_res_path));
    if let Some(parent) = local_res_path.parent() && !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    write_file_0600(&guard.0, remote_bytes)?;
    let pack = ResPack::open_or_create(&guard.0, remote_key).map_err(|_| {
        CoreError::Other("远端资源库 (.kvres) 解密失败：资源密钥不匹配或文件损坏".into())
    })?;
    Ok((guard, pack))
}

struct MergeResPackOut {
    bytes: Option<Vec<u8>>,
    pulled: usize,
    pushed: usize,
    dropped: bool,
}

fn merge_respacks(
    local_bytes: Option<&[u8]>,
    local_key: Option<[u8; 32]>,
    remote_bytes: &[u8],
    remote_key: [u8; 32],
    final_key: [u8; 32],
    ctx: &ResPackSyncCtx<'_>,
    local_res_path: &Path,
) -> Result<MergeResPackOut, CoreError> {
    let (_rguard, rpack) = decrypt_remote_temp(remote_bytes, remote_key, local_res_path)?;
    let lguard_opt = if let (Some(lb), Some(lk)) = (local_bytes, local_key) {
        let guard = TempFileGuard(sibling_temp_respack(local_res_path));
        if let Some(parent) = local_res_path.parent() && !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
        write_file_0600(&guard.0, lb)?;
        let lpack = ResPack::open_or_create(&guard.0, lk)
            .map_err(|e| CoreError::Other(format!("本地资源库 (.kvres) 读取失败：{e}")))?;
        Some((guard, lpack))
    } else {
        None
    };

    let lmeta: BTreeMap<String, i64> = lguard_opt
        .as_ref()
        .map(|(_, p)| p.list_entries_meta().into_iter().collect())
        .unwrap_or_default();
    let rmeta: BTreeMap<String, i64> = rpack.list_entries_meta().into_iter().collect();
    let referenced = collect_referenced_vpaths(ctx.final_vault);
    let now_ts = Utc::now().timestamp();

    let mut all_paths: Vec<String> = lmeta
        .keys()
        .chain(rmeta.keys())
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    all_paths.sort();

    let mut chosen: Vec<(String, Vec<u8>, i64)> = Vec::new();
    let (mut pulled, mut pushed, mut dropped) = (0_usize, 0_usize, false);

    for vpath in all_paths {
        let lts = lmeta.get(&vpath).copied();
        let rts = rmeta.get(&vpath).copied();
        let is_favicon = vpath.starts_with(NS_FAVICONS);
        let keep = if is_favicon {
            lts.max(rts).is_some_and(|ts| now_ts.saturating_sub(ts) <= FAVICON_TTL_SECS)
        } else {
            ctx.keep_unreferenced || referenced.contains(&vpath)
        };
        if !keep {
            dropped = true;
            continue;
        }
        let pick_remote = match (lts, rts) {
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(l), Some(r)) => r > l,
            (None, None) => continue,
        };
        if pick_remote {
            let Some(data) = rpack.get(&vpath)? else { continue };
            chosen.push((vpath, data, rts.unwrap_or(now_ts)));
            pulled += 1;
        } else if let Some((_, ref lpack)) = lguard_opt {
            let Some(data) = lpack.get(&vpath)? else { continue };
            let ts = lts.unwrap_or(now_ts);
            chosen.push((vpath, data, ts));
            if rts.is_none() || rts.is_some_and(|r| ts > r) {
                pushed += 1;
            }
        }
    }

    if chosen.is_empty() && !dropped && lmeta.is_empty() && rmeta.is_empty() {
        return Ok(MergeResPackOut { bytes: None, pulled: 0, pushed: 0, dropped: false });
    }

    let out_guard = TempFileGuard(sibling_temp_respack(local_res_path));
    let out_pack = ResPack::open_or_create(&out_guard.0, final_key)?;
    if chosen.is_empty() {
        // 显式写出合法的 0 条目紧致 KVRES，覆盖远端已删除的孤儿密文。
        out_pack.put("/favicons/__empty__", b"")?;
        let _ = out_pack.clear_prefix(NS_FAVICONS);
    } else {
        let refs: Vec<(&str, &[u8], i64)> = chosen
            .iter()
            .map(|(k, v, ts)| (k.as_str(), v.as_slice(), *ts))
            .collect();
        out_pack.put_batch(&refs)?;
    }
    let merged_bytes = fs::read(&out_guard.0)?;
    Ok(MergeResPackOut { bytes: Some(merged_bytes), pulled, pushed, dropped })
}

fn finish_respack_cfg(cfg: &mut RemoteSyncConfig, etag: Option<String>, remote_sha: String, local_sha: String) {
    cfg.last_respack_etag = etag;
    cfg.last_remote_respack_sha256 = Some(remote_sha);
    cfg.last_local_respack_sha256 = Some(local_sha);
}

fn make_report(state: ResPackSyncState, pulled: usize, pushed: usize, final_key: Option<[u8; 32]>) -> ResPackSyncReport {
    ResPackSyncReport { state, pulled_entries: pulled, pushed_entries: pushed, warning: None, final_resource_key: final_key }
}

/// 编排一次 `.kvres` 同步（失败不抛出，记入 `warning` 保持 `.kvlt` 主库成果）。
pub(crate) fn sync_respack(
    cfg: &RemoteSyncConfig,
    updated_cfg: &mut RemoteSyncConfig,
    ctx: ResPackSyncCtx<'_>,
) -> ResPackSyncReport {
    if !cfg.sync_resources {
        return make_report(ResPackSyncState::Skipped, 0, 0, ctx.final_key);
    }
    let Some(final_key) = ctx.final_key else {
        return make_report(ResPackSyncState::Skipped, 0, 0, None);
    };
    match sync_respack_inner(cfg, updated_cfg, &ctx, final_key, 0) {
        Ok(report) => report,
        Err(e) => ResPackSyncReport {
            state: ResPackSyncState::Skipped,
            pulled_entries: 0,
            pushed_entries: 0,
            warning: Some(e.to_string()),
            final_resource_key: Some(final_key),
        },
    }
}

fn sync_respack_inner(
    cfg: &RemoteSyncConfig,
    updated_cfg: &mut RemoteSyncConfig,
    ctx: &ResPackSyncCtx<'_>,
    final_key: [u8; 32],
    attempt: u8,
) -> Result<ResPackSyncReport, CoreError> {
    let transport = ResPackTransport::from_config(cfg)?;
    let local_res_path = respack::respack_path(ctx.vault_path);
    let local_bytes = read_local_respack(&local_res_path, ctx.active_pack)?;
    let local_sha = local_bytes.as_deref().map(sha256_hex);
    let keys_same = ctx.local_key == ctx.remote_key
        && (ctx.local_key.is_none() || ctx.local_key == Some(final_key))
        && (ctx.remote_key.is_none() || ctx.remote_key == Some(final_key));

    // 0 字节快路径：主库与本地资源密文均未变且远端 ETag 未变时跳过完整拉取。
    if ctx.allow_fast_path
        && keys_same
        && let (Some(lsha), Some(saved_lsha), Some(saved_etag)) = (
            local_sha.as_deref(),
            cfg.last_local_respack_sha256.as_deref(),
            cfg.last_respack_etag.as_deref(),
        )
        && lsha == saved_lsha
        && let Some(Some(remote_etag)) = transport.head(cfg)?
        && remote_etag == saved_etag
    {
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key)));
    }

    let Some((remote_bytes, remote_etag)) = transport.get(cfg)? else {
        let Some(lb) = local_bytes else {
            updated_cfg.last_respack_etag = None;
            updated_cfg.last_remote_respack_sha256 = None;
            updated_cfg.last_local_respack_sha256 = None;
            return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key)));
        };
        let lsha = local_sha.unwrap_or_else(|| sha256_hex(&lb));
        let new_etag = match transport.put(cfg, &lb, None) {
            Ok(etag) => etag,
            Err(e) if attempt == 0 && is_cas_conflict(&e) => {
                return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
            }
            Err(e) => return Err(e),
        };
        finish_respack_cfg(updated_cfg, new_etag, lsha.clone(), lsha);
        return Ok(make_report(ResPackSyncState::Uploaded, 0, 0, Some(final_key)));
    };

    let remote_sha = sha256_hex(&remote_bytes);
    let remote_key = ctx.remote_key.unwrap_or(final_key);
    let Some(lb) = local_bytes else {
        let (_guard, _) = decrypt_remote_temp(&remote_bytes, remote_key, &local_res_path)?;
        if remote_key == final_key {
            install_local_respack(&local_res_path, ctx.active_pack, &remote_bytes, final_key)?;
            finish_respack_cfg(updated_cfg, remote_etag, remote_sha.clone(), remote_sha);
            return Ok(make_report(ResPackSyncState::Downloaded, 0, 0, Some(final_key)));
        }
        let merged =
            merge_respacks(None, None, &remote_bytes, remote_key, final_key, ctx, &local_res_path)?;
        let Some(merged_bytes) = merged.bytes else {
            return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key)));
        };
        let msha = sha256_hex(&merged_bytes);
        let new_etag = transport.put(cfg, &merged_bytes, remote_etag.as_deref().or(cfg.last_respack_etag.as_deref()))?;
        install_local_respack(&local_res_path, ctx.active_pack, &merged_bytes, final_key)?;
        finish_respack_cfg(updated_cfg, new_etag, msha.clone(), msha);
        return Ok(make_report(ResPackSyncState::Merged, merged.pulled, 0, Some(final_key)));
    };

    let lsha = local_sha.unwrap_or_else(|| sha256_hex(&lb));
    if ctx.allow_fast_path && lsha == remote_sha && keys_same {
        let etag = remote_etag.or_else(|| updated_cfg.last_respack_etag.clone());
        finish_respack_cfg(updated_cfg, etag, remote_sha, lsha);
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key)));
    }

    let local_changed = cfg.last_local_respack_sha256.as_deref() != Some(lsha.as_str());
    let remote_changed = cfg.last_remote_respack_sha256.as_deref() != Some(remote_sha.as_str());

    if ctx.allow_fast_path && keys_same && local_changed && !remote_changed {
        let if_match = remote_etag.as_deref().or(cfg.last_respack_etag.as_deref());
        let new_etag = match transport.put(cfg, &lb, if_match) {
            Ok(etag) => etag,
            Err(e) if attempt == 0 && is_cas_conflict(&e) => {
                return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
            }
            Err(e) => return Err(e),
        };
        finish_respack_cfg(updated_cfg, new_etag, lsha.clone(), lsha);
        return Ok(make_report(ResPackSyncState::Uploaded, 0, 0, Some(final_key)));
    }

    if ctx.allow_fast_path && keys_same && !local_changed && remote_changed {
        install_local_respack(&local_res_path, ctx.active_pack, &remote_bytes, final_key)?;
        finish_respack_cfg(updated_cfg, remote_etag, remote_sha.clone(), remote_sha);
        return Ok(make_report(ResPackSyncState::Downloaded, 0, 0, Some(final_key)));
    }

    let merged = merge_respacks(
        Some(&lb),
        ctx.local_key.or(Some(final_key)),
        &remote_bytes,
        remote_key,
        final_key,
        ctx,
        &local_res_path,
    )?;
    let Some(merged_bytes) = merged.bytes else {
        finish_respack_cfg(updated_cfg, remote_etag, remote_sha, lsha);
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key)));
    };
    let msha = sha256_hex(&merged_bytes);
    if merged.pulled == 0 && merged.pushed == 0 && !merged.dropped && msha == remote_sha && keys_same {
        install_local_respack(&local_res_path, ctx.active_pack, &merged_bytes, final_key)?;
        finish_respack_cfg(updated_cfg, remote_etag, remote_sha.clone(), remote_sha);
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key)));
    }
    let if_match = remote_etag.as_deref().or(cfg.last_respack_etag.as_deref());
    let new_etag = match transport.put(cfg, &merged_bytes, if_match) {
        Ok(etag) => etag,
        Err(e) if attempt == 0 && is_cas_conflict(&e) => {
            return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
        }
        Err(e) => return Err(e),
    };
    install_local_respack(&local_res_path, ctx.active_pack, &merged_bytes, final_key)?;
    finish_respack_cfg(updated_cfg, new_etag, msha.clone(), msha);
    Ok(make_report(ResPackSyncState::Merged, merged.pulled, merged.pushed, Some(final_key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_respack_endpoints_across_backends() {
        assert_eq!(
            respack_endpoint(RemoteSyncKind::Folder, "/sync/vault.kvlt").unwrap(),
            "/sync/vault.kvres"
        );
        assert_eq!(
            respack_endpoint(RemoteSyncKind::WebDav, "https://dav.example.com/dir/vault.kvlt?a=1").unwrap(),
            "https://dav.example.com/dir/vault.kvres?a=1"
        );
        assert_eq!(
            respack_endpoint(RemoteSyncKind::S3, "https://s3.example.com/bkt/custom.KVLT").unwrap(),
            "https://s3.example.com/bkt/custom.kvres"
        );
        assert_eq!(
            respack_endpoint(RemoteSyncKind::S3, "https://s3.example.com/bkt/myvault").unwrap(),
            "https://s3.example.com/bkt/myvault.kvres"
        );
    }
}

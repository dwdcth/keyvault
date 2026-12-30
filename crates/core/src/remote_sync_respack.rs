//! 远端 `.kvres` 加密资源库（附件与图标）双向同步与无损条目级合并。
//!
//! 职责边界：
//! - 跟随 `.kvlt` 主库共用 WebDAV / S3 / 同步文件夹后端与凭据（仅改文件扩展名）；
//! - 独立 120s HTTP 超时、HTTPS 防降级与 256 MiB 双向体积上限（分块流式读防内存倍增）；
//! - 支持 `HEAD` / `PROPFIND` XML `getetag` 0 字节快路径、HTTP `412` / CAS 冲突自动重拉合并重试 1 次；
//! - 写入顺序为“先校快照+代际安装本地，再 PUT 远端”，配合异密钥降级自愈，消除半完成失配；
//! - 支持两台设备离线各自生成不同 `resource_key` 后的无损解密合并与密钥统一收敛；
//! - 任意 `.kvres` 传输/解密错误均仅记入 `report.warning`，绝不回滚已完成的 `.kvlt` 同步。

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::model::{RemoteSyncConfig, Vault};
use crate::respack::{self, NS_ATTACHMENTS, NS_CUSTOM_ICONS, NS_FAVICONS, ResPack};

#[path = "remote_sync_respack_http.rs"]
mod transport;

pub use transport::respack_endpoint;
use transport::{MAX_REMOTE_RESPACK_BYTES, ResPackTransport};
#[cfg(test)]
use super::build_http_client;
#[cfg(test)]
use transport::{check_upload_size_cap, extract_propfind_etag, read_capped_bytes};

use super::{PutPrecondition, TempFileGuard, folder_get, sha256_hex, write_file_0600};

const FAVICON_TTL_SECS: i64 = 14 * 24 * 60 * 60;
const INSTALL_ERR_HINT: &str =
    "请关闭占用程序后重试；若持续密钥失配，可移除本地 .kvres 后重新同步拉取";
const HEALED_LOCAL_WARN: &str =
    "本地损坏或密钥不匹配的 .kvres 已用远端资源库自动修复；若本地曾有未同步附件请核对";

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
    pub final_resource_key: Option<Zeroizing<[u8; 32]>>,
}

/// 一次 `.kvres` 同步所需的密钥快照与上下文。
pub(crate) struct ResPackSyncCtx<'a> {
    pub vault_path: &'a Path,
    pub final_vault: &'a Vault,
    pub local_key: Option<Zeroizing<[u8; 32]>>,
    pub remote_key: Option<Zeroizing<[u8; 32]>>,
    pub final_key: Option<Zeroizing<[u8; 32]>>,
    pub keep_unreferenced: bool,
    /// 为 `false` 时（主库 `.kvlt` 发生变更）跳过 0 字节快路径与同哈希短路，确保孤儿附件及时裁剪。
    pub allow_fast_path: bool,
    pub active_pack: Option<&'a ResPack>,
    pub session_gen: Option<(&'a AtomicU64, u64)>,
}

fn is_session_stale(session_gen: Option<(&AtomicU64, u64)>) -> bool {
    session_gen.is_some_and(|(gen_ref, expected)| gen_ref.load(Ordering::Acquire) != expected)
}

fn is_cas_conflict(err: &CoreError) -> bool {
    matches!(err, CoreError::Conflict(_))
}

fn sibling_temp_respack(local_res_path: &Path) -> PathBuf {
    let name = local_res_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault.kvres".to_owned());
    local_res_path.with_file_name(format!(".{name}.{}.sync.tmp", Vault::new_uuid()))
}

struct LocalSnapshot {
    bytes: Option<Vec<u8>>,
    epoch: u64,
    write_seq: u64,
}

fn read_local_respack_snapshot(
    local_res_path: &Path,
    active_pack: Option<&ResPack>,
) -> Result<LocalSnapshot, CoreError> {
    if let Some(pack) = active_pack {
        let snap = pack.snapshot_capped(MAX_REMOTE_RESPACK_BYTES)?;
        Ok(LocalSnapshot {
            bytes: snap.bytes,
            epoch: snap.epoch,
            write_seq: snap.write_seq,
        })
    } else {
        let bytes = match fs::metadata(local_res_path) {
            Ok(meta) if meta.len() > MAX_REMOTE_RESPACK_BYTES as u64 => {
                return Err(CoreError::Format(format!(
                    "本地资源库 (.kvres) 超过 {} MiB 同步上限",
                    MAX_REMOTE_RESPACK_BYTES / (1024 * 1024)
                )));
            }
            Ok(_) => folder_get(local_res_path)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(CoreError::Io(e)),
        };
        Ok(LocalSnapshot { bytes, epoch: 0, write_seq: 0 })
    }
}

struct InstallGuard<'a> {
    expected_sha: Option<&'a str>,
    expected_epoch: u64,
    expected_write_seq: u64,
    session_gen: Option<(&'a AtomicU64, u64)>,
}

fn install_local_respack(
    local_res_path: &Path,
    active_pack: Option<&ResPack>,
    bytes: &[u8],
    key: &[u8; 32],
    guard: InstallGuard<'_>,
) -> Result<(), CoreError> {
    if is_session_stale(guard.session_gen) {
        return Err(CoreError::Conflict("资源库会话已变更，已取消覆盖本地 .kvres".into()));
    }
    let staged = TempFileGuard(sibling_temp_respack(local_res_path));
    if let Some(parent) = local_res_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    write_file_0600(&staged.0, bytes)?;
    if let Some(pack) = active_pack {
        if is_session_stale(guard.session_gen) {
            return Err(CoreError::Conflict("资源库会话已变更，已取消覆盖本地 .kvres".into()));
        }
        pack.swap_from_staged_if_unchanged(
            &staged.0,
            *key,
            guard.expected_sha,
            guard.expected_epoch,
            guard.expected_write_seq,
        )
        .map_err(|e| match e {
            CoreError::Conflict(_) => e,
            other => CoreError::Other(format!(
                "本地资源库 (.kvres) 安装失败（{other}）；{INSTALL_ERR_HINT}"
            )),
        })
    } else {
        let _ = ResPack::open_or_create(&staged.0, *key)?;
        let current_sha = match respack::sha256_file(local_res_path) {
            Ok(s) => Some(s),
            Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if current_sha.as_deref() != guard.expected_sha {
            return Err(CoreError::Conflict(
                "本地资源库在同步期间被修改，已保留本地写入，请再次同步".into(),
            ));
        }
        if is_session_stale(guard.session_gen) {
            return Err(CoreError::Conflict("资源库会话已变更，已取消覆盖本地 .kvres".into()));
        }
        respack::rename_with_retry(&staged.0, local_res_path).map_err(|e| {
            CoreError::Other(format!("本地资源库 (.kvres) 安装失败（{e}）；{INSTALL_ERR_HINT}"))
        })
    }
}

fn has_unreferenced_secrets(
    active_pack: Option<&ResPack>,
    final_vault: &Vault,
    keep_unreferenced: bool,
) -> bool {
    if keep_unreferenced {
        return false;
    }
    let Some(pack) = active_pack else {
        return false;
    };
    let referenced = collect_referenced_vpaths(final_vault);
    pack.list_entries_meta()
        .into_iter()
        .any(|(vpath, _)| !vpath.starts_with(NS_FAVICONS) && !referenced.contains(&vpath))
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
        if let Some(icon) = item
            .custom_icon
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            refs.insert(format!("{NS_CUSTOM_ICONS}{icon}"));
        }
    }
    refs
}

fn decrypt_remote_temp(
    remote_bytes: &[u8],
    remote_key: [u8; 32],
    local_res_path: &Path,
) -> Result<(TempFileGuard, ResPack), CoreError> {
    let guard = TempFileGuard(sibling_temp_respack(local_res_path));
    if let Some(parent) = local_res_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    write_file_0600(&guard.0, remote_bytes)?;
    let pack = ResPack::open_or_create(&guard.0, remote_key).map_err(|_| {
        CoreError::Other("远端资源库 (.kvres) 解密失败：资源密钥不匹配或文件损坏".into())
    })?;
    Ok((guard, pack))
}

fn open_local_temp_resilient(
    local_bytes: &[u8],
    local_key: Option<&[u8; 32]>,
    final_key: &[u8; 32],
    remote_heals_local: bool,
    local_res_path: &Path,
) -> Result<(Option<(TempFileGuard, ResPack)>, bool), CoreError> {
    let guard = TempFileGuard(sibling_temp_respack(local_res_path));
    if let Some(parent) = local_res_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    write_file_0600(&guard.0, local_bytes)?;
    let primary = local_key.unwrap_or(final_key);
    if let Ok(pack) = ResPack::open_or_create(&guard.0, *primary) {
        return Ok((Some((guard, pack)), false));
    }
    if primary != final_key
        && let Ok(pack) = ResPack::open_or_create(&guard.0, *final_key)
    {
        return Ok((Some((guard, pack)), false));
    }
    if remote_heals_local {
        return Ok((None, !local_bytes.is_empty()));
    }
    Err(CoreError::Other(
        "本地资源库 (.kvres) 解密失败：资源密钥不匹配或文件损坏".into(),
    ))
}

struct MergeResPackOut {
    bytes: Option<Vec<u8>>,
    pulled: usize,
    pushed: usize,
    dropped: bool,
    healed_discarded_local: bool,
}

fn merge_respacks(
    local_bytes: Option<&[u8]>,
    local_key: Option<&[u8; 32]>,
    remote_bytes: Option<&[u8]>,
    remote_key: Option<&[u8; 32]>,
    final_key: &[u8; 32],
    ctx: &ResPackSyncCtx<'_>,
    local_res_path: &Path,
) -> Result<MergeResPackOut, CoreError> {
    let rguard_opt = match (remote_bytes, remote_key) {
        (Some(rb), Some(rk)) => Some(decrypt_remote_temp(rb, *rk, local_res_path)?),
        _ => None,
    };
    let remote_heals_local = remote_bytes.is_some() && remote_key == Some(final_key);
    let (lguard_opt, healed_discarded_local) = if let Some(lb) = local_bytes {
        open_local_temp_resilient(lb, local_key, final_key, remote_heals_local, local_res_path)?
    } else {
        (None, false)
    };

    let lmeta: BTreeMap<String, i64> = lguard_opt
        .as_ref()
        .map(|(_, p)| p.list_entries_meta().into_iter().collect())
        .unwrap_or_default();
    let rmeta: BTreeMap<String, i64> = rguard_opt
        .as_ref()
        .map(|(_, p)| p.list_entries_meta().into_iter().collect())
        .unwrap_or_default();
    let referenced = collect_referenced_vpaths(ctx.final_vault);
    let now_ts = Utc::now().timestamp();
    let clamp_ts = |t: i64| t.min(now_ts);

    let all_paths: BTreeSet<String> = lmeta.keys().chain(rmeta.keys()).cloned().collect();
    let mut chosen: Vec<(String, Vec<u8>, i64)> = Vec::new();
    let (mut pulled, mut pushed, mut dropped) = (0_usize, 0_usize, false);

    for vpath in all_paths {
        let lts = lmeta.get(&vpath).copied();
        let rts = rmeta.get(&vpath).copied();
        let is_favicon = vpath.starts_with(NS_FAVICONS);
        let keep = if is_favicon {
            lts.map(clamp_ts)
                .max(rts.map(clamp_ts))
                .is_some_and(|ts| now_ts.saturating_sub(ts) <= FAVICON_TTL_SECS)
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
            (Some(l), Some(r)) if is_favicon => clamp_ts(r) > clamp_ts(l),
            (Some(l), Some(r)) => r > l,
            (None, None) => continue,
        };
        if pick_remote {
            let Some((_, ref rpack)) = rguard_opt else { continue };
            let Some(data) = rpack.get(&vpath)? else { continue };
            let raw_ts = rts.unwrap_or(now_ts);
            let ts = if is_favicon { clamp_ts(raw_ts) } else { raw_ts };
            chosen.push((vpath, data, ts));
            pulled += 1;
        } else if let Some((_, ref lpack)) = lguard_opt {
            let Some(data) = lpack.get(&vpath)? else { continue };
            let raw_ts = lts.unwrap_or(now_ts);
            let ts = if is_favicon { clamp_ts(raw_ts) } else { raw_ts };
            chosen.push((vpath, data, ts));
            let newer_than_remote = match rts {
                None => true,
                Some(r) if is_favicon => clamp_ts(raw_ts) > clamp_ts(r),
                Some(r) => raw_ts > r,
            };
            if newer_than_remote {
                pushed += 1;
            }
        }
    }

    if chosen.is_empty() && !dropped && !healed_discarded_local && lmeta.is_empty() && rmeta.is_empty() {
        return Ok(MergeResPackOut {
            bytes: None,
            pulled: 0,
            pushed: 0,
            dropped: false,
            healed_discarded_local: false,
        });
    }

    let out_guard = TempFileGuard(sibling_temp_respack(local_res_path));
    let out_pack = ResPack::open_or_create(&out_guard.0, *final_key)?;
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
    Ok(MergeResPackOut {
        bytes: Some(merged_bytes),
        pulled,
        pushed,
        dropped,
        healed_discarded_local,
    })
}

fn finish_respack_cfg(
    cfg: &mut RemoteSyncConfig,
    etag: Option<String>,
    remote_sha: String,
    local_sha: String,
) {
    cfg.last_respack_etag = etag;
    cfg.last_remote_respack_sha256 = Some(remote_sha);
    cfg.last_local_respack_sha256 = Some(local_sha);
}

fn make_report(
    state: ResPackSyncState,
    pulled: usize,
    pushed: usize,
    final_key: Option<Zeroizing<[u8; 32]>>,
) -> ResPackSyncReport {
    ResPackSyncReport {
        state,
        pulled_entries: pulled,
        pushed_entries: pushed,
        warning: None,
        final_resource_key: final_key,
    }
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
    let Some(final_key) = ctx.final_key.clone() else {
        let has_local = ctx.active_pack.is_some_and(|p| p.stats().file_bytes > 0)
            || respack::respack_path(ctx.vault_path).is_file();
        let key_corrupted = ctx.final_vault.resource_key.is_some();
        let mut rep = make_report(ResPackSyncState::Skipped, 0, 0, None);
        if has_local || key_corrupted {
            rep.warning = Some("资源密钥缺失或无效，.kvres 资源库未同步".into());
        }
        return rep;
    };
    match sync_respack_inner(cfg, updated_cfg, &ctx, &final_key, 0) {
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
    final_key: &Zeroizing<[u8; 32]>,
    attempt: u8,
) -> Result<ResPackSyncReport, CoreError> {
    let transport = ResPackTransport::from_config(cfg)?;
    let local_res_path = respack::respack_path(ctx.vault_path);
    let snap = read_local_respack_snapshot(&local_res_path, ctx.active_pack)?;
    let (local_bytes, snapshot_epoch, snapshot_write_seq) =
        (snap.bytes, snap.epoch, snap.write_seq);
    let guard_for = |expected_sha| InstallGuard {
        expected_sha,
        expected_epoch: snapshot_epoch,
        expected_write_seq: snapshot_write_seq,
        session_gen: ctx.session_gen,
    };
    let local_sha = local_bytes.as_deref().map(sha256_hex);
    let lk_opt = ctx.local_key.as_deref();
    let rk_opt = ctx.remote_key.as_deref();
    let fk_slice: &[u8; 32] = final_key;
    let keys_same =
        lk_opt.is_none_or(|lk| lk == fk_slice) && rk_opt.is_none_or(|rk| rk == fk_slice);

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
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key.clone())));
    }

    let Some((remote_bytes, remote_etag)) = transport.get(cfg)? else {
        let Some(lb) = local_bytes else {
            updated_cfg.last_respack_etag = None;
            updated_cfg.last_remote_respack_sha256 = None;
            updated_cfg.last_local_respack_sha256 = None;
            return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key.clone())));
        };
        let lsha = local_sha.unwrap_or_else(|| sha256_hex(&lb));
        let need_rebuild = !keys_same
            || cfg.last_remote_respack_sha256.is_some()
            || has_unreferenced_secrets(ctx.active_pack, ctx.final_vault, ctx.keep_unreferenced);
        if !need_rebuild {
            let new_etag = match transport.put(cfg, &lb, PutPrecondition::CreateOnly) {
                Ok(etag) => etag,
                Err(e) if attempt == 0 && is_cas_conflict(&e) => {
                    return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
                }
                Err(e) => return Err(e),
            };
            finish_respack_cfg(updated_cfg, new_etag, lsha.clone(), lsha);
            return Ok(make_report(ResPackSyncState::Uploaded, 0, 0, Some(final_key.clone())));
        }
        // 远端无 .kvres 时，若密钥收敛、曾有远端包（404）或存在未引用机密，必须先重加密/裁剪安装本地再上传。
        let rebuilt = merge_respacks(Some(&lb), lk_opt, None, None, fk_slice, ctx, &local_res_path)?;
        let Some(rebuilt_bytes) = rebuilt.bytes else {
            updated_cfg.last_respack_etag = None;
            updated_cfg.last_remote_respack_sha256 = None;
            updated_cfg.last_local_respack_sha256 = None;
            return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key.clone())));
        };
        let local_changed = !keys_same || rebuilt.dropped;
        let (upload_bytes, upload_sha, state) = if local_changed {
            install_local_respack(
                &local_res_path, ctx.active_pack, &rebuilt_bytes, fk_slice, guard_for(Some(lsha.as_str())),
            )?;
            let rsha = sha256_hex(&rebuilt_bytes);
            (rebuilt_bytes.as_slice(), rsha, ResPackSyncState::Merged)
        } else {
            (lb.as_slice(), lsha, ResPackSyncState::Uploaded)
        };
        let new_etag = match transport.put(cfg, upload_bytes, PutPrecondition::CreateOnly) {
            Ok(etag) => etag,
            Err(e) if attempt == 0 && is_cas_conflict(&e) => {
                return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
            }
            Err(e) => return Err(e),
        };
        finish_respack_cfg(updated_cfg, new_etag, upload_sha.clone(), upload_sha);
        return Ok(make_report(state, 0, rebuilt.pushed, Some(final_key.clone())));
    };

    let remote_sha = sha256_hex(&remote_bytes);
    let remote_key = rk_opt.unwrap_or(fk_slice);
    let put_cond = remote_etag
        .as_deref()
        .or(cfg.last_respack_etag.as_deref())
        .map_or(PutPrecondition::Unconditional, PutPrecondition::IfMatch);
    let Some(lb) = local_bytes else {
        let (_guard, _) = decrypt_remote_temp(&remote_bytes, *remote_key, &local_res_path)?;
        if remote_key == fk_slice {
            install_local_respack(
                &local_res_path, ctx.active_pack, &remote_bytes, fk_slice, guard_for(None),
            )?;
            finish_respack_cfg(updated_cfg, remote_etag, remote_sha.clone(), remote_sha);
            return Ok(make_report(ResPackSyncState::Downloaded, 0, 0, Some(final_key.clone())));
        }
        let merged = merge_respacks(
            None, None, Some(&remote_bytes), Some(remote_key), fk_slice, ctx, &local_res_path,
        )?;
        let Some(merged_bytes) = merged.bytes else {
            return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key.clone())));
        };
        let msha = sha256_hex(&merged_bytes);
        install_local_respack(
            &local_res_path, ctx.active_pack, &merged_bytes, fk_slice, guard_for(None),
        )?;
        let new_etag = match transport.put(cfg, &merged_bytes, put_cond) {
            Ok(etag) => etag,
            Err(e) if attempt == 0 && is_cas_conflict(&e) => {
                return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
            }
            Err(e) => return Err(e),
        };
        finish_respack_cfg(updated_cfg, new_etag, msha.clone(), msha);
        return Ok(make_report(ResPackSyncState::Merged, merged.pulled, 0, Some(final_key.clone())));
    };

    let lsha = local_sha.unwrap_or_else(|| sha256_hex(&lb));
    if ctx.allow_fast_path && lsha == remote_sha && keys_same {
        let etag = remote_etag.or_else(|| updated_cfg.last_respack_etag.clone());
        finish_respack_cfg(updated_cfg, etag, remote_sha, lsha);
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key.clone())));
    }

    let local_changed = cfg.last_local_respack_sha256.as_deref() != Some(lsha.as_str());
    let remote_changed = cfg.last_remote_respack_sha256.as_deref() != Some(remote_sha.as_str());

    if ctx.allow_fast_path && keys_same && local_changed && !remote_changed {
        let new_etag = match transport.put(cfg, &lb, put_cond) {
            Ok(etag) => etag,
            Err(e) if attempt == 0 && is_cas_conflict(&e) => {
                return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
            }
            Err(e) => return Err(e),
        };
        finish_respack_cfg(updated_cfg, new_etag, lsha.clone(), lsha);
        return Ok(make_report(ResPackSyncState::Uploaded, 0, 0, Some(final_key.clone())));
    }

    if ctx.allow_fast_path && keys_same && !local_changed && remote_changed {
        install_local_respack(
            &local_res_path, ctx.active_pack, &remote_bytes, fk_slice, guard_for(Some(lsha.as_str())),
        )?;
        finish_respack_cfg(updated_cfg, remote_etag, remote_sha.clone(), remote_sha);
        return Ok(make_report(ResPackSyncState::Downloaded, 0, 0, Some(final_key.clone())));
    }

    let merged = merge_respacks(
        Some(&lb),
        lk_opt.or(Some(fk_slice)),
        Some(&remote_bytes),
        Some(remote_key),
        fk_slice,
        ctx,
        &local_res_path,
    )?;
    let Some(merged_bytes) = merged.bytes else {
        finish_respack_cfg(updated_cfg, remote_etag, remote_sha, lsha);
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key.clone())));
    };
    let msha = sha256_hex(&merged_bytes);
    if merged.pulled == 0 && merged.pushed == 0 && !merged.dropped && keys_same && !merged.healed_discarded_local {
        if lsha != remote_sha {
            install_local_respack(
                &local_res_path, ctx.active_pack, &remote_bytes, fk_slice, guard_for(Some(lsha.as_str())),
            )?;
        }
        finish_respack_cfg(updated_cfg, remote_etag, remote_sha.clone(), remote_sha);
        return Ok(make_report(ResPackSyncState::UpToDate, 0, 0, Some(final_key.clone())));
    }
    // 先校快照/代际安装本地，再 PUT 远端：即使 PUT 失败或进程崩溃，本地仍保持自洽。
    let heal_only = merged.healed_discarded_local && merged.pushed == 0 && !merged.dropped && keys_same;
    let install_bytes = if heal_only && merged.pulled > 0 {
        remote_bytes.as_slice()
    } else {
        merged_bytes.as_slice()
    };
    install_local_respack(
        &local_res_path, ctx.active_pack, install_bytes, fk_slice, guard_for(Some(lsha.as_str())),
    )?;
    let final_sha = if heal_only {
        if merged.pulled > 0 { remote_sha.clone() } else { sha256_hex(install_bytes) }
    } else {
        msha.clone()
    };
    let new_etag = if heal_only && merged.pulled > 0 {
        remote_etag
    } else {
        match transport.put(cfg, install_bytes, put_cond) {
            Ok(etag) => etag,
            Err(e) if attempt == 0 && is_cas_conflict(&e) => {
                return sync_respack_inner(cfg, updated_cfg, ctx, final_key, 1);
            }
            Err(e) => return Err(e),
        }
    };
    finish_respack_cfg(updated_cfg, new_etag, final_sha.clone(), final_sha);
    let mut rep = make_report(
        ResPackSyncState::Merged,
        merged.pulled,
        merged.pushed,
        Some(final_key.clone()),
    );
    if merged.healed_discarded_local {
        rep.warning = Some(HEALED_LOCAL_WARN.into());
    }
    Ok(rep)
}

#[cfg(test)]
#[path = "remote_sync_respack_tests.rs"]
mod tests;

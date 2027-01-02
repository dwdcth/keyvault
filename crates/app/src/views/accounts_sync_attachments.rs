//! Bitwarden 同步回报处理（自 `app_run.rs` 迁出）与双向附件同步（自动下载 / 推送上传 / 远端删除）。

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use keyvault_core::attachments;
use keyvault_core::bitwarden::dto_extra::RemoteAttachment;
use keyvault_core::bitwarden::{BitwardenClient, apply_sync};
use keyvault_core::model::{AttachmentMeta, AttachmentSyncRef, SyncAccountPrefs, Vault, VaultItem};
use keyvault_core::respack::ResPack;
use zeroize::Zeroizing;

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, PushAcks, SyncOutcome};
use crate::i18n::{is_en, tr};

fn bi(zh: String, en: String) -> String {
    if is_en() { en } else { zh }
}

/// 按本地条目 ID 组织的轻量附件推送计划（UI 线程仅收集元数据，读盘解密在 push worker 执行）。
pub(super) struct PushAttachmentPlan {
    pub vault_path: PathBuf,
    pub pack: Option<Arc<ResPack>>,
    pub master_key: Zeroizing<[u8; 32]>,
    pub uploads: BTreeMap<String, Vec<AttachmentMeta>>,
    pub deletes: BTreeMap<String, Vec<(String, String)>>,
}

impl Default for PushAttachmentPlan {
    fn default() -> Self {
        Self {
            vault_path: PathBuf::new(),
            pack: None,
            master_key: Zeroizing::new([0u8; 32]),
            uploads: BTreeMap::new(),
            deletes: BTreeMap::new(),
        }
    }
}

/// 附件后台任务回报给 UI 线程的事件。
enum AttachmentQueueEvent {
    Downloaded {
        epoch: u64,
        account_id: String,
        cipher_id: String,
        remote_id: String,
        name: String,
        mime: String,
        data: Zeroizing<Vec<u8>>,
    },
    DownloadBatchDone {
        epoch: u64,
        failed: usize,
        oversized: usize,
        first_err: String,
    },
    PushAcks {
        epoch: u64,
        account_id: String,
        uploaded: Vec<(String, String, String)>, // (local_att_id, cipher_id, remote_att_id)
        deleted: Vec<String>,                    // local_att_id
        missing_local_files: usize,
        failed: usize,
        first_err: String,
    },
}

static ATT_EVENTS: Mutex<Vec<AttachmentQueueEvent>> = Mutex::new(Vec::new());
static IN_FLIGHT_DOWNLOADS: LazyLock<Mutex<HashSet<(String, String, String)>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// 锁屏时清空附件事件队列与在途下载集合。
pub fn clear_on_lock() {
    ATT_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    IN_FLIGHT_DOWNLOADS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn push_att_event(ev: AttachmentQueueEvent) {
    ATT_EVENTS.lock().unwrap_or_else(|e| e.into_inner()).push(ev);
}

/// 处理 `AppMsg::BitwardenSyncDone`（含跳过明细、远端硬删除附件清理、Sends 缓存、附件自动下载）。
#[allow(clippy::too_many_arguments)]
pub fn handle_bw_sync_done(
    app: &mut KeyVaultApp,
    epoch: u64,
    account_id: String,
    expected_endpoint: (String, String),
    pending_prefs: Option<SyncAccountPrefs>,
    is_auto: bool,
    result: Result<SyncOutcome, String>,
) {
    if epoch == app.lock_epoch {
        app.sync_busy = false;
    }
    if app.stale_cloud_report_ignored(epoch) {
        return;
    }
    let endpoint_matches = app.vault.as_ref().is_some_and(|vault| {
        vault.accounts.iter().any(|a| {
            a.id == account_id
                && matches!(
                    &a.kind,
                    keyvault_core::model::AccountKind::Bitwarden { server_url, email }
                    if (server_url.as_str(), email.as_str())
                        == (expected_endpoint.0.as_str(), expected_endpoint.1.as_str())
                )
        })
    });
    if !endpoint_matches {
        return;
    }
    match result {
        Ok(SyncOutcome { client, sync }) => {
            let rotated_refresh = client.refresh_token().map(str::to_owned);
            let install_session = !is_auto
                || app.bw_session.is_none()
                || app.bw_session_account.as_deref() == Some(account_id.as_str());
            if install_session {
                app.bw_session = Some(client.clone());
                app.bw_session_account = Some(account_id.clone());
            }
            crate::bw_auto_sync::record_success(&account_id);
            if let (Some(vault), Some(prefs)) = (app.vault.as_mut(), pending_prefs) {
                if prefs.remember_password {
                    vault.sync_state.account_prefs.insert(account_id.clone(), prefs);
                } else {
                    vault.sync_state.account_prefs.remove(&account_id);
                }
            }
            super::persist_refresh_token(app, &account_id, rotated_refresh.as_deref());
            if sync.has_full_snapshot && sync.sends_from_remote {
                app.cloud_sends = sync.sends.clone();
            }
            let mut report = app.vault.as_mut().map(|v| apply_sync(v, &account_id, &sync));
            if let Some(report) = &mut report {
                if !report.purged_attachments.is_empty() {
                    let vp = storage_vault_path(app);
                    crate::respack_store::cleanup_purged_attachments(
                        &vp,
                        app.vault.as_ref(),
                        &report.purged_attachments,
                    );
                }
                if !report.conflicts.is_empty() {
                    queue_sync_conflicts(app, is_auto, std::mem::take(&mut report.conflicts));
                }
                let pruned_atts = if sync.has_full_snapshot {
                    let decrypted_cids: HashSet<&str> =
                        sync.mappings.iter().map(|m| m.cipher_id.as_str()).collect();
                    reconcile_deleted_remote_attachments(
                        app,
                        &account_id,
                        &decrypted_cids,
                        &sync.cipher_attachments,
                    )
                } else {
                    Vec::new()
                };
                if !pruned_atts.is_empty() {
                    let vp = storage_vault_path(app);
                    crate::respack_store::cleanup_purged_attachments(&vp, app.vault.as_ref(), &pruned_atts);
                }
                let (added, updated, conflicted, purged) =
                    (report.added, report.updated, report.conflicted, report.purged);
                if let Some(vault) = app.vault.as_mut()
                    && let Some(account) = vault.accounts.iter_mut().find(|a| a.id == account_id)
                {
                    account.last_sync_at = Some(chrono::Utc::now());
                    account.updated_at = chrono::Utc::now();
                }
                if let Err(e) = app.save_vault() {
                    app.toast_err(tr("保存失败"), e.to_string());
                }
                app.refresh_watchtower();
                let mut summary = if is_en() {
                    format!("Added {added} / Updated {updated} / Conflicts {conflicted}")
                } else {
                    format!("新增 {added} / 更新 {updated} / 冲突 {conflicted}")
                };
                if purged > 0 {
                    summary.push_str(&if is_en() {
                        format!(" / Purged {purged}")
                    } else {
                        format!(" / 清理 {purged}")
                    });
                }
                if sync.skipped_ciphers > 0 {
                    for detail in &sync.skipped_details {
                        crate::log_buf::record(
                            crate::log_buf::LogLevel::Warn,
                            "bitwarden",
                            format!("跳过条目: {detail}"),
                        );
                    }
                    let preview: String = sync
                        .skipped_details
                        .iter()
                        .take(2)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("; ");
                    let suffix = if preview.is_empty() {
                        String::new()
                    } else {
                        format!(" ({preview})")
                    };
                    app.push_toast(
                        ToastTone::Warning,
                        tr("Bitwarden 同步完成（部分跳过）"),
                        bi(
                            format!("{summary} / 跳过 {} 条{suffix}", sync.skipped_ciphers),
                            format!("{summary} / Skipped {}{suffix}", sync.skipped_ciphers),
                        ),
                    );
                } else {
                    app.toast_ok(tr("Bitwarden 同步完成"), summary);
                }
                // 自动下载缺失的远端附件到 `.kvres`。
                if sync.has_full_snapshot && !sync.cipher_attachments.is_empty() {
                    spawn_missing_attachment_downloads(app, &account_id, client, &sync.cipher_attachments);
                }
                let bidir_ready = app.bw_session_account.as_deref() == Some(account_id.as_str())
                    && app.vault.as_ref().is_some_and(|v| {
                        v.sync_mode(&account_id) == keyvault_core::model::SyncMode::Bidirectional
                    });
                if bidir_ready {
                    crate::views::accounts::start_auto_push_if_ready(app, &account_id);
                }
            }
        }
        Err(text) => {
            if is_auto && crate::bw_auto_sync::record_failure(app, &account_id) {
                if let Err(e) = app.save_vault() {
                    app.toast_err(tr("保存失败"), e.to_string());
                }
                app.push_toast(
                    ToastTone::Warning,
                    tr("已暂停自动同步"),
                    bi(
                        format!("Bitwarden 连续失败 3 次，已暂停自动同步（已保留记住的密码）：{text}"),
                        format!("Bitwarden failed 3 times in a row; auto-sync paused (saved password kept): {text}"),
                    ),
                );
            } else {
                app.toast_err(tr("Bitwarden 同步失败"), text);
            }
        }
    }
}

/// 处理 `AppMsg::BitwardenPushDone`。
pub fn handle_bw_push_done(
    app: &mut KeyVaultApp,
    epoch: u64,
    account_id: String,
    result: Result<PushAcks, (PushAcks, String)>,
) {
    if epoch == app.lock_epoch {
        app.sync_busy = false;
    }
    if app.stale_cloud_report_ignored(epoch) {
        return;
    }
    let (acks, failure) = match result {
        Ok(acks) => (acks, None),
        Err((acks, text)) => (acks, Some(text)),
    };
    let count = acks.len();
    if let Some(vault) = app.vault.as_mut() {
        for (item_id, cipher_id) in acks {
            keyvault_core::bitwarden::sync::set_mapping_for(
                vault,
                &account_id,
                &item_id,
                &cipher_id,
                chrono::Utc::now(),
            );
        }
    }
    if let Some(text) = failure {
        app.toast_err(
            tr("Bitwarden 推送失败"),
            bi(
                format!("已确认 {count} 条后中断：{text}（已完成的映射已保存，可重推）"),
                format!("Interrupted after {count} item(s): {text} (completed mappings saved; safe to retry)"),
            ),
        );
    } else {
        app.toast_ok(
            tr("推送完成"),
            bi(
                format!("已推送 {count} 条本地修改到 Bitwarden"),
                format!("Pushed {count} local change(s) to Bitwarden"),
            ),
        );
    }
    if let Err(e) = app.save_vault() {
        app.toast_err(tr("保存失败"), e.to_string());
    }
    app.refresh_watchtower();
}

fn queue_sync_conflicts(
    app: &mut KeyVaultApp,
    is_auto: bool,
    raw_conflicts: Vec<keyvault_core::bitwarden::ConflictPair>,
) {
    let had_conflicts = !app.sync_conflicts.queue.is_empty();
    let fresh: Vec<_> = raw_conflicts
        .into_iter()
        .filter(|pair| {
            !app.sync_conflicts.queue.iter().any(|existing| {
                existing.local.id == pair.local.id
                    && existing.mapping.cipher_id == pair.mapping.cipher_id
            })
        })
        .collect();
    if fresh.is_empty() {
        return;
    }
    let count = fresh.len();
    app.push_toast(
        ToastTone::Error,
        tr("检测到同步冲突"),
        bi(
            format!("{count} 条云端冲突待处理，请逐条决策"),
            format!("{count} cloud conflict(s) need review"),
        ),
    );
    if is_auto && had_conflicts {
        for pair in fresh {
            app.sync_conflicts.sources.insert(pair.local.id.clone(), "Bitwarden".to_owned());
            app.sync_conflicts.queue.push_back(pair);
        }
    } else {
        app.sync_conflicts.push_tagged("Bitwarden", fresh);
    }
}

/// 清理非脏且本次确实解密成功的条目上已从远端删除的附件元数据与映射（跳过条目绝不误删）。
fn reconcile_deleted_remote_attachments(
    app: &mut KeyVaultApp,
    account_id: &str,
    decrypted_cids: &HashSet<&str>,
    remote_map: &BTreeMap<String, Vec<RemoteAttachment>>,
) -> Vec<AttachmentMeta> {
    let Some(vault) = app.vault.as_mut() else {
        return Vec::new();
    };
    let mut removed_metas = Vec::new();
    let mut removed_att_ids = Vec::new();
    let att_refs = vault
        .sync_state
        .attachment_mappings
        .get(account_id)
        .cloned()
        .unwrap_or_default();
    if att_refs.is_empty() {
        return Vec::new();
    }
    let eligible: BTreeMap<String, String> = vault
        .items
        .iter()
        .filter_map(|item| {
            let mapping = vault.item_mapping(account_id, &item.id)?;
            (!mapping.dirty && decrypted_cids.contains(mapping.cipher_id.as_str()))
                .then(|| (item.id.clone(), mapping.cipher_id.clone()))
        })
        .collect();
    if eligible.is_empty() {
        return Vec::new();
    }
    for item in &mut vault.items {
        let Some(cid) = eligible.get(&item.id) else {
            continue;
        };
        let remote_ids: HashSet<&str> = remote_map
            .get(cid)
            .map(|list| list.iter().map(|a| a.id.as_str()).collect())
            .unwrap_or_default();
        let mut keep = Vec::with_capacity(item.attachments.len());
        for meta in std::mem::take(&mut item.attachments) {
            if let Some(aref) = att_refs.get(&meta.id)
                && aref.cipher_id == *cid
                && !remote_ids.contains(aref.remote_id.as_str())
            {
                removed_att_ids.push(meta.id.clone());
                removed_metas.push(meta);
            } else {
                keep.push(meta);
            }
        }
        item.attachments = keep;
    }
    if let Some(map) = vault.sync_state.attachment_mappings.get_mut(account_id) {
        for id in removed_att_ids {
            map.remove(&id);
        }
    }
    removed_metas
}

fn spawn_missing_attachment_downloads(
    app: &KeyVaultApp,
    account_id: &str,
    mut client: BitwardenClient,
    remote_map: &BTreeMap<String, Vec<RemoteAttachment>>,
) {
    let (Some(bus), Some(vault)) = (app.bus.as_ref(), app.vault.as_ref()) else {
        return;
    };
    let max_bytes = attachments::max_attachment_bytes(u64::from(app.cfg.attachment_max_mb.max(1)));
    let known_remote: HashSet<(String, String)> = vault
        .sync_state
        .attachment_mappings
        .get(account_id)
        .map(|m| m.values().map(|r| (r.cipher_id.clone(), r.remote_id.clone())).collect())
        .unwrap_or_default();
    let mut todo: Vec<(String, RemoteAttachment)> = Vec::new();
    let mut oversized = 0usize;
    {
        let mut in_flight = IN_FLIGHT_DOWNLOADS.lock().unwrap_or_else(|e| e.into_inner());
        for (cid, atts) in remote_map {
            for att in atts {
                if att.name_fallback || known_remote.contains(&(cid.clone(), att.id.clone())) {
                    continue;
                }
                if att.size_bytes > max_bytes.saturating_add(1024) {
                    oversized += 1;
                    continue;
                }
                let key = (account_id.to_owned(), cid.clone(), att.id.clone());
                if in_flight.insert(key) {
                    todo.push((cid.clone(), att.clone()));
                }
            }
        }
    }
    if todo.is_empty() && oversized == 0 {
        return;
    }
    let epoch = app.lock_epoch;
    let acc = account_id.to_owned();
    let bus_clone = bus.clone();
    bus_clone.spawn(move |worker_bus| {
        let mut failed = 0usize;
        let mut first_err = String::new();
        for (cid, att) in todo {
            match client.retry_on_401(|c| c.download_attachment_with_limit(&cid, &att, max_bytes)) {
                Ok(bytes) => {
                    let mime = guess_mime(&att.name).to_owned();
                    push_att_event(AttachmentQueueEvent::Downloaded {
                        epoch,
                        account_id: acc.clone(),
                        cipher_id: cid,
                        remote_id: att.id,
                        name: att.name,
                        mime,
                        data: Zeroizing::new(bytes),
                    });
                }
                Err(e) => {
                    IN_FLIGHT_DOWNLOADS
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&(acc.clone(), cid, att.id));
                    failed += 1;
                    if first_err.is_empty() {
                        first_err = e.to_string();
                    }
                }
            }
        }
        push_att_event(AttachmentQueueEvent::DownloadBatchDone {
            epoch,
            failed,
            oversized,
            first_err,
        });
        worker_bus.send(AppMsg::Redraw);
    });
}

/// 检查某已映射但非脏的条目是否存在待同步的附件变更（未上传本地附件 / 已删除远端附件）。
pub(super) fn has_pending_attachment_sync(vault: &Vault, account_id: &str, item: &VaultItem) -> bool {
    let Some(mapping) = vault.item_mapping(account_id, &item.id) else {
        return false;
    };
    let att_map = vault.sync_state.attachment_mappings.get(account_id);
    for att in &item.attachments {
        let mapped = att_map.and_then(|m| m.get(&att.id));
        if mapped.is_none_or(|r| r.cipher_id != mapping.cipher_id) {
            return true;
        }
    }
    if let Some(m) = att_map {
        let live: HashSet<&str> = item.attachments.iter().map(|a| a.id.as_str()).collect();
        if m.iter().any(|(lid, r)| r.cipher_id == mapping.cipher_id && !live.contains(lid.as_str())) {
            return true;
        }
    }
    false
}

/// 在 UI 线程仅收集待推送附件元数据与删除清单（读盘解密下沉至 push worker）。
pub(super) fn prepare_push_attachments(
    app: &KeyVaultApp,
    account_id: &str,
    dirty: &[(VaultItem, String)],
    unmapped: &[VaultItem],
) -> PushAttachmentPlan {
    let vp = storage_vault_path(app);
    let mut plan = PushAttachmentPlan {
        pack: crate::respack_store::for_vault(&vp),
        vault_path: vp,
        master_key: Zeroizing::new(app.cached_master_key.as_ref().map(|k| *k.as_array()).unwrap_or([0u8; 32])),
        ..Default::default()
    };
    let Some(vault) = app.vault.as_ref() else {
        return plan;
    };
    let att_map = vault.sync_state.attachment_mappings.get(account_id);
    for (item, cipher_id) in dirty {
        let live: HashSet<&str> = item.attachments.iter().map(|a| a.id.as_str()).collect();
        if let Some(m) = att_map {
            for (local_id, aref) in m {
                if aref.cipher_id == *cipher_id && !live.contains(local_id.as_str()) {
                    plan.deletes
                        .entry(item.id.clone())
                        .or_default()
                        .push((local_id.clone(), aref.remote_id.clone()));
                }
            }
        }
        for att in &item.attachments {
            if att_map.and_then(|m| m.get(&att.id)).is_some_and(|r| r.cipher_id == *cipher_id) {
                continue;
            }
            plan.uploads.entry(item.id.clone()).or_default().push(att.clone());
        }
    }
    for item in unmapped {
        if !item.attachments.is_empty() {
            plan.uploads.entry(item.id.clone()).or_default().extend(item.attachments.iter().cloned());
        }
    }
    plan
}

/// 推送 worker 在单个 cipher 成功写回后读盘解密并执行附件上传 / 删除。
pub(super) fn execute_push_attachments(
    client: &mut BitwardenClient,
    epoch: u64,
    account_id: &str,
    item_id: &str,
    cipher_id: &str,
    plan: &mut PushAttachmentPlan,
) {
    let mut uploaded = Vec::new();
    let mut deleted = Vec::new();
    let mut missing_local_files = 0usize;
    let mut failed = 0usize;
    let mut first_err = String::new();
    if let Some(items) = plan.uploads.remove(item_id) {
        for meta in items {
            let bytes = match attachments::read_pack_or_legacy(
                plan.pack.as_deref(),
                &plan.vault_path,
                &plan.master_key,
                &meta,
            ) {
                Ok(b) => Zeroizing::new(b),
                Err(_) => {
                    missing_local_files += 1;
                    continue;
                }
            };
            match client.retry_on_401(|c| c.upload_attachment(cipher_id, &meta.name, &bytes)) {
                Ok(remote_id) => uploaded.push((meta.id, cipher_id.to_owned(), remote_id)),
                Err(e) => {
                    failed += 1;
                    if first_err.is_empty() {
                        first_err = e.to_string();
                    }
                }
            }
        }
    }
    if let Some(items) = plan.deletes.remove(item_id) {
        for (local_id, remote_id) in items {
            match client.retry_on_401(|c| c.delete_attachment(cipher_id, &remote_id)) {
                Ok(()) => deleted.push(local_id),
                Err(e) => {
                    failed += 1;
                    if first_err.is_empty() {
                        first_err = e.to_string();
                    }
                }
            }
        }
    }
    if !uploaded.is_empty() || !deleted.is_empty() || failed > 0 || missing_local_files > 0 {
        push_att_event(AttachmentQueueEvent::PushAcks {
            epoch,
            account_id: account_id.to_owned(),
            uploaded,
            deleted,
            missing_local_files,
            failed,
            first_err,
        });
    }
}

/// 在 UI 线程周期消费附件下载/推送回报队列，写入 `.kvres` 并持久化映射。
pub fn drain_attachment_events(app: &mut KeyVaultApp) {
    let events: Vec<AttachmentQueueEvent> =
        std::mem::take(&mut *ATT_EVENTS.lock().unwrap_or_else(|e| e.into_inner()));
    if events.is_empty() {
        return;
    }
    let vp = storage_vault_path(app);
    let pack = crate::respack_store::for_vault(&vp);
    let max_bytes = attachments::max_attachment_bytes(u64::from(app.cfg.attachment_max_mb.max(1)));
    let mut need_save = false;
    let mut saved_count = 0usize;

    for ev in events {
        match ev {
            AttachmentQueueEvent::Downloaded { epoch, account_id, cipher_id, remote_id, name, mime, data } => {
                IN_FLIGHT_DOWNLOADS.lock().unwrap_or_else(|e| e.into_inner())
                    .remove(&(account_id.clone(), cipher_id.clone(), remote_id.clone()));
                if epoch != app.lock_epoch || app.locked {
                    continue;
                }
                let already_mapped = app.vault.as_ref().is_some_and(|v| {
                    v.sync_state.attachment_mappings.get(&account_id).is_some_and(|m| {
                        m.values().any(|r| r.cipher_id == cipher_id && r.remote_id == remote_id)
                    })
                });
                if already_mapped {
                    continue;
                }
                let local_item_id = app.vault.as_ref().and_then(|v| {
                    v.items.iter().find(|it| {
                        v.item_mapping(&account_id, &it.id).is_some_and(|m| m.cipher_id == cipher_id)
                    }).map(|it| it.id.clone())
                });
                let Some(item_id) = local_item_id else { continue };
                let store_res = match pack.as_deref() {
                    Some(p) => attachments::upload_pack(p, max_bytes, &name, &mime, &data),
                    None => app.cached_master_key.as_ref()
                        .ok_or_else(|| keyvault_core::CoreError::Other("缺少主密钥".into()))
                        .and_then(|mk| attachments::upload_with_limit(&vp, mk.as_array(), &item_id, &name, &mime, &data, max_bytes)),
                };
                match store_res {
                    Ok(meta) => {
                        if let Some(vault) = app.vault.as_mut() {
                            if let Some(it) = vault.item_mut(&item_id) {
                                it.attachments.push(meta.clone());
                            }
                            vault.sync_state.attachment_mappings.entry(account_id).or_default()
                                .insert(meta.id, AttachmentSyncRef { cipher_id, remote_id });
                            need_save = true;
                            saved_count += 1;
                        }
                    }
                    Err(e) => crate::log_buf::record(
                        crate::log_buf::LogLevel::Warn,
                        "bitwarden",
                        format!("保存下载附件「{name}」失败: {e}"),
                    ),
                }
            }
            AttachmentQueueEvent::DownloadBatchDone { epoch, failed, oversized, first_err } => {
                if epoch != app.lock_epoch || app.locked {
                    continue;
                }
                if saved_count > 0 {
                    app.toast_ok(tr("附件已同步"), bi(format!("已下载并加密保存 {saved_count} 个附件"), format!("Downloaded and encrypted {saved_count} attachment(s)")));
                }
                if failed > 0 || oversized > 0 {
                    let detail = if first_err.is_empty() { String::new() } else { format!(" ({first_err})") };
                    app.push_toast(
                        ToastTone::Warning,
                        tr("部分附件未同步"),
                        bi(format!("下载失败 {failed} 个 / 超出上限跳过 {oversized} 个{detail}"), format!("Failed {failed} / skipped oversized {oversized}{detail}")),
                    );
                }
            }
            AttachmentQueueEvent::PushAcks { epoch, account_id, uploaded, deleted, missing_local_files, failed, first_err } => {
                if epoch != app.lock_epoch || app.locked {
                    continue;
                }
                if let Some(vault) = app.vault.as_mut() {
                    let map = vault.sync_state.attachment_mappings.entry(account_id).or_default();
                    for (local_id, cipher_id, remote_id) in uploaded {
                        map.insert(local_id, AttachmentSyncRef { cipher_id, remote_id });
                        need_save = true;
                    }
                    for local_id in deleted {
                        if map.remove(&local_id).is_some() {
                            need_save = true;
                        }
                    }
                }
                if missing_local_files > 0 {
                    app.push_toast(
                        ToastTone::Warning,
                        tr("部分附件未推送"),
                        bi(format!("{missing_local_files} 个本地附件文件缺失，已跳过上传"), format!("{missing_local_files} local attachment file(s) missing; skipped upload")),
                    );
                }
                if failed > 0 {
                    app.push_toast(
                        ToastTone::Warning,
                        tr("部分附件推送失败"),
                        bi(format!("{failed} 个附件操作未同步：{first_err}"), format!("{failed} attachment operation(s) failed to sync: {first_err}")),
                    );
                }
            }
        }
    }
    if need_save && let Err(e) = app.save_vault() {
        app.toast_err(tr("保存附件映射失败"), e.to_string());
    }
}

fn storage_vault_path(app: &KeyVaultApp) -> PathBuf {
    app.vault_file.as_ref().map(|f| f.path.clone()).unwrap_or_else(|| app.vault_path.clone())
}

fn guess_mime(name: &str) -> &'static str {
    let ext = std::path::Path::new(name).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("txt") => "text/plain",
        Some("md") => "text/markdown",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("html" | "htm") => "text/html",
        Some("xml") => "application/xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("pem" | "key" | "crt") => "application/x-pem-file",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
#[path = "accounts_sync_attachments_tests.rs"]
mod tests;

//! 远端 `.kvlt` 端到端加密同步 UI 与调度器（WebDAV / S3 对象存储 / 同步文件夹）。
//!
//! - 凭据（WebDAV 密码 / S3 Secret Access Key）与 3-way 基线仅随 `.kvlt` 加密落盘，绝不写 `config.toml`；
//! - 后台 I/O 经 `UiBus` + 静态槽回传 `AppMsg::RemoteSyncReady`，受 `LOCK_GEN` 与 `lock_epoch` 双重守卫；
//! - `ui.local` / `ui.local_mut` / `ui.file_dialog_result` 严格置于 `render_card` 外层 `ui` 作用域。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use cpui::{FileDialog, IconName, Style, Tone, Ui};
use keyvault_core::model::{RemoteSyncConfig, RemoteSyncKind, SecretString};
use keyvault_core::remote_sync::respack_sync::ResPackSyncState;
use keyvault_core::remote_sync::{
    RemoteSyncReport, SyncDirection, run_remote_sync_guarded, test_connection,
};
use zeroize::{Zeroize, Zeroizing};

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, UiBus};
use crate::theme::{card_style, fmt_rel_time};

const LOCAL_KEY: &str = "remote_sync_ui_draft";
const FILE_DIALOG_KEY: &str = "pick_remote_sync_file";
const LABEL_W: f32 = 156.0;
const MAX_FAILURES: u32 = 3;
const MIN_BACKOFF_MINS: u32 = 5;
const MAX_BACKOFF_SECS: u64 = 60 * 60;

enum Outcome {
    Test { generation: u64, epoch: u64, result: Result<String, String> },
    Sync { generation: u64, epoch: u64, is_auto: bool, result: Box<Result<RemoteSyncReport, String>> },
}

#[derive(Default)]
struct Tracker {
    epoch: u64,
    last_attempt: Option<Instant>,
    consecutive_failures: u32,
    consecutive_respack_warnings: u32,
    last_status: Option<(bool, String)>,
    last_sync_at: Option<DateTime<Utc>>,
}

static LOCK_GEN: AtomicU64 = AtomicU64::new(0);
static BUSY: AtomicBool = AtomicBool::new(false);
static OUTCOMES: Mutex<Vec<Outcome>> = Mutex::new(Vec::new());
static TRACKER: Mutex<Option<Tracker>> = Mutex::new(None);

fn lock_tracker() -> std::sync::MutexGuard<'static, Option<Tracker>> {
    TRACKER.lock().unwrap_or_else(|e| e.into_inner())
}

fn lock_outcomes() -> std::sync::MutexGuard<'static, Vec<Outcome>> {
    OUTCOMES.lock().unwrap_or_else(|e| e.into_inner())
}

fn push_outcome(generation: u64, bus: &UiBus, outcome: Outcome) {
    if LOCK_GEN.load(Ordering::Acquire) == generation {
        lock_outcomes().push(outcome);
        bus.send(AppMsg::RemoteSyncReady);
    }
}

/// 锁定时递增代际、清空在途结果与调度状态（`app_security::lock_now` 调用）。
pub fn clear_on_lock() {
    LOCK_GEN.fetch_add(1, Ordering::AcqRel);
    BUSY.store(false, Ordering::Release);
    lock_outcomes().clear();
    *lock_tracker() = None;
}

fn mode_options() -> Vec<(String, String)> {
    vec![
        ("disabled".to_owned(), "未启用".to_owned()),
        ("webdav".to_owned(), "WebDAV（坚果云 / Nextcloud / Alist / NAS）".to_owned()),
        ("s3".to_owned(), "S3 对象存储（AWS / R2 / MinIO / OSS / COS）".to_owned()),
        ("folder".to_owned(), "同步文件夹（iCloud / Syncthing / OneDrive）".to_owned()),
    ]
}

fn interval_options() -> Vec<(String, String)> {
    [("0", "仅解锁时"), ("5", "每 5 分钟"), ("15", "每 15 分钟"), ("30", "每 30 分钟"), ("60", "每 60 分钟")]
        .into_iter()
        .map(|(v, l)| (v.to_owned(), l.to_owned()))
        .collect()
}

fn kind_to_key(kind: RemoteSyncKind) -> &'static str {
    match kind {
        RemoteSyncKind::Disabled => "disabled",
        RemoteSyncKind::WebDav => "webdav",
        RemoteSyncKind::S3 => "s3",
        RemoteSyncKind::Folder => "folder",
    }
}
fn key_to_kind(key: &str) -> RemoteSyncKind {
    match key {
        "webdav" => RemoteSyncKind::WebDav,
        "s3" => RemoteSyncKind::S3,
        "folder" => RemoteSyncKind::Folder,
        _ => RemoteSyncKind::Disabled,
    }
}

#[derive(Clone)]
struct Draft {
    loaded: bool, epoch: u64, lock_gen: u64,
    kind_val: String, endpoint: String, region: String, username: String,
    password: Zeroizing<String>, auto_sync: bool, sync_resources: bool, interval_mins: String,
}

impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteSyncDraft")
            .field("kind_val", &self.kind_val).field("endpoint", &self.endpoint)
            .field("region", &self.region).field("username", &self.username)
            .field("password", &"«已遮蔽»").finish()
    }
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            loaded: false, epoch: 0, lock_gen: 0,
            kind_val: "disabled".to_owned(), endpoint: String::new(),
            region: String::new(), username: String::new(),
            password: Zeroizing::new(String::new()), auto_sync: false, sync_resources: true, interval_mins: "15".to_owned(),
        }
    }
}

impl Draft {
    fn from_config(cfg: Option<&RemoteSyncConfig>, epoch: u64, lock_gen: u64) -> Self {
        let Some(c) = cfg else { return Self { loaded: true, epoch, lock_gen, ..Self::default() }; };
        Self {
            loaded: true, epoch, lock_gen,
            kind_val: kind_to_key(c.kind).to_owned(), endpoint: c.endpoint.clone(),
            region: c.region.clone(), username: c.username.clone(),
            password: Zeroizing::new(c.password.as_ref().map(|s| s.as_str().to_owned()).unwrap_or_default()),
            auto_sync: c.auto_sync, sync_resources: c.sync_resources, interval_mins: c.interval_mins.to_string(),
        }
    }

    fn build_config(&self, existing: Option<&RemoteSyncConfig>) -> RemoteSyncConfig {
        let kind = key_to_kind(&self.kind_val);
        let endpoint = self.endpoint.trim().to_owned();
        let region = if kind == RemoteSyncKind::S3 { self.region.trim().to_owned() } else { String::new() };
        let use_auth = matches!(kind, RemoteSyncKind::WebDav | RemoteSyncKind::S3);
        let username = if use_auth { self.username.trim().to_owned() } else { String::new() };
        let password = (use_auth && !self.password.is_empty())
            .then(|| SecretString::new(self.password.as_str().to_owned()));
        let same = existing.filter(|e| {
            e.kind == kind && e.endpoint.trim() == endpoint && e.region.trim() == region && e.username.trim() == username
        });
        let (last_etag, last_remote_sha256, last_local_sha256, last_sync_at, last_respack_etag, last_remote_respack_sha256, last_local_respack_sha256, base_item_hashes) =
            match same {
                Some(e) => (
                    e.last_etag.clone(), e.last_remote_sha256.clone(), e.last_local_sha256.clone(), e.last_sync_at,
                    e.last_respack_etag.clone(), e.last_remote_respack_sha256.clone(), e.last_local_respack_sha256.clone(),
                    e.base_item_hashes.clone(),
                ),
                None => (None, None, None, None, None, None, None, BTreeMap::new()),
            };
        RemoteSyncConfig {
            kind, endpoint, username, password, region,
            auto_sync: kind != RemoteSyncKind::Disabled && self.auto_sync,
            interval_mins: self.interval_mins.parse::<u32>().unwrap_or(15),
            last_etag, last_remote_sha256, last_local_sha256, last_sync_at,
            sync_resources: self.sync_resources,
            last_respack_etag, last_remote_respack_sha256, last_local_respack_sha256,
            base_item_hashes,
        }
    }
}

fn backoff_duration(interval_mins: u32, failures: u32) -> Duration {
    let base = u64::from(interval_mins.max(MIN_BACKOFF_MINS)) * 60;
    Duration::from_secs(base.saturating_mul(1_u64 << failures.saturating_sub(1).min(10)).min(MAX_BACKOFF_SECS))
}

fn is_due(cfg: &RemoteSyncConfig, state: Option<(Instant, u32)>, now: Instant) -> bool {
    if cfg.kind == RemoteSyncKind::Disabled || !cfg.auto_sync || cfg.endpoint.trim().is_empty() { return false; }
    let Some((last_attempt, failures)) = state else { return true };
    if failures >= MAX_FAILURES { return false; }
    let wait = if failures > 0 { backoff_duration(cfg.interval_mins, failures) }
        else if cfg.interval_mins == 0 { return false; }
        else { Duration::from_secs(u64::from(cfg.interval_mins) * 60) };
    now.duration_since(last_attempt) >= wait
}

/// 当前保险库是否开启了周期远端自动同步或处于失败退避重试中。
pub fn has_periodic_enabled(app: &KeyVaultApp) -> bool {
    if app.locked || app.first_run || crate::views::daemon_vault::is_active() { return false; }
    let Some(cfg) = app.vault.as_ref().and_then(|v| v.sync_state.remote_sync.as_ref()) else { return false };
    if cfg.kind == RemoteSyncKind::Disabled || !cfg.auto_sync || cfg.endpoint.trim().is_empty() { return false; }
    let failures = lock_tracker().as_ref().filter(|t| t.epoch == app.lock_epoch).map_or(0, |t| t.consecutive_failures);
    failures < MAX_FAILURES && (cfg.interval_mins > 0 || failures > 0)
}

/// 每帧在 `App::update` 末尾调用：按解锁一次 / 间隔 / 3 次熔断退避发起后台同步。
pub fn poll(app: &mut KeyVaultApp) {
    if app.locked || app.first_run || BUSY.load(Ordering::Acquire)
        || app.master_password.is_none() || crate::views::daemon_vault::is_active() { return; }
    let Some(cfg) = app.vault.as_ref().and_then(|v| v.sync_state.remote_sync.clone()) else { return };
    let now = Instant::now();
    let should_run = {
        let mut guard = lock_tracker();
        let t = guard.get_or_insert_with(|| Tracker { epoch: app.lock_epoch, ..Tracker::default() });
        if t.epoch != app.lock_epoch { *t = Tracker { epoch: app.lock_epoch, ..Tracker::default() }; }
        let state = t.last_attempt.map(|at| (at, t.consecutive_failures));
        if is_due(&cfg, state, now) { t.last_attempt = Some(now); true } else { false }
    };
    if should_run { start_sync(app, cfg, true); }
}

fn start_test(app: &mut KeyVaultApp, cfg: RemoteSyncConfig) {
    if cfg.kind == RemoteSyncKind::Disabled || cfg.endpoint.trim().is_empty() {
        app.toast_err("无法测试", "请先选择同步方式并填写目标地址");
        return;
    }
    let Some(bus) = app.bus.clone() else { return };
    if BUSY.swap(true, Ordering::AcqRel) { return; }
    let (generation, epoch) = (LOCK_GEN.load(Ordering::Acquire), app.lock_epoch);
    bus.spawn(move |bus| {
        let result = test_connection(&cfg).map_err(|e| e.to_string());
        push_outcome(generation, &bus, Outcome::Test { generation, epoch, result });
    });
}

fn should_skip_auto_respack(epoch: u64) -> bool {
    lock_tracker()
        .as_ref()
        .is_some_and(|t| t.epoch == epoch && t.consecutive_respack_warnings >= MAX_FAILURES)
}

fn start_sync(app: &mut KeyVaultApp, cfg: RemoteSyncConfig, is_auto: bool) {
    if cfg.kind == RemoteSyncKind::Disabled || cfg.endpoint.trim().is_empty() {
        if !is_auto { app.toast_err("无法同步", "请先选择同步方式并填写目标地址"); }
        return;
    }
    let Some(pw) = app.master_password.as_ref().map(|s| Zeroizing::new(s.as_str().to_owned())) else {
        if !is_auto { app.toast_err("无法同步", "主密码不可用，请重新解锁保险库"); }
        return;
    };
    let Some(bus) = app.bus.clone() else { return };
    if BUSY.swap(true, Ordering::AcqRel) { return; }
    let (generation, epoch, vault_path) = (LOCK_GEN.load(Ordering::Acquire), app.lock_epoch, app.vault_path.clone());
    let active_pack = crate::respack_store::for_vault(&vault_path);
    let mut run_cfg = cfg;
    if is_auto && should_skip_auto_respack(epoch) {
        run_cfg.sync_resources = false;
    }
    bus.spawn(move |bus| {
        let result = Box::new(
            run_remote_sync_guarded(
                &vault_path,
                pw.as_str(),
                &run_cfg,
                active_pack.as_deref(),
                Some((&LOCK_GEN, generation)),
            )
            .map_err(|e| e.to_string()),
        );
        push_outcome(generation, &bus, Outcome::Sync { generation, epoch, is_auto, result });
    });
}

fn merge_baseline(current: Option<RemoteSyncConfig>, updated: RemoteSyncConfig, key: &(RemoteSyncKind, String, String, String)) -> RemoteSyncConfig {
    let Some(mut cur) = current else { return updated };
    if (cur.kind, cur.endpoint.as_str(), cur.region.as_str(), cur.username.as_str()) != (key.0, key.1.as_str(), key.2.as_str(), key.3.as_str()) {
        return cur;
    }
    cur.last_etag = updated.last_etag;
    cur.last_remote_sha256 = updated.last_remote_sha256;
    cur.last_local_sha256 = updated.last_local_sha256;
    cur.last_sync_at = updated.last_sync_at;
    cur.last_respack_etag = updated.last_respack_etag;
    cur.last_remote_respack_sha256 = updated.last_remote_respack_sha256;
    cur.last_local_respack_sha256 = updated.last_local_respack_sha256;
    cur.base_item_hashes = updated.base_item_hashes;
    cur
}

/// 消费后台远端同步结果（`app_run.rs` 的 `AppMsg::RemoteSyncReady` 臂调用）。
pub fn drain(app: &mut KeyVaultApp) {
    let outcomes = std::mem::take(&mut *lock_outcomes());
    let current_gen = LOCK_GEN.load(Ordering::Acquire);
    for outcome in outcomes {
        match outcome {
            Outcome::Test { generation, epoch, result } => {
                if generation != current_gen { continue; }
                BUSY.store(false, Ordering::Release);
                if app.stale_cloud_report_ignored(epoch) { continue; }
                let (ok, msg) = match result {
                    Ok(info) => { app.toast_ok("连接测试成功", info.as_str()); (true, info) }
                    Err(err) => { app.toast_err("连接测试失败", err.as_str()); (false, err) }
                };
                if let Some(t) = lock_tracker().as_mut() { t.last_status = Some((ok, msg)); }
            }
            Outcome::Sync { generation, epoch, is_auto, result } => {
                if generation != current_gen { continue; }
                BUSY.store(false, Ordering::Release);
                if app.stale_cloud_report_ignored(epoch) { continue; }
                match *result {
                    Ok(report) => apply_sync_report(app, report, is_auto),
                    Err(err) => {
                        let failures = {
                            let mut guard = lock_tracker();
                            let t = guard.get_or_insert_with(|| Tracker { epoch: app.lock_epoch, ..Tracker::default() });
                            t.epoch = app.lock_epoch;
                            t.last_attempt = Some(Instant::now());
                            t.consecutive_failures = t.consecutive_failures.saturating_add(1);
                            t.last_status = Some((false, err.clone()));
                            t.consecutive_failures
                        };
                        if is_auto && failures >= MAX_FAILURES {
                            app.push_toast(ToastTone::Warning, "已暂停远端自动同步", format!("连续失败 {MAX_FAILURES} 次：{err}"));
                        } else {
                            app.toast_err("远端同步失败", err);
                        }
                    }
                }
            }
        }
    }
}

fn baseline_changed(prev: Option<&RemoteSyncConfig>, next: &RemoteSyncConfig) -> bool {
    let Some(p) = prev else { return true };
    p.last_etag != next.last_etag
        || p.last_remote_sha256 != next.last_remote_sha256
        || p.last_local_sha256 != next.last_local_sha256
        || p.last_respack_etag != next.last_respack_etag
        || p.last_remote_respack_sha256 != next.last_remote_respack_sha256
        || p.last_local_respack_sha256 != next.last_local_respack_sha256
        || p.base_item_hashes != next.base_item_hashes
}

fn apply_sync_report(app: &mut KeyVaultApp, report: RemoteSyncReport, is_auto: bool) {
    let kind_label = report.updated_config.kind.label();
    let submitted_key = (report.updated_config.kind, report.updated_config.endpoint.clone(), report.updated_config.region.clone(), report.updated_config.username.clone());
    let respack_changed = matches!(
        report.respack.state,
        ResPackSyncState::Uploaded | ResPackSyncState::Downloaded | ResPackSyncState::Merged
    );
    let cur_cfg = app.vault.as_ref().and_then(|v| v.sync_state.remote_sync.clone());
    let next_cfg = merge_baseline(cur_cfg.clone(), report.updated_config.clone(), &submitted_key);
    let need_save = report.merged_vault.is_some()
        || !report.conflicts.is_empty()
        || report.uploaded
        || report.direction != SyncDirection::UpToDate
        || respack_changed
        || baseline_changed(cur_cfg.as_ref(), &next_cfg);
    if let Some(merged) = report.merged_vault { app.vault = Some(merged); }
    if let Some(vault) = app.vault.as_mut() {
        vault.sync_state.remote_sync = Some(next_cfg);
    }
    if matches!(report.respack.state, ResPackSyncState::Downloaded | ResPackSyncState::Merged) {
        if let Some(key) = report.respack.final_resource_key.as_ref() {
            crate::respack_store::reload_for_vault(&app.vault_path, app.lock_epoch, **key);
        }
        crate::favicons::bump_epoch();
        crate::brand_icons::clear_on_lock();
    }
    let mut summary = match report.direction {
        SyncDirection::UpToDate => "远端已是最新".to_owned(),
        SyncDirection::Uploaded => "已上传本地更新".to_owned(),
        SyncDirection::Downloaded => format!("已拉取远端更新（新增 {} / 更新 {} / 删除 {}）", report.added, report.updated, report.deleted),
        SyncDirection::Merged => format!("已双向合并（新增 {} / 更新 {} / 删除 {}）", report.added, report.updated, report.deleted),
        SyncDirection::Conflict => format!("检测到 {} 条冲突待处理", report.conflicts.len()),
    };
    match report.respack.state {
        ResPackSyncState::Uploaded => {
            summary.push_str(" · ");
            summary.push_str(crate::i18n::tr("资源库已上传"));
        }
        ResPackSyncState::Downloaded => {
            summary.push_str(" · ");
            summary.push_str(crate::i18n::tr("资源库已拉取"));
        }
        ResPackSyncState::Merged => {
            summary.push_str(" · ");
            summary.push_str(crate::i18n::tr("资源库已合并"));
        }
        ResPackSyncState::Skipped | ResPackSyncState::UpToDate => {}
    }
    let synced_at = report.updated_config.last_sync_at.or_else(|| Some(Utc::now()));
    let warn_count = {
        let mut guard = lock_tracker();
        let t = guard.get_or_insert_with(|| Tracker { epoch: app.lock_epoch, ..Tracker::default() });
        t.epoch = app.lock_epoch;
        t.last_attempt = Some(Instant::now());
        t.consecutive_failures = 0;
        let wc = if report.respack.warning.is_some() {
            t.consecutive_respack_warnings = t.consecutive_respack_warnings.saturating_add(1);
            t.consecutive_respack_warnings
        } else {
            if report.respack.state != ResPackSyncState::Skipped {
                t.consecutive_respack_warnings = 0;
            }
            0
        };
        t.last_status = Some((report.conflicts.is_empty() && report.respack.warning.is_none(), summary.clone()));
        t.last_sync_at = synced_at;
        wc
    };
    if let Some(warn) = report.respack.warning
        && (!is_auto || warn_count == 1 || warn_count == MAX_FAILURES)
    {
        let body = if is_auto && warn_count == MAX_FAILURES {
            format!("连续告警 {MAX_FAILURES} 次（自动同步将暂跳 .kvres，手动同步或重解锁后恢复）：{warn}")
        } else {
            warn
        };
        app.push_toast(ToastTone::Warning, crate::i18n::tr("资源库 (.kvres) 同步未完成"), body);
    }
    if !report.conflicts.is_empty() {
        let n = report.conflicts.len();
        app.sync_conflicts.push_tagged(kind_label, report.conflicts);
        app.push_toast(ToastTone::Warning, "检测到同步冲突", format!("{n} 条 {kind_label} 冲突待处理，请在弹窗中逐条决策"));
    } else if !(is_auto && report.direction == SyncDirection::UpToDate && !respack_changed) {
        app.toast_ok(format!("{kind_label} 同步完成"), summary);
    }
    if need_save {
        if let Err(e) = app.save_vault() { app.toast_err("保存失败", e.to_string()); }
        app.refresh_watchtower();
    }
}

/// 渲染远端端到端加密同步设置卡片（挂载在 `settings_rules.rs` 顶部）。
pub fn render_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let current_gen = LOCK_GEN.load(Ordering::Acquire);
    let stored_cfg = app.vault.as_ref().and_then(|v| v.sync_state.remote_sync.clone());
    // 局部状态读取与文件对话框轮询均严格位于外层 ui 作用域。
    let mut draft = ui.local(LOCAL_KEY, Draft::default);
    if !draft.loaded || draft.epoch != app.lock_epoch || draft.lock_gen != current_gen {
        draft = Draft::from_config(stored_cfg.as_ref(), app.lock_epoch, current_gen);
    }
    if let Some(paths) = ui.file_dialog_result(FILE_DIALOG_KEY)
        && let Some(p) = paths.first()
    {
        draft.kind_val = "folder".to_owned();
        draft.endpoint = p.to_string_lossy().into_owned();
    }
    let busy = BUSY.load(Ordering::Acquire);
    let (last_status, tracker_sync_at) = lock_tracker().as_ref().filter(|t| t.epoch == app.lock_epoch).map(|t| (t.last_status.clone(), t.last_sync_at)).unwrap_or((None, None));
    let last_sync_at = tracker_sync_at.or_else(|| stored_cfg.as_ref().and_then(|c| c.last_sync_at));
    let (modes, intervals) = (mode_options(), interval_options());
    let (mut open_picker, mut do_save, mut do_test, mut do_sync) = (false, false, false, false);

    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("远端同步（WebDAV / S3 / 同步文件夹）");
        ui.text(crate::i18n::tr("端到端加密同步 .kvlt 主库与 .kvres 资源库（附件与图标），支持 3-way 冲突检测与双向自动同步。")).text_sm().muted();
        form_row(ui, "同步方式", |ui| { ui.select(&mut draft.kind_val, &modes).w_fill(); });

        let kind = key_to_kind(&draft.kind_val);
        match kind {
            RemoteSyncKind::Disabled => {}
            RemoteSyncKind::Folder => form_row(ui, "目标文件", |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text_input(&mut draft.endpoint).placeholder("/path/to/sync-folder/vault.kvlt").mono().w_fill();
                    if ui.button("浏览…").outline().small().icon(IconName::FolderOpen).clicked() { open_picker = true; }
                });
            }),
            RemoteSyncKind::WebDav => {
                form_row(ui, "WebDAV URL", |ui| { ui.text_input(&mut draft.endpoint).placeholder("https://dav.jianguoyun.com/dav/KeyVault/vault.kvlt").mono().w_fill(); });
                form_row(ui, "用户名", |ui| { ui.text_input(&mut draft.username).placeholder("WebDAV 用户名或邮箱").w_fill(); });
                form_row(ui, "密码", |ui| { ui.text_input(&mut draft.password).password().revealable().placeholder("应用专用密码（加密存入 .kvlt）").w_fill(); });
            }
            RemoteSyncKind::S3 => {
                form_row(ui, "对象 URL", |ui| { ui.text_input(&mut draft.endpoint).placeholder("https://<endpoint>/<bucket>/keyvault/vault.kvlt").mono().w_fill(); });
                form_row(ui, "Region", |ui| { ui.text_input(&mut draft.region).placeholder("us-east-1（R2 填 auto）").mono().w_fill(); });
                form_row(ui, "Access Key ID", |ui| { ui.text_input(&mut draft.username).placeholder("S3 Access Key ID").mono().w_fill(); });
                form_row(ui, "Secret Access Key", |ui| { ui.text_input(&mut draft.password).password().revealable().placeholder("S3 Secret Access Key（加密存入 .kvlt）").w_fill(); });
            }
        }
        if kind != RemoteSyncKind::Disabled {
            form_row(ui, crate::i18n::tr("同步资源库"), |ui| {
                let _ = ui.switch(&mut draft.sync_resources, crate::i18n::tr("同步加密资源库（.kvres：附件与图标）"));
            });
            form_row(ui, "自动同步", |ui| { let _ = ui.switch(&mut draft.auto_sync, "自动双向同步（解锁时及定时检查）"); });
            if draft.auto_sync {
                form_row(ui, "检查间隔", |ui| { ui.select(&mut draft.interval_mins, &intervals).w(180); });
            }
        }
        let ready = kind != RemoteSyncKind::Disabled && !draft.endpoint.trim().is_empty();
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            do_save = ui.button("保存配置").outline().small().icon(IconName::Save).clicked();
            do_test = ui.button("测试连接").outline().small().icon(IconName::Wifi).disabled(busy || !ready).clicked();
            do_sync = ui.button(if busy { "同步中…" } else { "立即同步" }).primary().small().icon(IconName::Refresh).disabled(busy || !ready).clicked();
            if busy { ui.spinner(); }
        });
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let sync_text = last_sync_at.map(|ts| format!("上次同步：{}", fmt_rel_time(ts))).unwrap_or_else(|| "尚未同步".to_owned());
            ui.text(sync_text).text_sm().muted();
            if let Some((ok, msg)) = &last_status {
                ui.badge(if *ok { "正常" } else { "失败" }).tone(if *ok { Tone::Success } else { Tone::Danger });
                ui.text(msg.as_str()).text_sm().muted().truncate().w_fill();
            }
        });
        ui.text("凭据（WebDAV 密码 / S3 Secret Access Key）与基线仅随 .kvlt 加密保存，绝不写入 config.toml。").text_sm().muted();
    });

    if open_picker {
        ui.show_file_dialog(FILE_DIALOG_KEY, FileDialog::save_file().title("选择同步文件夹内的 .kvlt 文件").file_name("vault.kvlt"));
    }
    if do_save || do_sync {
        let cfg = draft.build_config(stored_cfg.as_ref());
        if let Some(vault) = app.vault.as_mut() {
            vault.sync_state.remote_sync = (cfg.kind != RemoteSyncKind::Disabled).then(|| cfg.clone());
        }
        if let Some(tr) = lock_tracker().as_mut() {
            tr.consecutive_failures = 0;
            tr.consecutive_respack_warnings = 0;
            tr.last_attempt = None;
        }
        if let Err(e) = app.save_vault() {
            app.toast_err("保存失败", e.to_string());
        } else if do_save {
            if cfg.kind == RemoteSyncKind::Disabled { draft.password.zeroize(); }
            app.toast_ok("已保存远端同步配置", "配置已随保险库加密写入");
        }
        if do_sync { start_sync(app, cfg, false); }
    } else if do_test {
        start_test(app, draft.build_config(stored_cfg.as_ref()));
    }
    ui.local_mut(LOCAL_KEY, Draft::default, |stored| *stored = draft);
}

fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(LABEL_W).items_center()).children(|ui| { ui.text(label).text_sm().muted(); });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_remote_sync_card_png() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Settings, true);
        if let Some(v) = app.vault.as_mut() {
            v.sync_state.remote_sync = Some(RemoteSyncConfig {
                kind: RemoteSyncKind::WebDav,
                endpoint: "https://dav.jianguoyun.com/dav/KeyVault/vault.kvlt".into(),
                username: "user@example.com".into(),
                sync_resources: true,
                auto_sync: true,
                ..Default::default()
            });
        }
        struct CardApp(KeyVaultApp);
        impl cpui::App for CardApp {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                ui.column().w_fill().h_fill().p(24).children(|ui| render_card(&mut self.0, ui));
            }
        }
        let out = std::env::temp_dir().join("keyvault_respack_sync_png");
        let _ = std::fs::create_dir_all(&out);
        let file = out.join("remote_sync_card_dark.png");
        let mut target = cpui::Offscreen::new(980.0, 520.0, 1.0).expect("offscreen");
        let mut ctx = cpui::Context::new(crate::theme::build_theme(true, app.set_accent, app.set_compact));
        let mut harness = CardApp(app);
        let _ = ctx.frame(&mut target, &mut harness);
        let _ = ctx.frame(&mut target, &mut harness);
        crate::visual_tests::save_png(target.snapshot(), &file);
        assert!(file.is_file());
    }

    #[test]
    fn apply_sync_report_reloads_respack_persists_baseline_and_throttles_warnings() {
        use keyvault_core::remote_sync::respack_sync::ResPackSyncReport;
        let _guard = crate::respack_store::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let vp = dir.path().join("vault.kvlt");
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Settings, true);
        app.vault_path = vp.clone();
        app.try_create("sync-ui-pw").unwrap();
        let key = app.vault.as_ref().unwrap().resource_key_bytes().unwrap();

        let base_cfg = RemoteSyncConfig {
            kind: RemoteSyncKind::WebDav,
            endpoint: "https://dav.example.com/vault.kvlt".into(),
            username: "u".into(),
            sync_resources: true,
            auto_sync: true,
            last_local_sha256: Some("old-sha".into()),
            last_remote_sha256: Some("old-sha".into()),
            ..Default::default()
        };
        app.vault.as_mut().unwrap().sync_state.remote_sync = Some(base_cfg.clone());
        app.save_vault().unwrap();

        // 1. UpToDate 若更新了 ETag / base_item_hashes，必须持久化落盘（P2-8 / P1-1）。
        let mut upd_cfg = base_cfg.clone();
        upd_cfg.last_etag = Some("\"new-etag\"".into());
        upd_cfg.last_respack_etag = Some("\"rp-etag\"".into());
        let mut bases = BTreeMap::new();
        bases.insert("k".into(), "v".into());
        upd_cfg.base_item_hashes = bases.clone();
        apply_sync_report(
            &mut app,
            RemoteSyncReport {
                direction: SyncDirection::UpToDate,
                added: 0, updated: 0, deleted: 0, conflicts: vec![], merged_vault: None,
                uploaded: false, updated_config: upd_cfg,
                respack: ResPackSyncReport {
                    state: ResPackSyncState::UpToDate, pulled_entries: 0, pushed_entries: 0,
                    warning: None, final_resource_key: Some(key.clone()),
                },
            },
            true,
        );
        let reopened = keyvault_core::store::open(&vp).unwrap().unlock("sync-ui-pw").unwrap();
        let saved_sync = reopened.sync_state.remote_sync.unwrap();
        assert_eq!(saved_sync.last_etag.as_deref(), Some("\"new-etag\""));
        assert_eq!(saved_sync.last_respack_etag.as_deref(), Some("\"rp-etag\""));
        assert_eq!(saved_sync.base_item_hashes, bases);

        // 2. ResPackSyncState::Downloaded 必须挂载活跃句柄并推进 favicon epoch。
        let res_path = keyvault_core::respack::respack_path(&vp);
        let rp = keyvault_core::respack::ResPack::open_or_create(&res_path, *key).unwrap();
        rp.put("/attachments/test-id", b"hello").unwrap();
        drop(rp);
        crate::respack_store::clear_on_lock();
        let ep_before = crate::favicons::epoch();
        apply_sync_report(
            &mut app,
            RemoteSyncReport {
                direction: SyncDirection::UpToDate,
                added: 0, updated: 0, deleted: 0, conflicts: vec![], merged_vault: None,
                uploaded: false, updated_config: base_cfg.clone(),
                respack: ResPackSyncReport {
                    state: ResPackSyncState::Downloaded, pulled_entries: 1, pushed_entries: 0,
                    warning: None, final_resource_key: Some(key.clone()),
                },
            },
            false,
        );
        assert!(crate::respack_store::for_vault(&vp).is_some());
        assert!(crate::favicons::epoch() > ep_before);

        // 3. 自动同步连续 respack 警告节流：第 1 次与第 MAX_FAILURES 次弹 Toast，第 2 次及之后静默退避。
        app.toasts.clear();
        clear_on_lock();
        for i in 1..=5 {
            apply_sync_report(
                &mut app,
                RemoteSyncReport {
                    direction: SyncDirection::UpToDate,
                    added: 0, updated: 0, deleted: 0, conflicts: vec![], merged_vault: None,
                    uploaded: false, updated_config: base_cfg.clone(),
                    respack: ResPackSyncReport {
                        state: ResPackSyncState::Skipped, pulled_entries: 0, pushed_entries: 0,
                        warning: Some(format!("boom-{i}")), final_resource_key: Some(key.clone()),
                    },
                },
                true,
            );
        }
        assert_eq!(app.toasts.len(), 2, "自动告警仅在第 1 次与熔断阈值次弹出: {:?}", app.toasts.len());
        assert!(should_skip_auto_respack(app.lock_epoch), "连续告警达阈值后自动同步应暂跳 .kvres");
        clear_on_lock();
        assert!(!should_skip_auto_respack(app.lock_epoch), "锁库清理后应恢复 .kvres 自动同步");
        crate::respack_store::clear_on_lock();
    }
}

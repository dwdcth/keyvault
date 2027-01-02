//! KeePass `.kdbx4` 导出、导入密钥文件、同步（本地 / WebDAV / S3）与加密备份弹窗，
//! 外加外部 `.kdbx` 文件变更轮询与冲突回传收口（Wave A Track A4：P1-23/24/25）。
//!
//! 铁律：
//! - 所有 `ui.file_dialog_result(...)` 在 `render` / `poll_add_keyfile` 顶部每帧无条件轮询；
//! - 所有 `ui.dialog` 每帧无条件声明，Esc / 遮罩关闭经 `dialog_dismissed` 清理草稿；
//! - 允许「仅密钥文件」（口令为空串且已选密钥文件）；口令以 `Zeroizing` / `SecretString` 擦除。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use cpui::{FileDialog, IconName, Ui};
use keyvault_core::bitwarden::ConflictPair;
use keyvault_core::kdbx::{
    self, AttachmentSink, AttachmentSource, ExportExtras, IconSink, IconSource, RemoteKdbxConfig,
    RemoteKdbxKind,
};
use keyvault_core::model::{AccountKind, CipherMapping, SecretString, SyncMode, Vault};
use zeroize::Zeroizing;

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::AppMsg;
use crate::i18n::{is_en, tr};
use crate::views::modals::field;

#[path = "modals_kdbx_busy.rs"]
mod busy;
use busy::{KdbxOp, TicketGuard};

#[path = "modals_kdbx_backup.rs"]
mod backup;
pub use backup::on_backup_op_done;

/// 外部 `.kdbx` 文件指纹巡检间隔（秒）。
const EXT_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// 同步存储源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncSource { Local, WebDav, S3 }

/// 导出草稿。
struct Draft {
    account_id: String,
    account_label: String,
    path: Option<PathBuf>,
    password: Zeroizing<String>,
    keyfile: Option<PathBuf>,
}

/// 同步草稿。
struct SyncDraft {
    account_id: String,
    password: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    source: SyncSource,
    remote_url: String,
    remote_user: String,
    remote_pass: Zeroizing<String>,
    remote_region: String,
}

type FingerprintMap = HashMap<String, (u64, u32, u64)>;
type ResolvedKey = (Option<Zeroizing<[u8; 32]>>, PathBuf);

static DRAFT: Mutex<Option<Draft>> = Mutex::new(None);
static SYNC_DRAFT: Mutex<Option<SyncDraft>> = Mutex::new(None);
static ADD_KEYFILE: Mutex<Option<PathBuf>> = Mutex::new(None);
static CLEAR_DIALOGS: AtomicBool = AtomicBool::new(false);
static LAST_EXT_CHECK: Mutex<Option<Instant>> = Mutex::new(None);
static SEEN_FINGERPRINTS: Mutex<Option<FingerprintMap>> = Mutex::new(None);
static PENDING_SYNC_TS: Mutex<Vec<(u64, String, DateTime<Utc>)>> = Mutex::new(Vec::new());
static PENDING_CONFLICTS: Mutex<Vec<(u64, Vec<ConflictPair>)>> = Mutex::new(Vec::new());

fn lock_slot<T>(m: &'static Mutex<T>) -> std::sync::MutexGuard<'static, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 锁定清理钩子（`app_security::lock_now` 调用）。
pub fn clear_on_lock() {
    if let Some(mut d) = lock_slot(&DRAFT).take() { d.password.clear(); }
    if let Some(mut d) = lock_slot(&SYNC_DRAFT).take() { d.password.clear(); d.remote_pass.clear(); }
    *lock_slot(&ADD_KEYFILE) = None;
    *lock_slot(&LAST_EXT_CHECK) = None;
    *lock_slot(&SEEN_FINGERPRINTS) = None;
    lock_slot(&PENDING_SYNC_TS).clear();
    lock_slot(&PENDING_CONFLICTS).clear();
    backup::clear_path();
    busy::clear_all();
    CLEAR_DIALOGS.store(true, Ordering::Release);
}

/// 兼容保留空壳（busy 现由 `TicketGuard` 自动归还）。
pub fn on_kdbx_op_done() {}

/// P1-24：校验 KDBX 口令 / 密钥文件——已选密钥文件且口令为空串时允许「仅密钥文件」。
fn validate_kdbx_auth(pw: &str, has_keyfile: bool) -> Result<(), &'static str> {
    if pw.is_empty() && has_keyfile {
        return Ok(());
    }
    if pw.trim().is_empty() {
        Err(tr("口令必填（或选择密钥文件作为唯一密钥）：不能留空或仅含空白字符。"))
    } else if pw != pw.trim() {
        Err(tr("口令不能包含首尾空白字符，请检查后重试。"))
    } else {
        Ok(())
    }
}

/// 附件加解密密钥材料（拷贝密钥用 `Zeroizing<[u8; 32]>` 包裹，Drop 原位擦除）。
struct AttachmentKeyMaterial {
    cached: Option<Zeroizing<[u8; 32]>>,
    password: Option<SecretString>,
    kdf_meta: Option<([u8; 16], keyvault_core::crypto::KdfParams)>,
    vault_path: PathBuf,
}

/// 提取附件加密材料（优先复用解锁缓存的主密钥，免二次 Argon2id）。
fn attachment_key_material(app: &KeyVaultApp) -> Option<AttachmentKeyMaterial> {
    let vault_path = app
        .vault_file
        .as_ref()
        .map(|f| f.path.clone())
        .unwrap_or_else(|| app.vault_path.clone());
    if let Some(k) = app.cached_master_key.as_ref() {
        return Some(AttachmentKeyMaterial {
            cached: Some(Zeroizing::new(*k.as_array())),
            password: None,
            kdf_meta: None,
            vault_path,
        });
    }
    let pw = app.master_password.clone()?;
    let vf = app.vault_file.as_ref()?;
    Some(AttachmentKeyMaterial {
        cached: None,
        password: Some(pw),
        kdf_meta: Some((vf.salt, vf.kdf)),
        vault_path: vf.path.clone(),
    })
}

fn resolve_key(mat: AttachmentKeyMaterial) -> Result<ResolvedKey, String> {
    if let Some(k) = mat.cached {
        return Ok((Some(k), mat.vault_path));
    }
    let key = match (mat.password, mat.kdf_meta) {
        (Some(pw), Some((salt, kdf))) => Some(Zeroizing::new(
            keyvault_core::crypto::derive_key(pw.as_str(), &salt, &kdf)
                .map_err(|e| if is_en() { format!("Failed to derive attachment key: {e}") } else { format!("附件密钥派生失败：{e}") })?,
        )),
        _ => None,
    };
    Ok((key, mat.vault_path))
}

fn record_seen_snapshot(account_id: &str, path: &Path) {
    if let Some(snap) = kdbx::sync::snapshot(path) {
        lock_slot(&SEEN_FINGERPRINTS)
            .get_or_insert_with(HashMap::new)
            .insert(account_id.to_owned(), (snap.mtime_secs, snap.mtime_nanos, snap.size));
    }
}

/// 持久化导入的 KDBX 自定义图标并回写到条目 `custom_icon`（UUID 规范化防穿越）。
fn persist_and_attach_icons(
    vault_path: Option<&Path>,
    custom_icons: &[(String, Vec<u8>)],
    entry_icons: &HashMap<String, String>,
    items: &mut [keyvault_core::model::VaultItem],
) {
    if custom_icons.is_empty() {
        return;
    }
    let Some(vp) = vault_path else { return };
    let saved: Vec<String> = match crate::respack_store::for_vault(vp) {
        Some(pack) => {
            let mut out = Vec::new();
            for (raw_id, bytes) in custom_icons {
                if !bytes.is_empty()
                    && bytes.len() <= 2 * 1024 * 1024
                    && let Ok(canon) = uuid::Uuid::parse_str(raw_id.trim()).map(|u| u.to_string())
                    && pack.put(&format!("{}{canon}", keyvault_core::respack::NS_CUSTOM_ICONS), bytes).is_ok()
                {
                    out.push(canon);
                }
            }
            out
        }
        None => match IconSink::for_vault(vp).persist(custom_icons) {
            Ok(s) => s,
            Err(_) => return,
        },
    };
    let saved_set: std::collections::HashSet<&str> = saved.iter().map(String::as_str).collect();
    for item in items {
        if let Some(raw) = entry_icons.get(&item.id)
            && let Ok(canon) = uuid::Uuid::parse_str(raw.trim()).map(|u| u.to_string())
            && saved_set.contains(canon.as_str())
        {
            item.custom_icon = Some(canon);
        }
    }
}

/// 构造导出自定义图标读取回调（支持 KDBX UUID、SHA-256 PNG 与预设徽章）。
fn lookup_item_icon(vault_path: Option<&Path>, item: &keyvault_core::model::VaultItem) -> Option<Vec<u8>> {
    let (vp, icon_id) = (vault_path?, item.custom_icon.as_deref()?);
    IconSource::for_vault(vp).read(icon_id).or_else(|| crate::brand_icons::read_custom_icon_bytes(vp, icon_id))
}

/// 当前保险库是否含本地 KeePass 账户（供 `app_run.rs` 决定是否 30s 唤醒）。
pub fn has_kdbx_accounts(app: &KeyVaultApp) -> bool {
    app.vault.as_ref().is_some_and(|v| {
        v.accounts.iter().any(|a| matches!(&a.kind, AccountKind::Kdbx { file_path } if !file_path.trim().is_empty()))
    })
}

/// 运行时轮询（`app_run.rs::update` 每帧调用）：回填 `last_sync_at`、冲突入队与 30s 外部变更监测。
pub fn poll_runtime(app: &mut KeyVaultApp) {
    if app.locked {
        return;
    }
    let epoch = app.lock_epoch;
    let pending_ts: Vec<_> = {
        let mut q = lock_slot(&PENDING_SYNC_TS);
        q.drain(..).collect()
    };
    let mut dirty = false;
    if let Some(vault) = app.vault.as_mut() {
        for (ev_epoch, acc_id, ts) in pending_ts {
            if ev_epoch == epoch
                && let Some(acc) = vault.accounts.iter_mut().find(|a| a.id == acc_id)
            {
                acc.last_sync_at = Some(ts);
                acc.updated_at = ts;
                dirty = true;
            }
        }
    }
    if dirty && let Err(e) = app.save_vault() {
        app.toast_err(tr("保存失败"), e.to_string());
    }

    let pending_conflicts: Vec<_> = {
        let mut q = lock_slot(&PENDING_CONFLICTS);
        q.drain(..).collect()
    };
    let mut new_pairs = Vec::new();
    for (ev_epoch, pairs) in pending_conflicts {
        if ev_epoch == epoch {
            new_pairs.extend(pairs);
        }
    }
    if !new_pairs.is_empty() {
        let count = new_pairs.len();
        app.sync_conflicts.push_tagged("KeePass", new_pairs);
        let body = if is_en() { format!("{count} items changed on both sides; resolve in Conflict Center") } else { format!("{count} 条条目双端均已修改，请在冲突中心处理") };
        app.push_toast(ToastTone::Warning, tr("检测到 KeePass 同步冲突"), body);
    }

    let due = {
        let mut last = lock_slot(&LAST_EXT_CHECK);
        if last.map(|t| t.elapsed()).unwrap_or(Duration::MAX) >= EXT_CHECK_INTERVAL {
            *last = Some(Instant::now());
            true
        } else {
            false
        }
    };
    if !due {
        return;
    }
    let targets: Vec<(String, String, String)> = app
        .vault
        .as_ref()
        .map(|v| {
            v.accounts
                .iter()
                .filter_map(|a| match &a.kind {
                    AccountKind::Kdbx { file_path } if !file_path.trim().is_empty() => {
                        Some((a.id.clone(), a.label.clone(), file_path.clone()))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let mut toasts = Vec::new();
    {
        let mut seen_guard = lock_slot(&SEEN_FINGERPRINTS);
        let seen = seen_guard.get_or_insert_with(HashMap::new);
        for (id, label, file_path) in targets {
            if file_path.starts_with("http://") || file_path.starts_with("https://") || file_path.starts_with("s3://") {
                continue;
            }
            let path = Path::new(&file_path);
            let Some(snap) = kdbx::sync::snapshot(path) else { continue };
            let fp = (snap.mtime_secs, snap.mtime_nanos, snap.size);
            let prev_seen = seen.insert(id, fp);
            if prev_seen == Some(fp) {
                continue;
            }
            let sidecar_changed = kdbx::sync::load_state(&kdbx::sync::default_sidecar_path(path))
                .is_some_and(|prev| !prev.same_file(&snap));
            if prev_seen.is_some() || sidecar_changed {
                toasts.push((label, file_path));
            }
        }
    }
    for (label, file_path) in toasts {
        let body = if is_en() { format!("Account \"{label}\" file {file_path} changed externally. Click Sync to pull.") } else { format!("账户「{label}」的文件 {file_path} 已在外部更新，可点击同步拉取。") };
        app.push_toast(ToastTone::Info, tr("检测到 KeePass 文件外部变更"), body);
    }
}

// ===== 添加账户弹窗 KDBX 密钥文件辅助（供 `modals.rs` 调用）=====

/// 无条件轮询添加账户密钥文件选择器（`modals::render_all` 顶部调用）。
pub fn poll_add_keyfile(ui: &mut Ui<'_>) {
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_add_keyfile")
        && let Some(chosen) = paths.first().cloned()
    {
        *lock_slot(&ADD_KEYFILE) = Some(chosen);
    }
}

/// 清空添加账户草稿中的密钥文件。
pub fn clear_add_keyfile() {
    *lock_slot(&ADD_KEYFILE) = None;
}

/// 渲染添加账户弹窗中的 KDBX 文件路径、密码与密钥文件控件。
pub fn render_add_kdbx_fields(
    ui: &mut Ui<'_>,
    file_path: &mut String,
    password: &mut String,
    submitted: &mut bool,
    open_kdbx_picker: &mut bool,
) -> bool {
    field(ui, tr("文件路径"), |ui| {
        ui.row().w_fill().gap(8).children(|ui| {
            *submitted |= ui.text_input(file_path).placeholder("vault.kdbx").w_fill().response().submitted();
            if ui.button(tr("浏览")).outline().small().clicked() { *open_kdbx_picker = true; }
        });
    });
    field(ui, tr("主密码"), |ui| {
        *submitted |= ui.text_input(password).password().revealable()
            .placeholder(tr("导入用，用后即弃（可留空配合密钥文件）")).w_fill().response().submitted();
    });
    let mut clear_kf = false;
    let cur_kf = lock_slot(&ADD_KEYFILE).clone();
    field(ui, tr("密钥文件（可选）"), |ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            match &cur_kf {
                Some(p) => { ui.text(p.display().to_string()).text_sm().mono().truncate().w_fill(); }
                None => { ui.text(tr("不使用")).text_sm().muted().w_fill(); }
            }
            if ui.button(tr("选择…")).outline().small().clicked() {
                ui.show_file_dialog("pick_kdbx_add_keyfile", FileDialog::open_file().title(tr("选择密钥文件")));
            }
            if cur_kf.is_some() && ui.button(tr("清除")).ghost().small().clicked() { clear_kf = true; }
        });
    });
    if clear_kf {
        *lock_slot(&ADD_KEYFILE) = None;
    }
    ui.text(tr("创建时将尝试按主密码或密钥文件导入该 KeePass 文件的条目。")).text_sm().muted();
    file_path.trim().is_empty()
}

/// 发起新建 KDBX 账户时的后台全量导入（支持仅密钥文件 + 附件迁移 + 图标落盘）。
pub fn spawn_initial_import(app: &mut KeyVaultApp, account_id: &str, file_path: &str, password: &str) {
    let keyfile = lock_slot(&ADD_KEYFILE).take();
    let path = file_path.trim().to_owned();
    if path.is_empty() || (password.is_empty() && keyfile.is_none()) {
        return;
    }
    let Some(bus) = app.bus.clone() else {
        app.toast_err(tr("导入未发起"), tr("消息总线不可用"));
        return;
    };
    let password = SecretString::new(password.to_owned());
    let account_id = account_id.to_owned();
    let epoch = app.lock_epoch;
    let mat = attachment_key_material(app);
    let pack = crate::respack_store::active();
    bus.spawn(move |bus| {
        let result = (|| {
            let (key, vault_path) = match mat {
                Some(m) => {
                    let (k, vp) = resolve_key(m)?;
                    (k, Some(vp))
                }
                None => (None, None),
            };
            let sink = match (key.as_deref(), vault_path.as_ref()) {
                (Some(k), Some(vp)) => Some(AttachmentSink { vault_path: vp, key: k, pack: pack.as_deref() }),
                _ => None,
            };
            let mut imp = kdbx::import_kdbx_ex(
                Path::new(&path),
                (!password.is_empty()).then_some(password.as_str()),
                keyfile.as_deref(),
                sink.as_ref(),
            )
            .map_err(|e| e.to_string())?;
            persist_and_attach_icons(vault_path.as_deref(), &imp.custom_icons, &imp.entry_icons, &mut imp.items);
            record_seen_snapshot(&account_id, Path::new(&path));
            Ok((imp.label, imp.items, imp.folders))
        })();
        bus.send(AppMsg::KdbxImportDone { epoch, account_id, result: Box::new(result) });
    });
}

/// 记录一次导出请求。
pub fn request_export(account_id: &str, account_label: &str) {
    *lock_slot(&DRAFT) = Some(Draft {
        account_id: account_id.to_owned(),
        account_label: account_label.to_owned(),
        path: None,
        password: Zeroizing::new(String::new()),
        keyfile: None,
    });
}

/// 弹窗渲染总入口（`modals.rs::render_all` 每帧无条件调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if CLEAR_DIALOGS.swap(false, Ordering::AcqRel) {
        if lock_slot(&DRAFT).is_none() && ui.is_dialog_open("kdbx_export") { ui.close_dialog("kdbx_export"); }
        if lock_slot(&SYNC_DRAFT).is_none() && ui.is_dialog_open("kdbx_sync") { ui.close_dialog("kdbx_sync"); }
        if !app.modal_export_open && ui.is_dialog_open("export_backup") { ui.close_dialog("export_backup"); }
    }
    render_export(app, ui);
    render_sync(app, ui);
    backup::render(app, ui);
}

fn render_export(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_export_path")
        && let Some(chosen) = paths.first().cloned()
        && let Some(draft) = lock_slot(&DRAFT).as_mut()
    {
        draft.path = Some(chosen);
    }
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_export_keyfile")
        && let Some(chosen) = paths.first().cloned()
        && let Some(draft) = lock_slot(&DRAFT).as_mut()
    {
        draft.keyfile = Some(chosen);
    }
    let has_draft = lock_slot(&DRAFT).is_some();
    if has_draft && !ui.is_dialog_open("kdbx_export") { ui.open_dialog("kdbx_export"); }
    let mut close = false;
    let mut failed: Option<String> = None;

    if has_draft {
        let mut slot = lock_slot(&DRAFT);
        let Some(draft) = slot.as_mut() else { return };
        ui.dialog("kdbx_export").title(tr("导出 .kdbx4")).children(|ui| {
            let mut submitted = false;
            let mut auth_ok = false;
            ui.scroll().w_fill().h(320.0).scrollbar_gutter().pr(10).gap(10).children(|ui| {
                let desc = if is_en() { format!("Export all items of \"{}\" (incl. Trash, history, and attachments) to .kdbx4.", draft.account_label) } else { format!("将账户「{}」的全部条目（含回收站、历史与附件）导出为 .kdbx4。", draft.account_label) };
                ui.text(desc).text_sm().muted();
                field(ui, tr("导出路径"), |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        match &draft.path {
                            Some(p) => { ui.text(p.display().to_string()).text_sm().mono().truncate().w_fill(); }
                            None => { ui.text(tr("未选择")).text_sm().muted().w_fill(); }
                        }
                        if ui.button(tr("选择位置…")).outline().small().clicked() {
                            ui.show_file_dialog(
                                "pick_kdbx_export_path",
                                FileDialog::save_file().title(tr("选择 .kdbx4 导出位置")).file_name(dialog_file_name(&draft.account_label)),
                            );
                        }
                    });
                });
                field(ui, tr("加密口令"), |ui| {
                    submitted = ui.text_input(&mut draft.password).password().revealable()
                        .placeholder(tr("导出口令（选密钥文件时可留空）")).w_fill().response().submitted();
                });
                let check = validate_kdbx_auth(&draft.password, draft.keyfile.is_some());
                auth_ok = check.is_ok();
                if let Err(msg) = check { ui.alert(msg).warning(); }
                let mut clear_kf = false;
                field(ui, tr("密钥文件（可选）"), |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        match &draft.keyfile {
                            Some(p) => { ui.text(p.display().to_string()).text_sm().mono().truncate().w_fill(); }
                            None => { ui.text(tr("不使用（仅口令加密）")).text_sm().muted().w_fill(); }
                        }
                        if ui.button(tr("选择…")).outline().small().clicked() {
                            ui.show_file_dialog("pick_kdbx_export_keyfile", FileDialog::open_file().title(tr("选择密钥文件")));
                        }
                        if draft.keyfile.is_some() && ui.button(tr("清除")).ghost().small().clicked() { clear_kf = true; }
                    });
                });
                if clear_kf { draft.keyfile = None; }
            });
            let busy = busy::busy(KdbxOp::Export);
            let can_go = draft.path.is_some() && auth_ok && !busy;
            let (mut cancel, mut go) = (false, false);
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button(tr("取消")).outline().small().clicked();
                go = ui.button(tr(if busy { "导出中…" } else { "导出" })).primary().small()
                    .icon(IconName::Download).disabled(!can_go).clicked();
            });
            if submitted && can_go { go = true; }
            if cancel {
                close = true;
            } else if go {
                let Some(path) = draft.path.clone() else { return };
                let Some(bus) = app.bus.clone() else { failed = Some(tr("消息总线不可用").to_owned()); return };
                let Some(ticket) = busy::begin(KdbxOp::Export, app.lock_epoch) else { return };
                let password = draft.password.clone();
                let keyfile = draft.keyfile.clone();
                let mat = attachment_key_material(app);
                let pack = crate::respack_store::active();
                let vault = app.vault.as_ref().map(|v| Vault {
                    items: v.items.iter().filter(|i| i.account_id == draft.account_id).cloned().collect(),
                    folders: v.folders.clone(),
                    ..Default::default()
                });
                let (account_id, account_label) = (draft.account_id.clone(), draft.account_label.clone());
                close = true;
                bus.spawn(move |bus| {
                    let _guard = TicketGuard::new(KdbxOp::Export, ticket);
                    let result = (|| {
                        let vault = vault.as_ref().ok_or_else(|| "Database not opened".to_owned())?;
                        let (key, vault_path) = match mat {
                            Some(m) => {
                                let (k, vp) = resolve_key(m)?;
                                (k, Some(vp))
                            }
                            None => (None, None),
                        };
                        let att_src = match (key.as_deref(), vault_path.as_ref()) {
                            (Some(k), Some(vp)) => Some(AttachmentSource { vault_path: vp, key: k, pack: pack.as_deref() }),
                            _ => None,
                        };
                        let icon_lookup = |item: &keyvault_core::model::VaultItem| lookup_item_icon(vault_path.as_deref(), item);
                        let extras = ExportExtras { attachments: att_src.as_ref(), icon_lookup: Some(&icon_lookup) };
                        kdbx::export_kdbx_with_extras(&path, password.as_str(), keyfile.as_deref(), vault, &account_id, Some(&extras))
                            .map(|()| if is_en() { format!(".kdbx4 written: {} (account \"{account_label}\")", path.display()) } else { format!(".kdbx4 已写入：{}（账户「{account_label}」）", path.display()) })
                            .map_err(|e| e.to_string())
                    })();
                    bus.send(AppMsg::KdbxOpDone(result));
                });
            }
        });
        drop(slot);
    }
    if close {
        *lock_slot(&DRAFT) = None;
        ui.close_dialog("kdbx_export");
    }
    if let Some(err) = failed { app.toast_err(tr("导出失败"), err); }
    if ui.dialog_dismissed("kdbx_export") { *lock_slot(&DRAFT) = None; }
}

fn dialog_file_name(label: &str) -> String {
    let cleaned: String = label.chars()
        .map(|c| if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .collect();
    if cleaned.is_empty() { "keyvault.kdbx".to_owned() } else { format!("{cleaned}.kdbx") }
}

/// 记录一次同步请求（`accounts.rs` 调用）。
pub fn request_sync(account_id: &str) {
    *lock_slot(&SYNC_DRAFT) = Some(SyncDraft {
        account_id: account_id.to_owned(),
        password: Zeroizing::new(String::new()),
        keyfile: None,
        source: SyncSource::Local,
        remote_url: String::new(),
        remote_user: String::new(),
        remote_pass: Zeroizing::new(String::new()),
        remote_region: String::new(),
    });
}

fn render_sync(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_sync_keyfile")
        && let Some(chosen) = paths.first().cloned()
        && let Some(draft) = lock_slot(&SYNC_DRAFT).as_mut()
    {
        draft.keyfile = Some(chosen);
    }
    let Some(account_id) = lock_slot(&SYNC_DRAFT).as_ref().map(|d| d.account_id.clone()) else { return };
    let snapshot = app.vault.as_ref().and_then(|v| {
        v.accounts.iter().find(|a| a.id == account_id).and_then(|a| match &a.kind {
            AccountKind::Kdbx { file_path } => Some((a.label.clone(), file_path.clone())),
            _ => None,
        })
    });
    let Some((account_label, file_path)) = snapshot else {
        *lock_slot(&SYNC_DRAFT) = None;
        if ui.is_dialog_open("kdbx_sync") { ui.close_dialog("kdbx_sync"); }
        return;
    };
    if !ui.is_dialog_open("kdbx_sync") { ui.open_dialog("kdbx_sync"); }
    let (mut close, mut failed) = (false, None);
    {
        let mut slot = lock_slot(&SYNC_DRAFT);
        let Some(draft) = slot.as_mut() else { return };
        ui.dialog("kdbx_sync").title(tr("同步 KeePass 账户")).children(|ui| {
            let (mut submitted, mut auth_ok) = (false, false);
            ui.scroll().w_fill().h(380.0).scrollbar_gutter().pr(10).gap(10).children(|ui| {
                let desc = if is_en() { format!("Sync \"{account_label}\": 3-way merge, conflict detection, attachments & password history.") } else { format!("同步「{account_label}」：支持锚点 3-way 合并、冲突检测、附件与密码历史回写。") };
                ui.text(desc).text_sm().muted();
                // 存储源切换：本地文件 / WebDAV / S3。
                field(ui, tr("存储来源"), |ui| {
                    ui.row().gap(6).children(|ui| {
                        for (src, label) in [(SyncSource::Local, "本地文件"), (SyncSource::WebDav, "WebDAV"), (SyncSource::S3, "S3")] {
                            let active = draft.source == src;
                            ui.key(label, |ui| {
                                let hit = if active { ui.button(tr(label)).primary().small().clicked() } else { ui.button(tr(label)).outline().small().clicked() };
                                if hit { draft.source = src; }
                            });
                        }
                    });
                });
                if draft.source == SyncSource::Local {
                    field(ui, tr("本地路径"), |ui| { ui.text(&file_path).text_sm().mono().truncate().w_fill(); });
                } else {
                    let ph = if draft.source == SyncSource::WebDav { "https://dav.example.com/vault.kdbx" } else { "https://s3.example.com/bucket/vault.kdbx" };
                    field(ui, tr("远端地址"), |ui| { submitted |= ui.text_input(&mut draft.remote_url).placeholder(ph).w_fill().response().submitted(); });
                    field(ui, if draft.source == SyncSource::S3 { "Access Key" } else { tr("用户名") }, |ui| {
                        submitted |= ui.text_input(&mut draft.remote_user).w_fill().response().submitted();
                    });
                    field(ui, if draft.source == SyncSource::S3 { "Secret Key" } else { tr("密码") }, |ui| {
                        submitted |= ui.text_input(&mut draft.remote_pass).password().revealable().w_fill().response().submitted();
                    });
                    if draft.source == SyncSource::S3 {
                        field(ui, tr("区域"), |ui| { submitted |= ui.text_input(&mut draft.remote_region).placeholder("us-east-1").w_fill().response().submitted(); });
                    }
                }
                field(ui, tr("数据库口令"), |ui| {
                    submitted |= ui.text_input(&mut draft.password).password().revealable()
                        .placeholder(tr(".kdbx 主口令（选密钥文件时可留空）")).w_fill().response().submitted();
                });
                let check = validate_kdbx_auth(&draft.password, draft.keyfile.is_some());
                auth_ok = check.is_ok();
                if let Err(msg) = check { ui.alert(msg).warning(); }
                let mut clear_kf = false;
                field(ui, tr("密钥文件（可选）"), |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        match &draft.keyfile {
                            Some(p) => { ui.text(p.display().to_string()).text_sm().mono().truncate().w_fill(); }
                            None => { ui.text(tr("不使用（仅口令）")).text_sm().muted().w_fill(); }
                        }
                        if ui.button(tr("选择…")).outline().small().clicked() {
                            ui.show_file_dialog("pick_kdbx_sync_keyfile", FileDialog::open_file().title(tr("选择密钥文件")));
                        }
                        if draft.keyfile.is_some() && ui.button(tr("清除")).ghost().small().clicked() { clear_kf = true; }
                    });
                });
                if clear_kf { draft.keyfile = None; }
            });
            let remote_ok = match draft.source {
                SyncSource::Local => true,
                SyncSource::WebDav => !draft.remote_url.trim().is_empty(),
                SyncSource::S3 => !draft.remote_url.trim().is_empty() && !draft.remote_user.trim().is_empty() && !draft.remote_pass.is_empty(),
            };
            let busy = busy::busy(KdbxOp::Sync);
            let can_go = auth_ok && remote_ok && !busy;
            let (mut cancel, mut go) = (false, false);
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button(tr("取消")).outline().small().clicked();
                go = ui.button(tr(if busy { "同步中…" } else { "开始同步" })).primary().small()
                    .icon(IconName::Refresh).disabled(!can_go).clicked();
            });
            if submitted && can_go { go = true; }
            if cancel {
                close = true;
            } else if go {
                let Some(bus) = app.bus.clone() else { failed = Some(tr("消息总线不可用").to_owned()); return };
                let Some(ticket) = busy::begin(KdbxOp::Sync, app.lock_epoch) else { return };
                let epoch = app.lock_epoch;
                let password = SecretString::new(draft.password.as_str());
                let keyfile = draft.keyfile.clone();
                let source = draft.source;
                let remote_cfg = (source != SyncSource::Local).then(|| RemoteKdbxConfig {
                    kind: if source == SyncSource::S3 { RemoteKdbxKind::S3 } else { RemoteKdbxKind::WebDav },
                    url: draft.remote_url.trim().to_owned(),
                    username: draft.remote_user.trim().to_owned(),
                    password: (!draft.remote_pass.is_empty()).then(|| SecretString::new(draft.remote_pass.as_str())),
                    region: draft.remote_region.trim().to_owned(),
                });
                let path = PathBuf::from(&file_path);
                let (account_id, account_label) = (account_id.clone(), account_label.clone());
                let sync_mode = app.vault.as_ref().map_or(SyncMode::ReadOnly, |v| v.sync_mode(&account_id));
                let is_bi = sync_mode == SyncMode::Bidirectional;
                let vault = app.vault.as_ref().map(|v| Vault {
                    items: v.items.iter().filter(|i| !i.deleted && (is_bi || i.account_id == account_id)).cloned().collect(),
                    folders: v.folders.clone(),
                    ..Default::default()
                });
                let mat = attachment_key_material(app);
                let pack = crate::respack_store::active();
                close = true;
                bus.spawn(move |bus| {
                    let _guard = TicketGuard::new(KdbxOp::Sync, ticket);
                    let outcome = (|| {
                        let vault = vault.as_ref().ok_or_else(|| "Database not opened".to_owned())?;
                        let (key, vault_path) = match mat {
                            Some(m) => {
                                let (k, vp) = resolve_key(m)?;
                                (k, Some(vp))
                            }
                            None => (None, None),
                        };
                        let sink = match (key.as_deref(), vault_path.as_ref()) {
                            (Some(k), Some(vp)) => Some(AttachmentSink { vault_path: vp, key: k, pack: pack.as_deref() }),
                            _ => None,
                        };
                        let att_src = match (key.as_deref(), vault_path.as_ref()) {
                            (Some(k), Some(vp)) => Some(AttachmentSource { vault_path: vp, key: k, pack: pack.as_deref() }),
                            _ => None,
                        };
                        let icon_lookup = |item: &keyvault_core::model::VaultItem| lookup_item_icon(vault_path.as_deref(), item);
                        let extras = ExportExtras { attachments: att_src.as_ref(), icon_lookup: Some(&icon_lookup) };
                        let (sync_out, mut pulled, uploaded_note) = match remote_cfg.as_ref() {
                            Some(rcfg) => {
                                let sc = vault_path.as_ref().map(|vp| kdbx::remote_sidecar_path(vp, &account_id, &rcfg.url));
                                let (rem, pulled) = kdbx::sync_remote_kdbx(
                                    rcfg, password.as_str(), keyfile.as_deref(), vault, &account_id,
                                    sync_mode, is_bi, sc.as_deref(), sink.as_ref(), Some(&extras),
                                ).map_err(|e| e.to_string())?;
                                let note = tr(if rem.uploaded { "，已上传远端" } else if is_bi { "，远端无变更" } else { "，只读未上传" });
                                (rem.sync, pulled, note)
                            }
                            None => {
                                let (so, pulled) = kdbx::sync_kdbx_account_full(
                                    &path, password.as_str(), keyfile.as_deref(), vault, &account_id,
                                    sync_mode, is_bi, None, sink.as_ref(), Some(&extras),
                                ).map_err(|e| e.to_string())?;
                                record_seen_snapshot(&account_id, &path);
                                (so, pulled, "")
                            }
                        };
                        persist_and_attach_icons(vault_path.as_deref(), &pulled.custom_icons, &pulled.entry_icons, &mut pulled.items);
                        persist_and_attach_icons(vault_path.as_deref(), &pulled.custom_icons, &pulled.entry_icons, &mut pulled.updated_items);
                        Ok((sync_out, pulled, uploaded_note))
                    })();
                    match outcome {
                        Ok((out, mut pulled, uploaded_note)) => {
                            lock_slot(&PENDING_SYNC_TS).push((epoch, account_id.clone(), Utc::now()));
                            if !out.conflicts.is_empty() {
                                let pairs: Vec<ConflictPair> = out.conflicts.iter().map(|c| ConflictPair {
                                    local: c.local.clone(),
                                    remote: c.remote.clone(),
                                    mapping: CipherMapping {
                                        cipher_id: format!("kdbx:{}", c.local.id),
                                        revision_date: c.remote_modified_at,
                                        dirty: false,
                                    },
                                    remote_revision: c.remote_modified_at,
                                }).collect();
                                lock_slot(&PENDING_CONFLICTS).push((epoch, pairs));
                            }
                            let mut merged_items = std::mem::take(&mut pulled.items);
                            merged_items.extend(std::mem::take(&mut pulled.updated_items));
                            if !merged_items.is_empty() {
                                bus.send(AppMsg::KdbxImportDone {
                                    epoch,
                                    account_id: account_id.clone(),
                                    result: Box::new(Ok((pulled.label.clone(), merged_items, std::mem::take(&mut pulled.folders)))),
                                });
                            }
                            let text = if is_en() {
                                format!("\"{account_label}\" {} done: +{} / ~{} / {} conflicts{uploaded_note}", if is_bi { "two-way sync" } else { "read-only pull" }, out.pulled, out.updated, out.conflicts.len())
                            } else {
                                format!("「{account_label}」{}完成：新增 {} / 更新 {} / 冲突 {}{}", if is_bi { "双向同步" } else { "只读拉取" }, out.pulled, out.updated, out.conflicts.len(), uploaded_note)
                            };
                            bus.send(AppMsg::KdbxOpDone(Ok(text)));
                        }
                        Err(text) => bus.send(AppMsg::KdbxOpDone(Err(text))),
                    }
                });
            }
        });
        drop(slot);
    }
    if close {
        *lock_slot(&SYNC_DRAFT) = None;
        ui.close_dialog("kdbx_sync");
    }
    if let Some(err) = failed { app.toast_err(tr("同步失败"), err); }
    if ui.dialog_dismissed("kdbx_sync") { *lock_slot(&SYNC_DRAFT) = None; }
}

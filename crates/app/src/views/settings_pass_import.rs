//! 设置页「从 pass (password-store) 导入」卡片（Wave 10.5 Track 2A）。
//!
//! 接线点（由主流程统一挂接）：
//! - `crates/app/src/views/settings_import.rs` 顶部调用 [`poll_file_dialog`]，
//!   下方调用 [`render`]；
//! - `crates/app/src/app_security.rs::lock_now` 调用 [`clear_on_lock`]。
//!
//! 安全与性能纪律：
//! - 全部状态集中托管于模块级 [`STATE`]，零 `ui.local` 父作用域错配风险，
//!   且锁屏时 [`clear_on_lock`] 立即擦除口令 / 粘贴私钥 / 待消费结果；
//! - 默认目录 `~/.password-store/` 仅自动检测一次（点「重新检测」刷新），
//!   绝不在渲染帧遍历文件系统；
//! - 扫描与解密导入全部经 `app.bus` 后台线程执行，并以 `lock_epoch` +
//!   `LOCK_GEN` + `account_id` 校验防止迟到结果污染已锁或新解锁的库。

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Tone, Ui};
use keyvault_core::model::ItemKind;
use zeroize::Zeroizing;

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::i18n::{is_en, tr};
use crate::pass_import::{self, PassImportSummary};
use crate::theme::card_style;

/// 文件对话框 key（`settings_import::render` 顶部无条件轮询）。
const PICK_PASS_DIR: &str = "pick_pass_dir";

/// 锁定清理代际（`clear_on_lock` 递增，丢弃全部在途结果）。
static LOCK_GEN: AtomicU64 = AtomicU64::new(0);

/// 模块级运行时状态（`clear_on_lock` 置 `None`，即刻释放并擦除敏感缓冲）。
static STATE: Mutex<Option<PassImportRuntime>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum KeySource {
    #[default]
    VaultItem,
    PasteArmor,
}

struct PendingResult {
    epoch: u64,
    lock_gen: u64,
    account_id: String,
    result: Result<PassImportSummary, String>,
}

struct PendingScan {
    lock_gen: u64,
    dir: PathBuf,
    count: usize,
}

#[derive(Default)]
struct PassImportRuntime {
    epoch: u64,
    detected_once: bool,
    detected_dir: Option<PathBuf>,
    selected_dir: Option<PathBuf>,
    cached_count: usize,
    scanning: bool,
    busy: bool,
    key_source: KeySource,
    selected_gpg_id: String,
    passphrase: Zeroizing<String>,
    pasted_secret: Zeroizing<String>,
    last_summary: Option<String>,
    pending_scan: Option<PendingScan>,
    pending_result: Option<PendingResult>,
}

/// 跨帧 UI 快照（渲染期间不持有 [`STATE`] 锁）。
struct UiSnapshot {
    lock_gen: u64,
    active_dir: Option<PathBuf>,
    cached_count: usize,
    scanning: bool,
    busy: bool,
    key_source: KeySource,
    selected_gpg_id: String,
    passphrase: Zeroizing<String>,
    pasted_secret: Zeroizing<String>,
    last_summary: Option<String>,
}

/// 锁定清理钩子：推进代际并清空口令 / 私钥 / 缓存目录 / 在途结果 / busy。
pub fn clear_on_lock() {
    LOCK_GEN.fetch_add(1, Ordering::AcqRel);
    *STATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 文件对话框结果无条件轮询（由 `settings_import::render` 顶部每帧调用）。
pub fn poll_file_dialog(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let Some(paths) = ui.file_dialog_result(PICK_PASS_DIR) else {
        return;
    };
    let Some(dir) = paths.first().cloned() else {
        return;
    };
    {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let rt = guard.get_or_insert_with(PassImportRuntime::default);
        rt.epoch = app.lock_epoch;
        rt.detected_once = true;
        rt.selected_dir = Some(dir.clone());
        rt.cached_count = 0;
    }
    start_count_scan(app, dir);
}

/// 卡片渲染（由 `settings_import::render` 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    sync_epoch_and_detect_once(app);
    drain_pending_scan();
    drain_pending_result(app);

    let locked = app.locked || app.vault.is_none();
    let gpg_options: Vec<(String, String)> = app
        .vault
        .as_ref()
        .map(|vault| {
            vault
                .items
                .iter()
                .filter_map(|item| {
                    if item.deleted {
                        return None;
                    }
                    let ItemKind::GpgKey(data) = &item.kind else {
                        return None;
                    };
                    if data.private_pem.is_empty() {
                        return None;
                    }
                    let suffix = if data.fingerprint.len() >= 8 {
                        &data.fingerprint[data.fingerprint.len() - 8..]
                    } else {
                        data.fingerprint.as_str()
                    };
                    let label = if suffix.is_empty() {
                        item.name.clone()
                    } else {
                        format!("{} ({suffix})", item.name)
                    };
                    Some((item.id.clone(), label))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut snap = take_snapshot();
    if snap.key_source == KeySource::VaultItem
        && (snap.selected_gpg_id.is_empty()
            || !gpg_options.iter().any(|(id, _)| id == &snap.selected_gpg_id))
        && let Some((first_id, _)) = gpg_options.first()
    {
        snap.selected_gpg_id = first_id.clone();
    }

    let has_key = match snap.key_source {
        KeySource::VaultItem => {
            !snap.selected_gpg_id.is_empty()
                && gpg_options.iter().any(|(id, _)| id == &snap.selected_gpg_id)
        }
        KeySource::PasteArmor => !snap.pasted_secret.trim().is_empty(),
    };
    let can_import = !locked && !snap.busy && snap.active_dir.is_some() && has_key;

    let mut want_redetect = false;
    let mut want_pick_dir = false;
    let mut want_import = false;

    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("从 pass (password-store) 导入"));
        ui.text(tr("自动探测 ~/.password-store/（或 $PASSWORD_STORE_DIR），也支持手动选择目录；使用纯 Rust rPGP 在后台解密 .gpg 文件并导入主账户，不依赖系统 gpg。"))
        .text_sm()
        .muted();

        // 目录行。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            if let Some(dir) = &snap.active_dir {
                ui.text(dir.display().to_string())
                    .text_sm()
                    .mono()
                    .truncate()
                    .w_fill();
                if snap.scanning {
                    ui.badge(tr("扫描中…")).tone(Tone::Neutral);
                } else {
                    ui.badge(if is_en() { format!("{} .gpg files", snap.cached_count) } else { format!("{} 个 .gpg", snap.cached_count) }).success();
                }
            } else {
                ui.text(tr("未检测到默认 password-store 目录（可手动选择）"))
                    .text_sm()
                    .muted()
                    .w_fill();
                ui.badge(tr("未发现")).tone(Tone::Warning);
            }
            if ui
                .button(tr("重新检测"))
                .outline()
                .small()
                .icon(IconName::Refresh)
                .disabled(snap.busy)
                .clicked()
            {
                want_redetect = true;
            }
            if ui
                .button(tr("手动选择目录"))
                .outline()
                .small()
                .icon(IconName::FolderOpen)
                .disabled(snap.busy)
                .clicked()
            {
                want_pick_dir = true;
            }
        });

        // 私钥来源切换。
        ui.segmented(&mut snap.key_source).children(|group| {
            group.item(KeySource::VaultItem, tr("库内 GPG 密钥"));
            group.item(KeySource::PasteArmor, tr("粘贴私钥 Armor"));
        });

        match snap.key_source {
            KeySource::VaultItem => {
                if gpg_options.is_empty() {
                    ui.text(tr("当前保险库暂无含私钥的 GPG 密钥条目，可切换至「粘贴私钥 Armor」。"))
                    .text_sm()
                    .muted();
                } else {
                    ui.select(&mut snap.selected_gpg_id, &gpg_options).w_fill();
                }
            }
            KeySource::PasteArmor => {
                // 注意：CPUI 0.4.3 中 textarea 的 .password() 会强制单行并压平换行，
                // 会破坏 PGP 私钥 Armor 头尾与校验行；此处保留多行明文框（锁定时 Zeroizing 擦除）。
                ui.textarea(&mut snap.pasted_secret)
                    .placeholder("-----BEGIN PGP PRIVATE KEY BLOCK-----")
                    .h(88)
                    .w_fill()
                    .mono();
            }
        }

        // 口令输入。
        let mut submitted = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("私钥口令")).text_sm().muted().w(80);
            submitted = ui
                .text_input(&mut snap.passphrase)
                .password()
                .revealable()
                .placeholder(tr("无口令私钥可留空"))
                .w_fill()
                .response()
                .submitted();
        });

        // 操作行。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            if snap.busy {
                ui.spinner();
                ui.text(tr("正在后台解密导入…")).text_sm().muted().w_fill();
            } else if let Some(summary) = &snap.last_summary {
                ui.text(summary).text_sm().muted().truncate().w_fill();
            } else if locked {
                ui.text(tr("保险库未解锁：解锁后即可导入。")).text_sm().muted().w_fill();
            } else {
                ui.text(tr("支持目录层级转为文件夹，单文件失败不中止整批。"))
                    .text_sm()
                    .muted()
                    .w_fill();
            }
            if ui
                .button(tr("开始导入"))
                .primary()
                .small()
                .icon(IconName::Download)
                .disabled(!can_import)
                .clicked()
                || (submitted && can_import)
            {
                want_import = true;
            }
        });
    });

    // 写回 UI 编辑态（仅当期间未发生 clear_on_lock）。
    write_back_snapshot(snap);

    if want_pick_dir {
        ui.show_file_dialog(
            PICK_PASS_DIR,
            FileDialog::open_folder().title(tr("选择 password-store 目录")),
        );
    }
    if want_redetect {
        let found = pass_import::default_pass_dir();
        {
            let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
            let rt = guard.get_or_insert_with(PassImportRuntime::default);
            rt.detected_once = true;
            rt.detected_dir = found.clone();
            rt.selected_dir = found.clone();
            rt.cached_count = 0;
            rt.scanning = false;
        }
        if let Some(dir) = found {
            start_count_scan(app, dir);
        }
    }
    if want_import {
        start_import(app);
    }
}

fn sync_epoch_and_detect_once(app: &KeyVaultApp) {
    let mut scan_target: Option<PathBuf> = None;
    {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let rt = guard.get_or_insert_with(PassImportRuntime::default);
        if rt.epoch != app.lock_epoch {
            // 锁定纪元变化时擦除全部敏感输入与旧结果。
            rt.epoch = app.lock_epoch;
            rt.passphrase = Zeroizing::default();
            rt.pasted_secret = Zeroizing::default();
            rt.pending_result = None;
            rt.last_summary = None;
            rt.busy = false;
            rt.selected_gpg_id.clear();
        }
        if !rt.detected_once {
            rt.detected_once = true;
            let found = pass_import::default_pass_dir();
            rt.detected_dir = found.clone();
            if rt.selected_dir.is_none() {
                rt.selected_dir = found.clone();
            }
            scan_target = rt.selected_dir.clone();
        }
    }
    if let Some(dir) = scan_target {
        start_count_scan(app, dir);
    }
}

fn start_count_scan(app: &KeyVaultApp, dir: PathBuf) {
    let lock_gen = LOCK_GEN.load(Ordering::Acquire);
    let Some(bus) = app.bus.clone() else {
        // 无后台总线（如无头测试）：直接同步计数一次（仍受深度/数量上限保护）。
        let count = pass_import::scan_pass_dir(&dir).len();
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if LOCK_GEN.load(Ordering::Acquire) == lock_gen
            && let Some(rt) = guard.as_mut()
            && rt.selected_dir.as_ref() == Some(&dir)
        {
            rt.cached_count = count;
            rt.scanning = false;
        }
        return;
    };
    {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let rt = guard.get_or_insert_with(PassImportRuntime::default);
        rt.scanning = true;
    }
    bus.spawn(move |bus| {
        let count = pass_import::scan_pass_dir(&dir).len();
        if LOCK_GEN.load(Ordering::Acquire) == lock_gen {
            let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rt) = guard.as_mut() {
                rt.pending_scan = Some(PendingScan {
                    lock_gen,
                    dir,
                    count,
                });
            }
            // 仅借用无副作用的消息唤醒主循环重绘。
            bus.send(AppMsg::Redraw);
        }
    });
}

fn drain_pending_scan() {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rt) = guard.as_mut() else {
        return;
    };
    let Some(scan) = rt.pending_scan.take() else {
        return;
    };
    if scan.lock_gen == LOCK_GEN.load(Ordering::Acquire)
        && rt.selected_dir.as_ref() == Some(&scan.dir)
    {
        rt.cached_count = scan.count;
        rt.scanning = false;
    }
}

fn drain_pending_result(app: &mut KeyVaultApp) {
    let pending = {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rt) = guard.as_mut() else {
            return;
        };
        let Some(pending) = rt.pending_result.take() else {
            return;
        };
        rt.busy = false;
        pending
    };

    if pending.lock_gen != LOCK_GEN.load(Ordering::Acquire)
        || app.stale_cloud_report_ignored(pending.epoch)
    {
        return;
    }

    match pending.result {
        Ok(summary) => {
            let exists = app
                .vault
                .as_ref()
                .is_some_and(|v| v.accounts.iter().any(|a| a.id == pending.account_id));
            if !exists {
                app.toast_err(tr("Pass 导入已忽略"), tr("目标账户已不存在"));
                return;
            }
            let failed_count = summary.failed.len();
            let first_err = summary.failed.first().cloned();
            let truncated = summary.truncated;
            let Some(vault) = app.vault.as_mut() else {
                return;
            };
            let res = pass_import::merge_pass_import(vault, summary);
            if let Err(e) = app.save_vault() {
                app.toast_err(tr("Pass 导入保存失败"), e.to_string());
                return;
            }
            app.refresh_watchtower();
            let mut parts = vec![if is_en() {
                format!("Added {} items and {} folders", res.added_items, res.added_folders)
            } else {
                format!("新增 {} 条条目、{} 个文件夹", res.added_items, res.added_folders)
            }];
            if res.skipped_duplicates > 0 {
                parts.push(if is_en() {
                    format!("skipped {} duplicates", res.skipped_duplicates)
                } else {
                    format!("跳过 {} 个重复条目", res.skipped_duplicates)
                });
            }
            if failed_count > 0 {
                if let Some((file, err)) = first_err {
                    parts.push(if is_en() {
                        format!("{failed_count} failed (first: {file}: {err})")
                    } else {
                        format!("失败 {failed_count} 条（首条：{file}: {err}）")
                    });
                } else {
                    parts.push(if is_en() {
                        format!("{failed_count} failed")
                    } else {
                        format!("失败 {failed_count} 条")
                    });
                }
            }
            let mut msg = parts.join(if is_en() { "; " } else { "；" });
            if truncated {
                msg.push_str(tr("（目录触发上限截断）"));
            }
            {
                let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rt) = guard.as_mut() {
                    rt.last_summary = Some(if is_en() { format!("Last import: {msg}") } else { format!("上次导入：{msg}") });
                }
            }
            app.toast_ok(tr("Pass 导入完成"), msg);
        }
        Err(err) => {
            {
                let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rt) = guard.as_mut() {
                    rt.last_summary = Some(if is_en() { format!("Import failed: {err}") } else { format!("导入失败：{err}") });
                }
            }
            app.toast_err(tr("Pass 导入失败"), err);
        }
    }
}

fn start_import(app: &mut KeyVaultApp) {
    let Some(account_id) = app
        .vault
        .as_ref()
        .and_then(|v| v.primary_account().map(|a| a.id.clone()))
    else {
        app.toast_err(tr("无法导入"), tr("保险库未解锁或没有任何账户"));
        return;
    };
    let Some(bus) = app.bus.clone() else {
        app.toast_err(tr("无法导入"), tr("后台任务总线尚未就绪"));
        return;
    };

    let (dir, key_source, selected_gpg_id, pasted_secret, passphrase) = {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let rt = guard.get_or_insert_with(PassImportRuntime::default);
        if rt.busy {
            return;
        }
        let Some(dir) = rt.selected_dir.clone() else {
            app.toast_err(tr("无法导入"), tr("请先选择 password-store 目录"));
            return;
        };
        let pw = (!rt.passphrase.is_empty()).then(|| rt.passphrase.clone());
        (
            dir,
            rt.key_source,
            rt.selected_gpg_id.clone(),
            rt.pasted_secret.clone(),
            pw,
        )
    };

    let armored_secret: Zeroizing<String> = match key_source {
        KeySource::VaultItem => {
            let found = app.vault.as_ref().and_then(|v| {
                v.items.iter().find_map(|item| {
                    if item.deleted || item.id != selected_gpg_id {
                        return None;
                    }
                    match &item.kind {
                        ItemKind::GpgKey(data) if !data.private_pem.is_empty() => {
                            Some(Zeroizing::new(data.private_pem.as_str().to_owned()))
                        }
                        _ => None,
                    }
                })
            });
            match found {
                Some(pem) => pem,
                None => {
                    app.toast_err(tr("无法导入"), tr("所选 GPG 密钥条目不存在或不含私钥"));
                    return;
                }
            }
        }
        KeySource::PasteArmor => {
            if pasted_secret.trim().is_empty() {
                app.toast_err(tr("无法导入"), tr("请先粘贴 GPG 私钥 Armor"));
                return;
            }
            pasted_secret
        }
    };

    let epoch = app.lock_epoch;
    let lock_gen = LOCK_GEN.load(Ordering::Acquire);
    {
        let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let rt = guard.get_or_insert_with(PassImportRuntime::default);
        rt.busy = true;
    }

    let msg_secret = armored_secret;
    let msg_pw = passphrase;
    bus.spawn(move |bus| {
        let result = pass_import::import_pass_dir(
            &dir,
            &msg_secret,
            msg_pw.as_ref().map(|p| p.as_str()),
            &account_id,
        );
        if LOCK_GEN.load(Ordering::Acquire) == lock_gen {
            let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rt) = guard.as_mut() {
                rt.pending_result = Some(PendingResult {
                    epoch,
                    lock_gen,
                    account_id,
                    result,
                });
            }
            bus.send(AppMsg::Redraw);
        }
    });
}

fn take_snapshot() -> UiSnapshot {
    let lock_gen = LOCK_GEN.load(Ordering::Acquire);
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let rt = guard.get_or_insert_with(PassImportRuntime::default);
    UiSnapshot {
        lock_gen,
        active_dir: rt.selected_dir.clone(),
        cached_count: rt.cached_count,
        scanning: rt.scanning,
        busy: rt.busy,
        key_source: rt.key_source,
        selected_gpg_id: rt.selected_gpg_id.clone(),
        passphrase: rt.passphrase.clone(),
        pasted_secret: rt.pasted_secret.clone(),
        last_summary: rt.last_summary.clone(),
    }
}

fn write_back_snapshot(snap: UiSnapshot) {
    if LOCK_GEN.load(Ordering::Acquire) != snap.lock_gen {
        return;
    }
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let Some(rt) = guard.as_mut() else {
        return;
    };
    rt.key_source = snap.key_source;
    rt.selected_gpg_id = snap.selected_gpg_id;
    rt.passphrase = snap.passphrase;
    rt.pasted_secret = snap.pasted_secret;
}

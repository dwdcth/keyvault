//! 加密备份弹窗（Wave 8 自 `modals.rs` 迁入 `modals_kdbx.rs`，Wave 10 审查
//! 再拆出控行数红线；经 `#[path]` 挂载为 `modals_kdbx::backup`）。
//!
//! 口令 + save_file 保存位置（未选走默认路径）→ `export_encrypted_backup`
//! 后台执行（Argon2id 派生卸载），结果经 `BackupExported` Toast；
//! busy 门控防重复触发。`app.modal_export_password` 草稿归 `app.rs`
//! （主控管辖），本模块不复制。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Ui};

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::i18n::tr;
use crate::views::modals::field;

// 备份弹窗必须设置非空口令（无密钥文件分支）。
fn validate_export_password(pw: &str) -> Result<(), &'static str> {
    super::validate_kdbx_auth(pw, false)
}

/// 备份保存路径草稿槽（`None` = 未选择 → 提交时用默认路径）。
static BACKUP_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

/// 加密备份导出在途标志（busy 门控；`BackupExported` 到达时复位）。
static BACKUP_BUSY: AtomicBool = AtomicBool::new(false);

/// `AppMsg::BackupExported` 到达时复位备份 busy（app_run.rs 调用；
/// 经 `modals_kdbx::on_backup_op_done` 再导出维持既有路径）。
pub fn on_backup_op_done() {
    BACKUP_BUSY.store(false, Ordering::Release);
}

/// 锁定清理：清空备份路径草稿（`modals_kdbx::clear_on_lock` 调用）。
pub fn clear_path() {
    *lock_backup_path() = None;
}

/// 备份默认文件名（保险库同目录，时间戳防覆盖）。
fn default_backup_path(app: &KeyVaultApp) -> Option<PathBuf> {
    app.vault_path.parent().map(|dir| {
        dir.join(format!(
            "keyvault-backup-{}.kvbak",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        ))
    })
}

/// 备份弹窗渲染入口（`modals_kdbx::render` 每帧调用）：口令 + 保存位置
/// （`save_file` 对话框）→ 后台导出 `.kvbak`。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_backup(app, ui);
}

/// 加密备份弹窗（key = "export_backup"）：口令 + 保存位置（`save_file`
/// 对话框，Wave 8：不再无声写死保险库同目录）→ 后台导出 `.kvbak`。
fn render_backup(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 一次性触发器 + 文件对话框结果轮询（每帧、无条件）。
    if app.modal_export_open {
        app.modal_export_open = false;
        ui.open_dialog("export_backup");
    }
    if let Some(paths) = ui.file_dialog_result("pick_backup_path")
        && let Some(chosen) = paths.first().cloned() {
            *lock_backup_path() = Some(chosen);
        }

    ui.dialog("export_backup")
        .title(tr("创建加密备份"))
        .children(|ui| {
            ui.text(tr("备份将用 Argon2id 派生密钥 + XChaCha20-Poly1305 加密，可离线保管。备份包含完整保险库数据（含已记住的 Bitwarden 登录密码），请妥善保管备份口令。"))
                .text_sm()
                .muted();
            let mut submitted = false;
            field(ui, tr("备份口令"), |ui| {
                submitted = ui
                    .text_input(&mut app.modal_export_password)
                    .password()
                    .revealable()
                    .placeholder(tr("输入备份口令"))
                    .w_fill()
                    .response()
                    .submitted();
            });

            // 保存位置（save_file；未选择时提交走默认路径）。
            let chosen = lock_backup_path().clone();
            let shown = chosen
                .clone()
                .or_else(|| default_backup_path(app));
            field(ui, tr("保存位置"), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    match shown.as_ref() {
                        Some(p) => {
                            ui.text(p.display().to_string())
                                .text_sm()
                                .mono()
                                .truncate()
                                .w_fill();
                        }
                        None => {
                            ui.text(tr("无法确定默认路径")).text_sm().muted().w_fill();
                        }
                    }
                    if ui.button(tr("选择位置…")).outline().small().clicked() {
                        ui.show_file_dialog(
                            "pick_backup_path",
                            FileDialog::save_file()
                                .title(tr("选择备份保存位置"))
                                .file_name("keyvault-backup.kvbak"),
                        );
                    }
                });
            });

            let pw_check = validate_export_password(&app.modal_export_password);
            if let Err(msg) = pw_check {
                ui.alert(msg).warning();
            }
            let busy = BACKUP_BUSY.load(Ordering::Acquire);
            let can_go = pw_check.is_ok() && !busy;
            let mut cancel = false;
            let mut go = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button(tr("取消")).outline().small().clicked();
                go = ui
                    .button(tr(if busy { "加密中…" } else { "创建备份" }))
                    .primary()
                    .small()
                    .icon(IconName::Lock)
                    .disabled(!can_go)
                    .clicked();
            });
            if submitted && can_go {
                go = true;
            }

            if cancel {
                app.modal_export_password.clear();
                ui.close_dialog("export_backup");
            } else if go {
                // Wave 8：Argon2id 派生 + 加密卸载到 UiBus 后台线程，
                // 结果经 `BackupExported` Toast；口令随闭包移交即从 UI 态清除。
                let Some(bus) = app.bus.clone() else {
                    app.toast_err(tr("备份失败"), tr("消息总线不可用"));
                    return;
                };
                let password = app.modal_export_password.clone();
                app.modal_export_password.clear();
                let path = chosen
                    .or_else(|| default_backup_path(app))
                    .or_else(|| app.vault_path.parent().map(|d| d.join("keyvault-backup.kvbak")));
                let Some(path) = path else {
                    app.toast_err(tr("备份失败"), tr("无法确定备份路径"));
                    return;
                };
                let vault = app.vault.clone();
                if BACKUP_BUSY.swap(true, Ordering::AcqRel) {
                    return; // 纯防御（按钮已门控）。
                }
                ui.close_dialog("export_backup");
                bus.spawn(move |bus| {
                    let result = match vault.as_ref() {
                        Some(vault) => {
                            match keyvault_core::export::export_encrypted_backup(vault, &password) {
                                Ok(text) => std::fs::write(&path, text)
                                    .map_err(|e| keyvault_core::CoreError::Io(e).to_string())
                                    .map(|()| path.display().to_string()),
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        None => Err(tr("保险库未解锁").to_owned()),
                    };
                    bus.send(AppMsg::BackupExported(result));
                });
            }
        });
    // Esc / 遮罩关闭 → 清口令（路径草稿保留，重开沿用）。
    if ui.dialog_dismissed("export_backup") {
        app.modal_export_password.clear();
    }
}

/// 取备份路径草稿槽锁（中毒恢复）。
fn lock_backup_path() -> std::sync::MutexGuard<'static, Option<PathBuf>> {
    BACKUP_PATH.lock().unwrap_or_else(|e| e.into_inner())
}

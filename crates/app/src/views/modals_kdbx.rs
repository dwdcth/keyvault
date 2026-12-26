//! KeePass `.kdbx4` 导出弹窗（Wave 7 Track A）+ 加密备份弹窗（Wave 8
//! Track B 自 `modals.rs` 迁入，控行数红线）。
//!
//! 入口：账户页 KeePass 账户卡片「导出 .kdbx4」按钮 → [`request_export`]
//! 置位模块级草稿槽（`app.rs` 行数红线下的跨帧状态方案，同 `attachments.rs`
//! 的 pending 槽模式）→ [`render_export`]（`modals.rs::render_all` 每帧
//! 无条件挂载）打开 `kdbx_export` 弹窗，收集导出路径（save_file 文件
//! 对话框）与加密口令（必填），确认后把 `keyvault_core::kdbx::export_kdbx`
//! 卸载到 UiBus 后台线程（Wave 8），结果经 `KdbxOpDone` Toast。
//!
//! 加密备份弹窗（`render_backup`，key = "export_backup"）：口令 + save_file
//! 保存位置（未选走默认路径）→ `export_encrypted_backup` 后台执行（Wave 8
//! 卸载 Argon2id 派生），结果经 `BackupExported` Toast；busy 门控防重复触发。
//!
//! 铁律：
//! - `ui.file_dialog_result`（`pick_kdbx_export_path` / `pick_backup_path`）
//!   在 `render` 顶部**每帧无条件**轮询（绝不在按钮分支内）；
//! - `ui.dialog` 每帧无条件声明（无草稿时零成本返回）；
//!   Esc / 遮罩关闭经 `dialog_dismissed` 清理草稿；
//! - 空口令不调用导出（inline 校验提示 + 确认按钮禁用）。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Ui};

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::views::modals::field;

/// 导出草稿（存在即弹窗打开；覆盖式单槽）。
struct Draft {
    /// KeePass 账户 ID（导出条目过滤依据）。
    account_id: String,
    /// 账户显示名（弹窗回显）。
    account_label: String,
    /// 已选导出路径（未选 → `None`）。
    path: Option<PathBuf>,
    /// 加密口令（提交时必填非空）。
    password: String,
}

/// 草稿槽（模块级 `static Mutex`：UI 单线程使用，Mutex 仅取安全内部可变性）。
static DRAFT: Mutex<Option<Draft>> = Mutex::new(None);

/// `.kdbx4` 导出在途标志（busy 门控；`KdbxOpDone` 到达时复位）。
static EXPORT_BUSY: AtomicBool = AtomicBool::new(false);

/// 加密备份导出在途标志（busy 门控；`BackupExported` 到达时复位）。
static BACKUP_BUSY: AtomicBool = AtomicBool::new(false);

/// 锁屏后需在下帧关闭残留对话框的标志（`clear_on_lock` 置位）。
static CLEAR_DIALOGS: AtomicBool = AtomicBool::new(false);

/// 锁定清理钩子（`app_security::lock_now` 调用）：清空草稿口令与备份路径，
/// 并在下帧关闭残留的导出 / 备份弹窗，避免解锁后自动重开或残留口令。
pub fn clear_on_lock() {
    if let Some(mut draft) = lock_draft().take() {
        draft.password.clear();
    }
    *lock_backup_path() = None;
    CLEAR_DIALOGS.store(true, Ordering::Release);
}

/// 导出 / 备份口令统一校验：拒绝空 / 全空白以及首尾空白字符。
fn validate_export_password(pw: &str) -> Result<(), &'static str> {
    if pw.trim().is_empty() {
        Err("口令必填：不能留空或仅含空白字符。")
    } else if pw != pw.trim() {
        Err("口令不能包含首尾空白字符，请检查后重试。")
    } else {
        Ok(())
    }
}

/// `AppMsg::KdbxOpDone` 到达时复位导出 busy（app_run.rs 调用）。
pub fn on_kdbx_op_done() {
    EXPORT_BUSY.store(false, Ordering::Release);
}

/// `AppMsg::BackupExported` 到达时复位备份 busy（app_run.rs 调用）。
pub fn on_backup_op_done() {
    BACKUP_BUSY.store(false, Ordering::Release);
}

/// 锁中毒仍可用（与 `attachments.rs` 同款纪律，绝不在 UI 线程 panic）。
fn lock_draft() -> std::sync::MutexGuard<'static, Option<Draft>> {
    DRAFT.lock().unwrap_or_else(|e| e.into_inner())
}

/// 记录一次导出请求（账户页 KeePass 卡片按钮调用；覆盖未完成的旧草稿）。
pub fn request_export(account_id: &str, account_label: &str) {
    *lock_draft() = Some(Draft {
        account_id: account_id.to_owned(),
        account_label: account_label.to_owned(),
        path: None,
        password: String::new(),
    });
}

/// 弹窗渲染（`modals.rs::render_all` 每帧无条件调用；无草稿时只做对话框轮询）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if CLEAR_DIALOGS.swap(false, Ordering::AcqRel) {
        if lock_draft().is_none() && ui.is_dialog_open("kdbx_export") {
            ui.close_dialog("kdbx_export");
        }
        if !app.modal_export_open && ui.is_dialog_open("export_backup") {
            ui.close_dialog("export_backup");
        }
    }
    render_export(app, ui);
    render_backup(app, ui);
}

/// `.kdbx4` 导出弹窗主体（Wave 8 从 `render` 拆出）。
fn render_export(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框结果轮询（每帧、无条件、任何按钮分支之前）=====
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_export_path")
        && let Some(chosen) = paths.first().cloned()
        && let Some(draft) = lock_draft().as_mut()
    {
        draft.path = Some(chosen);
    }

    let has_draft = lock_draft().is_some();
    // Option 持有型触发器：草稿存在但弹窗未开 → 打开（避免每帧重复 open）。
    if has_draft && !ui.is_dialog_open("kdbx_export") {
        ui.open_dialog("kdbx_export");
    }

    // 导出结果（owned，锁外统一 Toast / 收口）。
    let mut close = false;
    let mut failed: Option<String> = None;

    if has_draft {
        let mut slot = lock_draft();
        let Some(draft) = slot.as_mut() else {
            return;
        };
        ui.dialog("kdbx_export").title("导出 .kdbx4").children(|ui| {
            ui.text(format!(
                "将账户「{}」的全部条目（含回收站）导出为独立 .kdbx4 数据库。",
                draft.account_label
            ))
            .text_sm()
            .muted();

            // 导出路径（save_file 对话框 + 模块级草稿槽）。
            field(ui, "导出路径", |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    match &draft.path {
                        Some(p) => {
                            ui.text(p.display().to_string())
                                .text_sm()
                                .mono()
                                .truncate()
                                .w_fill();
                        }
                        None => {
                            ui.text("未选择").text_sm().muted().w_fill();
                        }
                    }
                    if ui.button("选择位置…").outline().small().clicked() {
                        ui.show_file_dialog(
                            "pick_kdbx_export_path",
                            FileDialog::save_file()
                                .title("选择 .kdbx4 导出位置")
                                .file_name(dialog_file_name(&draft.account_label)),
                        );
                    }
                });
            });

            // 加密口令（空口令给出校验提示并禁用确认，绝不调用导出；回车提交）。
            let mut submitted = false;
            field(ui, "加密口令", |ui| {
                submitted = ui
                    .text_input(&mut draft.password)
                    .password()
                    .revealable()
                    .placeholder("导出文件的加密口令（必填）")
                    .w_fill()
                    .response()
                    .submitted();
            });
            let pw_check = validate_export_password(&draft.password);
            if let Err(msg) = pw_check {
                ui.alert(msg).warning();
            }

            // 底部操作行（busy 门控：导出在途时禁用，防重复触发）。
            let busy = EXPORT_BUSY.load(Ordering::Acquire);
            let can_go = draft.path.is_some() && pw_check.is_ok() && !busy;
            let mut cancel = false;
            let mut go = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button("取消").outline().small().clicked();
                go = ui
                    .button(if busy { "导出中…" } else { "导出" })
                    .primary()
                    .small()
                    .icon(IconName::Download)
                    .disabled(!can_go)
                    .clicked();
            });
            if submitted && can_go {
                go = true;
            }

            if cancel {
                close = true;
            } else if go {
                let Some(path) = draft.path.clone() else {
                    return; // 按钮已禁用，纯防御。
                };
                // Wave 8：导出卸载到 UiBus 后台线程（Argon2id 派生 + 序列化
                // 重活不卡 UI 帧），结果经 `KdbxOpDone` Toast。
                let Some(bus) = app.bus.clone() else {
                    failed = Some("消息总线不可用".to_owned());
                    return;
                };
                if EXPORT_BUSY.swap(true, Ordering::AcqRel) {
                    return; // 已有导出在途（按钮门控下的纯防御）。
                }
                let password = draft.password.clone();
                // 仅克隆目标账户条目与文件夹（不克隆其他账户、sends、passkeys 与 sync_state）。
                let vault = app.vault.as_ref().map(|v| keyvault_core::model::Vault {
                    items: v
                        .items
                        .iter()
                        .filter(|item| item.account_id == draft.account_id)
                        .cloned()
                        .collect(),
                    folders: v.folders.clone(),
                    ..Default::default()
                });
                let account_id = draft.account_id.clone();
                let account_label = draft.account_label.clone();
                close = true;
                bus.spawn(move |bus| {
                    let result = match vault.as_ref() {
                        Some(vault) => keyvault_core::kdbx::export_kdbx(
                            &path,
                            &password,
                            vault,
                            &account_id,
                        )
                        .map(|()| {
                            format!(
                                ".kdbx4 已写入：{}（账户「{account_label}」）",
                                path.display()
                            )
                        })
                        .map_err(|e| e.to_string()),
                        None => Err("Database not opened".to_owned()),
                    };
                    bus.send(AppMsg::KdbxOpDone(result));
                });
            }
        });
        drop(slot);
    }

    // ===== 锁外统一收口：关弹窗 / 清草稿 / Toast =====
    if close {
        *lock_draft() = None;
        ui.close_dialog("kdbx_export");
    }
    if let Some(err) = failed {
        app.toast_err("导出失败", err);
    }
    // Esc / 遮罩关闭 → 清草稿（下次点按钮重新收集）。
    if ui.dialog_dismissed("kdbx_export") {
        *lock_draft() = None;
    }
}

/// 文件对话框默认文件名：账户名只保留安全字符（防路径分隔符注入默认名）。
fn dialog_file_name(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "keyvault.kdbx".to_owned()
    } else {
        format!("{cleaned}.kdbx")
    }
}

// ===== 加密备份弹窗（Wave 8 自 modals.rs 迁入）=====

/// 备份保存路径草稿槽（`None` = 未选择 → 提交时用默认路径）。
static BACKUP_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

/// 备份默认文件名（保险库同目录，时间戳防覆盖）。
fn default_backup_path(app: &KeyVaultApp) -> Option<PathBuf> {
    app.vault_path.parent().map(|dir| {
        dir.join(format!(
            "keyvault-backup-{}.kvbak",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        ))
    })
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
        .title("创建加密备份")
        .children(|ui| {
            ui.text("备份将用 Argon2id 派生密钥 + XChaCha20-Poly1305 加密，可离线保管。备份包含完整保险库数据（含已记住的 Bitwarden 登录密码），请妥善保管备份口令。")
                .text_sm()
                .muted();
            let mut submitted = false;
            field(ui, "备份口令", |ui| {
                submitted = ui
                    .text_input(&mut app.modal_export_password)
                    .password()
                    .revealable()
                    .placeholder("输入备份口令")
                    .w_fill()
                    .response()
                    .submitted();
            });

            // 保存位置（save_file；未选择时提交走默认路径）。
            let chosen = lock_backup_path().clone();
            let shown = chosen
                .clone()
                .or_else(|| default_backup_path(app));
            field(ui, "保存位置", |ui| {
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
                            ui.text("无法确定默认路径").text_sm().muted().w_fill();
                        }
                    }
                    if ui.button("选择位置…").outline().small().clicked() {
                        ui.show_file_dialog(
                            "pick_backup_path",
                            FileDialog::save_file()
                                .title("选择备份保存位置")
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
                cancel = ui.button("取消").outline().small().clicked();
                go = ui
                    .button(if busy { "加密中…" } else { "创建备份" })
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
                    app.toast_err("备份失败", "消息总线不可用");
                    return;
                };
                let password = app.modal_export_password.clone();
                app.modal_export_password.clear();
                let path = chosen
                    .or_else(|| default_backup_path(app))
                    .or_else(|| app.vault_path.parent().map(|d| d.join("keyvault-backup.kvbak")));
                let Some(path) = path else {
                    app.toast_err("备份失败", "无法确定备份路径");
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
                        None => Err("保险库未解锁".to_owned()),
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

/// 取备份路径草稿槽锁（中毒恢复，同 `lock_draft` 纪律）。
fn lock_backup_path() -> std::sync::MutexGuard<'static, Option<PathBuf>> {
    BACKUP_PATH.lock().unwrap_or_else(|e| e.into_inner())
}

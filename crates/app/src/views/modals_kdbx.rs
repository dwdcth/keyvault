//! KeePass `.kdbx4` 导出弹窗（Wave 7 Track A）+ 加密备份弹窗（Wave 8
//! Track B 自 `modals.rs` 迁入，控行数红线）+ **KDBX 同步弹窗**（Wave 10
//! Track D P1-23/P1-24）。
//!
//! 入口：账户页 KeePass 账户卡片「导出 .kdbx4」按钮 → [`request_export`]
//! 置位模块级草稿槽（`app.rs` 行数红线下的跨帧状态方案，同 `attachments.rs`
//! 的 pending 槽模式）→ [`render_export`]（`modals.rs::render_all` 每帧
//! 无条件挂载）打开 `kdbx_export` 弹窗，收集导出路径（save_file 文件
//! 对话框）、加密口令（必填）与可选密钥文件，确认后把
//! `keyvault_core::kdbx::export_kdbx_ex` 卸载到 UiBus 后台线程（Wave 8），
//! 结果经 `KdbxOpDone` Toast。
//!
//! 同步弹窗（[`render_sync`]，key = "kdbx_sync"）：账户页 KeePass 卡片
//! 「同步」按钮 → [`request_sync`] → 收集 `.kdbx` 口令与可选密钥文件 →
//! 后台执行 `kdbx::sync_kdbx_account`（`mtime+size` sidecar 外部变更检测
//! → 无锚条目拉取 → 本地为准回写）；拉取条目经既有 `KdbxImportDone`
//! 消息合并入库存盘，汇总经 `KdbxOpDone` Toast（零 bus.rs 改动）。
//!
//! 加密备份弹窗（`modals_kdbx_backup.rs` 子模块，key = "export_backup"）：
//! 口令 + save_file 保存位置（未选走默认路径）→ `export_encrypted_backup`
//! 后台执行（Wave 8 卸载 Argon2id 派生），结果经 `BackupExported` Toast；
//! busy 门控防重复触发。导出 / 同步 busy 票据在 `modals_kdbx_busy.rs`
//!（P1-13：操作标签 + 单调票据 + 锁定纪元，TicketGuard 归还）。
//!
//! 铁律：
//! - `ui.file_dialog_result`（`pick_kdbx_export_path` / `pick_backup_path` /
//!   `pick_kdbx_export_keyfile` / `pick_kdbx_sync_keyfile`）在 `render` 顶部
//!   **每帧无条件**轮询（绝不在按钮分支内）；
//! - `ui.dialog` 每帧无条件声明（无草稿时零成本返回）；
//!   Esc / 遮罩关闭经 `dialog_dismissed` 清理草稿；
//! - 空口令不调用导出 / 同步（inline 校验提示 + 确认按钮禁用）。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Ui};
use keyvault_core::model::{AccountKind, SecretString};
use zeroize::Zeroizing;

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::views::modals::field;

// P1-13：导出 / 同步 busy 票据状态机（拆分至本目录伴生文件，控行数红线）。
#[path = "modals_kdbx_busy.rs"]
mod busy;
use busy::{KdbxOp, TicketGuard};

// 加密备份弹窗（同上拆出；`on_backup_op_done` 再导出维持 app_run 路径）。
#[path = "modals_kdbx_backup.rs"]
mod backup;
pub use backup::on_backup_op_done;

/// 导出草稿（存在即弹窗打开；覆盖式单槽）。
struct Draft {
    /// KeePass 账户 ID（导出条目过滤依据）。
    account_id: String,
    /// 账户显示名（弹窗回显）。
    account_label: String,
    /// 已选导出路径（未选 → `None`）。
    path: Option<PathBuf>,
    /// 加密口令（提交时必填非空；P1-13：`Zeroizing` Drop 原位擦除）。
    password: Zeroizing<String>,
    /// 可选密钥文件（P1-24；`None` = 仅口令加密）。
    keyfile: Option<PathBuf>,
}

/// 草稿槽（模块级 `static Mutex`：UI 单线程使用，Mutex 仅取安全内部可变性）。
static DRAFT: Mutex<Option<Draft>> = Mutex::new(None);

/// 锁屏后需在下帧关闭残留对话框的标志（`clear_on_lock` 置位）。
static CLEAR_DIALOGS: AtomicBool = AtomicBool::new(false);

/// 锁定清理钩子（`app_security::lock_now` 调用）：清空草稿口令与备份路径，
/// 归还导出 / 同步 busy 票据（P1-13：迟到的 worker 收尾不会复活），
/// 并在下帧关闭残留的导出 / 备份 / 同步弹窗，避免解锁后自动重开或残留口令。
pub fn clear_on_lock() {
    if let Some(mut draft) = lock_draft().take() {
        draft.password.clear();
    }
    if let Some(mut draft) = lock_sync_draft().take() {
        draft.password.clear();
    }
    backup::clear_path();
    busy::clear_all();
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

/// `AppMsg::KdbxOpDone` 到达时的回调（app_run.rs 调用）。
///
/// P1-13：**不再在此复位 busy**——此前本函数无条件同时复位导出与同步
/// 两个标志，任一操作的完成都会解除另一在途操作的门控（双开窗口）。
/// 现 busy 由各 worker 自带 `TicketGuard` 在退出路径归还（panic 安全），
/// 锁定路径由 `clear_on_lock` 归还。本函数保留为兼容空壳，主控收口时
/// 可连同 app_run.rs 的调用一并移除。
pub fn on_kdbx_op_done() {}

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
        password: Zeroizing::new(String::new()),
        keyfile: None,
    });
}

/// 弹窗渲染（`modals.rs::render_all` 每帧无条件调用；无草稿时只做对话框轮询）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if CLEAR_DIALOGS.swap(false, Ordering::AcqRel) {
        if lock_draft().is_none() && ui.is_dialog_open("kdbx_export") {
            ui.close_dialog("kdbx_export");
        }
        if lock_sync_draft().is_none() && ui.is_dialog_open("kdbx_sync") {
            ui.close_dialog("kdbx_sync");
        }
        if !app.modal_export_open && ui.is_dialog_open("export_backup") {
            ui.close_dialog("export_backup");
        }
    }
    render_export(app, ui);
    render_sync(app, ui);
    backup::render(app, ui);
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
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_export_keyfile")
        && let Some(chosen) = paths.first().cloned()
        && let Some(draft) = lock_draft().as_mut()
    {
        draft.keyfile = Some(chosen);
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
            let mut submitted = false;
            let mut pw_ok = false;
            ui.scroll().w_fill().h(320.0).gap(10).children(|ui| {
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
            pw_ok = pw_check.is_ok();
            if let Err(msg) = pw_check {
                ui.alert(msg).warning();
            }

            // 密钥文件（P1-24 可选第二因子；与口令可同时使用）。
            let mut clear_keyfile = false;
            field(ui, "密钥文件（可选）", |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    match &draft.keyfile {
                        Some(p) => {
                            ui.text(p.display().to_string())
                                .text_sm()
                                .mono()
                                .truncate()
                                .w_fill();
                        }
                        None => {
                            ui.text("不使用（仅口令加密）").text_sm().muted().w_fill();
                        }
                    }
                    if ui.button("选择…").outline().small().clicked() {
                        ui.show_file_dialog(
                            "pick_kdbx_export_keyfile",
                            FileDialog::open_file().title("选择密钥文件"),
                        );
                    }
                    if draft.keyfile.is_some()
                        && ui.button("清除").ghost().small().clicked()
                    {
                        clear_keyfile = true;
                    }
                });
            });
            if clear_keyfile {
                draft.keyfile = None;
            }
            });

            // 底部操作行（busy 门控：导出在途时禁用，防重复触发）。
            let busy = busy::busy(KdbxOp::Export);
            let can_go = draft.path.is_some() && pw_ok && !busy;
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
                // 重活不卡 UI 帧），结果经 `KdbxOpDone` Toast；busy 由 worker
                // 的 TicketGuard 归还（P1-13：与同步票据隔离，互不误清）。
                let Some(bus) = app.bus.clone() else {
                    failed = Some("消息总线不可用".to_owned());
                    return;
                };
                let Some(ticket) = busy::begin(KdbxOp::Export, app.lock_epoch) else {
                    return; // 已有导出在途（按钮门控下的纯防御）。
                };
                let password = Zeroizing::new(draft.password.to_string());
                let keyfile = draft.keyfile.clone();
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
                    let _guard = TicketGuard::new(KdbxOp::Export, ticket);
                    let result = match vault.as_ref() {
                        Some(vault) => keyvault_core::kdbx::export_kdbx_ex(
                            &path,
                            password.as_str(),
                            keyfile.as_deref(),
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

// ===== KDBX 同步弹窗（Wave 10 Track D：P1-23 闭环 + P1-24 密钥文件）=====

/// 同步草稿（存在即弹窗打开；覆盖式单槽）。
struct SyncDraft {
    /// KeePass 账户 ID。
    account_id: String,
    /// `.kdbx` 口令（账户不落盘口令，每次同步现场输入；P1-13：`Zeroizing`）。
    password: Zeroizing<String>,
    /// 可选密钥文件（与口令可同时使用）。
    keyfile: Option<PathBuf>,
}

/// 同步草稿槽（模块级 static，同 `DRAFT` 纪律）。
static SYNC_DRAFT: Mutex<Option<SyncDraft>> = Mutex::new(None);

/// 取同步草稿槽锁（中毒恢复，同 `lock_draft` 纪律）。
fn lock_sync_draft() -> std::sync::MutexGuard<'static, Option<SyncDraft>> {
    SYNC_DRAFT.lock().unwrap_or_else(|e| e.into_inner())
}

/// 记录一次同步请求（`accounts.rs` KeePass 卡片「同步」按钮调用）。
pub fn request_sync(account_id: &str) {
    *lock_sync_draft() = Some(SyncDraft {
        account_id: account_id.to_owned(),
        password: Zeroizing::new(String::new()),
        keyfile: None,
    });
}

/// KDBX 同步弹窗（key = "kdbx_sync"）+ 后台执行（`render` 每帧无条件调用）。
fn render_sync(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框结果轮询（每帧、无条件、任何 if 之外）=====
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_sync_keyfile")
        && let Some(chosen) = paths.first().cloned()
        && let Some(draft) = lock_sync_draft().as_mut()
    {
        draft.keyfile = Some(chosen);
    }

    // 账户快照（显示名 + 文件路径；账户已删 / 非 KeePass → 收弹窗）。
    let Some(account_id) = lock_sync_draft().as_ref().map(|d| d.account_id.clone()) else {
        return;
    };
    let snapshot = app.vault.as_ref().and_then(|v| {
        v.accounts
            .iter()
            .find(|a| a.id == account_id)
            .and_then(|a| match &a.kind {
                AccountKind::Kdbx { file_path } => Some((a.label.clone(), file_path.clone())),
                _ => None,
            })
    });
    let Some((account_label, file_path)) = snapshot else {
        *lock_sync_draft() = None;
        if ui.is_dialog_open("kdbx_sync") {
            ui.close_dialog("kdbx_sync");
        }
        return;
    };

    if !ui.is_dialog_open("kdbx_sync") {
        ui.open_dialog("kdbx_sync");
    }

    let mut close = false;
    let mut failed: Option<String> = None;
    {
        let mut slot = lock_sync_draft();
        let Some(draft) = slot.as_mut() else {
            return;
        };
        ui.dialog("kdbx_sync")
            .title("同步 KeePass 账户")
            .children(|ui| {
                let mut submitted = false;
                let mut pw_ok = false;
                ui.scroll().w_fill().h(320.0).gap(10).children(|ui| {
                ui.text(format!(
                    "同步「{account_label}」与 {}：本地条目为基准写回文件；\
                     文件中被外部修改 / 新增的条目会先拉取为本地新条目（防盲覆盖）。",
                    file_path
                ))
                .text_sm()
                .muted();

                // 口令（必填；回车提交）。
                field(ui, "数据库口令", |ui| {
                    submitted = ui
                        .text_input(&mut draft.password)
                        .password()
                        .revealable()
                        .placeholder(".kdbx 主口令（不保存，本次同步使用）")
                        .w_fill()
                        .response()
                        .submitted();
                });
                let pw_check = validate_export_password(&draft.password);
                pw_ok = pw_check.is_ok();
                if let Err(msg) = pw_check {
                    ui.alert(msg).warning();
                }

                // 密钥文件（可选第二因子）。
                let mut clear_keyfile = false;
                field(ui, "密钥文件（可选）", |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        match &draft.keyfile {
                            Some(p) => {
                                ui.text(p.display().to_string())
                                    .text_sm()
                                    .mono()
                                    .truncate()
                                    .w_fill();
                            }
                            None => {
                                ui.text("不使用（仅口令）").text_sm().muted().w_fill();
                            }
                        }
                        if ui.button("选择…").outline().small().clicked() {
                            ui.show_file_dialog(
                                "pick_kdbx_sync_keyfile",
                                FileDialog::open_file().title("选择密钥文件"),
                            );
                        }
                        if draft.keyfile.is_some()
                            && ui.button("清除").ghost().small().clicked()
                        {
                            clear_keyfile = true;
                        }
                    });
                });
                if clear_keyfile {
                    draft.keyfile = None;
                }
                });

                let busy = busy::busy(KdbxOp::Sync);
                let can_go = pw_ok && !busy;
                let mut cancel = false;
                let mut go = false;
                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    cancel = ui.button("取消").outline().small().clicked();
                    go = ui
                        .button(if busy { "同步中…" } else { "开始同步" })
                        .primary()
                        .small()
                        .icon(IconName::Refresh)
                        .disabled(!can_go)
                        .clicked();
                });
                if submitted && can_go {
                    go = true;
                }

                if cancel {
                    close = true;
                } else if go {
                    let Some(bus) = app.bus.clone() else {
                        failed = Some("消息总线不可用".to_owned());
                        return;
                    };
                    // P1-13：同步票据与导出隔离（互不误清 busy），worker 经
                    // TicketGuard 归还。
                    let Some(ticket) = busy::begin(KdbxOp::Sync, app.lock_epoch) else {
                        return; // 已有同步在途（按钮门控下的纯防御）。
                    };
                    let epoch = app.lock_epoch;
                    let password = SecretString::new(draft.password.to_string());
                    let keyfile = draft.keyfile.clone();
                    let path = PathBuf::from(&file_path);
                    let account_id = account_id.clone();
                    let account_label = account_label.clone();
                    let sync_mode = app
                        .vault
                        .as_ref()
                        .map_or(keyvault_core::model::SyncMode::ReadOnly, |v| {
                            v.sync_mode(&account_id)
                        });
                    let is_bi = sync_mode == keyvault_core::model::SyncMode::Bidirectional;
                    let vault = app.vault.as_ref().map(|v| keyvault_core::model::Vault {
                        items: v
                            .items
                            .iter()
                            .filter(|item| !item.deleted && (is_bi || item.account_id == account_id))
                            .cloned()
                            .collect(),
                        folders: v.folders.clone(),
                        ..Default::default()
                    });
                    // 附件迁移材料：主密码 + 库文件 salt/kdf → 后台线程派生
                    //（不在 UI 帧上跑 Argon2id）。
                    let master_pw = app.master_password.clone();
                    let vault_file = app
                        .vault_file
                        .as_ref()
                        .map(|f| (f.salt, f.kdf, f.path.clone()));
                    close = true;
                    bus.spawn(move |bus| {
                        let _guard = TicketGuard::new(KdbxOp::Sync, ticket);
                        let outcome = (|| {
                            let vault = vault
                                .as_ref()
                                .ok_or_else(|| "Database not opened".to_owned())?;
                            let sink = match (master_pw.as_ref(), vault_file.as_ref()) {
                                (Some(pw), Some((salt, kdf, vault_path))) => {
                                    let key = keyvault_core::crypto::derive_key(
                                        pw.as_str(), salt, kdf,
                                    )
                                    .map_err(|e| format!("附件密钥派生失败：{e}"))?;
                                    Some((key, vault_path.clone()))
                                }
                                _ => None, // 无主密码（锁定边缘态）：跳过附件迁移。
                            };
                            let sink_ref = sink.as_ref().map(|(key, vault_path)| {
                                keyvault_core::kdbx::AttachmentSink {
                                    vault_path,
                                    key,
                                }
                            });
                            let local_count = vault
                                .items
                                .iter()
                                .filter(|item| !item.deleted && (is_bi || item.account_id == account_id))
                                .count();
                            let (outcome, pulled) =
                                keyvault_core::kdbx::sync_kdbx_account_with_mode(
                                    &path,
                                    password.as_str(),
                                    keyfile.as_deref(),
                                    vault,
                                    &account_id,
                                    sync_mode,
                                    is_bi,
                                    None,
                                    sink_ref.as_ref(),
                                )
                                .map_err(|e| e.to_string())?;
                            Ok((outcome, pulled, local_count))
                        })();
                        match outcome {
                            Ok((outcome, mut pulled, local_count)) => {
                                // 拉取条目：经既有 KdbxImportDone 合并入库存盘
                                //（空集跳过，避免「共 0 条」噪音）。
                                // P1-13 接线点：现载荷不携带文件夹，条目
                                // folder_id 暂悬空。**主控 / bus.rs 载荷建议**：
                                // `result: Box<Result<(String, Vec<VaultItem>,
                                // Vec<Folder>), String>>`（追加第三元），此处
                                // 改发 `pulled.folders`，消费臂按名称去重合并。
                                if !pulled.items.is_empty() {
                                    bus.send(AppMsg::KdbxImportDone {
                                        epoch,
                                        account_id: account_id.clone(),
                                        result: Box::new(Ok((
                                            pulled.label.clone(),
                                            std::mem::take(&mut pulled.items),
                                            std::mem::take(&mut pulled.folders),
                                        ))),
                                    });
                                }
                                let changed = !matches!(
                                    outcome.change,
                                    keyvault_core::kdbx::sync::FileChange::Unchanged
                                );
                                let state_note = if outcome.state_saved {
                                    String::new()
                                } else {
                                    "；变更记录写入失败，下次同步会重检（无害）".to_owned()
                                };
                                let text = if is_bi {
                                    format!(
                                        "{}：双向写回 {} 条到「{account_label}」（{}，拉取 {} 条新条目{}）",
                                        if changed { "检测到外部变更" } else { "无外部变更" },
                                        local_count + outcome.pulled,
                                        path.display(),
                                        outcome.pulled,
                                        state_note,
                                    )
                                } else {
                                    format!(
                                        "单向只读同步完成：从「{account_label}」拉取 {} 条新条目（未修改 .kdbx 文件）",
                                        outcome.pulled,
                                    )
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

    // ===== 锁外统一收口：关弹窗 / 清草稿 / Toast =====
    if close {
        *lock_sync_draft() = None;
        ui.close_dialog("kdbx_sync");
    }
    if let Some(err) = failed {
        app.toast_err("同步失败", err);
    }
    // Esc / 遮罩关闭 → 清草稿（下次点按钮重新收集）。
    if ui.dialog_dismissed("kdbx_sync") {
        *lock_sync_draft() = None;
    }
}

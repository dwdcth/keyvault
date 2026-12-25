//! KeePass `.kdbx4` 导出弹窗（Wave 7 Track A）。
//!
//! 入口：账户页 KeePass 账户卡片「导出 .kdbx4」按钮 → [`request_export`]
//! 置位模块级草稿槽（`app.rs` 行数红线下的跨帧状态方案，同 `attachments.rs`
//! 的 pending 槽模式）→ 本模块 [`render`]（`modals.rs::render_all` 每帧无条件
//! 挂载）打开 `kdbx_export` 弹窗，收集导出路径（save_file 文件对话框）与
//! 加密口令（必填），确认后调用 `keyvault_core::kdbx::export_kdbx` 落盘并
//! Toast 反馈。
//!
//! 铁律：
//! - `ui.file_dialog_result("pick_kdbx_export_path")` 在 [`render`] 顶部
//!   **每帧无条件**轮询（绝不在按钮分支内）；
//! - `ui.dialog("kdbx_export")` 每帧无条件声明（无草稿时零成本返回）；
//!   Esc / 遮罩关闭经 `dialog_dismissed` 清理草稿；
//! - 空口令不调用导出（inline 校验提示 + 确认按钮禁用）。

use std::path::PathBuf;
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Ui};

use crate::app::KeyVaultApp;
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
    let mut exported: Option<String> = None;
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

            // 加密口令（空口令给出校验提示并禁用确认，绝不调用导出）。
            field(ui, "加密口令", |ui| {
                ui.text_input(&mut draft.password)
                    .password()
                    .revealable()
                    .placeholder("导出文件的加密口令（必填）")
                    .w_fill();
            });
            if draft.password.is_empty() {
                ui.alert("口令必填：.kdbx4 需要加密口令保护，空口令不导出。")
                    .warning();
            }

            // 底部操作行。
            let pw_ready = !draft.password.trim().is_empty();
            let can_go = draft.path.is_some() && pw_ready;
            let mut cancel = false;
            let mut go = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button("取消").outline().small().clicked();
                go = ui
                    .button("导出")
                    .primary()
                    .small()
                    .icon(IconName::Download)
                    .disabled(!can_go)
                    .clicked();
            });

            if cancel {
                close = true;
            } else if go {
                let Some(path) = draft.path.clone() else {
                    return; // 按钮已禁用，纯防御。
                };
                // 同步导出（本地文件序列化，量级 = 账户条目数；与加密备份弹窗同模式）。
                match app.vault.as_ref() {
                    Some(vault) => {
                        match keyvault_core::kdbx::export_kdbx(
                            &path,
                            draft.password.trim(),
                            vault,
                            &draft.account_id,
                        ) {
                            Ok(()) => {
                                exported = Some(path.display().to_string());
                                close = true;
                            }
                            Err(e) => failed = Some(e.to_string()),
                        }
                    }
                    None => failed = Some("Database not opened".to_owned()),
                }
            }
        });
        drop(slot);
    }

    // ===== 锁外统一收口：关弹窗 / 清草稿 / Toast =====
    if close {
        *lock_draft() = None;
        ui.close_dialog("kdbx_export");
    }
    if let Some(dest) = exported {
        app.toast_ok("导出成功", format!(".kdbx4 已写入：{dest}"));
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

//! 「导出登录 CSV」卡片（从 `settings_import.rs` 拆出，行数红线）：
//! 明文风险二次确认（首击装填警示，再击选择保存位置）+ Unix 0o600 权限。

use std::path::Path;

use cpui::{FileDialog, IconName, Ui};

use super::PICK_EXPORT_CSV;
use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::card_style;

/// CSV 导出卡（明文风险二次确认：首击装填警示，再击选择保存位置）。
pub(super) fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let armed: bool = ui.local_mut("csv_export_armed", || false, |v| *v);
    let mut want_click = false;
    let mut want_disarm = false;

    ui.container(card).children(|ui| {
        ui.heading(tr("导出登录 CSV"));
        ui.text(tr("把全部登录条目导出为通用 CSV（name,url,username,password,note）。CSV 为明文且不含加密——导出后请立即导入目标程序并安全删除文件。"))
        .text_sm()
        .muted();
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let login_count = app
                .vault
                .as_ref()
                .map(|v| {
                    v.items
                        .iter()
                        .filter(|i| !i.deleted && matches!(i.kind, keyvault_core::model::ItemKind::Login(_)))
                        .count()
                })
                .unwrap_or(0);
            ui.text(if is_en() {
                format!("Will export {login_count} login items")
            } else {
                format!("将导出 {login_count} 条登录条目")
            })
                .text_sm()
                .muted()
                .w_fill();
            if armed {
                if ui
                    .button(tr("确认导出明文 CSV"))
                    .danger()
                    .small()
                    .icon(IconName::Download)
                    .clicked()
                {
                    want_click = true;
                }
                if ui.button(tr("取消")).ghost().small().clicked() {
                    want_disarm = true;
                }
            } else if ui
                .button(tr("导出登录 CSV"))
                .outline()
                .small()
                .icon(IconName::Download)
                .disabled(login_count == 0)
                .clicked()
            {
                want_click = true;
            }
        });
    });

    if want_disarm {
        ui.local_mut("csv_export_armed", || false, |v| *v = false);
    }
    if want_click {
        if armed {
            // 二次确认通过 → 选择保存位置（结果由 PICK_EXPORT_CSV 轮询消费）。
            ui.local_mut("csv_export_armed", || false, |v| *v = false);
            ui.show_file_dialog(
                PICK_EXPORT_CSV,
                FileDialog::save_file()
                    .title(tr("导出登录 CSV（明文）"))
                    .filter(tr("CSV 文件"), &["csv"])
                    .file_name("keyvault-logins.csv"),
            );
        } else {
            // 首击：装填警示（下一帧按钮转为红色确认态）。
            ui.local_mut("csv_export_armed", || false, |v| *v = true);
            app.toast_err(
                tr("明文导出警告"),
                tr("CSV 不加密，包含全部登录密码；再次点击「确认导出」继续"),
            );
        }
    }
    // 保存结果消费（顶部无条件轮询纪律同样适用于本 key）。
    if let Some(paths) = ui.file_dialog_result(PICK_EXPORT_CSV)
        && let Some(target) = paths.first().cloned()
    {
        export_csv_to(app, &target);
    }
}

/// 执行 CSV 导出（复用 `export::export_csv_logins`；P1-6：Unix 上强制
/// `0o600`——明文密码文件绝不可组 / 其他可读）。
pub(super) fn export_csv_to(app: &mut KeyVaultApp, target: &Path) {
    let Some(vault) = app.vault.as_ref() else {
        app.toast_err(tr("导出失败"), tr("保险库未解锁"));
        return;
    };
    let items: Vec<keyvault_core::model::VaultItem> = vault
        .items
        .iter()
        .filter(|i| !i.deleted && matches!(i.kind, keyvault_core::model::ItemKind::Login(_)))
        .cloned()
        .collect();
    match keyvault_core::export::export_csv_logins(&items) {
        Ok(text) => match std::fs::write(target, text) {
            Ok(_file) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(e) =
                        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o600))
                    {
                        app.toast_err(
                            tr("导出警告"),
                            if is_en() {
                                format!("CSV written, but tightening permissions failed ({e}); please run chmod 600 {}", target.display())
                            } else {
                                format!("CSV 已写入但收紧权限失败（{e}），请手动 chmod 600 {}", target.display())
                            },
                        );
                        return;
                    }
                }
                app.toast_ok(
                    tr("CSV 已导出"),
                    if is_en() {
                        format!("Written to {} (plaintext — import and delete promptly)", target.display())
                    } else {
                        format!("已写入 {}（明文！请尽快导入并删除）", target.display())
                    },
                );
            }
            Err(e) => app.toast_err(
                tr("导出失败"),
                if is_en() {
                    format!("Failed to write {}: {e}", target.display())
                } else {
                    format!("写入 {} 出错：{e}", target.display())
                },
            ),
        },
        Err(e) => app.toast_err(tr("导出失败"), e.to_string()),
    }
}

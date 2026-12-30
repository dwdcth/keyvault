//! 设置页 1Password `.1pux`（含附件）导入子模块。
//!
//! 纪律：文件选择器结果必须在 `settings_import::render` 顶部每帧无条件轮询；
//! 上传附件优先写入活跃 `.kvres` 资源库，无活跃 `.kvres` 时回退旧附件目录。

use std::collections::HashMap;
use std::path::Path;

use cpui::{FileDialog, IconName, Ui};
use keyvault_core::attachments;
use keyvault_core::importers::{PendingImportAttachment, import_1pux_file};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};

const PICK_KEY: &str = "pick_import_1pux";

/// 无条件轮询 `.1pux` 文件选择器结果。
pub(super) fn poll_file_dialog(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if let Some(paths) = ui.file_dialog_result(PICK_KEY)
        && let Some(path) = paths.first().cloned()
    {
        import_from(app, &path);
    }
}

/// 在多源导入卡片内渲染一行 `1Password (.1pux)` 导入入口。
pub(super) fn render_row(ui: &mut Ui<'_>, locked: bool) -> bool {
    let mut clicked = false;
    ui.key(PICK_KEY, |ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(cpui::Style::row().w(110).items_center()).children(|ui| {
                ui.text("1Password").text_sm().muted();
            });
            ui.text(tr("1Password 8 .1pux 导出（ZIP，含附件 / TOTP / 历史）"))
                .text_sm()
                .muted()
                .truncate()
                .w_fill();
            let mut btn = ui
                .button(tr("导入"))
                .outline()
                .small()
                .icon(IconName::Download);
            if locked {
                btn = btn.disabled(true).tooltip(tr("需先解锁保险库"));
            }
            if btn.clicked() {
                clicked = true;
            }
        });
    });
    clicked
}

/// 打开 `.1pux` 文件选择框。
pub(super) fn open_dialog(ui: &mut Ui<'_>) {
    ui.show_file_dialog(
        PICK_KEY,
        FileDialog::open_file()
            .title(tr("选择 1Password .1pux 导出文件"))
            .filter(tr("1Password 导出"), &["1pux"]),
    );
}

fn import_from(app: &mut KeyVaultApp, path: &Path) {
    let Some(account_id) = app
        .vault
        .as_ref()
        .and_then(|v| v.primary_account().map(|acc| acc.id.clone()))
    else {
        app.toast_err(tr("导入失败"), tr("保险库未解锁或没有任何账户"));
        return;
    };
    let max_bytes = (app.cfg.attachment_max_mb as usize)
        .max(1)
        .saturating_mul(1024 * 1024);
    let mut imported = match import_1pux_file(path, &account_id, max_bytes) {
        Ok(res) => res,
        Err(e) => {
            app.toast_err(
                tr("导入失败"),
                if is_en() {
                    format!("Failed to parse 1Password .1pux: {e}")
                } else {
                    format!("解析 1Password .1pux 出错：{e}")
                },
            );
            return;
        }
    };

    // 先上传附件到活跃 `.kvres`（或旧目录），把返回的元数据挂回对应导入条目。
    let vault_path = app.active_vault_path().to_path_buf();
    let pack = crate::respack_store::for_vault(&vault_path);
    let master_key = app.cached_master_key.as_ref().map(|k| *k.as_array());
    let mut att_ok = 0_usize;
    let mut att_skip = imported.skipped_attachments;
    let mut item_idx: HashMap<String, usize> = imported
        .result
        .items
        .iter()
        .enumerate()
        .map(|(i, it)| (it.id.clone(), i))
        .collect();
    for att in imported.attachments.drain(..) {
        match upload_one(pack.as_deref(), &vault_path, master_key.as_ref(), &att, max_bytes) {
            Ok(meta) => {
                if let Some(&idx) = item_idx.get(&att.item_id) {
                    imported.result.items[idx].attachments.push(meta);
                    att_ok += 1;
                }
            }
            Err(_) => att_skip += 1,
        }
    }
    item_idx.clear();

    let Some(vault) = app.vault.as_mut() else {
        app.toast_err(tr("导入失败"), tr("保险库未解锁"));
        return;
    };
    let (items, folders) = super::merge_into(vault, imported.result);
    if let Err(e) = app.save_vault() {
        app.toast_err(
            tr("导入失败"),
            if is_en() {
                format!("Failed to save vault: {e}")
            } else {
                format!("保存保险库出错：{e}")
            },
        );
        return;
    }
    app.refresh_watchtower();
    app.toast_ok(
        tr("导入完成"),
        if is_en() {
            format!("Added {items} items, {folders} folders, {att_ok} attachments ({att_skip} skipped)")
        } else {
            format!("新增 {items} 条条目、{folders} 个文件夹、{att_ok} 个附件（跳过 {att_skip} 个）")
        },
    );
}

fn upload_one(
    pack: Option<&keyvault_core::respack::ResPack>,
    vault_path: &Path,
    master_key: Option<&[u8; 32]>,
    att: &PendingImportAttachment,
    max_bytes: usize,
) -> Result<keyvault_core::model::AttachmentMeta, keyvault_core::CoreError> {
    if let Some(p) = pack {
        attachments::upload_pack(p, max_bytes as u64, &att.filename, &att.mime, &att.bytes)
    } else if let Some(key) = master_key {
        attachments::upload_with_limit(
            vault_path,
            key,
            &att.item_id,
            &att.filename,
            &att.mime,
            &att.bytes,
            max_bytes as u64,
        )
    } else {
        Err(keyvault_core::CoreError::other("缺少主密钥"))
    }
}

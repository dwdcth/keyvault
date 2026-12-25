//! `.env` 导入 / 导出面板（Wave 7.5 Track A；仅 `ItemKind::Env` 条目由
//! `detail.rs` 末尾挂载）。
//!
//! 铁律：
//! - 文件选择器结果在 [`render`] 顶部**每帧无条件**轮询（`pick_env_import` /
//!   `pick_env_export`），绝不放在按钮 `if` 内；
//! - 对话框打开期间用模块级 pending 槽记住目标条目 ID（防切换条目后结果错位）；
//! - 导入：读 UTF-8 → `env_export::parse_env` → 按 key 覆盖更新 / 新键追加 →
//!   `save_vault()` + Toast 报告新增 / 更新条数；
//! - 导出：`env_export::to_env_text` 写入用户选定路径 + Toast 提示含敏感明文。

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Ui};
use keyvault_core::model::ItemKind;

use crate::app::KeyVaultApp;
use crate::theme::divider_h;

/// 导入文件对话框键（顶部每帧无条件轮询）。
const DLG_IMPORT: &str = "pick_env_import";
/// 导出保存对话框键（顶部每帧无条件轮询）。
const DLG_EXPORT: &str = "pick_env_export";
/// 标签列宽（与 `detail.rs` 的 `LABEL_W` 约定一致）。
const LABEL_W: f32 = 84.0;

/// 导入对话框打开期间记住的目标条目 ID（单槽，覆盖式）。
static PENDING_IMPORT: Mutex<Option<String>> = Mutex::new(None);
/// 导出对话框打开期间记住的目标条目 ID（单槽，覆盖式）。
static PENDING_EXPORT: Mutex<Option<String>> = Mutex::new(None);

/// `.env` 导入 / 导出卡片（`item_id` = 当前选中 Env 条目 ID）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>, item_id: &str) {
    // ===== 文件对话框轮询（每帧、无条件、任何按钮分支之前）=====
    poll_file_dialogs(app, ui, item_id);

    // 仅 Env 条目可操作（非 Env 防御性早退；detail.rs 已按 kind 挂载）。
    let count = match app.item(Some(item_id)).map(|it| &it.kind) {
        Some(ItemKind::Env(data)) => Some(data.variables.len()),
        _ => None,
    };
    let Some(count) = count else {
        return;
    };

    let t = ui.theme();
    divider_h(ui, t.border);

    let mut want_import = false;
    let mut want_export = false;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(".env 操作").text_sm().muted().w(LABEL_W);
        ui.text(format!("当前 {count} 个变量"))
            .text_sm()
            .muted()
            .w_fill();
        if ui
            .button("导入 .env")
            .outline()
            .small()
            .icon(IconName::Upload)
            .tooltip("读取 .env 文件并合入变量（按 key 覆盖更新，新键追加）")
            .clicked()
        {
            want_import = true;
        }
        if ui
            .button("导出 .env")
            .outline()
            .small()
            .icon(IconName::Download)
            .tooltip("把当前变量导出为 .env 文件（含敏感明文）")
            .clicked()
        {
            want_export = true;
        }
    });

    // 闭包外统一派发：记住目标条目 ID 并拉起系统文件对话框。
    if want_import {
        set_pending(&PENDING_IMPORT, item_id);
        ui.show_file_dialog(
            DLG_IMPORT,
            FileDialog::open_file().title("选择要导入的 .env 文件"),
        );
    }
    if want_export {
        set_pending(&PENDING_EXPORT, item_id);
        ui.show_file_dialog(
            DLG_EXPORT,
            FileDialog::save_file()
                .title("导出 .env 文件")
                .file_name("export.env"),
        );
    }
}

/// 文件对话框结果轮询：导入（open_file）与导出（save_file）。
fn poll_file_dialogs(app: &mut KeyVaultApp, ui: &mut Ui<'_>, current_item: &str) {
    // 导入：结果在对话框关闭那一帧到达。
    if let Some(path) = chosen_path(ui, DLG_IMPORT) {
        let target = take_pending(&PENDING_IMPORT).unwrap_or_else(|| current_item.to_owned());
        import_env(app, &target, &path);
    } else if ui.file_dialog_outcome(DLG_IMPORT).is_some() {
        // 取消或系统不可用：清掉 pending，避免陈旧目标残留。
        let _ = take_pending(&PENDING_IMPORT);
    }
    // 导出：结果在对话框关闭那一帧到达。
    if let Some(path) = chosen_path(ui, DLG_EXPORT) {
        let target = take_pending(&PENDING_EXPORT).unwrap_or_else(|| current_item.to_owned());
        export_env(app, &target, &path);
    } else if ui.file_dialog_outcome(DLG_EXPORT).is_some() {
        let _ = take_pending(&PENDING_EXPORT);
    }
}

/// 取对话框首个选中路径（owned，立即结束对 `ui` 的借用）。
fn chosen_path(ui: &Ui<'_>, key: &str) -> Option<PathBuf> {
    ui.file_dialog_result(key)
        .and_then(|paths| paths.first().cloned())
}

/// 写入 pending 目标条目 ID。
fn set_pending(slot: &Mutex<Option<String>>, item_id: &str) {
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(item_id.to_owned());
}

/// 取出 pending 目标条目 ID（取出即清空）。
fn take_pending(slot: &Mutex<Option<String>>) -> Option<String> {
    slot.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// 导入 `.env`：读 UTF-8 → parse_env → 按 key 覆盖更新 / 新键追加 → 保存。
fn import_env(app: &mut KeyVaultApp, item_id: &str, path: &Path) {
    let is_env = matches!(
        app.item(Some(item_id)).map(|it| &it.kind),
        Some(ItemKind::Env(_))
    );
    if !is_env {
        app.toast_err("导入失败", "目标条目不存在或不是环境变量条目");
        return;
    }
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            app.toast_err("导入失败", format!("读取文件失败: {e}"));
            return;
        }
    };
    let incoming = keyvault_core::env_export::parse_env(&text);
    if incoming.is_empty() {
        app.toast_err("导入失败", "文件中没有可导入的 KEY=VALUE 变量");
        return;
    }
    let (mut added, mut updated) = (0usize, 0usize);
    if let Some(item) = app.item_mut(item_id)
        && let ItemKind::Env(data) = &mut item.kind
    {
        for var in incoming {
            match data.variables.iter_mut().find(|v| v.key == var.key) {
                Some(old) => {
                    old.value = var.value;
                    updated += 1;
                }
                None => {
                    data.variables.push(var);
                    added += 1;
                }
            }
        }
    }
    match app.save_vault() {
        Ok(()) => app.toast_ok(
            "已导入 .env",
            format!("新增 {added} 项，覆盖更新 {updated} 项"),
        ),
        Err(e) => app.toast_err("保存失败", e.to_string()),
    }
}

/// 导出 `.env`：to_env_text → 写入选定路径（Toast 提示含敏感明文）。
fn export_env(app: &mut KeyVaultApp, item_id: &str, path: &Path) {
    let vars = match app.item(Some(item_id)).map(|it| &it.kind) {
        Some(ItemKind::Env(data)) => Some(data.variables.clone()),
        _ => None,
    };
    let Some(vars) = vars else {
        app.toast_err("导出失败", "目标条目不存在或不是环境变量条目");
        return;
    };
    let text = keyvault_core::env_export::to_env_text(&vars);
    match write_env_file(path, &text) {
        Ok(()) => app.toast_ok(
            "已导出 .env",
            format!("已写入 {}（含敏感明文，请妥善保管）", path.display()),
        ),
        Err(e) => app.toast_err("导出失败", format!("写入文件失败: {e}")),
    }
}

/// 写出 `.env` 明文；Unix 下以 0600 权限创建，避免其他本机用户读取。
fn write_env_file(path: &Path, text: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(text.as_bytes())?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    }
    #[cfg(not(unix))]
    { std::fs::write(path, text) }
}

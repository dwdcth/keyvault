//! 编辑弹窗增强区块（Wave B Track B2：P1-15 行内生成用户名、P1-6 内联附件与非登录类多 URL）。
//!
//! 职责边界：
//! - [`poll_file_dialog`]：每帧在 `ui.dialog("edit_item")` 之外无条件轮询 `"pick_edit_attachment"`；
//! - [`render_username_row`]：用户名输入框旁提供「生成随机用户名」按钮（复用生成器设置并带默认规则回退）；
//! - [`render_urls_section`]：登录类常显多 URL 行；非登录类有 URL 时展开，否则提供「添加网址」入口；
//! - [`render_attachments_section`]：已有条目即时上传/删除加密附件；新建条目先暂存队列，保存后经 [`flush_pending_attachments`] 批量上传；
//! - [`clear_on_lock`]：锁定或关闭弹窗时清空待上传附件队列（并随 `lock_epoch` 自动失效）。

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use cpui::{FileDialog, IconName, Ui};
use keyvault_core::crypto::MasterKey;
use keyvault_core::model::{AttachmentMeta, VaultItem};

use crate::app::{KeyVaultApp, ToastTone};
use crate::i18n::{is_en, tr};
use crate::theme::fmt_bytes;

/// 新建条目弹窗的待上传附件路径队列（仅会话内存，绝不写盘）。
static PENDING_ATTACHMENTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// 与 [`PENDING_ATTACHMENTS`] 关联的锁定纪元（纪元变化自动清空防跨会话残留）。
static PENDING_EPOCH: AtomicU64 = AtomicU64::new(0);

/// 新建条目弹窗的待写入自定义图标（`None` = 未改动，`Some(None)` = 清除，`Some(Some(id))` = 设置）。
static PENDING_ICON: Mutex<Option<Option<String>>> = Mutex::new(None);

/// 锁定清理钩子：清空新建条目的待上传附件与待写入图标队列（供 `app_security::lock_now` 调用）。
pub fn clear_on_lock() {
    clear_pending_attachments();
    clear_pending_icon();
}

/// 清空新建条目的待写入自定义图标状态。
pub fn clear_pending_icon() {
    *PENDING_ICON.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 清空新建条目的待上传附件队列（同时重置待写入图标，防止跨弹窗会话残留）。
pub fn clear_pending_attachments() {
    PENDING_ATTACHMENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    clear_pending_icon();
}

/// 每帧无条件轮询编辑弹窗的文件选择结果（附件 + 自定义图标；必须在 `ui.dialog("edit_item")` 之前调用）。
pub fn poll_file_dialog(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    sync_epoch(app.lock_epoch);
    if let Some(paths) = ui.file_dialog_result("pick_edit_icon")
        && ui.is_dialog_open("edit_item")
        && let Some(path) = paths.first().cloned()
    {
        let vault_path = storage_vault_path(app);
        match crate::brand_icons::import_custom_icon(&vault_path, &path) {
            Ok(sha) => apply_icon_choice(app, Some(sha)),
            Err(e) => app.toast_err(tr("导入图标失败"), e),
        }
    }
    let Some(paths) = ui.file_dialog_result("pick_edit_attachment") else {
        return;
    };
    if !ui.is_dialog_open("edit_item") {
        return;
    }
    let Some(path) = paths.first().cloned() else {
        return;
    };
    match app.edit_draft.editing_id.clone() {
        Some(item_id) => upload_immediately(app, &item_id, &path),
        None => queue_pending_attachment(app.lock_epoch, path),
    }
}

/// 用户名输入行（P1-15）：输入框 + 行内「生成随机用户名」按钮。
pub fn render_username_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, submitted: &mut bool) {
    let mut gen_clicked = false;
    super::field(ui, tr("用户名"), |ui| {
        ui.row().w_fill().gap(6).items_center().children(|ui| {
            *submitted |= ui
                .text_input(&mut app.edit_draft.username)
                .placeholder(tr("用户名或邮箱"))
                .w_fill()
                .response()
                .submitted();
            gen_clicked = ui
                .button("")
                .outline()
                .small()
                .icon_only()
                .icon(IconName::Sparkle)
                .tooltip(tr("生成随机用户名"))
                .clicked();
        });
    });
    if gen_clicked {
        fill_generated_username(app);
    }
}

/// 多 URL 编辑区块（P1-6）：登录类常显；非登录类已有 URL 时展开，否则显示「添加网址」。
pub fn render_urls_section(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    show_secret: bool,
    submitted: &mut bool,
) {
    if show_secret || !app.edit_draft.urls.is_empty() {
        super::super::modals_fields::render_url_rows(app, ui, submitted);
        return;
    }
    ui.text(tr("网址")).text_sm().muted();
    if ui
        .button(tr("添加网址"))
        .outline()
        .small()
        .icon(IconName::Plus)
        .clicked()
    {
        app.edit_draft.urls.push(super::super::modals_fields::UrlDraft {
            url: String::new(),
            match_mode: None,
        });
    }
}

/// 内联附件与自定义图标区块（P1-6 / P2-20）：已有条目即时管理；新建条目暂存队列。
pub fn render_attachments_section(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    sync_epoch(app.lock_epoch);
    render_icon_picker(app, ui);
    let editing_id = app.edit_draft.editing_id.clone();
    let can_operate = (app.cached_master_key.is_some() || app.master_password.is_some())
        && app.vault_file.is_some();
    let muted_fg = ui.theme().muted_foreground;
    let mut open_picker = false;

    if let Some(item_id) = editing_id {
        let attachments = app
            .item(Some(&item_id))
            .map(|it| it.attachments.clone())
            .unwrap_or_default();
        let mut pending_delete: Option<AttachmentMeta> = None;

        render_section_header(ui, attachments.len(), can_operate, &mut open_picker);
        for meta in &attachments {
            ui.key(("edit_att", meta.id.as_str()), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.icon(IconName::Paperclip).size(14).text_color(muted_fg);
                    ui.text(&meta.name).text_sm().mono().truncate().w_fill();
                    ui.text(fmt_bytes(meta.size_bytes)).text_sm().muted();
                    if can_operate
                        && ui
                            .button("")
                            .ghost()
                            .small()
                            .icon_only()
                            .icon(IconName::Trash)
                            .tooltip(tr("删除附件"))
                            .clicked()
                    {
                        pending_delete = Some(meta.clone());
                    }
                });
            });
        }
        if let Some(meta) = pending_delete {
            delete_attachment(app, &item_id, &meta);
        }
    } else {
        let pending = snapshot_pending();
        let mut pending_remove: Option<usize> = None;

        render_section_header(ui, pending.len(), can_operate, &mut open_picker);
        for (idx, path) in pending.iter().enumerate() {
            let name = safe_filename(path);
            let size_label = std::fs::metadata(path)
                .map(|m| fmt_bytes(m.len()))
                .unwrap_or_else(|_| tr("未知大小").to_owned());
            let status_lbl = if is_en() { format!("Pending · {size_label}") } else { format!("待上传 · {size_label}") };
            ui.key(("edit_pending_att", idx), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.icon(IconName::Paperclip).size(14).text_color(muted_fg);
                    ui.text(&name).text_sm().mono().truncate().w_fill();
                    ui.text(status_lbl).text_sm().muted();
                    if ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::Trash)
                        .tooltip(tr("移除待上传附件"))
                        .clicked()
                    {
                        pending_remove = Some(idx);
                    }
                });
            });
        }
        if let Some(idx) = pending_remove {
            remove_pending_attachment(idx);
        }
    }

    if open_picker {
        ui.show_file_dialog(
            "pick_edit_attachment",
            FileDialog::open_file().title(tr("选择要加密上传的附件")),
        );
    }
}

/// 从当前保险库定位刚新建的条目 ID（`commit_edit` 将新条目追加到末尾）。
pub fn last_created_id(app: &KeyVaultApp, expected_name: &str) -> Option<String> {
    app.vault
        .as_ref()
        .and_then(|v| find_created_id(&v.items, expected_name))
}

/// 将新建条目期间暂存的待上传附件全部加密上传至指定 `item_id` 并落盘。
pub fn flush_pending_attachments(app: &mut KeyVaultApp, item_id: &str) {
    sync_epoch(app.lock_epoch);
    let paths = take_pending_attachments();
    if paths.is_empty() {
        return;
    }
    if app.item(Some(item_id)).is_none() {
        app.toast_err(tr("附件上传失败"), tr("新建条目不存在"));
        return;
    }
    let Some((key, vault_path)) = attachment_key_and_path(app) else {
        let msg = if is_en() {
            format!("Missing master password or vault file; {} pending attachments were not saved", paths.len())
        } else {
            format!("缺少主密码或保险库文件，{} 个待上传附件未写入", paths.len())
        };
        app.toast_err(tr("附件上传失败"), msg);
        return;
    };
    let max_bytes = attachment_max_bytes(app);
    let mut uploaded: Vec<AttachmentMeta> = Vec::new();
    for path in &paths {
        if let Some(meta) =
            upload_file_to_store(app, &vault_path, key.as_array(), item_id, path, max_bytes)
        {
            if let Some(item) = app.item_mut(item_id) {
                item.attachments.push(meta.clone());
            }
            uploaded.push(meta);
        }
    }
    if !uploaded.is_empty()
        && let Some(vault) = app.vault.as_mut()
    {
        if let Some(item) = vault.item_mut(item_id) {
            item.updated_at = chrono::Utc::now();
        }
        keyvault_core::bitwarden::sync::mark_dirty(vault, item_id);
    }
    if uploaded.is_empty() {
        return;
    }
    match app.save_vault() {
        Ok(()) => {
            if let [single] = uploaded.as_slice() {
                app.toast_ok(
                    tr("附件已上传"),
                    format!("{} · {}", single.name, fmt_bytes(single.size_bytes)),
                );
            } else {
                let msg = if is_en() { format!("Encrypted & uploaded {} attachments", uploaded.len()) }
                    else { format!("已加密上传 {} 个附件", uploaded.len()) };
                app.toast_ok(tr("附件已上传"), msg);
            }
        }
        Err(e) => {
            if let Some(item) = app.item_mut(item_id) {
                item.attachments
                    .retain(|a| !uploaded.iter().any(|u| u.id == a.id));
            }
            let _ = keyvault_core::attachments::delete_pack_and_legacy(
                crate::respack_store::for_vault(&vault_path).as_deref(),
                &vault_path,
                &uploaded,
            );
            let msg = if is_en() { format!("Failed to save vault: {e}") } else { format!("保存保险库失败：{e}") };
            app.toast_err(tr("上传已回滚"), msg);
        }
    }
}

/// 渲染附件区块标题行（数量 + 「添加附件」按钮）。
fn render_section_header(
    ui: &mut Ui<'_>,
    count: usize,
    can_operate: bool,
    open_picker: &mut bool,
) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        if count == 0 {
            ui.text(tr("附件")).text_sm().muted().w_fill();
        } else {
            let hdr = if is_en() { format!("Attachments ({count})") } else { format!("附件（{count}）") };
            ui.text(hdr).text_sm().muted().w_fill();
        }
        if can_operate {
            if ui
                .button(tr("添加附件"))
                .outline()
                .small()
                .icon(IconName::Plus)
                .tooltip(tr("选择文件并加密存入附件目录"))
                .clicked()
            {
                *open_picker = true;
            }
        } else {
            ui.text(tr("缺少主密码或保险库文件，附件操作不可用"))
                .text_sm()
                .muted();
        }
    });
}

/// 调用 `keyvault_core::generator::generate_username` 填入草稿用户名。
///
/// 当前生成器选项来自 `crate::generator_state::username_opts()`（若为邮箱别名等
/// 不完整配置导致生成失败，则提示并回退到默认词组规则）。
fn fill_generated_username(app: &mut KeyVaultApp) {
    let scheme = crate::generator_state::username_opts().to_scheme();
    let generated = match keyvault_core::generator::generate_username(&scheme) {
        Ok(name) => Ok(name),
        Err(_) => {
            app.push_toast(
                ToastTone::Info,
                tr("已按默认规则生成"),
                tr("当前用户名生成器配置不完整，已临时使用默认词组规则"),
            );
            keyvault_core::generator::generate_username(
                &crate::generator_state::UsernameUi::default().to_scheme(),
            )
        }
    };
    match generated {
        Ok(name) => app.edit_draft.username = name,
        Err(e) => app.toast_err(tr("生成失败"), e.to_string()),
    }
}

/// 已有条目选定文件后立即加密上传并落盘（失败时原子回滚）。
fn upload_immediately(app: &mut KeyVaultApp, item_id: &str, path: &Path) {
    if app.item(Some(item_id)).is_none() {
        app.toast_err(tr("上传失败"), tr("目标条目不存在"));
        return;
    }
    let Some((key, vault_path)) = attachment_key_and_path(app) else {
        app.toast_err(tr("上传失败"), tr("附件密钥不可用（缺少主密码或保险库文件）"));
        return;
    };
    let max_bytes = attachment_max_bytes(app);
    let Some(meta) =
        upload_file_to_store(app, &vault_path, key.as_array(), item_id, path, max_bytes)
    else {
        return;
    };
    if let Some(vault) = app.vault.as_mut() {
        if let Some(item) = vault.item_mut(item_id) {
            item.attachments.push(meta.clone());
            item.updated_at = chrono::Utc::now();
        }
        keyvault_core::bitwarden::sync::mark_dirty(vault, item_id);
    }
    match app.save_vault() {
        Ok(()) => app.toast_ok(
            tr("附件已上传"),
            format!("{} · {}", meta.name, fmt_bytes(meta.size_bytes)),
        ),
        Err(e) => {
            if let Some(item) = app.item_mut(item_id) {
                item.attachments.retain(|a| a.id != meta.id);
            }
            let _ = keyvault_core::attachments::delete_pack_and_legacy(
                crate::respack_store::for_vault(&vault_path).as_deref(),
                &vault_path,
                std::slice::from_ref(&meta),
            );
            let msg = if is_en() { format!("Failed to save vault: {e}") } else { format!("保存保险库失败：{e}") };
            app.toast_err(tr("上传已回滚"), msg);
        }
    }
}

/// 校验大小、读取文件并加密写入附件目录（不修改保险库元数据）。
fn upload_file_to_store(
    app: &mut KeyVaultApp,
    vault_path: &Path,
    key: &[u8; 32],
    item_id: &str,
    path: &Path,
    max_bytes: u64,
) -> Option<AttachmentMeta> {
    let fs_meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let msg = if is_en() { format!("Failed to read file metadata: {e}") } else { format!("读取文件信息失败: {e}") };
            app.toast_err(tr("上传失败"), msg);
            return None;
        }
    };
    if !fs_meta.is_file() {
        app.toast_err(tr("上传失败"), tr("请选择普通文件"));
        return None;
    }
    if fs_meta.len() > max_bytes {
        let msg = if is_en() {
            format!("Attachment exceeds limit: {} > {} (limit {} MiB)", fmt_bytes(fs_meta.len()), fmt_bytes(max_bytes), max_bytes / (1024 * 1024))
        } else {
            format!("附件超过大小上限：{} > {}（上限 {} MiB）", fmt_bytes(fs_meta.len()), fmt_bytes(max_bytes), max_bytes / (1024 * 1024))
        };
        app.toast_err(tr("上传失败"), msg);
        return None;
    }
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            let msg = if is_en() { format!("Failed to read file: {e}") } else { format!("读取文件失败: {e}") };
            app.toast_err(tr("上传失败"), msg);
            return None;
        }
    };
    let name = safe_filename(path);
    let mime = guess_mime(&name);
    let upload_res = match crate::respack_store::for_vault(vault_path).as_deref() {
        Some(pack) => keyvault_core::attachments::upload_pack(pack, max_bytes, &name, mime, &data),
        None => keyvault_core::attachments::upload_with_limit(
            vault_path, key, item_id, &name, mime, &data, max_bytes,
        ),
    };
    match upload_res {
        Ok(meta) => Some(meta),
        Err(e) => {
            app.toast_err(tr("上传失败"), e.to_string());
            None
        }
    }
}

/// 删除已有附件：先移元数据并落盘，成功后再删除密文文件（可恢复顺序）。
fn delete_attachment(app: &mut KeyVaultApp, item_id: &str, meta: &AttachmentMeta) {
    if let Some(vault) = app.vault.as_mut() {
        if let Some(item) = vault.item_mut(item_id) {
            item.attachments.retain(|a| a.id != meta.id);
            item.updated_at = chrono::Utc::now();
        }
        keyvault_core::bitwarden::sync::mark_dirty(vault, item_id);
    }
    if let Err(e) = app.save_vault() {
        if let Some(item) = app.item_mut(item_id) {
            item.attachments.push(meta.clone());
        }
        let msg = if is_en() { format!("Failed to save vault: {e}") } else { format!("保存保险库失败：{e}") };
        app.toast_err(tr("删除失败"), msg);
        return;
    }
    let vault_path = storage_vault_path(app);
    match keyvault_core::attachments::delete_pack_and_legacy(
        crate::respack_store::for_vault(&vault_path).as_deref(),
        &vault_path,
        std::slice::from_ref(meta),
    ) {
        Ok(_) => {
            let msg = if is_en() { format!("Ciphertext file for {} removed", meta.name) } else { format!("{} 的密文文件已移除", meta.name) };
            app.toast_ok(tr("附件已删除"), msg);
        }
        Err(e) => {
            let msg = if is_en() { format!("Failed to remove ciphertext file (harmless leftover on disk): {e}") } else { format!("密文文件删除失败（将在磁盘残留，无危害）：{e}") };
            app.toast_err(tr("附件已从保险库移除"), msg);
        }
    }
}

/// 获取附件加解密密钥（优先复用 `cached_master_key`，缺省时由主密码派生）。
fn attachment_key_and_path(app: &KeyVaultApp) -> Option<(MasterKey, PathBuf)> {
    let file = app.vault_file.as_ref()?;
    if let Some(key) = app.cached_master_key.as_ref() {
        return Some((key.clone(), file.path.clone()));
    }
    let password = app.master_password.as_ref()?;
    let key = MasterKey::derive(password.as_str(), &file.salt, &file.kdf).ok()?;
    Some((key, file.path.clone()))
}

/// 附件存储所属保险库路径（优先实际打开的文件句柄路径）。
fn storage_vault_path(app: &KeyVaultApp) -> PathBuf {
    app.vault_file
        .as_ref()
        .map(|f| f.path.clone())
        .unwrap_or_else(|| app.vault_path.clone())
}

/// 读取用户配置的附件大小上限（字节；至少 1 MiB）。
fn attachment_max_bytes(app: &KeyVaultApp) -> u64 {
    keyvault_core::attachments::max_attachment_bytes(u64::from(app.cfg.attachment_max_mb.max(1)))
}

/// 应用图标选择：已有条目立即写入并落盘，新建条目暂存等待 [`flush_pending_icon`]。
fn apply_icon_choice(app: &mut KeyVaultApp, next_icon: Option<String>) {
    if let Some(item_id) = app.edit_draft.editing_id.clone() {
        let mut changed = false;
        if let Some(item) = app.item_mut(&item_id) {
            item.custom_icon = next_icon.clone();
            item.updated_at = chrono::Utc::now();
            changed = true;
        }
        if changed {
            if let Err(e) = app.save_vault() {
                app.toast_err(tr("保存图标失败"), e.to_string());
            } else {
                app.toast_ok(
                    tr("图标已更新"),
                    tr(if next_icon.is_some() {
                        "已应用自定义图标"
                    } else {
                        "已清除自定义图标"
                    }),
                );
            }
        }
    } else {
        *PENDING_ICON.lock().unwrap_or_else(|e| e.into_inner()) = Some(next_icon);
    }
}

/// 将新建条目期间暂存的自定义图标写入目标条目并落盘（供 `modals.rs` 紧邻 `flush_pending_attachments` 调用）。
pub fn flush_pending_icon(app: &mut KeyVaultApp, item_id: &str) {
    sync_epoch(app.lock_epoch);
    let Some(next_icon) = PENDING_ICON.lock().unwrap_or_else(|e| e.into_inner()).take() else {
        return;
    };
    if let Some(item) = app.item_mut(item_id) {
        item.custom_icon = next_icon;
        item.updated_at = chrono::Utc::now();
    } else {
        return;
    }
    if let Err(e) = app.save_vault() {
        app.toast_err(tr("保存图标失败"), e.to_string());
    }
}

/// 渲染编辑弹窗内的自定义图标选择器（10 套预设徽章 + 上传 PNG/BMP/ICO + 清除）。
pub fn render_icon_picker(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let vault_path = storage_vault_path(app);
    let current_icon: Option<String> = match app.edit_draft.editing_id.as_deref() {
        Some(id) => app.item(Some(id)).and_then(|it| it.custom_icon.clone()),
        None => PENDING_ICON
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .flatten(),
    };
    let mut picked: Option<Option<String>> = None;
    let mut open_picker = false;
    let border_strong = ui.theme().border_strong;
    let radius_sm = ui.theme().radius_sm;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("自定义图标")).text_sm().muted().w_fill();
        if let Some(id) = current_icon.as_deref()
            && let Some(bmp) = crate::brand_icons::resolve_custom_icon(&vault_path, id)
        {
            ui.image(bmp.as_ref()).size(22, 22).alt(tr("当前自定义图标"));
        }
        if ui
            .button(tr("上传图片…"))
            .outline()
            .small()
            .icon(IconName::Upload)
            .tooltip(tr("支持 PNG / BMP / ICO，自动缩放到 64×64 PNG（上限 2 MiB）"))
            .clicked()
        {
            open_picker = true;
        }
        if current_icon.is_some()
            && ui.button(tr("清除")).ghost().small().clicked()
        {
            picked = Some(None);
        }
    });
    ui.flow().gap(6).children(|ui| {
        for preset in crate::brand_icons::PRESET_ICONS {
            ui.key(("preset_icon", preset.id), |ui| {
                let selected = current_icon.as_deref() == Some(preset.id);
                let style = cpui::Style::row()
                    .w(28)
                    .h(28)
                    .items_center()
                    .justify_center()
                    .rounded(radius_sm)
                    .when(selected, |s| s.border(2, border_strong));
                let (_, resp) = ui.container(style).children_with_response(|ui| {
                    if let Some(bmp) = crate::brand_icons::preset_icon(preset.id) {
                        ui.image(bmp.as_ref()).size(22, 22).alt(tr(preset.label));
                    }
                });
                ui.tooltip(&resp, tr(preset.label));
                if resp.clicked() {
                    picked = Some(Some(preset.id.to_owned()));
                }
            });
        }
    });
    if let Some(choice) = picked {
        apply_icon_choice(app, choice);
    }
    if open_picker {
        ui.show_file_dialog(
            "pick_edit_icon",
            FileDialog::open_file().title(tr("选择条目自定义图标（PNG / BMP / ICO）")),
        );
    }
}

/// 若锁定纪元已推进则清空待上传队列。
fn sync_epoch(epoch: u64) {
    if PENDING_EPOCH.swap(epoch, Ordering::AcqRel) != epoch {
        clear_pending_attachments();
    }
}

/// 追加待上传路径（同路径去重）。
fn queue_pending_attachment(epoch: u64, path: PathBuf) {
    sync_epoch(epoch);
    let mut queue = PENDING_ATTACHMENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if !queue.contains(&path) {
        queue.push(path);
    }
}

/// 按索引移除待上传路径。
fn remove_pending_attachment(idx: usize) {
    let mut queue = PENDING_ATTACHMENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if idx < queue.len() {
        queue.remove(idx);
    }
}

/// 读取待上传路径快照（避免持有锁渲染 UI）。
fn snapshot_pending() -> Vec<PathBuf> {
    PENDING_ATTACHMENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// 取出并清空待上传路径。
fn take_pending_attachments() -> Vec<PathBuf> {
    let mut queue = PENDING_ATTACHMENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    std::mem::take(&mut *queue)
}

/// 在条目切片末尾匹配刚新建的条目 ID。
fn find_created_id(items: &[VaultItem], expected_name: &str) -> Option<String> {
    items
        .last()
        .filter(|it| it.name == expected_name)
        .map(|it| it.id.clone())
}

/// 提取安全的文件名用于展示与元数据记录。
fn safe_filename(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| tr("附件").to_owned())
}

/// 按扩展名猜测 MIME（未知 → `application/octet-stream`）。
fn guess_mime(name: &str) -> &'static str {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("txt") => "text/plain",
        Some("md") => "text/markdown",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("html" | "htm") => "text/html",
        Some("xml") => "application/xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        Some("pem" | "key" | "crt") => "application/x-pem-file",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static STATE_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn guess_mime_maps_common_extensions() {
        assert_eq!(guess_mime("note.TXT"), "text/plain");
        assert_eq!(guess_mime("cert.pem"), "application/x-pem-file");
        assert_eq!(guess_mime("archive.zip"), "application/zip");
        assert_eq!(guess_mime("blob.unknown"), "application/octet-stream");
    }

    #[test]
    fn find_created_id_matches_last_item_only() {
        let now = chrono::Utc::now();
        let mut a = crate::edit::EditDraft::blank().to_item("acc", "id-a", now);
        a.name = "First".to_owned();
        let mut b = crate::edit::EditDraft::blank().to_item("acc", "id-b", now);
        b.name = "Second".to_owned();
        assert_eq!(find_created_id(&[a.clone(), b.clone()], "Second").as_deref(), Some("id-b"));
        assert_eq!(find_created_id(&[a, b], "First"), None);
    }

    #[test]
    fn pending_queue_dedups_removes_and_clears_on_epoch_change() {
        let _guard = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_on_lock();
        let epoch = PENDING_EPOCH.load(Ordering::Acquire).wrapping_add(10);
        let p1 = PathBuf::from("/tmp/a.txt");
        let p2 = PathBuf::from("/tmp/b.txt");
        queue_pending_attachment(epoch, p1.clone());
        queue_pending_attachment(epoch, p1.clone());
        queue_pending_attachment(epoch, p2.clone());
        assert_eq!(snapshot_pending(), vec![p1, p2.clone()]);
        remove_pending_attachment(0);
        assert_eq!(snapshot_pending(), vec![p2]);
        sync_epoch(epoch.wrapping_add(1));
        assert!(snapshot_pending().is_empty());
    }

    #[test]
    fn pending_icon_flushes_and_clears_on_lock() {
        let _guard = STATE_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        clear_on_lock();
        *PENDING_ICON.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Some("preset:key".to_owned()));
        clear_pending_attachments();
        assert!(PENDING_ICON.lock().unwrap_or_else(|e| e.into_inner()).is_none());

        app.edit_draft.editing_id = None;
        apply_icon_choice(&mut app, Some("preset:shield".to_owned()));
        flush_pending_icon(&mut app, &id);
        assert_eq!(
            app.item(Some(&id)).unwrap().custom_icon.as_deref(),
            Some("preset:shield")
        );
        assert!(PENDING_ICON.lock().unwrap_or_else(|e| e.into_inner()).is_none());
    }
}

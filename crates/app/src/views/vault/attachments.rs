//! 详情面板附件区块（Wave 3）：上传 / 下载导出 / 删除 / 只读文本预览。
//!
//! ## 冻结契约（子代理 A 实现时保持入口签名）
//! ```ignore
//! pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>);
//! ```
//! - `detail.rs::render` 的卡片闭包内每帧调用（选中条目存在时）；
//! - **文件对话框结果在 `render()` 顶部每帧无条件轮询**（铁律）：
//!   - `"attach_upload"`（open_file 多选一）→ 读文件 → `attachments::upload`
//!     → 元数据 push 进 `item.attachments` → `app.save_vault()`；
//!   - `"attach_save"`（save_file，记住待导出的 (item_id, attach_id)——用
//!     模块内局部状态或 dialog 文件名暗示，推荐 `Ui` 独立 `attach_save:<id>`
//!     键 + 顶部轮询前缀匹配）→ `attachments::read` → 写出目标文件；
//! - 附件密钥派生：`app.master_password` + `app.vault_file`（salt/kdf）→
//!   `crypto::derive_key`（无则整区块不渲染操作按钮，仅列表）；
//! - 文本预览：`attachments::read_preview` → Some(text) 时内联只读滚动区
//!   （≤256 KiB 契约防卡顿）；None 显示「二进制附件（不支持预览）」；
//! - 删除：`attachments::delete` + 元数据移除 + `save_vault`（二次确认可省，
//!   附件删除可恢复性低但非灾难——按现有详情面板直接删 + toast 即可）；
//! - 上传 / 下载 / 删除的操作收集遵循「闭包外统一派发」铁律；循环控件包 `ui.key`。
//!
//! ## 实现说明
//! - 已实读 cpui 0.4.3 `file_dialog.rs`：`Ui::file_dialog_result(key)` 对 key 做
//!   `Id::ROOT.with(("file dialog", key))` 哈希后**精确匹配**（无前缀匹配），
//!   且结果只在对话框关闭那一帧的 `Input` 中存在（`Input::end_frame` 清空）。
//!   因此导出目标改由模块级 `Mutex<Option<ExportTarget>>` 记录 pending 的
//!   `(item_id, attachment_id)`，对话框统一用单键 `"attach_save"`；
//! - 密钥派生（Argon2id）**不在每帧渲染路径上调用**：渲染时只检查
//!   `master_password` / `vault_file` 是否齐备（决定是否显示操作按钮），
//!   实际 `derive_key` 只在点击动作（上传接收 / 导出接收 / 预览切换）时执行一次；
//! - 预览结果（文本或二进制标记）同样缓存在模块级 `Mutex` 中，按
//!   `(item_id, attachment_id)` 归属，切换条目 / 删除附件自动失效。
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use cpui::{FileDialog, IconName, Ui};
use keyvault_core::model::AttachmentMeta;
use zeroize::Zeroize as _;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::fmt_bytes;

#[path = "attachments_preview.rs"]
pub(crate) mod preview;

/// label 列宽（与 `detail.rs` 的 `LABEL_W` 约定一致）。
const LABEL_W: f32 = 84.0;

/// 待导出目标（`"attach_save"` 单键 + 模块级 pending 槽）。
struct ExportTarget {
    item_id: String,
    attachment_id: String,
}

/// 待导出目标槽（单线程 UI 帧内使用；Mutex 仅用于安全内部可变性）。
static PENDING_EXPORT: Mutex<Option<ExportTarget>> = Mutex::new(None);

/// 预览态缓存（文本 / 图片位图 / ZIP / PDF / 十六进制转储）。
struct PreviewState {
    item_id: String,
    attachment_id: String,
    content: preview::PreviewContent,
}

/// 预览态槽（模块级，按条目 + 附件双 ID 归属）。
static PREVIEW: Mutex<Option<PreviewState>> = Mutex::new(None);

/// 解锁会话内的附件派生密钥缓存（Wave 8）。
///
/// Argon2id 派生是重操作（几十至上百毫秒）；此前每次上传 / 导出 / 预览
/// 切换都重新派生。缓存按 `(lock_epoch, salt, path)` 失效：`lock_now`
/// 递增纪元（并在 [`clear_preview`] 一并显式清空），换库 / 重解锁后
/// salt 或纪元必不同 → 自动重派生。
struct CachedKey {
    /// 派生时的锁定纪元。
    epoch: u64,
    /// 库文件 KDF 盐（跨库防串用）。
    salt: [u8; keyvault_core::crypto::SALT_LEN],
    /// 库文件路径（同上）。
    path: PathBuf,
    /// 派生密钥。
    key: [u8; 32],
}

/// 派生密钥缓存槽。
static KEY_CACHE: Mutex<Option<CachedKey>> = Mutex::new(None);

/// 清空明文预览缓存与派生密钥缓存（Wave 8 冻结契约；`lock_now()` 调用，
/// 防止锁定后明文 / 密钥驻留）。
pub fn clear_preview() {
    if let Ok(mut preview) = PREVIEW.lock() {
        *preview = None;
    }
    if let Ok(mut cache) = KEY_CACHE.lock() {
        *cache = None;
    }
}

/// 附件区块的交互动作（闭包内收集，闭包外统一派发）。
enum Action {
    /// 打开上传文件选择器。
    Upload,
    /// 打开导出保存对话框（记住待导出的附件）。
    Download {
        /// 附件 ID。
        attachment_id: String,
        /// 附件显示名（保存对话框默认文件名）。
        name: String,
    },
    /// 切换文本 / 二进制预览。
    TogglePreview {
        /// 附件 ID。
        attachment_id: String,
    },
    /// 删除附件（密文 + 元数据）。
    Delete {
        /// 附件 ID。
        attachment_id: String,
    },
}

/// 附件区块渲染（`detail.rs` 卡片闭包内每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框轮询（每帧、无条件、任何按钮分支之前）=====
    poll_file_dialogs(app, ui);

    // 选中条目不存在 → 早退（detail.rs 已兜底清空，这里防御）。
    let Some(item_id) = app.vault_selected.clone() else {
        return;
    };
    let Some(attachments) = app.item(Some(&item_id)).map(|it| it.attachments.clone()) else {
        return;
    };

    // 操作按钮可用性：主密码与保险库文件（salt/kdf）齐备才显示。
    let can_operate = app.master_password.is_some() && app.vault_file.is_some();
    let t = ui.theme();
    let muted_fg = t.muted_foreground;

    // 预览态快照（仅当归属当前条目时生效）。
    let preview_guard = lock_preview();
    let active_preview: Option<&PreviewState> = preview_guard
        .as_ref()
        .filter(|p| p.item_id == item_id);

    let mut actions: Vec<Action> = Vec::new();

    // ===== 标题行：附件 + 空态/计数 + 上传入口 =====
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(tr("附件")).text_sm().muted().w(LABEL_W);
        if attachments.is_empty() {
            ui.text(tr("暂无附件")).text_sm().muted().w_fill();
        } else {
            ui.text(if is_en() {
                if attachments.len() == 1 {
                    "1 attachment".to_owned()
                } else {
                    format!("{} attachments", attachments.len())
                }
            } else {
                format!("{} 个附件", attachments.len())
            })
                .text_sm()
                .muted()
                .w_fill();
        }
        if can_operate {
            if ui
                .button(tr("上传附件"))
                .outline()
                .small()
                .icon(IconName::Upload)
                .tooltip(tr("选择文件并加密存入独立附件目录"))
                .clicked()
            {
                actions.push(Action::Upload);
            }
        } else {
            ui.text(tr("缺少主密码或保险库文件，附件操作不可用"))
                .text_sm()
                .muted();
        }
    });

    // ===== 附件行列表 =====
    for meta in &attachments {
        ui.key(&meta.id, |ui| {
            ui.column().w_fill().gap(6).children(|ui| {
                attachment_row(
                    ui,
                    meta,
                    can_operate,
                    muted_fg,
                    active_preview,
                    &mut actions,
                );
                if let Some(pv) = active_preview.filter(|p| p.attachment_id == meta.id) {
                    preview_block(ui, &t, pv);
                }
            });
        });
    }

    // 释放预览槽锁：派发阶段（预览切换 / 删除）会再次加锁，避免自锁。
    drop(preview_guard);

    // ===== 闭包外统一派发 =====
    for action in actions {
        dispatch(app, ui, &item_id, action);
    }
}

/// 单附件行：图标 + 名称 + 大小 + 预览切换 / 下载 / 删除按钮。
fn attachment_row(
    ui: &mut Ui<'_>,
    meta: &AttachmentMeta,
    can_operate: bool,
    muted_fg: cpui::Color,
    active_preview: Option<&PreviewState>,
    actions: &mut Vec<Action>,
) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.icon(IconName::Paperclip).size(14).text_color(muted_fg);
        ui.text(&meta.name).text_sm().mono().truncate().w_fill();
        ui.text(fmt_bytes(meta.size_bytes)).text_sm().muted();
        if !can_operate {
            return;
        }
        let previewing = active_preview.is_some_and(|p| p.attachment_id == meta.id);
        // 预览切换（当前预览中显示 EyeOff）。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(if previewing {
                IconName::EyeOff
            } else {
                IconName::Eye
            })
            .tooltip(if previewing { tr("收起预览") } else { tr("预览附件") })
            .clicked()
        {
            actions.push(Action::TogglePreview {
                attachment_id: meta.id.clone(),
            });
        }
        // 下载导出。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Download)
            .tooltip(tr("导出附件"))
            .clicked()
        {
            actions.push(Action::Download {
                attachment_id: meta.id.clone(),
                name: meta.name.clone(),
            });
        }
        // 删除。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Trash)
            .tooltip(tr("删除附件"))
            .clicked()
        {
            actions.push(Action::Delete {
                attachment_id: meta.id.clone(),
            });
        }
    });
}

/// 内联预览块：按附件内容分派至多格式预览渲染器（P2-19）。
fn preview_block(ui: &mut Ui<'_>, t: &cpui::Theme, pv: &PreviewState) {
    preview::render_preview(ui, t, &pv.content);
}

/// 文件对话框结果轮询：上传（`attach_upload`）与导出（`attach_save`）。
fn poll_file_dialogs(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 上传：open_file 单选，结果在对话框关闭那一帧到达。
    if let Some(paths) = ui.file_dialog_result("attach_upload") {
        let chosen = paths.first().cloned();
        handle_upload_chosen(app, chosen);
    }
    // 导出：save_file + 模块级 pending 目标。
    if let Some(paths) = ui.file_dialog_result("attach_save") {
        let target = take_pending_export();
        let chosen = paths.first().cloned();
        handle_save_chosen(app, target, chosen);
    } else if ui.file_dialog_outcome("attach_save").is_some() {
        // 取消或系统不可用：清掉 pending，避免陈旧导出目标残留。
        drop(take_pending_export());
    }
}

/// 动作派发（渲染闭包之外）。
fn dispatch(app: &mut KeyVaultApp, ui: &mut Ui<'_>, item_id: &str, action: Action) {
    match action {
        Action::Upload => {
            ui.show_file_dialog(
                "attach_upload",
                FileDialog::open_file().title(tr("选择要加密上传的附件")),
            );
        }
        Action::Download {
            attachment_id,
            name,
        } => {
            set_pending_export(item_id.to_owned(), attachment_id);
            ui.show_file_dialog(
                "attach_save",
                FileDialog::save_file()
                    .title(tr("导出解密后的附件"))
                    .file_name(safe_dialog_name(&name)),
            );
        }
        Action::TogglePreview { attachment_id } => {
            toggle_preview(app, item_id, &attachment_id);
        }
        Action::Delete { attachment_id } => {
            delete_attachment(app, item_id, &attachment_id);
        }
    }
}

/// 上传对话框结果：读文件 → 派生密钥 → core 加密上传 → 元数据入条目 → 保存。
fn handle_upload_chosen(app: &mut KeyVaultApp, chosen: Option<PathBuf>) {
    let Some(path) = chosen else {
        return;
    };
    let Some(item_id) = app.vault_selected.clone() else {
        return;
    };
    if app.item(Some(&item_id)).is_none() {
        return;
    }
    let Some((key, vault_path)) = attachment_key_and_path(app) else {
        app.toast_err(tr("上传失败"), tr("附件密钥不可用（缺少主密码或保险库文件）"));
        return;
    };
    let data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(e) => {
            app.toast_err(
                tr("上传失败"),
                if is_en() { format!("Failed to read file: {e}") } else { format!("读取文件失败: {e}") },
            );
            return;
        }
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| tr("附件").to_owned());
    let mime = guess_mime(&name);
    // P1-14：走用户配置的附件上限（设置页「附件上传上限」），不再固定
    // core 默认 16 MiB——`attachment_max_mb` 配置此前不生效。
    let max_bytes = keyvault_core::attachments::max_attachment_bytes(
        u64::from(app.cfg.attachment_max_mb.max(1)),
    );
    let pack = crate::respack_store::for_vault(&vault_path);
    let upload_res = match pack.as_deref() {
        Some(p) => keyvault_core::attachments::upload_pack(p, max_bytes, &name, mime, &data),
        None => keyvault_core::attachments::upload_with_limit(
            &vault_path, &key, &item_id, &name, mime, &data, max_bytes,
        ),
    };
    let meta = match upload_res {
        Ok(m) => m,
        Err(e) => {
            app.toast_err(tr("上传失败"), e.to_string());
            return;
        }
    };
    if let Some(vault) = app.vault.as_mut() {
        if let Some(item) = vault.item_mut(&item_id) {
            item.attachments.push(meta.clone());
            item.updated_at = chrono::Utc::now();
        }
        keyvault_core::bitwarden::sync::mark_dirty(vault, &item_id);
    }
    match app.save_vault() {
        Ok(()) => app.toast_ok(
            tr("附件已上传"),
            format!("{} · {}", meta.name, fmt_bytes(meta.size_bytes)),
        ),
        Err(e) => {
            // 原子回滚（Wave 8）：密文文件已写入，但保险库保存失败时
            // 元数据不得残留——移除刚 push 的元数据并尽力删除密文文件，
            // 恢复到上传前的一致状态。
            if let Some(item) = app.item_mut(&item_id) {
                item.attachments.retain(|a| a.id != meta.id);
            }
            let vault_path = storage_vault_path(app);
            let _ = keyvault_core::attachments::delete_pack_and_legacy(
                crate::respack_store::for_vault(&vault_path).as_deref(),
                &vault_path,
                std::slice::from_ref(&meta),
            );
            app.toast_err(
                tr("上传已回滚"),
                if is_en() { format!("Failed to save vault: {e}") } else { format!("保存保险库失败：{e}") },
            );
        }
    }
}

/// 导出对话框结果：按 pending 目标读密文解密 → 写出用户选择的目标文件。
fn handle_save_chosen(
    app: &mut KeyVaultApp,
    target: Option<ExportTarget>,
    chosen: Option<PathBuf>,
) {
    let (Some(target), Some(dest)) = (target, chosen) else {
        return;
    };
    let Some((key, vault_path)) = attachment_key_and_path(app) else {
        app.toast_err(tr("导出失败"), tr("附件密钥不可用（缺少主密码或保险库文件）"));
        return;
    };
    let Some(meta) = app
        .item(Some(&target.item_id))
        .and_then(|it| it.attachments.iter().find(|a| a.id == target.attachment_id).cloned())
    else {
        app.toast_err(tr("导出失败"), tr("附件不存在（可能已被删除）"));
        return;
    };
    let data = match keyvault_core::attachments::read_pack_or_legacy(
        crate::respack_store::for_vault(&vault_path).as_deref(),
        &vault_path,
        &key,
        &meta,
    ) {
        Ok(d) => d,
        Err(e) => {
            app.toast_err(tr("导出失败"), e.to_string());
            return;
        }
    };
    // 解密后的附件是敏感明文：Unix 下以 0600 权限创建写出（Wave 8）。
    match write_secret_file(&dest, &data) {
        Ok(()) => app.toast_ok(
            tr("附件已导出"),
            format!("{} → {}", meta.name, dest.display()),
        ),
        Err(e) => app.toast_err(
            tr("导出失败"),
            if is_en() { format!("Failed to write file: {e}") } else { format!("写入文件失败: {e}") },
        ),
    }
}

/// 以 0600 权限写出敏感文件（Unix；其他平台普通写出）。
fn write_secret_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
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
        f.write_all(data)?;
        // 显式回设（掩码可能已降低实际权限）。
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    }
    #[cfg(not(unix))]
    std::fs::write(path, data)
}

/// 预览切换：同一附件再点 → 收起；否则读取预览（派生密钥一次）。
fn toggle_preview(app: &mut KeyVaultApp, item_id: &str, attachment_id: &str) {
    {
        let mut slot = lock_preview();
        if slot
            .as_ref()
            .is_some_and(|p| p.item_id == item_id && p.attachment_id == attachment_id)
        {
            *slot = None;
            return;
        }
    }
    let Some(meta) = app
        .item(Some(item_id))
        .and_then(|it| it.attachments.iter().find(|a| a.id == attachment_id).cloned())
    else {
        app.toast_err(tr("预览失败"), tr("附件不存在（可能已被删除）"));
        return;
    };
    let Some((key, vault_path)) = attachment_key_and_path(app) else {
        app.toast_err(tr("预览失败"), tr("附件密钥不可用（缺少主密码或保险库文件）"));
        return;
    };
    match keyvault_core::attachments::read_pack_or_legacy(
        crate::respack_store::for_vault(&vault_path).as_deref(),
        &vault_path,
        &key,
        &meta,
    ) {
        Ok(mut data) => {
            let content = preview::build_preview(&meta.name, &meta.mime, &data);
            data.zeroize();
            let mut slot = lock_preview();
            *slot = Some(PreviewState {
                item_id: item_id.to_owned(),
                attachment_id: attachment_id.to_owned(),
                content,
            });
        }
        Err(e) => {
            {
                let mut slot = lock_preview();
                *slot = None;
            }
            app.toast_err(tr("预览失败"), e.to_string());
        }
    }
}

/// 删除附件（Wave 8 安全顺序：先移除元数据并落盘，成功后再删密文文件）。
///
/// 顺序理由（可恢复性）：删密文文件是不可逆的物理删除。先移元数据 +
/// `save_vault`——若保存失败，内存中的元数据可原地恢复（用户重试即可，
/// 密文仍在，零损失）；保存成功后删文件若失败，只留下磁盘上的**孤儿
/// 密文**（浪费空间但不可见、无危害）。反之（旧顺序：先删文件）若
/// `save_vault` 失败，会留下指向已不存在文件的**悬挂元数据**——UI 显示
/// 一个可点击却永远读不出的附件，比孤儿密文更糟。
fn delete_attachment(app: &mut KeyVaultApp, item_id: &str, attachment_id: &str) {
    let Some(meta) = app
        .item(Some(item_id))
        .and_then(|it| it.attachments.iter().find(|a| a.id == attachment_id).cloned())
    else {
        app.toast_err(tr("删除失败"), tr("附件不存在"));
        return;
    };
    // 1) 先移除元数据（保留克隆以便保存失败时回滚）。
    if let Some(vault) = app.vault.as_mut() {
        if let Some(item) = vault.item_mut(item_id) {
            item.attachments.retain(|a| a.id != attachment_id);
            item.updated_at = chrono::Utc::now();
        }
        keyvault_core::bitwarden::sync::mark_dirty(vault, item_id);
    }
    if let Err(e) = app.save_vault() {
        // 回滚元数据，恢复删除前状态（密文未动）。
        if let Some(item) = app.item_mut(item_id) {
            item.attachments.push(meta);
        }
        app.toast_err(
            tr("删除失败"),
            if is_en() { format!("Failed to save vault: {e}") } else { format!("保存保险库失败：{e}") },
        );
        return;
    }
    // 2) 落盘成功后再删密文文件；失败仅提示（留下无害的孤儿密文）。
    let vault_path = storage_vault_path(app);
    {
        let mut slot = lock_preview();
        if slot
            .as_ref()
            .is_some_and(|p| p.item_id == item_id && p.attachment_id == attachment_id)
        {
            *slot = None;
        }
    }
    match keyvault_core::attachments::delete_pack_and_legacy(
        crate::respack_store::for_vault(&vault_path).as_deref(),
        &vault_path,
        std::slice::from_ref(&meta),
    ) {
        Ok(_) => app.toast_ok(
            tr("附件已删除"),
            if is_en() {
                format!("Encrypted file for {} removed", meta.name)
            } else {
                format!("{} 的密文文件已移除", meta.name)
            },
        ),
        Err(e) => app.toast_err(
            tr("附件已从保险库移除"),
            if is_en() {
                format!("Failed to delete encrypted file (harmless orphan remains on disk): {e}")
            } else {
                format!("密文文件删除失败（将在磁盘残留，无危害）：{e}")
            },
        ),
    }
}

/// 由主密码 + 保险库文件 salt/kdf 派生附件密钥（与库文件同源），并返回库路径。
///
/// Wave 8：解锁会话内按 `(lock_epoch, salt, path)` 缓存派生结果——Argon2id
/// 派生是重操作，上传 / 导出 / 预览不再每次重派生。
fn attachment_key_and_path(app: &KeyVaultApp) -> Option<([u8; 32], PathBuf)> {
    let password = app.master_password.as_ref()?;
    let file = app.vault_file.as_ref()?;
    // 缓存命中（纪元 + 盐 + 路径全等）。
    {
        let cache = KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cache
            .as_ref()
            .filter(|c| c.epoch == app.lock_epoch && c.salt == file.salt && c.path == file.path)
        {
            return Some((c.key, file.path.clone()));
        }
    }
    let key =
        keyvault_core::crypto::derive_key(password.as_str(), &file.salt, &file.kdf).ok()?;
    let mut cache = KEY_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    *cache = Some(CachedKey {
        epoch: app.lock_epoch,
        salt: file.salt,
        path: file.path.clone(),
        key,
    });
    Some((key, file.path.clone()))
}

/// 附件存储所属保险库路径（优先实际打开的文件头路径）。
fn storage_vault_path(app: &KeyVaultApp) -> PathBuf {
    app.vault_file
        .as_ref()
        .map(|f| f.path.clone())
        .unwrap_or_else(|| app.vault_path.clone())
}

/// 文件对话框默认文件名：只保留基名（防元数据中的名字带路径分隔符）。
fn safe_dialog_name(name: &str) -> String {
    let base = std::path::Path::new(name)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if base.is_empty() {
        "attachment".to_owned()
    } else {
        base
    }
}

/// 按扩展名猜测 MIME（仅用于元数据展示，未知 → `application/octet-stream`）。
fn guess_mime(name: &str) -> &'static str {
    let ext = std::path::Path::new(name)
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

// ===== 模块级状态访问（锁中毒仍可用，绝不在 UI 线程 panic）=====

/// 写入待导出目标。
fn set_pending_export(item_id: String, attachment_id: String) {
    let mut slot = PENDING_EXPORT.lock().unwrap_or_else(|e| e.into_inner());
    *slot = Some(ExportTarget {
        item_id,
        attachment_id,
    });
}

/// 取出待导出目标（取出即清空）。
fn take_pending_export() -> Option<ExportTarget> {
    let mut slot = PENDING_EXPORT.lock().unwrap_or_else(|e| e.into_inner());
    slot.take()
}

/// 获取预览态锁。
fn lock_preview() -> MutexGuard<'static, Option<PreviewState>> {
    PREVIEW.lock().unwrap_or_else(|e| e.into_inner())
}

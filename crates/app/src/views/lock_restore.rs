//! 锁定页冷启动备份恢复弹窗（Wave C P1-19）：支持从 `.kvbak`（加密备份）或
//! KeyVault `.json`（明文导出信封）恢复并创建新 `.kvlt` 保险库，随后直接切换
//! 路径、写入最近库记录并尝试解锁进入。
//!
//! 铁律：
//! - `ui.file_dialog_result("pick_lock_restore_src" / "pick_lock_restore_dst")`
//!   经 `poll_dialogs` 在 `lock::render` 顶部、任何 `if` 之外每帧无条件轮询；
//! - `ui.dialog("lock_restore")` 经 `render_dialog` 每帧无条件声明；
//! - 全部口令缓冲用 `Zeroizing<String>` 包裹，取消 / 关闭 / 成功 / 锁定时立即清空。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Style, Ui};
use keyvault_core::CoreError;
use zeroize::Zeroizing;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};

/// 对话框 key。
const DIALOG_ID: &str = "lock_restore";
/// 备份源文件选择对话框 key。
const PICK_SRC_ID: &str = "pick_lock_restore_src";
/// 目标保险库保存对话框 key。
const PICK_DST_ID: &str = "pick_lock_restore_dst";
/// zxcvbn 强度等级词。
const STRENGTH_WORDS: [&str; 5] = ["弱", "一般", "良好", "很强", "极佳"];

/// 备份源格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupKind {
    /// KVBAK1 加密备份（需备份口令）。
    Kvbak,
    /// KeyVault 明文 JSON 导出信封。
    Json,
}

/// 恢复弹窗草稿（口令字段 Drop 原位擦除）。
struct RestoreDraft {
    src_path: Option<PathBuf>,
    dst_path: PathBuf,
    kind: BackupKind,
    backup_pw: Zeroizing<String>,
    new_master_pw: Zeroizing<String>,
    new_master_confirm: Zeroizing<String>,
    error: Option<String>,
}

impl RestoreDraft {
    fn new(dst_path: PathBuf) -> Self {
        Self {
            src_path: None,
            dst_path,
            kind: BackupKind::Kvbak,
            backup_pw: Zeroizing::new(String::new()),
            new_master_pw: Zeroizing::new(String::new()),
            new_master_confirm: Zeroizing::new(String::new()),
            error: None,
        }
    }

    fn wipe_secrets(&mut self) {
        self.backup_pw.clear();
        self.new_master_pw.clear();
        self.new_master_confirm.clear();
    }
}

static DRAFT: Mutex<Option<RestoreDraft>> = Mutex::new(None);
static OPEN_REQUESTED: AtomicBool = AtomicBool::new(false);
static CLEAR_REQUESTED: AtomicBool = AtomicBool::new(false);

fn lock_draft() -> std::sync::MutexGuard<'static, Option<RestoreDraft>> {
    DRAFT.lock().unwrap_or_else(|e| e.into_inner())
}

fn clear_draft() {
    if let Some(mut d) = lock_draft().take() {
        d.wipe_secrets();
    }
}

/// 锁定时清空冷启动恢复弹窗里的口令缓冲并请求关闭对话框。
pub(super) fn clear_on_lock() {
    clear_draft();
    OPEN_REQUESTED.store(false, Ordering::Release);
    CLEAR_REQUESTED.store(true, Ordering::Release);
}

/// 按文件后缀自动识别备份格式（未知后缀默认 `.kvbak`）。
fn detect_backup_kind(path: &Path) -> BackupKind {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("json") => BackupKind::Json,
        _ => BackupKind::Kvbak,
    }
}

/// 计算恢复目标 `.kvlt` 的默认保存路径（避免默认指向已存在文件）。
fn default_target_path(current_vault: &Path, first_run: bool) -> PathBuf {
    if first_run && !current_vault.exists() {
        return current_vault.to_path_buf();
    }
    if let Some(dir) = current_vault.parent().filter(|p| !p.as_os_str().is_empty()) {
        return dir.join("vault-restored.kvlt");
    }
    let fallback = keyvault_core::store::vault_default_path();
    if fallback.exists() {
        fallback.with_file_name("vault-restored.kvlt")
    } else {
        fallback
    }
}

/// 读取备份文件、解包并创建新的默认算法 KVLT 保险库（纯 IO + 核心调用，便于单测）。
fn restore_backup_to_file(
    src_path: &Path,
    kind: BackupKind,
    backup_pw: &str,
    dst_path: &Path,
    new_master_pw: &str,
) -> Result<usize, String> {
    if dst_path.exists() {
        return Err(tr("目标保险库文件已存在，请更换保存位置以避免覆盖现有数据。").to_owned());
    }
    if new_master_pw.is_empty() {
        return Err(tr("新主密码不能为空。").to_owned());
    }
    if kind == BackupKind::Kvbak && backup_pw.is_empty() {
        return Err(tr("请输入 .kvbak 加密备份口令。").to_owned());
    }
    let raw = Zeroizing::new(
        std::fs::read_to_string(src_path).map_err(|e| {
            if is_en() { format!("Failed to read backup file: {e}") } else { format!("读取备份文件失败：{e}") }
        })?,
    );
    let vault = match kind {
        BackupKind::Kvbak => keyvault_core::export::import_backup(&raw, backup_pw).map_err(|e| {
            match e {
                CoreError::BadPassword => tr("备份口令错误或备份文件已被篡改。").to_owned(),
                other => if is_en() { format!("Failed to parse encrypted backup: {other}") } else { format!("解析加密备份失败：{other}") },
            }
        })?,
        BackupKind::Json => {
            keyvault_core::export::import_json(&raw).map_err(|e| {
                if is_en() { format!("Failed to parse JSON export: {e}") } else { format!("解析 JSON 导出失败：{e}") }
            })?
        }
    };
    if let Some(parent) = dst_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| {
            if is_en() { format!("Failed to create target directory: {e}") } else { format!("创建目标目录失败：{e}") }
        })?;
    }
    let count = vault.items.len();
    keyvault_core::store::create(dst_path, new_master_pw, &vault)
        .map_err(|e| if is_en() { format!("Failed to write new vault: {e}") } else { format!("写入新保险库失败：{e}") })?;
    Ok(count)
}

/// 待执行的备份恢复请求（避免 5 元组触发 `clippy::type_complexity`）。
struct RestoreReq {
    src: PathBuf,
    kind: BackupKind,
    backup_pw: Zeroizing<String>,
    dst: PathBuf,
    new_master_pw: Zeroizing<String>,
}

/// 在锁定页 / 首次创建页顶部每帧无条件轮询备份恢复文件对话框结果。
pub(super) fn poll_dialogs(_app: &KeyVaultApp, ui: &mut Ui<'_>) {
    if let Some(paths) = ui.file_dialog_result(PICK_SRC_ID)
        && let Some(chosen) = paths.first().cloned()
        && let Some(d) = lock_draft().as_mut()
    {
        d.kind = detect_backup_kind(&chosen);
        d.src_path = Some(chosen);
        d.error = None;
    }
    if let Some(paths) = ui.file_dialog_result(PICK_DST_ID)
        && let Some(chosen) = paths.first().cloned()
        && let Some(d) = lock_draft().as_mut()
    {
        d.dst_path = super::ensure_kvlt_ext(chosen);
        d.error = None;
    }
}

/// 锁定页 / 首次创建卡片上的「从备份恢复」入口按钮。
pub(super) fn trigger_button(ui: &mut Ui<'_>) {
    if ui
        .button(tr("从备份恢复"))
        .ghost()
        .w_fill()
        .icon(IconName::RotateCcw)
        .clicked()
    {
        OPEN_REQUESTED.store(true, Ordering::Release);
    }
}

/// 每帧无条件声明并驱动「从备份恢复」模态弹窗。
pub(super) fn render_dialog(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if CLEAR_REQUESTED.swap(false, Ordering::AcqRel) {
        clear_draft();
        if ui.is_dialog_open(DIALOG_ID) {
            ui.close_dialog(DIALOG_ID);
        }
    }
    if OPEN_REQUESTED.swap(false, Ordering::AcqRel) {
        *lock_draft() = Some(RestoreDraft::new(default_target_path(
            &app.vault_path,
            app.first_run,
        )));
        ui.open_dialog(DIALOG_ID);
    }

    let mut want_pick_src = false;
    let mut pick_dst_seed: Option<PathBuf> = None;
    let mut want_cancel = false;
    let mut restore_req: Option<RestoreReq> = None;

    {
        let mut guard = lock_draft();
        ui.dialog(DIALOG_ID).title(tr("从备份恢复保险库")).children(|ui| {
            let Some(draft) = guard.as_mut() else {
                return;
            };
            let dst_exists = draft.dst_path.exists();
            let mut submitted = false;

            ui.scroll().w_fill().h(380.0).scrollbar_gutter().pr(10).gap(10).children(|ui| {
                ui.text(tr("从 .kvbak 加密备份或 KeyVault .json 导出文件恢复为新的本地 .kvlt 保险库，并使用下方设置的新主密码重新加密。"))
                .text_sm()
                .muted();

                // 备份源文件。
                field(ui, tr("备份文件"), |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        match &draft.src_path {
                            Some(p) => {
                                ui.text(p.display().to_string())
                                    .text_sm()
                                    .mono()
                                    .truncate()
                                    .w_fill();
                            }
                            None => {
                                ui.text(tr("未选择")).text_sm().muted().w_fill();
                            }
                        }
                        if ui.button(tr("选择文件…")).outline().small().clicked() {
                            want_pick_src = true;
                        }
                    });
                });

                // 格式切换（选文件时自动识别，也可手动覆盖）。
                field(ui, tr("备份格式"), |ui| {
                    ui.row().gap(6).children(|ui| {
                        for (kind, label) in [
                            (BackupKind::Kvbak, "KVBAK 加密备份"),
                            (BackupKind::Json, "JSON 明文导出"),
                        ] {
                            let active = draft.kind == kind;
                            ui.key(label, |ui| {
                                let clicked = if active {
                                    ui.button(tr(label)).primary().small().clicked()
                                } else {
                                    ui.button(tr(label)).outline().small().clicked()
                                };
                                if clicked {
                                    draft.kind = kind;
                                    draft.error = None;
                                    if kind == BackupKind::Json {
                                        draft.backup_pw.clear();
                                    }
                                }
                            });
                        }
                    });
                });

                // 备份口令（仅 .kvbak）或明文提示（.json）。
                if draft.kind == BackupKind::Kvbak {
                    field(ui, tr("备份口令"), |ui| {
                        let resp = ui
                            .text_input(&mut draft.backup_pw)
                            .password()
                            .revealable()
                            .placeholder(tr("创建 .kvbak 备份时设置的口令"))
                            .w_fill()
                            .response();
                        if resp.changed() {
                            draft.error = None;
                        }
                        submitted |= resp.submitted();
                    });
                } else {
                    ui.alert(tr("JSON 导出文件为明文格式，恢复完成后建议安全删除原文件。"))
                        .warning();
                }

                // 目标保存路径。
                field(ui, tr("保存位置"), |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(draft.dst_path.display().to_string())
                            .text_sm()
                            .mono()
                            .truncate()
                            .w_fill();
                        if ui.button(tr("更改位置…")).outline().small().clicked() {
                            pick_dst_seed = Some(draft.dst_path.clone());
                        }
                    });
                });
                if dst_exists {
                    ui.alert(tr("目标文件已存在，为避免覆盖现有保险库，请更换保存位置。"))
                        .danger();
                }

                // 新主密码 + 确认 + 强度条。
                field(ui, tr("新主密码"), |ui| {
                    let resp = ui
                        .text_input(&mut draft.new_master_pw)
                        .password()
                        .revealable()
                        .placeholder(tr("为恢复后的保险库设置主密码"))
                        .w_fill()
                        .response();
                    if resp.changed() {
                        draft.error = None;
                    }
                    submitted |= resp.submitted();
                });
                field(ui, tr("确认主密码"), |ui| {
                    let resp = ui
                        .text_input(&mut draft.new_master_confirm)
                        .password()
                        .revealable()
                        .placeholder(tr("再次输入新主密码"))
                        .w_fill()
                        .response();
                    if resp.changed() {
                        draft.error = None;
                    }
                    submitted |= resp.submitted();
                });
                render_strength_bar(draft.new_master_pw.as_str(), ui);

                if !draft.new_master_confirm.is_empty()
                    && draft.new_master_pw != draft.new_master_confirm
                {
                    ui.text(tr("两次输入的新主密码不一致。")).text_sm().muted();
                }

                if let Some(err) = draft.error.clone()
                    && ui.alert(&err).danger().closable().closed()
                {
                    draft.error = None;
                }
            });

            let need_pw = draft.kind == BackupKind::Kvbak;
            let can_restore = draft.src_path.is_some()
                && !dst_exists
                && (!need_pw || !draft.backup_pw.is_empty())
                && !draft.new_master_pw.is_empty()
                && draft.new_master_pw == draft.new_master_confirm;

            let mut go = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                want_cancel = ui.button(tr("取消")).outline().small().clicked();
                go = ui
                    .button(tr("恢复并打开"))
                    .primary()
                    .small()
                    .icon(IconName::ShieldCheck)
                    .disabled(!can_restore)
                    .clicked();
            });
            if (go || (submitted && can_restore))
                && let Some(src) = draft.src_path.clone()
            {
                restore_req = Some(RestoreReq {
                    src,
                    kind: draft.kind,
                    backup_pw: draft.backup_pw.clone(),
                    dst: draft.dst_path.clone(),
                    new_master_pw: draft.new_master_pw.clone(),
                });
            }
        });
    }

    if want_pick_src {
        ui.show_file_dialog(
            PICK_SRC_ID,
            FileDialog::open_file()
                .title(tr("选择备份文件"))
                .filter(tr("玄钥备份"), &["kvbak", "json"]),
        );
    }
    if let Some(seed) = pick_dst_seed {
        let name = seed
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("vault-restored.kvlt");
        let mut dialog = FileDialog::save_file()
            .title(tr("选择新保险库保存位置"))
            .file_name(name)
            .filter(tr("玄钥保险库"), &["kvlt"]);
        if let Some(dir) = seed.parent().filter(|p| p.is_dir()) {
            dialog = dialog.directory(dir);
        }
        ui.show_file_dialog(PICK_DST_ID, dialog);
    }
    if want_cancel {
        clear_draft();
        ui.close_dialog(DIALOG_ID);
    }
    if let Some(req) = restore_req {
        match restore_backup_to_file(
            &req.src,
            req.kind,
            &req.backup_pw,
            &req.dst,
            &req.new_master_pw,
        ) {
            Ok(item_count) => {
                clear_draft();
                ui.close_dialog(DIALOG_ID);
                *super::lock_prev_path() = None;
                super::clear_daemon_pw(ui);
                app.vault_path = req.dst.clone();
                app.first_run = false;
                app.lock_password.clear();
                app.lock_confirm.clear();
                app.lock_error = None;
                app.cfg.record_recent_vault(&req.dst);
                app.save_cfg();
                match app.try_unlock(&req.new_master_pw) {
                    Ok(()) => {
                        app.toast_ok(
                            tr("备份已恢复"),
                            if is_en() {
                                format!("Restored {item_count} items and opened the new vault")
                            } else {
                                format!("已恢复 {item_count} 条条目并打开新保险库")
                            },
                        );
                    }
                    Err(e) => {
                        app.lock_error = Some(if is_en() {
                            format!("Vault restored, but auto-unlock failed: {e}")
                        } else {
                            format!("保险库已恢复，但自动解锁失败：{e}")
                        });
                    }
                }
            }
            Err(err) => {
                if let Some(d) = lock_draft().as_mut() {
                    d.error = Some(err);
                }
            }
        }
    }
    if ui.dialog_dismissed(DIALOG_ID) {
        clear_draft();
    }
}

/// 弹窗内表单行（固定标签列宽防止窄弹窗裁切）。
fn field(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(92).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

/// 缓存式 zxcvbn 密码强度条。
fn render_strength_bar(pw: &str, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let track = t.muted;
    let danger = t.danger;
    let warning = t.warning;
    let success = t.success;
    let pw_owned = pw.to_owned();
    let score = ui.local_mut(
        "lock_restore_pw_score",
        || (String::new(), 0_u8),
        |(last, score)| {
            if last != &pw_owned {
                *score = keyvault_core::generator::zxcvbn_score(&pw_owned);
                *last = pw_owned.clone();
            }
            *score
        },
    );
    let fill = if pw.is_empty() {
        0.0
    } else {
        (score as f32 + 1.0) / 5.0
    };
    let word = if pw.is_empty() {
        tr("未设置")
    } else {
        tr(STRENGTH_WORDS[(score as usize).min(4)])
    };
    let color = match score {
        0 => danger,
        1 | 2 => warning,
        _ => success,
    };
    ui.canvas(cpui::Sizing::FILL, cpui::Sizing::Fixed(6.0))
        .paint(move |p| {
            let (w, h) = p.size();
            p.rounded(cpui::Rect::new(0.0, 0.0, w, h), 3.0, track);
            if fill > 0.0 {
                let fw = (w * fill).max(h).min(w);
                p.rounded(cpui::Rect::new(0.0, 0.0, fw, h), 3.0, color);
            }
        });
    ui.text(if is_en() { format!("Strength: {word}") } else { format!("密码强度：{word}") }).text_sm().muted();
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::export::{export_encrypted_backup, export_json};

    #[test]
    fn detect_backup_kind_by_extension() {
        assert_eq!(detect_backup_kind(Path::new("/tmp/a.json")), BackupKind::Json);
        assert_eq!(detect_backup_kind(Path::new("/tmp/A.JSON")), BackupKind::Json);
        assert_eq!(detect_backup_kind(Path::new("/tmp/a.kvbak")), BackupKind::Kvbak);
        assert_eq!(detect_backup_kind(Path::new("/tmp/a.KVBAK")), BackupKind::Kvbak);
        assert_eq!(detect_backup_kind(Path::new("/tmp/a.bin")), BackupKind::Kvbak);
    }

    #[test]
    fn default_target_path_avoids_overwriting_existing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("vault.kvlt");
        assert_eq!(default_target_path(&missing, true), missing);
        std::fs::write(&missing, b"existing").expect("seed");
        assert_eq!(
            default_target_path(&missing, false),
            dir.path().join("vault-restored.kvlt")
        );
        assert_eq!(
            default_target_path(&missing, true),
            dir.path().join("vault-restored.kvlt")
        );
    }

    #[test]
    fn restore_backup_to_file_kvbak_and_json_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = crate::demo::demo_vault();
        let expected_items = vault.items.len();

        let kvbak_path = dir.path().join("backup.kvbak");
        let kvbak_text = export_encrypted_backup(&vault, "bak-pass-123").expect("export kvbak");
        std::fs::write(&kvbak_path, kvbak_text).expect("write kvbak");

        let dst_kvbak = dir.path().join("restored-a.kvlt");
        // 错误口令拒绝且不创建目标文件。
        assert!(restore_backup_to_file(&kvbak_path, BackupKind::Kvbak, "wrong", &dst_kvbak, "new-pw-1").is_err());
        assert!(!dst_kvbak.exists());

        // 正确口令成功恢复。
        let count = restore_backup_to_file(
            &kvbak_path,
            BackupKind::Kvbak,
            "bak-pass-123",
            &dst_kvbak,
            "new-pw-1",
        )
        .expect("restore kvbak");
        assert_eq!(count, expected_items);
        let opened = keyvault_core::store::open(&dst_kvbak).expect("open restored");
        assert_eq!(opened.unlock("new-pw-1").expect("unlock").items.len(), expected_items);

        // 拒绝覆盖已有文件。
        assert!(restore_backup_to_file(
            &kvbak_path,
            BackupKind::Kvbak,
            "bak-pass-123",
            &dst_kvbak,
            "new-pw-2",
        )
        .is_err());

        // JSON 明文导出恢复。
        let json_path = dir.path().join("backup.json");
        std::fs::write(&json_path, export_json(&vault).expect("export json")).expect("write json");
        let dst_json = dir.path().join("restored-b.kvlt");
        let json_count = restore_backup_to_file(&json_path, BackupKind::Json, "", &dst_json, "new-pw-3")
            .expect("restore json");
        assert_eq!(json_count, expected_items);
        let opened_json = keyvault_core::store::open(&dst_json).expect("open json restored");
        assert_eq!(
            opened_json.unlock("new-pw-3").expect("unlock json").items.len(),
            expected_items
        );
    }
}

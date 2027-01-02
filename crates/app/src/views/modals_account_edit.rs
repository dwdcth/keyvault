//! 修改账户弹窗：编辑显示名、标识色及类型专属配置（Bitwarden 地址/邮箱、KeePass 路径）。
//!
//! 架构对齐 `modals_kdbx.rs`：使用模块级草稿槽（避免继续膨胀已近 800 行的 `app.rs`），
//! 在 `modals.rs::render_all` 中每帧无条件挂载。
//!
//! 安全纪律：
//! - `ui.file_dialog_result("pick_edit_kdbx_path")` 在 [`render`] 顶部每帧无条件轮询；
//! - Bitwarden 账户更改 `server_url` 或 `email` 且命中当前活跃 `bw_session_account` 时，
//!   立即清空 `bw_session` / `bw_session_account`，防止旧会话误同步到新端点或新账号；
//! - 绝不在持有模块草稿 `Mutex` 锁时调用 `app.save_vault()` 或打开文件对话框。

use std::sync::Mutex;

use cpui::{Color, FileDialog, IconName, Style, Ui};
use keyvault_core::model::{Account, AccountKind};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::ACCENT_PRESETS;
use crate::views::modals::field;

/// 弹窗 ID（与 `edit_item` 等其他弹窗区分）。
const DIALOG_ID: &str = "edit_account";
/// KeePass `.kdbx` 路径选择对话框键。
const FILE_DIALOG_ID: &str = "pick_edit_kdbx_path";

/// 账户类型专属可编辑草稿。
#[derive(Debug, Clone, PartialEq, Eq)]
enum KindDraft {
    /// 本地保险库（无可编辑连接参数）。
    Local,
    /// Bitwarden / Vaultwarden 云端账户。
    Bitwarden {
        server_url: String,
        email: String,
    },
    /// KeePass `.kdbx` 文件账户。
    Kdbx {
        file_path: String,
    },
}

/// 账户编辑草稿。
#[derive(Debug, Clone)]
struct Draft {
    /// 目标账户 ID。
    id: String,
    /// 显示名。
    label: String,
    /// 品牌色种子（`0xRRGGBB`）。
    color_seed: u32,
    /// 类型专属字段。
    kind: KindDraft,
}

/// 模块级单槽草稿（UI 单线程访问，`Mutex` 仅提供安全内部可变性）。
static DRAFT: Mutex<Option<Draft>> = Mutex::new(None);

/// 锁中毒时仍可恢复，避免 UI 线程 panic。
fn lock_draft() -> std::sync::MutexGuard<'static, Option<Draft>> {
    DRAFT.lock().unwrap_or_else(|e| e.into_inner())
}

/// 锁定时清空模块级账户编辑草稿（`app_security::lock_now` 调用）。
pub fn clear_on_lock() {
    *lock_draft() = None;
}

/// 发起一次账户编辑请求（账户页卡片「修改」按钮调用）。
pub fn request_edit(account: &Account) {
    let kind = match &account.kind {
        AccountKind::Local => KindDraft::Local,
        AccountKind::Bitwarden { server_url, email } => KindDraft::Bitwarden {
            server_url: server_url.clone(),
            email: email.clone(),
        },
        AccountKind::Kdbx { file_path } => KindDraft::Kdbx {
            file_path: file_path.clone(),
        },
    };
    *lock_draft() = Some(Draft {
        id: account.id.clone(),
        label: account.label.clone(),
        color_seed: account.color_seed,
        kind,
    });
}

/// 渲染修改账户弹窗（`modals.rs::render_all` 每帧无条件调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框结果轮询（每帧、无条件、任何按钮分支之前）=====
    if let Some(paths) = ui.file_dialog_result(FILE_DIALOG_ID)
        && let Some(chosen) = paths.first()
    {
        let path_str = chosen.to_string_lossy().into_owned();
        if let Some(draft) = lock_draft().as_mut()
            && let KindDraft::Kdbx { file_path } = &mut draft.kind
        {
            *file_path = path_str;
        }
    }

    let has_draft = lock_draft().is_some();
    if has_draft && !ui.is_dialog_open(DIALOG_ID) {
        ui.open_dialog(DIALOG_ID);
    }

    let mut close = false;
    let mut open_kdbx_picker = false;
    let mut pending_save: Option<Draft> = None;

    if has_draft {
        let mut slot = lock_draft();
        let Some(draft) = slot.as_mut() else {
            return;
        };
        ui.dialog(DIALOG_ID).title(tr("修改账户")).children(|ui| {
            let mut submitted = false;
            let mut kind_invalid = false;
            ui.scroll().w_fill().h(300.0).scrollbar_gutter().pr(10).gap(10).children(|ui| {
            field(ui, tr("显示名称"), |ui| {
                submitted |= ui
                    .text_input(&mut draft.label)
                    .placeholder(tr("例如：个人保险库 / 工作 Bitwarden"))
                    .w_fill()
                    .response()
                    .submitted();
            });

            // 标识色：与设置页强调色色板保持一致交互风格。
            let current_seed = draft.color_seed;
            let mut picked_seed: Option<u32> = None;
            field(ui, tr("标识色"), |ui| {
                ui.flow().gap(8).children(|ui| {
                    for preset in ACCENT_PRESETS {
                        ui.key(preset.seed, |ui| {
                            let selected = current_seed == preset.seed;
                            let t2 = ui.theme();
                            let border_strong = t2.border_strong;
                            let radius = t2.radius_sm;
                            let style = Style::row()
                                .w(30)
                                .h(24)
                                .items_center()
                                .justify_center()
                                .bg(Color::hex(preset.seed))
                                .rounded(radius)
                                .when(selected, |s| s.border(2, border_strong));
                            let (_, resp) = ui.container(style).children_with_response(|ui| {
                                if selected {
                                    ui.icon(IconName::Check)
                                        .size(13)
                                        .text_color(Color::hex(0xFFFFFF));
                                }
                            });
                            if resp.clicked() {
                                picked_seed = Some(preset.seed);
                            }
                        });
                    }
                });
            });
            if let Some(seed) = picked_seed {
                draft.color_seed = seed;
            }

            // 按账户类型显示专属字段。
            kind_invalid = match &mut draft.kind {
                KindDraft::Local => {
                    ui.text(tr("本地保险库账户：仅可修改显示名称与标识色。"))
                        .text_sm()
                        .muted();
                    false
                }
                KindDraft::Bitwarden { server_url, email } => {
                    field(ui, tr("服务器地址"), |ui| {
                        submitted |= ui
                            .text_input(server_url)
                            .placeholder("https://vault.example.net")
                            .w_fill()
                            .response()
                            .submitted();
                    });
                    field(ui, tr("登录邮箱"), |ui| {
                        submitted |= ui
                            .text_input(email)
                            .placeholder("name@example.com")
                            .w_fill()
                            .response()
                            .submitted();
                    });
                    let missing = server_url.trim().is_empty() || email.trim().is_empty();
                    if missing {
                        ui.alert(tr("服务器地址与登录邮箱均不能为空。")).warning();
                    } else {
                        ui.text(tr("更改服务器地址或邮箱后，下次同步将需要重新登录。"))
                            .text_sm()
                            .muted();
                    }
                    missing
                }
                KindDraft::Kdbx { file_path } => {
                    field(ui, tr("文件路径"), |ui| {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            submitted |= ui
                                .text_input(file_path)
                                .placeholder("/path/to/vault.kdbx")
                                .w_fill()
                                .response()
                                .submitted();
                            if ui
                                .button(tr("浏览…"))
                                .outline()
                                .small()
                                .icon(IconName::FolderOpen)
                                .clicked()
                            {
                                open_kdbx_picker = true;
                            }
                        });
                    });
                    ui.text(tr("仅更新关联的 .kdbx 路径记录，不会自动重导或改动本地条目。"))
                        .text_sm()
                        .muted();
                    false
                }
            };
            });

            let can_save = !draft.label.trim().is_empty() && !kind_invalid;
            let mut cancel = false;
            let mut save = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button(tr("取消")).outline().small().clicked();
                save = ui
                    .button(tr("保存"))
                    .primary()
                    .small()
                    .icon(IconName::Check)
                    .disabled(!can_save)
                    .clicked();
            });

            if cancel {
                close = true;
            } else if save || (submitted && can_save) {
                pending_save = Some(draft.clone());
            }
        });
        drop(slot);
    }

    // ===== 锁外统一执行文件弹窗、落盘与 Toast =====
    if open_kdbx_picker {
        ui.show_file_dialog(
            FILE_DIALOG_ID,
            FileDialog::open_file().title(tr("选择 KeePass 数据库 (.kdbx)")),
        );
    }

    if let Some(draft) = pending_save {
        match apply_edit(app, draft) {
            Ok((label, session_cleared)) => {
                match app.save_vault() {
                    Ok(()) => {
                        let detail = if session_cleared {
                            if is_en() {
                                format!("\"{label}\" saved (connection changed; saved password & auto-sync cleared, please sign in again)")
                            } else {
                                format!("「{label}」已保存（连接信息已变更，已清除记住的密码与自动同步，请重新登录）")
                            }
                        } else if is_en() {
                            format!("\"{label}\" saved")
                        } else {
                            format!("「{label}」已保存")
                        };
                        app.toast_ok(tr("账户已更新"), detail);
                        close = true;
                    }
                    Err(err) => {
                        let body = if is_en() { format!("Failed to save account changes: {err}") } else { format!("账户修改未能落盘：{err}") };
                        app.toast_err(tr("保存失败"), body);
                    }
                }
            }
            Err(msg) => app.toast_err(tr("无法保存"), msg),
        }
    }

    if close {
        *lock_draft() = None;
        ui.close_dialog(DIALOG_ID);
    }
    if ui.dialog_dismissed(DIALOG_ID) {
        *lock_draft() = None;
    }
}

/// 将草稿变更写回内存保险库，返回 `(更新后的显示名, 是否清空了 Bitwarden 会话)`。
fn apply_edit(app: &mut KeyVaultApp, draft: Draft) -> Result<(String, bool), &'static str> {
    let label = draft.label.trim().to_owned();
    if label.is_empty() {
        return Err(tr("显示名称不能为空"));
    }

    // 先校验类型字段，确保不留半修改状态。
    let next_kind = match draft.kind {
        KindDraft::Local => AccountKind::Local,
        KindDraft::Bitwarden { server_url, email } => {
            let server_url = server_url.trim().to_owned();
            let email = email.trim().to_owned();
            if server_url.is_empty() || email.is_empty() {
                return Err(tr("服务器地址与登录邮箱均不能为空"));
            }
            AccountKind::Bitwarden { server_url, email }
        }
        KindDraft::Kdbx { file_path } => AccountKind::Kdbx {
            file_path: file_path.trim().to_owned(),
        },
    };

    let vault = app.vault.as_mut().ok_or(tr("保险库尚未打开"))?;
    let account = vault
        .accounts
        .iter_mut()
        .find(|a| a.id == draft.id)
        .ok_or(tr("目标账户已不存在"))?;

    let bw_endpoint_changed = match (&account.kind, &next_kind) {
        (
            AccountKind::Bitwarden {
                server_url: old_url,
                email: old_email,
            },
            AccountKind::Bitwarden {
                server_url: new_url,
                email: new_email,
            },
        ) => old_url != new_url || old_email != new_email,
        _ => false,
    };

    account.label = label.clone();
    account.color_seed = draft.color_seed;
    account.kind = next_kind;
    account.updated_at = chrono::Utc::now();

    let mut endpoint_reset = false;
    if bw_endpoint_changed {
        vault.sync_state.account_prefs.remove(&draft.id);
        crate::bw_auto_sync::clear_account(&draft.id);
        if app.bw_session_account.as_deref() == Some(draft.id.as_str()) {
            app.bw_session = None;
            app.bw_session_account = None;
        }
        endpoint_reset = true;
    }

    Ok((label, endpoint_reset))
}

#[cfg(test)]
mod tests {
    use keyvault_core::bitwarden::BitwardenClient;
    use keyvault_core::model::{Account, AccountKind};

    use super::*;
    use crate::app::Tab;
    use crate::visual_tests::make_demo_app;

    fn sample_bw_account(id: &str, url: &str, email: &str) -> Account {
        let now = chrono::Utc::now();
        Account {
            id: id.to_owned(),
            label: "工作 BW".to_owned(),
            kind: AccountKind::Bitwarden {
                server_url: url.to_owned(),
                email: email.to_owned(),
            },
            color_seed: 0x0D9488,
            locked: false,
            created_at: now,
            updated_at: now,
            last_sync_at: None,
        }
    }

    #[test]
    fn apply_edit_preserves_bw_session_when_only_label_and_color_change() {
        let mut app = make_demo_app(Tab::Accounts, false);
        let acc = sample_bw_account("bw-1", "https://vault.example.net", "a@example.net");
        app.vault.as_mut().unwrap().accounts.push(acc);
        app.bw_session = Some(BitwardenClient::new("https://vault.example.net").unwrap());
        app.bw_session_account = Some("bw-1".to_owned());

        let (label, cleared) = apply_edit(
            &mut app,
            Draft {
                id: "bw-1".to_owned(),
                label: "  个人 Vaultwarden  ".to_owned(),
                color_seed: 0x7C3AED,
                kind: KindDraft::Bitwarden {
                    server_url: "https://vault.example.net".to_owned(),
                    email: "a@example.net".to_owned(),
                },
            },
        )
        .unwrap();

        assert_eq!(label, "个人 Vaultwarden");
        assert!(!cleared);
        assert!(app.bw_session.is_some());
        let saved = app
            .vault
            .as_ref()
            .unwrap()
            .accounts
            .iter()
            .find(|a| a.id == "bw-1")
            .unwrap();
        assert_eq!(saved.label, "个人 Vaultwarden");
        assert_eq!(saved.color_seed, 0x7C3AED);
    }

    #[test]
    fn apply_edit_clears_bw_session_when_endpoint_or_email_changes() {
        let mut app = make_demo_app(Tab::Accounts, false);
        let acc = sample_bw_account("bw-2", "https://vault.example.net", "a@example.net");
        {
            let vault = app.vault.as_mut().unwrap();
            vault.accounts.push(acc);
            vault.sync_state.account_prefs.insert(
                "bw-2".to_owned(),
                keyvault_core::model::SyncAccountPrefs {
                    remember_password: true,
                    auto_sync: true,
                    auto_sync_interval_mins: 15,
                    bidirectional: true,
                    saved_password: Some(keyvault_core::model::SecretString::new("pw")),
                    bw_refresh_token: None,
                },
            );
        }
        app.bw_session = Some(BitwardenClient::new("https://vault.example.net").unwrap());
        app.bw_session_account = Some("bw-2".to_owned());

        let (_, cleared) = apply_edit(
            &mut app,
            Draft {
                id: "bw-2".to_owned(),
                label: "工作 BW".to_owned(),
                color_seed: 0x0D9488,
                kind: KindDraft::Bitwarden {
                    server_url: "https://other.example.net".to_owned(),
                    email: "a@example.net".to_owned(),
                },
            },
        )
        .unwrap();

        assert!(cleared);
        assert!(app.bw_session.is_none());
        assert!(app.bw_session_account.is_none());
        assert!(
            !app.vault
                .as_ref()
                .unwrap()
                .sync_state
                .account_prefs
                .contains_key("bw-2")
        );
    }

    #[test]
    fn apply_edit_rejects_empty_label_or_bw_fields() {
        let mut app = make_demo_app(Tab::Accounts, false);
        let acc = sample_bw_account("bw-3", "https://vault.example.net", "a@example.net");
        app.vault.as_mut().unwrap().accounts.push(acc);

        assert!(
            apply_edit(
                &mut app,
                Draft {
                    id: "bw-3".to_owned(),
                    label: "   ".to_owned(),
                    color_seed: 0x3B63D6,
                    kind: KindDraft::Bitwarden {
                        server_url: "https://vault.example.net".to_owned(),
                        email: "a@example.net".to_owned(),
                    },
                },
            )
            .is_err()
        );
        assert!(
            apply_edit(
                &mut app,
                Draft {
                    id: "bw-3".to_owned(),
                    label: "ok".to_owned(),
                    color_seed: 0x3B63D6,
                    kind: KindDraft::Bitwarden {
                        server_url: "  ".to_owned(),
                        email: "a@example.net".to_owned(),
                    },
                },
            )
            .is_err()
        );
    }

    #[test]
    fn apply_edit_updates_kdbx_path_trimmed() {
        let mut app = make_demo_app(Tab::Accounts, false);
        let now = chrono::Utc::now();
        app.vault.as_mut().unwrap().accounts.push(Account {
            id: "kdbx-1".to_owned(),
            label: "KeePass".to_owned(),
            kind: AccountKind::Kdbx {
                file_path: "/old.kdbx".to_owned(),
            },
            color_seed: 0xD97706,
            locked: false,
            created_at: now,
            updated_at: now,
            last_sync_at: None,
        });

        apply_edit(
            &mut app,
            Draft {
                id: "kdbx-1".to_owned(),
                label: "归档库".to_owned(),
                color_seed: 0x475569,
                kind: KindDraft::Kdbx {
                    file_path: "  /new/archive.kdbx  ".to_owned(),
                },
            },
        )
        .unwrap();

        let saved = app
            .vault
            .as_ref()
            .unwrap()
            .accounts
            .iter()
            .find(|a| a.id == "kdbx-1")
            .unwrap();
        assert_eq!(saved.label, "归档库");
        assert_eq!(
            saved.kind,
            AccountKind::Kdbx {
                file_path: "/new/archive.kdbx".to_owned()
            }
        );
    }
}

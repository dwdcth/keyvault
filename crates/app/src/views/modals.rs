//! 统一弹窗收口：条目编辑、添加账户、确认删除、加密备份、快捷键说明。
//!
//! 声明纪律：
//! - 所有 `ui.dialog(...)` 每帧无条件声明（关闭帧 `children` 返回 `None` 自动跳过）；
//! - 打开用「一次性触发器」：视图置位 app 标志 → 本函数首行转 `ui.open_dialog(key)`；
//! - 弹窗内表单直接绑定 `&mut app.草稿字段`（dialog children 不是 table 闭包，允许）；
//! - 按钮分支里同时要 `&mut app` 与 `ui.close_dialog` 时，先 match app 存结果再关弹窗。

use cpui::{FileDialog, IconName, Style, Ui};
use keyvault_core::model::{Account, AccountKind, ItemKindTag, Vault};

use crate::app::{KeyVaultApp, ToastTone};
use crate::edit::{AddAccountKind, EditDraft};
use crate::i18n::{is_en, tr};

#[path = "modals_edit_extra.rs"]
pub mod modals_edit_extra;

/// 弹窗总入口：解锁态每帧由 `App::ui`（app_run.rs）无条件调用。
pub fn render_all(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 一次性触发器（bool 置位型）=====
    if app.modal_edit_open {
        app.modal_edit_open = false;
        modals_edit_extra::clear_pending_attachments();
        ui.open_dialog("edit_item");
    }
    if app.modal_hotkeys_open {
        app.modal_hotkeys_open = false;
        ui.open_dialog("hotkey_help");
    }
    // Option 持有型：草稿存在但弹窗未开 → 打开（避免每帧重复 open_dialog）。
    if app.modal_add_account.is_some() && !ui.is_dialog_open("add_account") {
        ui.open_dialog("add_account");
    }
    if app.modal_confirm_delete.is_some() && !ui.is_dialog_open("confirm_delete") {
        ui.open_dialog("confirm_delete");
    }

    // ===== .kdbx 路径与密钥文件对话框结果轮询（每帧、无条件）=====
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_path")
        && let Some(p) = paths.first()
    {
        let s = p.to_string_lossy().into_owned();
        if let Some(draft) = app.modal_add_account.as_mut()
            && let AddAccountKind::Kdbx { file_path, .. } = &mut draft.kind {
                *file_path = s;
            }
    }
    super::modals_kdbx::poll_add_keyfile(ui);

    // ===== 声明（每帧无条件）=====
    render_edit_item(app, ui);
    render_add_account(app, ui);
    render_confirm_delete(app, ui);
    // 账户删除确认（Wave 8：accounts 页危险操作统一走确认弹窗）。
    super::accounts::render_delete_confirm(app, ui);
    render_hotkey_help(app, ui);
    super::modals_browser::render_pair(app, ui);
    super::modals_browser::render_passkey(app, ui);
    super::modals_sync::render(app, ui);
    super::modals_ssh::render(app, ui);
    // modals_kdbx：.kdbx4 导出弹窗 + 加密备份弹窗（Wave 8 迁入）。
    super::modals_kdbx::render(app, ui);
    super::modals_account_edit::render(app, ui);
    // Wave 10 Track B：主密码重验 / 文件夹管理 / 过滤方案弹窗。
    super::modals_reprompt::render(app, ui);
    super::modals_folders::render(app, ui);
    super::modals_presets::render(app, ui);

    // ===== 遮罩 / Esc 关闭后的状态清理（须在声明之后询问）=====
    if ui.dialog_dismissed("add_account") {
        app.modal_add_account = None;
        super::modals_kdbx::clear_add_keyfile();
    }
    if ui.dialog_dismissed("confirm_delete") {
        app.modal_confirm_delete = None;
    }
}

// ===== 1. 条目编辑 / 新建弹窗 =====

/// 条目编辑弹窗（key = "edit_item"）：类型 flow 芯片条（P1-11 替换
/// segmented）+ 基本字段 + 类型化字段 + 保存校验。
fn render_edit_item(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 文件对话框结果须每帧无条件轮询（不可置于 ui.dialog 闭包内）。
    modals_edit_extra::poll_file_dialog(app, ui);
    crate::totp_qr::poll_edit_qr_dialog(app, ui);
    let title = if app.edit_draft.editing_id.is_some() {
        tr("编辑条目")
    } else {
        tr("新建条目")
    };
    ui.sheet("edit_item").title(title).side(cpui::Side::Right).size(620.0).children(|ui| {
        let mut submitted = false;
        let mut cancel = false;
        let mut save = false;
        // 类型切换：固定于顶部柔和底板，2×5 等宽对称网格（无 8+2 孤行、不挤滚动条）。
        let tag_before = app.edit_draft.kind_tag;
        let mut picked_kind: Option<ItemKindTag> = None;
        let t = ui.theme();
        let kind_box = Style::column().w_fill().p(8).gap(6).bg(t.muted).border(1, t.border).rounded(t.radius);
        ui.container(kind_box).children(|ui| {
            ui.grid_cols(5).gap(6).w_fill().children(|ui| {
                for kind in [
                    ItemKindTag::Login,
                    ItemKindTag::Card,
                    ItemKindTag::Identity,
                    ItemKindTag::Note,
                    ItemKindTag::SshKey,
                    ItemKindTag::Env,
                    ItemKindTag::BankAccount,
                    ItemKindTag::DriversLicense,
                    ItemKindTag::Passport,
                    ItemKindTag::GpgKey,
                ] {
                    let label = kind.label();
                    let active = app.edit_draft.kind_tag == kind;
                    ui.key(label, |ui| {
                        let chip = if active {
                            ui.button(tr(label)).primary().small().w_fill()
                        } else {
                            ui.button(tr(label)).outline().small().w_fill()
                        };
                        if chip.clicked() && !active {
                            picked_kind = Some(kind);
                        }
                    });
                }
            });
        });
        let kind_changed = picked_kind.is_some();
        if let Some(next) = picked_kind {
            app.edit_draft.kind_tag = next;
        }
        if kind_changed {
            if app.edit_draft.kind_draft_is_blank() {
                let target_kind = app.edit_draft.kind_tag;
                leave_login_cleanup(app, tag_before, target_kind);
                app.edit_draft.kind_draft = EditDraft::blank_with(
                    app.edit_draft.account_id.clone(),
                    app.edit_draft.kind_tag,
                )
                .kind_draft;
            } else {
                app.edit_draft.pending_kind = Some(app.edit_draft.kind_tag);
                app.edit_draft.kind_tag = tag_before;
            }
        }
        if let Some(target) = app.edit_draft.pending_kind {
            let warn = if is_en() {
                format!(
                    "Switching type to \"{}\" will clear type-specific fields (e.g. card number / private key). Continue?",
                    tr(target.label())
                )
            } else {
                format!(
                    "切换类型到「{}」将清空当前类型已填写的专有字段（如卡号 / 私钥），确定继续？",
                    target.label()
                )
            };
            ui.alert(warn).warning();
            let mut confirm_switch = false;
            let mut cancel_switch = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel_switch = ui.button(tr("保持当前类型")).outline().small().clicked();
                confirm_switch = ui.button(tr("确认切换")).danger().small().clicked();
            });
            if confirm_switch {
                let switch_from = app.edit_draft.kind_tag;
                leave_login_cleanup(app, switch_from, target);
                app.edit_draft.kind_tag = target;
                app.edit_draft.kind_draft = EditDraft::blank_with(
                    app.edit_draft.account_id.clone(),
                    target,
                )
                .kind_draft;
                app.edit_draft.pending_kind = None;
            } else if cancel_switch {
                app.edit_draft.pending_kind = None;
            }
        }
        ui.scroll().w_fill().h_fill().scrollbar_gutter().px(4).pr(12).py(4).gap(12).children(|ui| {

        // 基本字段（Wave 8：按 kind_tag 裁剪——笔记不显示用户名 / 密码 /
        // URL / TOTP，支付卡 / 身份的秘密在各自类型字段内，SSH 密钥的
        // 秘密是私钥；避免无关字段误导录入）。
        let tag = app.edit_draft.kind_tag;
        let show_username =
            matches!(tag, ItemKindTag::Login | ItemKindTag::SshKey | ItemKindTag::Env);
        let show_secret = matches!(tag, ItemKindTag::Login);
        field(ui, tr("名称"), |ui| {
            submitted |= ui
                .text_input(&mut app.edit_draft.name)
                .placeholder(tr("条目名称"))
                .autofocus()
                .w_fill()
                .response()
                .submitted();
        });
        if show_username {
            modals_edit_extra::render_username_row(app, ui, &mut submitted);
        }
        if show_secret {
            super::modals_fields::render_password_row(app, ui, &mut submitted);
            // 确认密码仅在新建登录条目时需要（编辑已有条目不强制再次确认）。
            if app.edit_draft.editing_id.is_none() {
                field(ui, tr("确认密码"), |ui| {
                    submitted |= ui
                        .text_input(&mut app.edit_draft.password_confirm)
                        .password()
                        .revealable()
                        .w_fill()
                        .response()
                        .submitted();
                });
            }
            field(ui, tr("TOTP 密钥"), |ui| {
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    submitted |= ui
                        .text_input(&mut app.edit_draft.totp)
                        .placeholder(tr("Base32 或 otpauth:// URI"))
                        .w_fill()
                        .mono()
                        .response()
                        .submitted();
                    if ui.button("").outline().small().icon_only().icon(IconName::Image).tooltip(tr("从图片识别二维码")).clicked() {
                        ui.show_file_dialog(
                            "pick_totp_qr",
                            FileDialog::open_file()
                                .title(tr("选择包含 TOTP 二维码的图片"))
                                .filter(tr("图片文件"), &["png", "jpg", "jpeg", "webp", "bmp", "gif"]),
                        );
                    }
                    if ui.button("").outline().small().icon_only().icon(IconName::Clipboard).tooltip(tr("从剪贴板图片识别二维码")).clicked() {
                        match crate::totp_qr::decode_totp_from_clipboard() {
                            Ok(uri) => crate::totp_qr::apply_uri_to_draft(app, &uri),
                            Err(e) => app.toast_err(tr("二维码识别失败"), e),
                        }
                    }
                });
            });
        }
        field(ui, tr("标签"), |ui| {
            submitted |= ui
                .text_input(&mut app.edit_draft.tags)
                .placeholder(tr("逗号分隔，如 工作, 开发"))
                .w_fill()
                .response()
                .submitted();
        });
        // 标签建议芯片（P2-21：复用库内已有标签）。
        super::modals_fields::render_tag_suggest(app, ui);
        label_row(ui, tr("备注"), |ui| {
            let (min_r, max_r) = if tag == ItemKindTag::Note { (8, 16) } else { (4, 10) };
            ui.textarea(&mut app.edit_draft.notes)
                .placeholder(tr("备注（Markdown）"))
                .multiline(min_r)
                .max_rows(max_r)
                .w_fill();
        });

        // 收藏。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(Style::row().w(108).items_center()).children(|ui| {
                ui.text(tr("收藏")).text_sm().muted();
            });
            ui.switch(&mut app.edit_draft.favorite, tr("加入收藏夹")).changed();
        });
        // 文件夹 / 过期日期 / 主密码重验（P1-6 / P1-3）。
        super::modals_fields::render_meta_rows(app, ui, &mut submitted);
        ui.separator();
        // 类型化字段（P1-5：数据驱动表单，见 modals_fields）。
        super::modals_fields::render_kind_fields(app, ui, &mut submitted);
        // Wave 10 Track E：Auto-Type 序列行（自定义字段草稿）。
        crate::autotype_ui::render_edit_row(app, ui);
        ui.separator();
        // 多 URL + 逐 URL 匹配模式（P1-1；非登录类点击「添加网址」展开）。
        modals_edit_extra::render_urls_section(app, ui, show_secret, &mut submitted);
        // 自定义字段可重复行（P0-3）。
        super::modals_fields::render_field_rows(app, ui, &mut submitted);
        ui.separator();
        // 内联附件区（P1-6）。
        modals_edit_extra::render_attachments_section(app, ui);
        });

        // 未保存修改放弃确认横幅（置于滚动区外，始终可见）。
        let mut keep_editing = false;
        let mut discard_now = false;
        if app.edit_draft.confirm_discard {
            ui.alert(tr("有未保存的修改，确定放弃？")).warning();
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                keep_editing = ui.button(tr("继续编辑")).outline().small().clicked();
                discard_now = ui.button(tr("放弃修改")).danger().small().clicked();
            });
        }

        // 底部固定操作栏（滚出可视区外，始终可见取消 / 保存；支持 Cmd/Ctrl+S）。
        ui.separator();
        let save_shortcut = ui.shortcut_pressed(cpui::Shortcut::command('s'));
        let key_s = super::keyboard::key_hint("S");
        let save_tip = if is_en() { format!("Save item ({key_s})") } else { format!("保存条目（{key_s}）") };
        let bar_hint = if is_en() { format!("{key_s} Save · Esc Cancel") } else { format!("{key_s} 保存 · Esc 取消") };
        ui.row().w_fill().gap(8).items_center().justify_between().children(|ui| {
            ui.text(bar_hint).text_sm().muted();
            ui.row().gap(8).children(|ui| {
                cancel = ui.button(tr("取消")).outline().small().clicked();
                save = ui.button(tr("保存")).primary().small().tooltip(&save_tip).clicked();
            });
        });

        // 先 match app 存结果，再决定是否关弹窗（避免借用交叉）。
        if keep_editing {
            app.edit_draft.confirm_discard = false;
        } else if discard_now {
            app.edit_draft.confirm_discard = false;
            modals_edit_extra::clear_pending_attachments();
            ui.close_dialog("edit_item");
        } else if cancel {
            if app.edit_draft.is_dirty(app.vault.as_ref()) {
                app.edit_draft.confirm_discard = true;
            } else {
                app.edit_draft.confirm_discard = false;
                modals_edit_extra::clear_pending_attachments();
                ui.close_dialog("edit_item");
            }
        } else if save || ((save_shortcut || submitted) && app.edit_draft.pending_kind.is_none()) {
            let name_empty = app.edit_draft.name.trim().is_empty();
            // pw_mismatch 修正（Wave 8）：新建且已输入密码时，确认框**必须
            // 已填写且一致**——此前「确认框为空则跳过校验」会放过漏填。
            let pw_mismatch = app.edit_draft.editing_id.is_none()
                && !app.edit_draft.password.is_empty()
                && (app.edit_draft.password_confirm.is_empty()
                    || app.edit_draft.password != app.edit_draft.password_confirm);
            let expires_bad = !app.edit_draft.expires.trim().is_empty()
                && crate::edit::parse_expiry(&app.edit_draft.expires).is_none();
            if name_empty {
                app.push_toast(ToastTone::Warning, tr("请填写名称"), tr("名称不能为空"));
            } else if pw_mismatch {
                app.push_toast(ToastTone::Warning, tr("密码不一致"), tr("请完整填写确认密码且两次输入相同"));
            } else if expires_bad {
                app.push_toast(ToastTone::Warning, tr("过期日期格式错误"), tr("请按 YYYY-MM-DD 填写（如 2030-12-31）"));
            } else {
                let was_new = app.edit_draft.editing_id.is_none();
                let saved_name = app.edit_draft.name.trim().to_owned();
                match app.commit_edit() {
                    Ok(()) => {
                        if was_new
                            && let Some(new_id) =
                                modals_edit_extra::last_created_id(app, &saved_name)
                        {
                            modals_edit_extra::flush_pending_attachments(app, &new_id);
                            modals_edit_extra::flush_pending_icon(app, &new_id);
                        } else {
                            modals_edit_extra::clear_pending_attachments();
                        }
                        app.edit_draft.confirm_discard = false;
                        ui.close_dialog("edit_item");
                    }
                    Err(e) => app.toast_err(tr("保存失败"), e.to_string()),
                }
            }
        }
    });
    if ui.dialog_dismissed("edit_item") {
        if app.edit_draft.is_dirty(app.vault.as_ref()) {
            app.edit_draft.confirm_discard = true;
            ui.open_dialog("edit_item");
        } else {
            app.edit_draft.confirm_discard = false;
            modals_edit_extra::clear_pending_attachments();
        }
    }
}

// ===== 2. 添加账户弹窗 =====

/// 账户类型三选枚举（AddAccountKind 无 Copy/PartialEq，用索引桥接）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AccountKindIdx {
    /// 本地保险库。
    Local,
    /// Bitwarden / Vaultwarden。
    Bitwarden,
    /// KeePass (.kdbx)。
    Kdbx,
}

impl AccountKindIdx {
    /// 胶囊按钮文案。
    const LABEL: [&str; 3] = ["本地保险库", "Bitwarden", "KeePass (.kdbx)"];
    /// 稳定 key（循环控件 ui.key 用）。
    const KEY: [&str; 3] = ["add_kind_local", "add_kind_bitwarden", "add_kind_kdbx"];

    /// 索引值。
    const fn idx(self) -> usize {
        match self {
            Self::Local => 0,
            Self::Bitwarden => 1,
            Self::Kdbx => 2,
        }
    }

    /// 按索引重建草稿 kind（切换类型时重置字段）。
    fn rebuild(self) -> AddAccountKind {
        match self {
            Self::Local => AddAccountKind::Local,
            Self::Bitwarden => AddAccountKind::Bitwarden {
                server_url: String::new(),
                email: String::new(),
            },
            Self::Kdbx => AddAccountKind::Kdbx {
                file_path: String::new(),
                password: String::new(),
            },
        }
    }

    /// 从草稿 kind 提取当前索引。
    fn of(kind: &AddAccountKind) -> Self {
        match kind {
            AddAccountKind::Local => Self::Local,
            AddAccountKind::Bitwarden { .. } => Self::Bitwarden,
            AddAccountKind::Kdbx { .. } => Self::Kdbx,
        }
    }
}

/// 添加账户弹窗（key = "add_account"）：显示名 + 三枚类型胶囊 + 类型化字段 + 创建。
fn render_add_account(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.dialog("add_account").title(tr("添加账户")).children(|ui| {
        // 草稿不存在时（关闭后的淡出帧）跳过内容。
        let Some(draft) = app.modal_add_account.as_mut() else {
            return;
        };

        let mut submitted = false;
        field(ui, tr("显示名"), |ui| {
            submitted |= ui
                .text_input(&mut draft.label)
                .placeholder(tr("如：个人 Bitwarden"))
                .autofocus()
                .w_fill()
                .response()
                .submitted();
        });

        // 类型三枚胶囊（当前项 primary，其余 outline）。
        let current = AccountKindIdx::of(&draft.kind);
        let mut pending_kind: Option<AccountKindIdx> = None;
        field(ui, tr("类型"), |ui| {
            ui.row().gap(6).children(|ui| {
                for kind in [
                    AccountKindIdx::Local,
                    AccountKindIdx::Bitwarden,
                    AccountKindIdx::Kdbx,
                ] {
                    let active = current == kind;
                    ui.key(AccountKindIdx::KEY[kind.idx()], |ui| {
                        let label = tr(AccountKindIdx::LABEL[kind.idx()]);
                        let clicked = if active {
                            ui.button(label).primary().small().clicked()
                        } else {
                            ui.button(label).outline().small().clicked()
                        };
                        if clicked {
                            pending_kind = Some(kind);
                        }
                    });
                }
            });
        });
        if let Some(kind) = pending_kind {
            if kind != current {
                super::modals_kdbx::clear_add_keyfile();
            }
            draft.kind = kind.rebuild();
        }

        // 类型化字段。
        let mut open_kdbx_picker = false;
        let kind_invalid = match &mut draft.kind {
            AddAccountKind::Local => {
                ui.text(tr("本地账户直接保存于本地保险库，无需额外配置。"))
                    .text_sm()
                    .muted();
                false
            }
            AddAccountKind::Bitwarden { server_url, email } => {
                field(ui, tr("服务器"), |ui| {
                    submitted |= ui
                        .text_input(server_url)
                        .placeholder("https://vault.bitwarden.com")
                        .w_fill()
                        .response()
                        .submitted();
                });
                field(ui, tr("邮箱"), |ui| {
                    submitted |= ui
                        .text_input(email)
                        .placeholder(tr("登录邮箱"))
                        .w_fill()
                        .response()
                        .submitted();
                });
                server_url.trim().is_empty() || email.trim().is_empty()
            }
            AddAccountKind::Kdbx { file_path, password } => {
                super::modals_kdbx::render_add_kdbx_fields(
                    ui,
                    file_path,
                    password,
                    &mut submitted,
                    &mut open_kdbx_picker,
                )
            }
        };

        // 底部按钮：取消 / 创建（显示名或必填连接字段为空时禁用）。
        let label_empty = draft.label.trim().is_empty();
        let can_create = !label_empty && !kind_invalid;
        let mut cancel = false;
        let mut create = false;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            cancel = ui.button(tr("取消")).outline().small().clicked();
            create = ui
                .button(tr("创建"))
                .primary()
                .small()
                .icon(IconName::Plus)
                .disabled(!can_create)
                .clicked();
        });

        // 草稿借用到 can_create 为止；此后 take() 取回所有权重建账户。
        if cancel {
            app.modal_add_account = None;
            super::modals_kdbx::clear_add_keyfile();
            ui.close_dialog("add_account");
        } else if create || (submitted && can_create) {
            create_account(app);
            ui.close_dialog("add_account");
        }

        // 「浏览」→ .kdbx 文件选择器（结果由 render_all 顶部轮询回写）。
        if open_kdbx_picker {
            ui.show_file_dialog(
                "pick_kdbx_path",
                FileDialog::open_file().title(tr("选择 KeePass 数据库 (.kdbx)")),
            );
        }
    });
}

/// 从弹窗草稿创建账户：Kdbx 且密码非空时顺带导入条目，然后落盘。
fn create_account(app: &mut KeyVaultApp) {
    let Some(draft) = app.modal_add_account.take() else {
        return;
    };
    let now = chrono::Utc::now();
    let id = Vault::new_uuid();

    // 品牌色按账户数轮换。
    const COLOR_SEEDS: [u32; 6] =
        [0x3B63D6, 0x0D9488, 0x7C3AED, 0xE11D48, 0xD97706, 0x475569];
    let color_seed = app
        .vault
        .as_ref()
        .map(|v| COLOR_SEEDS[v.accounts.len() % COLOR_SEEDS.len()])
        .unwrap_or(COLOR_SEEDS[0]);

    let kind = match &draft.kind {
        AddAccountKind::Local => AccountKind::Local,
        AddAccountKind::Bitwarden { server_url, email } => AccountKind::Bitwarden {
            server_url: server_url.trim().to_owned(),
            email: email.trim().to_owned(),
        },
        AddAccountKind::Kdbx { file_path, .. } => AccountKind::Kdbx {
            file_path: file_path.trim().to_owned(),
        },
    };
    let label = draft.label.trim().to_owned();
    let saved_msg = if is_en() { format!("\"{label}\" saved") } else { format!("「{label}」已保存") };
    app.toast_ok(tr("账户已添加"), saved_msg);
    if let Some(vault) = app.vault.as_mut() {
        vault.accounts.push(Account {
            id: id.clone(),
            label,
            kind,
            color_seed,
            locked: false,
            created_at: now,
            updated_at: now,
            last_sync_at: None,
        });
    }

    // Kdbx 且（密码非空或已选密钥文件）：委托 modals_kdbx 后台导入（含附件与图标）。
    if let AddAccountKind::Kdbx { file_path, password } = &draft.kind {
        super::modals_kdbx::spawn_initial_import(app, &id, file_path, password);
    }

    if let Err(e) = app.save_vault() {
        app.toast_err(tr("保存失败"), e.to_string());
    }
    app.refresh_watchtower();
    app.modal_add_account = None;
}

// ===== 3. 确认删除弹窗 =====

/// 确认删除弹窗（key = "confirm_delete"）：回收站/彻底删除双文案 + 危险按钮。
fn render_confirm_delete(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let Some(id) = app.modal_confirm_delete.clone() else {
        return;
    };
    // 快照条目名与删除态（循环/闭包外只读）。
    let (name, deleted) = app
        .item(Some(&id))
        .map(|item| (item.name.clone(), item.deleted))
        .unwrap_or_else(|| (tr("未知条目").to_owned(), false));
    let (title, body, confirm_label) = if deleted {
        (
            tr("彻底删除条目"),
            if is_en() { format!("\"{name}\" will be permanently deleted from Trash. This cannot be undone.") }
            else { format!("「{name}」将从回收站彻底删除，此操作不可恢复。") },
            tr("彻底删除"),
        )
    } else {
        (
            tr("移入回收站"),
            if is_en() { format!("\"{name}\" will be moved to Trash and can be restored from \"Show trash\".") }
            else { format!("「{name}」将移入回收站，可在密码库「显示回收站」中恢复。") },
            tr("移入回收站"),
        )
    };

    ui.dialog("confirm_delete").title(title).children(|ui| {
        ui.text(&body).text_sm().muted();
        let mut cancel = false;
        let mut confirmed = false;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            let cancel_resp = ui.button(tr("取消")).outline().small().response();
            let confirm_resp = ui.button(confirm_label).danger().small().response();
            ui.focus_on_open(if deleted { &cancel_resp } else { &confirm_resp });
            cancel = cancel_resp.clicked();
            confirmed = confirm_resp.clicked();
        });

        // 先 match app，后 close_dialog。
        if cancel {
            app.modal_confirm_delete = None;
            ui.close_dialog("confirm_delete");
        } else if confirmed {
            // 先 match app 存结果，后 close_dialog（避免借用交叉）。
            match app.delete_item(&id) {
                Ok(()) => {
                    app.toast_ok(
                        tr("已删除"),
                        tr(if deleted { "条目已彻底删除" } else { "已移入回收站" }),
                    );
                }
                Err(e) => app.toast_err(tr("删除失败"), e.to_string()),
            }
            app.modal_confirm_delete = None;
            ui.close_dialog("confirm_delete");
        }
    });
}

// ===== 4. 快捷键说明弹窗 =====

/// 快捷键说明弹窗（委托 `modals_hotkeys` 四组键帽速查视图）。
fn render_hotkey_help(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    super::modals_hotkeys::render(app, ui);
}

// ===== 共享小部件 =====

/// 类型切换真正提交时调用：离开登录类型 → 清理隐藏的登录凭据草稿
/// （P1-11：口令明文不得残留在已不可见的字段里随条目静默保存）。
fn leave_login_cleanup(app: &mut KeyVaultApp, from: ItemKindTag, to: ItemKindTag) {
    if from == ItemKindTag::Login && to != ItemKindTag::Login {
        clear_login_secret_draft(app);
    }
}

/// 清理登录凭据草稿（密码 / 确认 / TOTP），带**存量保护**：
///
/// - 新建条目（无 `editing_id`）：三个字段全部清空（纯用户输入，弃即弃）；
/// - 编辑已有条目且草稿口令与存量**一致**：口令**保留**——`merge_into` 按
///   「不同才覆写」合并，清了等值口令反而会把存量密码抹成空串并压入历史；
/// - 编辑已有条目且草稿口令已被改过：清空 = 放弃未保存的改密（存量不动）；
/// - 确认框与 TOTP 恒清空：前者纯 scratch，后者「清空 = 保留既有配置」。
fn clear_login_secret_draft(app: &mut KeyVaultApp) {
    let stored_same = app
        .edit_draft
        .editing_id
        .as_deref()
        .and_then(|id| app.item(Some(id)))
        .is_some_and(|it| it.password.as_str() == app.edit_draft.password);
    if !stored_same {
        app.edit_draft.password.clear();
    }
    app.edit_draft.password_confirm.clear();
    app.edit_draft.totp.clear();
}

/// 单行字段：固定宽 108 标签列 + 填充控件区（`modals_sync` 同构复用）。
pub(crate) fn field(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(108).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

/// 顶部对齐的字段行（textarea 等多行控件用）。
pub(crate) fn label_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_start().children(|ui| {
        ui.container(Style::row().w(108).pt(6).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P1-11 回归：离开登录类型时清理隐藏凭据草稿的存量保护规则。
    #[test]
    fn leaving_login_clears_secret_draft_without_wiping_stored() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let item_id = app
            .vault
            .as_ref()
            .expect("演示库")
            .items
            .iter()
            .find(|i| !i.password.as_str().is_empty())
            .map(|i| i.id.clone())
            .expect("演示库含带密码条目");
        let stored_pw = app.item(Some(&item_id)).unwrap().password.as_str().to_owned();

        // ① 编辑已有条目、草稿口令与存量一致 → 保留（清了会被 merge_into 抹空）。
        app.open_edit(Some(&item_id));
        assert_eq!(app.edit_draft.password, stored_pw, "open_edit 预填存量口令");
        clear_login_secret_draft(&mut app);
        assert_eq!(app.edit_draft.password, stored_pw, "等值口令必须保留");
        assert!(app.edit_draft.password_confirm.is_empty());
        assert!(app.edit_draft.totp.is_empty(), "TOTP 清空 = 保留既有配置");

        // ② 编辑已有条目、口令已改 → 清空（放弃未保存的改密，存量不动）。
        app.open_edit(Some(&item_id));
        app.edit_draft.password = "typed-new-pw".to_owned();
        clear_login_secret_draft(&mut app);
        assert!(app.edit_draft.password.is_empty());
        assert_eq!(
            app.item(Some(&item_id)).unwrap().password.as_str(),
            stored_pw,
            "存量口令不受草稿清理影响"
        );

        // ③ 新建条目（无 editing_id）→ 全部清空。
        app.open_edit(None);
        app.edit_draft.password = "brand-new".to_owned();
        app.edit_draft.password_confirm = "brand-new".to_owned();
        app.edit_draft.totp = "JBSWY3DPEHPK3PXP".to_owned();
        clear_login_secret_draft(&mut app);
        assert!(app.edit_draft.password.is_empty());
        assert!(app.edit_draft.password_confirm.is_empty());
        assert!(app.edit_draft.totp.is_empty());

        // ④ leave_login_cleanup 只在「登录 → 非登录」方向生效。
        app.open_edit(None);
        app.edit_draft.kind_tag = ItemKindTag::Login;
        app.edit_draft.password = "x".to_owned();
        leave_login_cleanup(&mut app, ItemKindTag::Note, ItemKindTag::Login);
        assert_eq!(app.edit_draft.password, "x", "进入登录类型不清理");
        leave_login_cleanup(&mut app, ItemKindTag::Login, ItemKindTag::Login);
        assert_eq!(app.edit_draft.password, "x", "同类型不清理");
        leave_login_cleanup(&mut app, ItemKindTag::Login, ItemKindTag::Note);
        assert!(app.edit_draft.password.is_empty(), "离开登录才清理");
    }
}
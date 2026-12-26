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
use crate::bus::AppMsg;
use crate::edit::{AddAccountKind, EditDraft, KindDraft};
use crate::platform;

/// 弹窗总入口：解锁态每帧由 `App::ui`（app_run.rs）无条件调用。
pub fn render_all(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 一次性触发器（bool 置位型）=====
    if app.modal_edit_open {
        app.modal_edit_open = false;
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

    // ===== .kdbx 路径文件对话框结果轮询（每帧、无条件）=====
    if let Some(paths) = ui.file_dialog_result("pick_kdbx_path")
        && let Some(p) = paths.first()
    {
        let s = p.to_string_lossy().into_owned();
        if let Some(draft) = app.modal_add_account.as_mut()
            && let AddAccountKind::Kdbx { file_path, .. } = &mut draft.kind {
                *file_path = s;
            }
    }

    // ===== 声明（每帧无条件）=====
    render_edit_item(app, ui);
    render_add_account(app, ui);
    render_confirm_delete(app, ui);
    // 账户删除确认（Wave 8：accounts 页危险操作统一走确认弹窗）。
    super::accounts::render_delete_confirm(app, ui);
    render_hotkey_help(app, ui);
    super::modals_browser::render_pair(app, ui);
    super::modals_sync::render(app, ui);
    super::modals_ssh::render(app, ui);
    // modals_kdbx：.kdbx4 导出弹窗 + 加密备份弹窗（Wave 8 迁入）。
    super::modals_kdbx::render(app, ui);
    super::modals_account_edit::render(app, ui);

    // ===== 遮罩 / Esc 关闭后的状态清理（须在声明之后询问）=====
    if ui.dialog_dismissed("add_account") {
        app.modal_add_account = None;
    }
    if ui.dialog_dismissed("confirm_delete") {
        app.modal_confirm_delete = None;
    }
}

// ===== 1. 条目编辑 / 新建弹窗 =====

/// 条目编辑弹窗（key = "edit_item"）：类型 segmented + 基本字段 + 类型化字段 + 保存校验。
fn render_edit_item(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let title = if app.edit_draft.editing_id.is_some() {
        "编辑条目"
    } else {
        "新建条目"
    };
    ui.dialog("edit_item").title(title).children(|ui| {
        // 类型切换：changed 时按需重置类型化草稿（Wave 8：有数据先确认）。
        let tag_before = app.edit_draft.kind_tag;
        let kind_changed = ui
            .segmented(&mut app.edit_draft.kind_tag)
            .children(|group| {
                group.item(ItemKindTag::Login, "登录");
                group.item(ItemKindTag::Card, "支付卡");
                group.item(ItemKindTag::Identity, "身份");
                group.item(ItemKindTag::Note, "笔记");
                group.item(ItemKindTag::SshKey, "SSH 密钥");
                group.item(ItemKindTag::Env, "环境变量");
            });
        if kind_changed {
            if app.edit_draft.kind_draft_is_blank() {
                app.edit_draft.kind_draft = EditDraft::blank_with(
                    app.edit_draft.account_id.clone(),
                    app.edit_draft.kind_tag,
                )
                .kind_draft;
            } else {
                // 类型化草稿有实质内容：切换会清空 → 暂存目标并回滚显示，
                // 经下方确认横幅二次确认（Wave 8 防误清）。
                app.edit_draft.pending_kind = Some(app.edit_draft.kind_tag);
                app.edit_draft.kind_tag = tag_before;
            }
        }
        // 待确认的类型切换横幅（确认 → 清空并切换；取消 → 放弃）。
        if let Some(target) = app.edit_draft.pending_kind {
            ui.alert(format!(
                "切换类型到「{}」将清空当前类型已填写的专有字段（如卡号 / 私钥），确定继续？",
                target.label()
            ))
            .warning();
            let mut confirm_switch = false;
            let mut cancel_switch = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel_switch = ui.button("保持当前类型").outline().small().clicked();
                confirm_switch = ui.button("确认切换").danger().small().clicked();
            });
            if confirm_switch {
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

        // 基本字段（Wave 8：按 kind_tag 裁剪——笔记不显示用户名 / 密码 /
        // URL / TOTP，支付卡 / 身份的秘密在各自类型字段内，SSH 密钥的
        // 秘密是私钥；避免无关字段误导录入）。
        let tag = app.edit_draft.kind_tag;
        let show_username =
            matches!(tag, ItemKindTag::Login | ItemKindTag::SshKey | ItemKindTag::Env);
        let show_secret = matches!(tag, ItemKindTag::Login);
        let mut submitted = false;
        field(ui, "名称", |ui| {
            submitted |= ui
                .text_input(&mut app.edit_draft.name)
                .placeholder("条目名称")
                .w_fill()
                .response()
                .submitted();
        });
        if show_username {
            field(ui, "用户名", |ui| {
                submitted |= ui
                    .text_input(&mut app.edit_draft.username)
                    .placeholder("用户名或邮箱")
                    .w_fill()
                    .response()
                    .submitted();
            });
        }
        if show_secret {
            field(ui, "密码", |ui| {
                submitted |= ui
                    .text_input(&mut app.edit_draft.password)
                    .password()
                    .revealable()
                    .w_fill()
                    .response()
                    .submitted();
            });
            // 确认密码仅在新建登录条目时需要（编辑已有条目不强制再次确认）。
            if app.edit_draft.editing_id.is_none() {
                field(ui, "确认密码", |ui| {
                    submitted |= ui
                        .text_input(&mut app.edit_draft.password_confirm)
                        .password()
                        .revealable()
                        .w_fill()
                        .response()
                        .submitted();
                });
            }
            field(ui, "URL", |ui| {
                submitted |= ui
                    .text_input(&mut app.edit_draft.url)
                    .placeholder("https://")
                    .w_fill()
                    .response()
                    .submitted();
            });
            field(ui, "TOTP 密钥", |ui| {
                submitted |= ui
                    .text_input(&mut app.edit_draft.totp)
                    .placeholder("Base32 或 otpauth:// URI")
                    .w_fill()
                    .mono()
                    .response()
                    .submitted();
            });
        }
        field(ui, "标签", |ui| {
            submitted |= ui
                .text_input(&mut app.edit_draft.tags)
                .placeholder("逗号分隔，如 工作, 开发")
                .w_fill()
                .response()
                .submitted();
        });
        label_row(ui, "备注", |ui| {
            ui.textarea(&mut app.edit_draft.notes)
                .placeholder("备注（Markdown）")
                .h(96)
                .w_fill();
        });

        // 收藏。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(Style::row().w(96).items_center()).children(|ui| {
                ui.text("收藏").text_sm().muted();
            });
            ui.switch(&mut app.edit_draft.favorite, "加入收藏夹").changed();
        });

        // 类型化字段（按 kind_draft 形态绑定各 String 字段）。
        match &mut app.edit_draft.kind_draft {
            KindDraft::Login { app_hint } => {
                field(ui, "应用提示", |ui| {
                    submitted |= ui
                        .text_input(app_hint)
                        .placeholder("登录页备注")
                        .w_fill()
                        .response()
                        .submitted();
                });
            }
            KindDraft::Card { cardholder, number, brand, expiry_month, expiry_year, cvv } => {
                field(ui, "持卡人", |ui| {
                    submitted |= ui.text_input(cardholder).w_fill().response().submitted();
                });
                field(ui, "卡号", |ui| {
                    submitted |= ui
                        .text_input(number)
                        .password()
                        .revealable()
                        .w_fill()
                        .mono()
                        .response()
                        .submitted();
                });
                field(ui, "卡组织", |ui| {
                    submitted |= ui
                        .text_input(brand)
                        .placeholder("Visa / 万事达 / 招商银行")
                        .w_fill()
                        .response()
                        .submitted();
                });
                field(ui, "有效期月", |ui| {
                    submitted |= ui
                        .text_input(expiry_month)
                        .placeholder("MM")
                        .w_fill()
                        .mono()
                        .response()
                        .submitted();
                });
                field(ui, "有效期年", |ui| {
                    submitted |= ui
                        .text_input(expiry_year)
                        .placeholder("YYYY")
                        .w_fill()
                        .mono()
                        .response()
                        .submitted();
                });
                field(ui, "安全码", |ui| {
                    submitted |= ui
                        .text_input(cvv)
                        .password()
                        .revealable()
                        .w_fill()
                        .mono()
                        .response()
                        .submitted();
                });
            }
            KindDraft::Identity { full_name, email, phone, address, document } => {
                field(ui, "全名", |ui| {
                    submitted |= ui.text_input(full_name).w_fill().response().submitted();
                });
                field(ui, "邮箱", |ui| {
                    submitted |= ui.text_input(email).w_fill().response().submitted();
                });
                field(ui, "电话", |ui| {
                    submitted |= ui.text_input(phone).w_fill().response().submitted();
                });
                label_row(ui, "通讯地址", |ui| {
                    submitted |= ui.text_input(address).w_fill().response().submitted();
                });
                field(ui, "证件号", |ui| {
                    submitted |= ui.text_input(document).w_fill().response().submitted();
                });
            }
            KindDraft::Note => {}
            KindDraft::SshKey { public_key, private_key, key_type, fingerprint, comment } => {
                field(ui, "公钥", |ui| {
                    submitted |= ui.text_input(public_key).w_fill().mono().response().submitted();
                });
                // 私钥走多行 textarea（Wave 8：OpenSSH PEM 天然多行，
                // 单行 password 输入框无法正确承载 / 编辑）。
                label_row(ui, "私钥", |ui| {
                    ui.textarea(private_key)
                        .placeholder("-----BEGIN OPENSSH PRIVATE KEY-----")
                        .h(140)
                        .w_fill()
                        .mono();
                });
                field(ui, "算法", |ui| {
                    submitted |= ui.text_input(key_type).w_fill().mono().response().submitted();
                });
                field(ui, "指纹", |ui| {
                    submitted |= ui.text_input(fingerprint).w_fill().mono().response().submitted();
                });
                field(ui, "注释", |ui| {
                    submitted |= ui.text_input(comment).w_fill().response().submitted();
                });
            }
            KindDraft::Env { vars } => {
                label_row(ui, "变量", |ui| {
                    ui.textarea(vars)
                        .placeholder("KEY=VALUE 每行一条")
                        .h(120)
                        .w_fill()
                        .mono();
                });
            }
        }

        // 底部按钮：取消 / 保存。
        let mut cancel = false;
        let mut save = false;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            cancel = ui.button("取消").outline().small().clicked();
            save = ui.button("保存").primary().small().clicked();
        });

        // 先 match app 存结果，再决定是否关弹窗（避免借用交叉）。
        if cancel {
            ui.close_dialog("edit_item");
        } else if save || (submitted && app.edit_draft.pending_kind.is_none()) {
            let name_empty = app.edit_draft.name.trim().is_empty();
            // pw_mismatch 修正（Wave 8）：新建且已输入密码时，确认框**必须
            // 已填写且一致**——此前「确认框为空则跳过校验」会放过漏填。
            let pw_mismatch = app.edit_draft.editing_id.is_none()
                && !app.edit_draft.password.is_empty()
                && (app.edit_draft.password_confirm.is_empty()
                    || app.edit_draft.password != app.edit_draft.password_confirm);
            if name_empty {
                app.push_toast(ToastTone::Warning, "请填写名称", "名称不能为空");
            } else if pw_mismatch {
                app.push_toast(ToastTone::Warning, "密码不一致", "请完整填写确认密码且两次输入相同");
            } else {
                match app.commit_edit() {
                    Ok(()) => {
                        ui.close_dialog("edit_item");
                    }
                    Err(e) => app.toast_err("保存失败", e.to_string()),
                }
            }
        }
    });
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
    ui.dialog("add_account").title("添加账户").children(|ui| {
        // 草稿不存在时（关闭后的淡出帧）跳过内容。
        let Some(draft) = app.modal_add_account.as_mut() else {
            return;
        };

        let mut submitted = false;
        field(ui, "显示名", |ui| {
            submitted |= ui
                .text_input(&mut draft.label)
                .placeholder("如：个人 Bitwarden")
                .w_fill()
                .response()
                .submitted();
        });

        // 类型三枚胶囊（当前项 primary，其余 outline）。
        let current = AccountKindIdx::of(&draft.kind);
        let mut pending_kind: Option<AccountKindIdx> = None;
        field(ui, "类型", |ui| {
            ui.row().gap(6).children(|ui| {
                for kind in [
                    AccountKindIdx::Local,
                    AccountKindIdx::Bitwarden,
                    AccountKindIdx::Kdbx,
                ] {
                    let active = current == kind;
                    ui.key(AccountKindIdx::KEY[kind.idx()], |ui| {
                        let label = AccountKindIdx::LABEL[kind.idx()];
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
            draft.kind = kind.rebuild();
        }

        // 类型化字段。
        let mut open_kdbx_picker = false;
        let kind_invalid = match &mut draft.kind {
            AddAccountKind::Local => {
                ui.text("本地账户直接保存于本地保险库，无需额外配置。")
                    .text_sm()
                    .muted();
                false
            }
            AddAccountKind::Bitwarden { server_url, email } => {
                field(ui, "服务器", |ui| {
                    submitted |= ui
                        .text_input(server_url)
                        .placeholder("https://vault.bitwarden.com")
                        .w_fill()
                        .response()
                        .submitted();
                });
                field(ui, "邮箱", |ui| {
                    submitted |= ui
                        .text_input(email)
                        .placeholder("登录邮箱")
                        .w_fill()
                        .response()
                        .submitted();
                });
                server_url.trim().is_empty() || email.trim().is_empty()
            }
            AddAccountKind::Kdbx { file_path, password } => {
                field(ui, "文件路径", |ui| {
                    ui.row().w_fill().gap(8).children(|ui| {
                        submitted |= ui
                            .text_input(file_path)
                            .placeholder("vault.kdbx")
                            .w_fill()
                            .response()
                            .submitted();
                        if ui.button("浏览").outline().small().clicked() {
                            open_kdbx_picker = true;
                        }
                    });
                });
                field(ui, "主密码", |ui| {
                    submitted |= ui
                        .text_input(password)
                        .password()
                        .revealable()
                        .placeholder("导入 .kdbx 用，用后即弃")
                        .w_fill()
                        .response()
                        .submitted();
                });
                ui.text("创建时将尝试按主密码导入该 KeePass 文件的条目。")
                    .text_sm()
                    .muted();
                file_path.trim().is_empty()
            }
        };

        // 底部按钮：取消 / 创建（显示名或必填连接字段为空时禁用）。
        let label_empty = draft.label.trim().is_empty();
        let can_create = !label_empty && !kind_invalid;
        let mut cancel = false;
        let mut create = false;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            cancel = ui.button("取消").outline().small().clicked();
            create = ui
                .button("创建")
                .primary()
                .small()
                .icon(IconName::Plus)
                .disabled(!can_create)
                .clicked();
        });

        // 草稿借用到 can_create 为止；此后 take() 取回所有权重建账户。
        if cancel {
            app.modal_add_account = None;
            ui.close_dialog("add_account");
        } else if create || (submitted && can_create) {
            create_account(app);
            ui.close_dialog("add_account");
        }

        // 「浏览」→ .kdbx 文件选择器（结果由 render_all 顶部轮询回写）。
        if open_kdbx_picker {
            ui.show_file_dialog(
                "pick_kdbx_path",
                FileDialog::open_file().title("选择 KeePass 数据库 (.kdbx)"),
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
    app.toast_ok("账户已添加", format!("「{label}」已保存"));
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

    // Kdbx 且密码非空：后台导入条目（Wave 8 卸载：解密 + 解析重活在
    // UiBus 线程，UI 零阻塞），结果经 `KdbxImportDone` 回来后并入 + 落盘。
    // 失败仅 Toast，账户保留（用户可再试）。口令经 `SecretString` 移交
    // （Drop 即擦除，不驻留裸 String）。
    if let AddAccountKind::Kdbx { file_path, password } = &draft.kind {
        let path = file_path.trim().to_owned();
        if !path.is_empty() && !password.is_empty() {
            if let Some(bus) = app.bus.clone() {
                let password = keyvault_core::model::SecretString::new(password.clone());
                let account_id = id.clone();
                let epoch = app.lock_epoch;
                bus.spawn(move |bus| {
                    let result = keyvault_core::kdbx::import_kdbx(
                        std::path::Path::new(&path),
                        Some(password.as_str()),
                    )
                    .map_err(|e| e.to_string());
                    bus.send(AppMsg::KdbxImportDone {
                        epoch,
                        account_id,
                        result: Box::new(result),
                    });
                });
            } else {
                app.toast_err("导入未发起", "消息总线不可用");
            }
        }
    }

    if let Err(e) = app.save_vault() {
        app.toast_err("保存失败", e.to_string());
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
        .unwrap_or_else(|| ("未知条目".to_owned(), false));
    let (title, body, confirm_label) = if deleted {
        (
            "彻底删除条目",
            format!("「{name}」将从回收站彻底删除，此操作不可恢复。"),
            "彻底删除",
        )
    } else {
        (
            "移入回收站",
            format!("「{name}」将移入回收站，可在密码库「显示回收站」中恢复。"),
            "移入回收站",
        )
    };

    ui.dialog("confirm_delete").title(title).children(|ui| {
        ui.text(&body).text_sm().muted();
        let mut cancel = false;
        let mut confirmed = false;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            cancel = ui.button("取消").outline().small().clicked();
            confirmed = ui.button(confirm_label).danger().small().clicked();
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
                        "已删除",
                        if deleted { "条目已彻底删除" } else { "已移入回收站" },
                    );
                }
                Err(e) => app.toast_err("删除失败", e.to_string()),
            }
            app.modal_confirm_delete = None;
            ui.close_dialog("confirm_delete");
        }
    });
}

// ===== 4. 快捷键说明弹窗 =====

/// 快捷键说明弹窗（key = "hotkey_help"）：两条全局热键 + 页面内操作提示。
fn render_hotkey_help(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.dialog("hotkey_help").title("快捷键").children(|ui| {
        let show_disp = platform::shortcut_display(&app.cfg.hotkeys.show_app);
        let search_disp = platform::shortcut_display(&app.cfg.hotkeys.quick_search);
        hotkey_row(ui, "唤出主窗", &show_disp, app.hotkey_show.is_some());
        hotkey_row(ui, "快速搜索", &search_disp, app.hotkey_search.is_some());
        ui.separator();
        ui.text("页面内 Ctrl+F 聚焦搜索；Tab / Shift+Tab 切换控件焦点。")
            .text_sm()
            .muted();
        ui.text("Wayland Portal 热键需已安装 keyvault.desktop 并授权。")
            .text_sm()
            .muted();
    });
}

/// 一行热键展示：标签列 + 等宽键序列 + 注册状态徽章。
fn hotkey_row(ui: &mut Ui<'_>, label: &str, display: &str, registered: bool) {
    let shown = if display.trim().is_empty() { "未设置" } else { display };
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(96).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(shown).text_sm().mono();
            if registered {
                ui.badge("已注册").success();
            } else {
                ui.badge("未注册").warning();
            }
        });
    });
}

// ===== 共享小部件 =====

/// 单行字段：固定宽 96 标签列 + 填充控件区（`modals_sync` 同构复用）。
pub(crate) fn field(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(96).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

/// 顶部对齐的字段行（textarea 等多行控件用）。
fn label_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_start().children(|ui| {
        ui.container(Style::row().w(96).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}
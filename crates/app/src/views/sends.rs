//! 安全发送页：本地加密临时分享草稿的列表、空态与新建表单 + 云端发送卡。
//!
//! 本页只管理保险库内的 `sends` 草稿（即存即用）；云端动作（拉取列表 /
//! 上传草稿 / 删除）由 `sends_cloud.rs` 承担（Bitwarden 会话登录后可用）。
//! 交互纪律：循环控件一律 `ui.key(条目ID)` 包裹，操作经 `pending_*` 收集、
//! 在循环外统一派发；每次保险库变更后立即 `save_vault` 落盘。

use cpui::{IconName, Style, Ui};
use keyvault_core::model::{SecretString, SendItem, Vault};

use crate::app::KeyVaultApp;
use crate::edit::SendDraft;
use crate::theme::{card_style, empty_state};
use crate::views::sends_cloud::{dispatch_upload, render_cloud_card};

/// 一条发送草稿的渲染快照（渲染前构造，循环内只读；云端行复用，见
/// `sends_cloud.rs`）。
pub(crate) struct SendRow {
    /// 条目 ID。
    pub(crate) id: String,
    /// 名称。
    pub(crate) name: String,
    /// 附注。
    pub(crate) notes: String,
    /// 已访问次数。
    pub(crate) accessed: u32,
    /// 最大访问次数（`None` = 不限）。
    pub(crate) max_accesses: Option<u32>,
    /// 到期时间展示文案（如「24 小时后到期」）。
    pub(crate) expires_disp: Option<String>,
    /// 是否已过期。
    pub(crate) expired: bool,
    /// 是否停用。
    pub(crate) disabled: bool,
}

/// 从领域对象构造渲染快照（云端发送行同构复用）。
pub(crate) fn into_row(send: &SendItem) -> SendRow {
    let (expired, expires_disp) = match send.expires_at {
        Some(at) => {
            let now = chrono::Utc::now();
            let expired = at <= now;
            let disp = if expired {
                "已过期".to_owned()
            } else {
                // 剩余时长人性化展示（未到期时 fmt_rel_time 会钳到「刚刚」，不适用）。
                let hours = (at - now).num_hours().max(1);
                if hours >= 24 {
                    format!("{} 天后到期", hours / 24)
                } else {
                    format!("{} 小时后到期", hours)
                }
            };
            (expired, Some(disp))
        }
        None => (false, None),
    };
    SendRow {
        id: send.id.clone(),
        name: send.name.clone(),
        notes: send.notes.clone(),
        accessed: send.accessed,
        max_accesses: send.max_accesses,
        expires_disp,
        expired,
        disabled: send.disabled,
    }
}

/// 安全发送页渲染：顶部说明 + 列表卡（或空态）+ 新建表单卡。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.alert("本地草稿即存即用；登录 Bitwarden 后可上传云端、生成分享链接。").primary();

    // 渲染快照：循环内不借用保险库可变引用。
    let rows: Vec<SendRow> = app
        .vault
        .as_ref()
        .map(|v| v.sends.iter().map(into_row).collect())
        .unwrap_or_default();
    // Wave 8：云端发送动作进行中 → 行内云端按钮禁用（不与同步 / HIBP 互斥）。
    let sends_busy = app.sends_busy;

    if rows.is_empty() {
        empty_state(
            ui,
            IconName::Send,
            "还没有发送草稿",
            "在下方创建一条加密临时分享草稿",
        );
    } else {
        let mut pending_copy: Option<String> = None;
        let mut pending_upload: Option<String> = None;
        let mut pending_toggle: Option<String> = None;
        let mut pending_delete: Option<String> = None;
        let t = ui.theme();
        let card = card_style(&t);
        ui.container(card).children(|ui| {
            // Wave 8：左分组标题 + 计数徽标（相邻展示，不再两端分离）。
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.heading("发送草稿");
                ui.badge(format!("{} 条", rows.len())).primary();
                ui.container(Style::row().w_fill()).children(|_| {});
            });
            for row in &rows {
                let mut copy = false;
                let mut upload = false;
                let mut toggle = false;
                let mut delete = false;
                ui.key(&row.id, |ui| {
                    render_row(row, ui, sends_busy, &mut copy, &mut upload, &mut toggle, &mut delete);
                });
                if copy {
                    pending_copy = Some(row.id.clone());
                }
                if upload {
                    pending_upload = Some(row.id.clone());
                }
                if toggle {
                    pending_toggle = Some(row.id.clone());
                }
                if delete {
                    pending_delete = Some(row.id.clone());
                }
            }
        });

        // ===== 删除二次确认弹窗（Wave 8）=====
        let mut confirm_target: Option<String> =
            ui.local_mut("sends_confirm_local", Option::default, |t| t.clone());
        if let Some(id) = pending_delete.as_ref() {
            confirm_target = Some(id.clone());
        }
        if confirm_target.is_some() && !ui.is_dialog_open("sends_delete_confirm") {
            ui.open_dialog("sends_delete_confirm");
        }
        let mut confirmed = false;
        let mut cancelled = false;
        ui.dialog("sends_delete_confirm").title("删除发送草稿").children(|ui| {
            let danger = ui.theme().danger;
            ui.text("删除后该草稿将无法分享（云端已上传的 Send 不受影响，可在云端卡删除）。")
                .text_color(danger);
            ui.row().gap(8).children(|ui| {
                if ui.button("确认删除").danger().icon(IconName::Trash).clicked() {
                    confirmed = true;
                }
                if ui.button("取消").outline().clicked() {
                    cancelled = true;
                }
            });
        });
        if cancelled {
            confirm_target = None;
            ui.close_dialog("sends_delete_confirm");
        }
        if confirmed {
            let target = confirm_target.take();
            if ui.is_dialog_open("sends_delete_confirm") {
                ui.close_dialog("sends_delete_confirm");
            }
            if let Some(id) = target {
                pending_delete = Some(id);
            }
        } else {
            // 未确认 → 丢弃删除意图（其余动作照常）。
            pending_delete = None;
        }
        if ui.dialog_dismissed("sends_delete_confirm") {
            confirm_target = None;
            pending_delete = None;
        }
        ui.local_mut("sends_confirm_local", Option::default, |t| *t = confirm_target);

        // ===== 循环外统一派发（此处才可变借用保险库）=====
        dispatch(app, pending_copy, pending_upload, pending_toggle, pending_delete);
    }

    // 云端发送卡（Bitwarden 会话登录后可拉取 / 上传 / 删除；见 sends_cloud.rs）。
    render_cloud_card(app, ui);

    // 新建表单卡（始终展示）。
    render_new_form(app, ui);
}

/// 循环外派发：复制 / 停启用切换 / 删除。
fn dispatch(
    app: &mut KeyVaultApp,
    pending_copy: Option<String>,
    pending_upload: Option<String>,
    pending_toggle: Option<String>,
    pending_delete: Option<String>,
) {
    if let Some(id) = pending_upload {
        // 云端上传（会话 / 模式回退由 `dispatch_upload` 决定）。
        dispatch_upload(app, id);
    }
    if let Some(id) = pending_copy {
        let found = app
            .vault
            .as_ref()
            .and_then(|v| v.sends.iter().find(|s| s.id == id))
            .map(|s| (s.name.clone(), s.text.as_str().to_owned()));
        if let Some((_name, text)) = found {
            app.copy_secret(&text, "发送内容");
        }
    }
    if let Some(id) = pending_toggle {
        let toggled = app.vault.as_mut().and_then(|v| {
            v.sends
                .iter_mut()
                .find(|s| s.id == id)
                .map(|s| {
                    s.disabled = !s.disabled;
                    s.disabled
                })
        });
        if let Some(disabled) = toggled {
            let _ = app.save_vault();
            app.toast_ok(
                if disabled { "已停用" } else { "已启用" },
                if disabled {
                    "该发送草稿已停用，不再计入分享"
                } else {
                    "该发送草稿已重新启用"
                },
            );
        }
    }
    if let Some(id) = pending_delete {
        if let Some(v) = app.vault.as_mut() { v.sends.retain(|s| s.id != id) }
        let _ = app.save_vault();
        app.toast_ok("已删除", "发送草稿已移除");
    }
}

/// 单条发送草稿行：图标 + 名称/状态徽章 + 附注 + 行内操作按钮。
fn render_row(
    row: &SendRow,
    ui: &mut Ui<'_>,
    busy: bool,
    copy: &mut bool,
    upload: &mut bool,
    toggle: &mut bool,
    delete: &mut bool,
) {
    let t = ui.theme();
    let accent = t.accent;
    let danger = t.danger;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.icon(IconName::Send).size(16).text_color(accent);
        ui.column().w_fill().gap(3).children(|ui| {
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(&row.name).text_sm().font_semibold().truncate();
                let access_disp = match row.max_accesses {
                    Some(max) => format!("已用 {}/{}", row.accessed, max),
                    None => format!("已用 {}", row.accessed),
                };
                ui.badge(access_disp).primary();
                if row.disabled {
                    ui.badge("已停用").warning();
                }
                if row.expired {
                    ui.text("已过期").text_sm().text_color(danger);
                } else if let Some(disp) = &row.expires_disp {
                    ui.text(disp).text_sm().muted();
                }
            });
            ui.text(&row.notes).text_sm().muted().truncate();
        });
        ui.row().gap(2).items_center().children(|ui| {
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Copy)
                .icon_only()
                .tooltip("复制正文")
                .clicked()
            {
                *copy = true;
            }
            let mut upload_btn = ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Upload)
                .icon_only()
                .tooltip(if busy {
                    "云端操作进行中…"
                } else {
                    "上传云端（生成分享链接）"
                });
            if busy {
                upload_btn = upload_btn.disabled(true);
            }
            if upload_btn.clicked() {
                *upload = true;
            }
            let (lock_icon, lock_tip) = if row.disabled {
                (IconName::Unlock, "启用")
            } else {
                (IconName::Lock, "停用")
            };
            if ui
                .button("")
                .ghost()
                .small()
                .icon(lock_icon)
                .icon_only()
                .tooltip(lock_tip)
                .clicked()
            {
                *toggle = true;
            }
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Trash)
                .icon_only()
                .tooltip("删除")
                .clicked()
            {
                *delete = true;
            }
        });
    });
}

/// 新建发送草稿表单卡（名称 / 正文 / 口令 / 有效天数 / 最大访问）。
fn render_new_form(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("新建发送草稿");

        // 页头「新建发送」的一次性聚焦标志（shell.rs 置位，此处消费）。
        let focus_new = ui.local_mut("sends_focus_new", || false, std::mem::take);
        form_row(ui, "名称", |ui| {
            let mut name_input = ui
                .text_input(&mut app.send_draft.name)
                .placeholder("分享名称")
                .w_fill();
            if focus_new {
                name_input = name_input.autofocus();
            }
            drop(name_input);
        });

        form_row(ui, "正文", |ui| {
            ui.textarea(&mut app.send_draft.text)
                .placeholder("分享正文（保存在本地加密保险库）")
                .h(120)
                .w_fill();
        });

        // 附注（Wave 8）：SendDraft 无 notes 字段（edit.rs 归 Track B），本地
        // 草稿经 `ui.local_mut` 承载，创建时并入 SendItem.notes。
        let mut notes_draft: String =
            ui.local_mut("sends_notes_draft", String::new, |t| t.clone());
        form_row(ui, "附注", |ui| {
            ui.text_input(&mut notes_draft)
                .placeholder("附注（可选，展示在草稿列表）")
                .w_fill();
        });
        ui.local_mut("sends_notes_draft", String::new, |t| *t = notes_draft);

        form_row(ui, "口令", |ui| {
            ui.text_input(&mut app.send_draft.password)
                .password()
                .revealable()
                .placeholder("额外口令（可留空）")
                .w_fill();
        });

        // 有效天数：u32 局部桥接 slider（1..=7）。
        let mut days = app.send_draft.expires_days.max(1);
        form_row(ui, "有效天数", |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut days, 1..=7).w(220).changed() {
                    app.send_draft.expires_days = days;
                }
                ui.text(format!("{} 天", app.send_draft.expires_days.max(1)))
                    .text_sm()
                    .muted();
            });
        });

        // 最大访问次数：u32 局部桥接 slider（1..=10）。
        let mut max_accesses = app.send_draft.max_accesses.max(1);
        form_row(ui, "最大访问", |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut max_accesses, 1..=10).w(220).changed() {
                    app.send_draft.max_accesses = max_accesses;
                }
                ui.text(format!("{} 次", app.send_draft.max_accesses.max(1)))
                    .text_sm()
                    .muted();
            });
        });

        // 创建按钮（名称或正文为空时禁用）。
        let can_create =
            !app.send_draft.name.trim().is_empty() && !app.send_draft.text.trim().is_empty();
        let mut create = false;
        ui.row().w_fill().justify_end().children(|ui| {
            create = ui
                .button("创建草稿")
                .primary()
                .small()
                .icon(IconName::Plus)
                .disabled(!can_create)
                .clicked();
        });
        if create {
            let notes: String = ui.local_mut("sends_notes_draft", String::new, std::mem::take);
            create_send(app, &notes);
        }
    });
}

/// 表单行：固定宽 88 标签列 + 填充控件区（全站统一布局节奏）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.container(Style::row().w(88).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

/// 从草稿创建 `SendItem`、清空表单并落盘。
fn create_send(app: &mut KeyVaultApp, notes: &str) {
    let now = chrono::Utc::now();
    let days = app.send_draft.expires_days.max(1) as i64;
    let item = SendItem {
        id: Vault::new_uuid(),
        name: app.send_draft.name.trim().to_owned(),
        text: SecretString::new(app.send_draft.text.trim()),
        mime: "text/plain".to_owned(),
        notes: notes.trim().to_owned(),
        password: (!app.send_draft.password.is_empty())
            .then(|| SecretString::new(app.send_draft.password.trim())),
        max_accesses: Some(app.send_draft.max_accesses.max(1)),
        accessed: 0,
        expires_at: Some(now + chrono::Duration::days(days)),
        created_at: now,
        disabled: false,
    };
    if let Some(vault) = app.vault.as_mut() {
        vault.sends.push(item);
    }
    app.send_draft = SendDraft::default();
    let _ = app.save_vault();
    app.toast_ok("草稿已创建", "发送草稿已保存到本地保险库");
}
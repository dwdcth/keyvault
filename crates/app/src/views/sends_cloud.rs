//! 云端发送卡（Bitwarden Sends 云端动作：拉取列表 / 上传草稿 / 删除）。
//!
//! 与 `sends.rs` 共同构成「安全发送」页：本地草稿卡在上、云端卡在下。
//! 云端动作全部经 `UiBus` 后台 worker 执行（`CloudSendDone` 回报），
//! 登录会话复用 `KeyVaultApp::bw_session`（账户页发起同步时建立）；
//! 无会话时各动作以「本地草稿模式」Toast 优雅回退（不报错）。
//!
//! 隐私边界：分享链接中的 Send key 仅创建端可得——`Uploaded` 回报携带
//! 完整链接（复制即弃）；云端列表行不提供链接复制（服务器不解包 Send key，
//! 拉取侧拿不到原始 key）。

use cpui::{IconName, Ui};
use keyvault_core::bitwarden::BitwardenClient;
use keyvault_core::sends::{create_remote_send, delete_remote_send, list_remote_sends};

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, CloudSendOutcome};
use crate::theme::card_style;
use crate::views::sends::{SendRow, into_row};

/// 云端发送卡渲染入口（`sends::render` 在本地草稿卡之后调用）。
pub fn render_cloud_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let cloud_busy = app.cloud_busy;
    let active_account_label: Option<String> = app.bw_session_account.as_deref().and_then(|id| {
        app.vault
            .as_ref()
            .and_then(|v| v.accounts.iter().find(|a| a.id == id))
            .map(|a| a.label.clone())
    });
    let rows: Vec<SendRow> = app.cloud_sends.iter().map(into_row).collect();
    let count = rows.len();
    let mut sync_clicked = false;
    let mut pending_delete: Option<String> = None;
    ui.container(card).children(|ui| {
        // 卡头：左分组标题 + 计数徽标 + 活跃账户徽标 + 「从云端同步」（busy 时禁用）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.heading("云端发送");
            ui.badge(format!("{count} 条")).primary();
            if let Some(label) = &active_account_label {
                ui.badge(format!("当前账户：{label}"))
                    .tone(cpui::Tone::Success);
            } else {
                ui.badge("未登录云端").tone(cpui::Tone::Neutral);
            }
            ui.container(cpui::Style::row().w_fill()).children(|_| {});
            sync_clicked = ui
                .button("从云端同步")
                .outline()
                .small()
                .icon(IconName::Cloud)
                .disabled(cloud_busy)
                .tooltip("登录 Bitwarden 后拉取云端 Send 列表")
                .clicked();
        });
        // 空态提示（引导先在账户页登录）；非空则逐行渲染。
        if rows.is_empty() {
            ui.text("尚未拉取云端发送；登录 Bitwarden 后点「从云端同步」。")
                .text_sm()
                .muted();
            return;
        }
        for row in &rows {
            let mut delete = false;
            ui.key(&row.id, |ui| {
                render_cloud_row(row, ui, cloud_busy, &mut delete);
            });
            if delete {
                pending_delete = Some(row.id.clone());
            }
        }
    });
    // ===== 删除二次确认弹窗（Wave 8：云端删除不可逆）=====
    let mut confirm_target: Option<String> =
        ui.local_mut("cloud_sends_confirm_local", Option::default, |t| t.clone());
    if let Some(id) = pending_delete.as_ref() {
        confirm_target = Some(id.clone());
    }
    if confirm_target.is_some() && !ui.is_dialog_open("cloud_send_delete_confirm") {
        ui.open_dialog("cloud_send_delete_confirm");
    }
    let mut confirmed = false;
    let mut cancelled = false;
    ui.dialog("cloud_send_delete_confirm").title("删除云端 Send").children(|ui| {
        let danger = ui.theme().danger;
        ui.text("将从 Bitwarden 云端永久删除该 Send，已分享的链接立即失效。")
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
        ui.close_dialog("cloud_send_delete_confirm");
    }
    if confirmed {
        let target = confirm_target.take();
        if ui.is_dialog_open("cloud_send_delete_confirm") {
            ui.close_dialog("cloud_send_delete_confirm");
        }
        pending_delete = target;
    } else {
        pending_delete = None;
    }
    if ui.dialog_dismissed("cloud_send_delete_confirm") {
        confirm_target = None;
        pending_delete = None;
    }
    ui.local_mut("cloud_sends_confirm_local", Option::default, |t| *t = confirm_target);

    // 退出闭包后统一派发（此处可变借用 app）。
    if sync_clicked {
        dispatch_cloud_sync(app);
    }
    if let Some(id) = pending_delete {
        dispatch_cloud_delete(app, id);
    }
}

/// 单条云端 Send 行：名称 + 访问 / 状态徽章 + 行内删除。
fn render_cloud_row(row: &SendRow, ui: &mut Ui<'_>, busy: bool, delete: &mut bool) {
    let t = ui.theme();
    let accent = t.accent;
    let danger = t.danger;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.icon(IconName::Cloud).size(16).text_color(accent);
        ui.column().w_fill().gap(3).children(|ui| {
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(&row.name).text_sm().font_semibold().truncate();
                let access_disp = match row.max_accesses {
                    Some(max) => format!("已访问 {}/{}", row.accessed, max),
                    None => format!("已访问 {}", row.accessed),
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
        });
        let mut del_btn = ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Trash)
            .tooltip(if busy {
                "云端操作进行中…"
            } else {
                "删除云端 Send"
            });
        if busy {
            del_btn = del_btn.disabled(true);
        }
        if del_btn.clicked() {
            *delete = true;
        }
    });
}

/// 云端动作会话客户端（无会话 → 「本地草稿模式」Toast 优雅回退）。
fn cloud_client(app: &mut KeyVaultApp, tip: &str) -> Option<BitwardenClient> {
    let client = app.bw_session.clone();
    if client.is_none() {
        app.push_toast(ToastTone::Info, "本地草稿模式", tip);
    }
    client
}

/// 从云端同步列表：`list_remote_sends` worker（`cloud_sends` 缓存回报）。
fn dispatch_cloud_sync(app: &mut KeyVaultApp) {
    let Some(client) = cloud_client(app, "请先在账户页登录 Bitwarden（发起一次同步）") else {
        return;
    };
    let Some(bus) = app.bus.clone() else {
        return;
    };
    let epoch = app.lock_epoch;
    app.cloud_busy = true;
    bus.spawn(move |bus| {
        let result = list_remote_sends(&client)
            .map(CloudSendOutcome::Listed)
            .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}

/// 上传本地草稿到云端：`create_remote_send` worker（分享链接仅此可得）。
/// `sends::dispatch` 在「上传云端」按钮点击后派发。
pub fn dispatch_upload(app: &mut KeyVaultApp, id: String) {
    let draft = app
        .vault
        .as_ref()
        .and_then(|vault| vault.sends.iter().find(|send| send.id == id).cloned());
    let Some(draft) = draft else {
        return;
    };
    let Some(mut client) =
        cloud_client(app, "请先在账户页登录 Bitwarden（发起一次同步）后再上传云端")
    else {
        return;
    };
    let Some(bus) = app.bus.clone() else {
        return;
    };
    let epoch = app.lock_epoch;
    app.cloud_busy = true;
    bus.spawn(move |bus| {
        let result = create_remote_send(&mut client, &draft)
            .map(CloudSendOutcome::Uploaded)
            .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}

/// 删除云端 Send：`delete_remote_send` worker（列表缓存由回报分支剔除）。
fn dispatch_cloud_delete(app: &mut KeyVaultApp, id: String) {
    let Some(client) = cloud_client(app, "云端删除需要先登录 Bitwarden") else {
        return;
    };
    let Some(bus) = app.bus.clone() else {
        return;
    };
    let epoch = app.lock_epoch;
    app.cloud_busy = true;
    bus.spawn(move |bus| {
        let result = delete_remote_send(&client, &id)
            .map(|_| CloudSendOutcome::Deleted(id.clone()))
            .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}
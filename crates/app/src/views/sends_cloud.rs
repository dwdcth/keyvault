//! 云端发送卡（Bitwarden Sends 云端动作：拉取列表 / 上传草稿 / 编辑 /
//! 移除口令 / 删除 / 文件上传）。
//!
//! 与 `sends.rs` 共同构成「安全发送」页：本地草稿卡在上、云端卡在下。
//! 云端动作全部经 `UiBus` 后台 worker 执行（`CloudSendDone` 回报），
//! 登录会话复用 `KeyVaultApp::bw_session`（账户页发起同步时建立）；
//! 无会话时各动作以「本地草稿模式」Toast 优雅回退（不报错）。
//!
//! 隐私边界：分享链接中的 Send key 仅创建端可得——`Uploaded` 回报携带
//! 完整链接（复制即弃）；云端列表行不提供链接复制（服务器不解包 Send key，
//! 拉取侧拿不到原始 key）。
//!
//! Wave 10 P1-21：hideEmail 透传上传、PUT 编辑（保留 / 更新口令）、
//! removePassword、文件 Send 直传（v2 + multipart）。

use cpui::{IconName, Ui};
use keyvault_core::bitwarden::{
    BitwardenClient, create_remote_file_send, create_remote_send_opts, edit_remote_send,
    remove_remote_send_password,
};
use keyvault_core::sends::{delete_remote_send, list_remote_sends};
use zeroize::Zeroizing;

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, CloudSendOutcome};
use crate::theme::card_style;
use crate::views::sends::{SendFileForm, SendRow, into_row};

/// 云端发送卡渲染入口（`sends::render` 在本地草稿卡之后调用）。
pub fn render_cloud_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let sends_busy = app.sends_busy;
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
    let mut pending_edit: Option<String> = None;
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
                .disabled(sends_busy)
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
            let mut edit = false;
            ui.key(&row.id, |ui| {
                render_cloud_row(row, ui, sends_busy, &mut edit, &mut delete);
            });
            if edit {
                pending_edit = Some(row.id.clone());
            }
            if delete {
                pending_delete = Some(row.id.clone());
            }
        }
    });

    // ===== 编辑弹窗（Wave 10 P1-21：PUT + removePassword；每帧渲染，
    // 目标槽持久于 ui.local，弹窗在目标存在期间保持打开）=====
    render_edit_dialog(app, ui, pending_edit);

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

/// 单条云端 Send 行：名称 + 访问 / 状态徽章 + 行内编辑 / 删除。
fn render_cloud_row(row: &SendRow, ui: &mut Ui<'_>, busy: bool, edit: &mut bool, delete: &mut bool) {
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
        let tip = if busy { "云端操作进行中…" } else { "编辑云端 Send" };
        let mut edit_btn = ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Edit)
            .tooltip(tip);
        if busy {
            edit_btn = edit_btn.disabled(true);
        }
        if edit_btn.clicked() {
            *edit = true;
        }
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

/// 云端 Send 编辑草稿（`ui.local` 承载；口令留空 = 保留云端现值）。
#[derive(Clone)]
struct CloudEditDraft {
    id: Option<String>,
    name: String,
    notes: String,
    password: Zeroizing<String>,
    max_accesses: String,
    disabled: bool,
    hide_email: bool,
}

impl std::fmt::Debug for CloudEditDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudEditDraft")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("notes", &self.notes)
            .field("password", &"«已遮蔽»")
            .field("max_accesses", &self.max_accesses)
            .field("disabled", &self.disabled)
            .field("hide_email", &self.hide_email)
            .finish()
    }
}

impl Default for CloudEditDraft {
    fn default() -> Self {
        Self {
            id: None,
            name: String::new(),
            notes: String::new(),
            password: Zeroizing::new(String::new()),
            max_accesses: String::new(),
            disabled: false,
            hide_email: false,
        }
    }
}

/// 编辑云端 Send 弹窗（PUT 保存 / 移除访问口令 / 取消）。
fn render_edit_dialog(app: &mut KeyVaultApp, ui: &mut Ui<'_>, target: Option<String>) {
    let mut edit_target: Option<String> =
        ui.local_mut("cloud_edit_target", Option::default, |t| t.clone());
    if let Some(id) = target {
        edit_target = Some(id);
    }
    let Some(id) = edit_target.clone() else {
        return;
    };
    if !ui.is_dialog_open("cloud_send_edit") {
        ui.open_dialog("cloud_send_edit");
    }
    // 目标切换时以云端快照（cloud_sends）一次性初始化草稿。
    let source = app
        .cloud_sends
        .iter()
        .find(|send| send.id == id)
        .cloned();
    let mut draft = ui.local("cloud_edit_draft", CloudEditDraft::default);
    if draft.id.as_deref() != Some(id.as_str()) {
        let Some(source) = source else {
            // 云端快照缺失（已被同步刷新掉）→ 收起。
            edit_target = None;
            ui.local_mut("cloud_edit_target", Option::default, |t| *t = edit_target);
            ui.close_dialog("cloud_send_edit");
            return;
        };
        draft = CloudEditDraft {
            id: Some(id.clone()),
            name: source.name.clone(),
            notes: source.notes.clone(),
            password: Zeroizing::new(String::new()),
            max_accesses: source.max_accesses.map(|m| m.to_string()).unwrap_or_default(),
            disabled: source.disabled,
            hide_email: false, // 云端列表不回读该位（模型冻结），以本开关为准
        };
    }

    let mut save = false;
    let mut remove_pw = false;
    let mut cancel = false;
    ui.dialog("cloud_send_edit").title("编辑云端 Send").children(|ui| {
        ui.scroll().w_fill().h(360.0).gap(10).children(|ui| {
        crate::views::modals::field(ui, "名称", |ui| {
            ui.text_input(&mut draft.name).w_fill();
        });
        crate::views::modals::field(ui, "附注", |ui| {
            ui.text_input(&mut draft.notes).placeholder("（可留空）").w_fill();
        });
        crate::views::modals::field(ui, "新口令", |ui| {
            ui.text_input(&mut draft.password)
                .password()
                .revealable()
                .placeholder("留空 = 保留云端现口令")
                .w_fill();
        });
        crate::views::modals::field(ui, "最大访问", |ui| {
            ui.text_input(&mut draft.max_accesses)
                .placeholder("留空 = 不限；数字")
                .w_fill();
        });
        ui.switch(&mut draft.disabled, "停用该 Send（链接暂不可访问）");
        ui.switch(&mut draft.hide_email, "隐藏我的邮箱（hideEmail，保存后生效）");
        });
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            if ui.button("移除访问口令").danger().small().clicked() {
                remove_pw = true;
            }
            if ui.button("取消").outline().small().clicked() {
                cancel = true;
            }
            if ui.button("保存").primary().small().icon(IconName::Check).clicked() {
                save = true;
            }
        });
    });

    // 统一收尾：取消 / ESC 不派发；保存 / 移除口令派发后同样关闭弹窗。
    let dismissed = ui.dialog_dismissed("cloud_send_edit");
    let finished = cancel || dismissed || save || remove_pw;
    if save {
        let text = app
            .cloud_sends
            .iter()
            .find(|send| send.id == id)
            .map(|send| send.text.as_str().to_owned())
            .unwrap_or_default();
        // P1-9：非空 max_accesses 非法输入必须报错（`.ok()` 会把「abc」
        // 静默变成「无限制」，误放开访问上限）。
        let max = match parse_max_accesses(&draft.max_accesses) {
            Ok(max) => max,
            Err(msg) => {
                app.toast_err("最大访问次数无效", msg);
                // 不关弹窗、不派发：保留草稿让用户修正。
                ui.local_mut("cloud_edit_draft", CloudEditDraft::default, |stored| {
                    *stored = draft;
                });
                ui.local_mut("cloud_edit_target", Option::default, |t| *t = edit_target);
                return;
            }
        };
        let new_password =
            (!draft.password.is_empty()).then(|| draft.password.as_str().to_owned());
        // P1-9：保留云端现值 expires_at——硬传 None 会在 PUT 载荷里清空
        // 过期时间（远端 Send 变成永不过期）。
        let expires_at = app
            .cloud_sends
            .iter()
            .find(|send| send.id == id)
            .and_then(|send| send.expires_at);
        dispatch_edit_send(
            app,
            id,
            draft.name.trim().to_owned(),
            draft.notes.clone(),
            text,
            new_password,
            max,
            expires_at,
            draft.disabled,
            draft.hide_email,
        );
    } else if remove_pw {
        dispatch_remove_send_password(app, id);
    }
    if finished {
        // 目标与草稿一并清空（草稿口令为 Zeroizing——覆盖赋值即触发 Drop 擦除）。
        ui.local_mut("cloud_edit_target", || None::<String>, |t| *t = None);
        ui.local_mut("cloud_edit_draft", CloudEditDraft::default, |stored| {
            *stored = CloudEditDraft::default();
        });
        ui.close_dialog("cloud_send_edit");
    } else {
        ui.local_mut("cloud_edit_draft", CloudEditDraft::default, |stored| {
            *stored = draft;
        });
        ui.local_mut("cloud_edit_target", Option::default, |t| *t = edit_target);
    }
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
    app.sends_busy = true;
    bus.spawn(move |bus| {
        let result = list_remote_sends(&client)
            .map(CloudSendOutcome::Listed)
            .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}

/// 上传本地草稿到云端（hideEmail 透传；`sends::dispatch` 在「上传云端」
/// 按钮点击后派发）。
pub fn dispatch_upload(app: &mut KeyVaultApp, id: String, hide_email: bool) {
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
    app.sends_busy = true;
    bus.spawn(move |bus| {
        let result = create_remote_send_opts(&mut client, &draft, hide_email)
            .map(CloudSendOutcome::Uploaded)
            .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}

/// 编辑云端 Send（PUT；成功后回读列表刷新缓存——`Listed` 回报）。
///
/// P1-9：`expires_at` 由调用方从云端快照透传（保留现值，绝不硬传 `None`
/// 清空过期时间）。
#[allow(clippy::too_many_arguments)]
fn dispatch_edit_send(
    app: &mut KeyVaultApp,
    id: String,
    name: String,
    notes: String,
    text: String,
    new_password: Option<String>,
    max_accesses: Option<u32>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    disabled: bool,
    hide_email: bool,
) {
    let Some(client) = cloud_client(app, "编辑云端 Send 需要先登录 Bitwarden") else {
        return;
    };
    let Some(bus) = app.bus.clone() else {
        return;
    };
    let epoch = app.lock_epoch;
    app.sends_busy = true;
    bus.spawn(move |bus| {
        // 编辑成功后立即回读列表（编辑本身无链接产出，以列表刷新作完成信号）。
        let result = edit_remote_send(
            &client,
            &id,
            &name,
            &notes,
            &text,
            new_password.as_deref(),
            max_accesses,
            expires_at,
            disabled,
            hide_email,
        )
        .and_then(|()| list_remote_sends(&client).map(CloudSendOutcome::Listed))
        .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}

/// 解析「最大访问」输入：空 = 不限（`None`）；非空必须可解析为正整数
/// （P1-9：非法输入报错而非静默降级为无限制）。
fn parse_max_accesses(raw: &str) -> Result<Option<u32>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.parse::<u32>() {
        Ok(n) if n > 0 => Ok(Some(n)),
        Ok(_) => Err("最大访问次数须为正整数（0 会立即使 Send 不可访问）".to_owned()),
        Err(_) => Err(format!("「{trimmed}」不是有效的数字，请留空（不限）或输入正整数")),
    }
}

/// 移除云端 Send 的访问口令（remove-password + 回读列表）。
fn dispatch_remove_send_password(app: &mut KeyVaultApp, id: String) {
    let Some(client) = cloud_client(app, "移除口令需要先登录 Bitwarden") else {
        return;
    };
    let Some(bus) = app.bus.clone() else {
        return;
    };
    let epoch = app.lock_epoch;
    app.sends_busy = true;
    bus.spawn(move |bus| {
        let result = remove_remote_send_password(&client, &id)
            .and_then(|()| list_remote_sends(&client).map(CloudSendOutcome::Listed))
            .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}

/// 上传文件 Send（Wave 10 P1-21）：读文件（大小上限取 `attachment_max_mb`）
/// → `create_remote_file_send`（v2 + multipart 直传）→ `Uploaded` 链接回报。
pub fn dispatch_file_upload(app: &mut KeyVaultApp, form: SendFileForm) {
    let Some(path) = form.path.clone() else {
        return;
    };
    let Some(mut client) =
        cloud_client(app, "文件发送需要先登录 Bitwarden（发起一次同步）")
    else {
        return;
    };
    let Some(bus) = app.bus.clone() else {
        return;
    };
    let epoch = app.lock_epoch;
    let max_bytes = u64::from(app.cfg.attachment_max_mb.max(1)) * 1024 * 1024;
    app.sends_busy = true;
    bus.spawn(move |bus| {
        let result: Result<CloudSendOutcome, String> = (|| {
            let meta = std::fs::metadata(&path).map_err(|e| format!("读取文件失败：{e}"))?;
            if meta.len() > max_bytes {
                return Err(format!(
                    "文件大小 {} 字节超过上限 {max_bytes} 字节（设置页「附件上限」可调）",
                    meta.len()
                ));
            }
            let bytes = std::fs::read(&path).map_err(|e| format!("读取文件失败：{e}"))?;
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_owned());
            let expires_at =
                Some(chrono::Utc::now() + chrono::Duration::days(i64::from(form.days.max(1))));
            // P0-3（Track 1 已落地）：非空口令端到端透传——后端以 Send key
            // 加密上传顶层 `password`；空口令不传该字段（清空走
            // remove-password）。
            let password = (!form.password.is_empty()).then(|| form.password.as_str().to_owned());
            create_remote_file_send(
                &mut client,
                form.name.trim(),
                &file_name,
                bytes,
                form.notes.trim(),
                password.as_deref(),
                Some(form.max_accesses.max(1)),
                expires_at,
                false,
                form.hide_email,
            )
            .map(CloudSendOutcome::Uploaded)
            .map_err(|e| e.to_string())
        })();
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
    app.sends_busy = true;
    bus.spawn(move |bus| {
        let result = delete_remote_send(&client, &id)
            .map(|_| CloudSendOutcome::Deleted(id.clone()))
            .map_err(|e| e.to_string());
        bus.send(AppMsg::CloudSendDone { epoch, result });
    });
}
#[cfg(test)]
mod tests {
    use super::*;

    /// P1-9 回归：max_accesses 输入校验——空 = 不限；非法 / 0 报错。
    #[test]
    fn max_accesses_input_validation() {
        assert_eq!(parse_max_accesses(""), Ok(None));
        assert_eq!(parse_max_accesses("   "), Ok(None));
        assert_eq!(parse_max_accesses("5"), Ok(Some(5)));
        assert_eq!(parse_max_accesses(" 12 "), Ok(Some(12)));
        // 非法输入必须报错（此前 `.ok()` 把它们静默变成「无限制」）。
        assert!(parse_max_accesses("abc").is_err());
        assert!(parse_max_accesses("1.5").is_err());
        assert!(parse_max_accesses("-3").is_err());
        assert!(parse_max_accesses("0").is_err(), "0 会使 Send 立即不可访问");
        // 错误信息可读（含原输入）。
        let err = parse_max_accesses("abc").unwrap_err();
        assert!(err.contains("abc"), "错误文案应包含原始输入：{err}");
    }
}

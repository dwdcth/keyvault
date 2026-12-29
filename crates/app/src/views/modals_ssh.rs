//! SSH 签名审批弹窗（`app.ssh_agent.pending_sign` 消费）。
//!
//! 触发器与声明一体（Option 持有型，与 browser_pair 同款）：
//! `pending_sign` 存在且弹窗未开 → `ui.open_dialog`；弹窗体每帧无条件声明。
//! 「允许签名」/「拒绝」/ 遮罩 Esc 关闭均经 [`resolve`] 回传结果并清
//! `pending_sign`，之后本函数早退，弹窗不再声明即关闭。

use cpui::{IconName, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};

/// SSH 签名审批弹窗入口（`modals.rs::render_all` 每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 触发器（Option 持有型：避免每帧重复 open_dialog）。
    if app.ssh_agent.pending_sign.is_some() && !ui.is_dialog_open("ssh_sign_approval") {
        ui.open_dialog("ssh_sign_approval");
    }
    let Some(pending) = app.ssh_agent.pending_sign.as_ref() else {
        return;
    };
    // 待审批信息快照（弹窗闭包内只读，不借用 app）。
    let fingerprint = pending.fingerprint.clone();
    let comment = pending.comment.clone();
    // 先存决策再关弹窗（借用纪律：children 闭包外统一回传）。
    let mut decision: Option<bool> = None;
    ui.dialog("ssh_sign_approval")
        .title(tr("SSH 签名请求"))
        .children(|ui| {
            ui.text(tr("一个 SSH 客户端正在请求使用以下密钥进行签名："))
                .text_sm()
                .muted()
                .w_fill();

            // 指纹 / 注释两行（mono 截断防溢出）。
            key_row(ui, tr("指纹"), &fingerprint);
            key_row(ui, tr("注释"), &comment);

            ui.text(tr("来源：SSH Agent 签名请求（30 秒未决策自动拒绝）"))
                .text_sm()
                .muted()
                .w_fill();

            // 底部按钮行：拒绝（danger）/ 允许签名（primary）。
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui
                    .button(tr("拒绝"))
                    .danger()
                    .small()
                    .icon(IconName::Ban)
                    .tooltip(tr("拒绝本次签名请求"))
                    .clicked()
                {
                    decision = Some(false);
                }
                if ui
                    .button(tr("允许签名"))
                    .primary()
                    .small()
                    .icon(IconName::ShieldCheck)
                    .tooltip(tr("允许使用该密钥签名"))
                    .clicked()
                {
                    decision = Some(true);
                }
            });
        });
    // 按钮决策：先取结果关弹窗，再回传（弹窗下一帧不再声明即关闭）。
    if let Some(allow) = decision.take() {
        ui.close_dialog("ssh_sign_approval");
        resolve(app, allow);
    }
    // Esc / 遮罩关闭（拒绝语义）：清理待审批并回传 false。
    if ui.dialog_dismissed("ssh_sign_approval") {
        resolve(app, false);
    }
}

/// 回传审批结果并清理待审批（`true` = 允许；reply drop / 超时由服务侧按拒绝兜底）。
fn resolve(app: &mut KeyVaultApp, allow: bool) {
    if let Some(pending) = app.ssh_agent.pending_sign.take() {
        let _ = pending.reply.send(allow);
        let title = tr(if allow { "已允许签名" } else { "已拒绝签名" });
        let body = if is_en() {
            if allow { format!("Key {} authorized for this signature", pending.fingerprint) }
            else { format!("Signature request for key {} denied", pending.fingerprint) }
        } else if allow {
            format!("密钥 {} 已完成本次签名授权", pending.fingerprint)
        } else {
            format!("密钥 {} 的签名请求已拒绝", pending.fingerprint)
        };
        let tone = if allow {
            crate::toast_state::ToastTone::Success
        } else {
            crate::toast_state::ToastTone::Info
        };
        app.push_toast(tone, title, body);
    }
}

/// 弹窗内一行展示：96 标签列 + mono 截断值（指纹 base64 较长，截断防溢出）。
fn key_row(ui: &mut Ui<'_>, label: &str, value: &str) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.row().w(96).items_center().children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.text(value).text_sm().mono().truncate().w_fill();
    });
}

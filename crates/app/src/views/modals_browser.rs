//! 浏览器配对审批弹窗（`KeyVaultApp::browser.pending_pairing`）。
//!
//! 有待审批的配对请求时打开 `browser_pair` 弹窗，显示识别公钥与
//! 会话公钥及批准 / 拒绝按钮；结果经 [`crate::browser::resolve_pending_pairing`]
//! 回传给阻塞中的 session 连接线程（拒绝 / 超时按拒绝处理）。

use cpui::{IconName, Ui};

use crate::app::KeyVaultApp;
use crate::browser;

/// 渲染配对审批弹窗（`modals::render_all` 每帧末尾调用）。
///
/// 触发器与声明一体：`pending_pairing` 存在且弹窗未开 → `open_dialog`；
/// 弹窗体每帧无条件声明。用户批准 / 拒绝 / Esc 关闭后由
/// [`crate::browser::resolve_pending_pairing`] 或 dismiss 清理收尾：
/// 回传结果并清空 `pending_pairing`，之后本函数早退，弹窗不再声明即关闭。
pub fn render_pair(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 触发器（Option 持有型：避免每帧重复 open_dialog）。
    if app.browser.pending_pairing.is_some() && !ui.is_dialog_open("browser_pair") {
        ui.open_dialog("browser_pair");
    }
    let Some(pending) = app.browser.pending_pairing.as_ref() else {
        return;
    };
    // 待审批信息快照（弹窗闭包内只读；`conn_id` 无展示需求）。
    let id_key = pending.id_key.clone();
    let key = pending.key.clone();
    ui.dialog("browser_pair")
        .title("浏览器配对请求")
        .children(|ui| {
            // 说明文案。
            ui.text("一个浏览器扩展正在请求关联 KeyVault，批准后可向本保险库请求登录凭据。")
                .text_sm()
                .muted()
                .w_fill();

            // 密钥两行（base64，mono 截断）：识别公钥 = 浏览器永久身份，
            // 会话公钥 = 本次连接的临时密钥。
            key_row(ui, "识别公钥", &id_key);
            key_row(ui, "会话公钥", &key);

            // 底部按钮行：拒绝（danger）/ 批准（primary）。
            // dialog children 闭包允许 `&mut app`（非 table 闭包）；
            // `resolve_pending_pairing` 会置 `modal_pair = false` 并回传结果，
            // 下一帧起本函数早退，弹窗自动关闭。
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui
                    .button("拒绝")
                    .danger()
                    .small()
                    .icon(IconName::Ban)
                    .tooltip("拒绝本次配对")
                    .clicked()
                {
                    browser::resolve_pending_pairing(app, false);
                }
                if ui
                    .button("批准")
                    .primary()
                    .small()
                    .icon(IconName::ShieldCheck)
                    .tooltip("批准并关联")
                    .clicked()
                {
                    browser::resolve_pending_pairing(app, true);
                }
            });
        });
    // Esc / 遮罩关闭（拒绝语义）：清理待审批并按拒绝回传。
    if ui.dialog_dismissed("browser_pair") {
        app.browser.modal_pair = false;
        browser::resolve_pending_pairing(app, false);
    }
}

/// 弹窗内一行密钥展示：96 标签列 + mono 截断值（base64 公钥较长，截断防溢出）。
fn key_row(ui: &mut Ui<'_>, label: &str, value: &str) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.row().w(96).items_center().children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.text(value).text_sm().mono().truncate().w_fill();
    });
}
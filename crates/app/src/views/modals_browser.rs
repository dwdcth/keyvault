//! 浏览器配对与通行密钥确认弹窗（`KeyVaultApp::browser.pending_pairing` /
//! `pending_passkey`）。
//!
//! - `render_pair`：有待审批配对时打开 `browser_pair`，批准/拒绝经
//!   [`crate::browser::resolve_pending_pairing`] 回传；
//! - `render_passkey`：有待确认 Passkey 注册/登录时打开 `browser_passkey`，
//!   支持多凭据选择与取消/批准，经 [`crate::browser::passkeys::resolve_pending`] 回传。

use cpui::{IconName, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::browser;
use crate::browser::passkeys::{PasskeyCandidate, PendingPasskeyKind};
use crate::i18n::{is_en, tr};

const PASSKEY_DIALOG: &str = "browser_passkey";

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
        .title(tr("浏览器配对请求"))
        .children(|ui| {
            // 说明文案。
            ui.text(tr("一个浏览器扩展正在请求关联玄钥，批准后可向本保险库请求登录凭据。"))
                .text_sm()
                .muted()
                .w_fill();

            // 密钥两行（base64，mono 截断）：识别公钥 = 浏览器永久身份，
            // 会话公钥 = 本次连接的临时密钥。
            key_row(ui, tr("识别公钥"), &id_key);
            key_row(ui, tr("会话公钥"), &key);

            // 底部按钮行：拒绝（danger）/ 批准（primary）。
            // dialog children 闭包允许 `&mut app`（非 table 闭包）；
            // `resolve_pending_pairing` 会置 `modal_pair = false` 并回传结果，
            // 下一帧起本函数早退，弹窗自动关闭。
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui
                    .button(tr("拒绝"))
                    .danger()
                    .small()
                    .icon(IconName::Ban)
                    .tooltip(tr("拒绝本次配对"))
                    .clicked()
                {
                    browser::resolve_pending_pairing(app, false);
                }
                if ui
                    .button(tr("批准"))
                    .primary()
                    .small()
                    .icon(IconName::ShieldCheck)
                    .tooltip(tr("批准并关联"))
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

/// 渲染 Passkey 注册 / 登录确认弹窗（不绑定裸 Enter，防止前台唤起误触批准）。
pub fn render_passkey(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if app.browser.pending_passkey.is_some() && !ui.is_dialog_open(PASSKEY_DIALOG) {
        ui.open_dialog(PASSKEY_DIALOG);
    }
    let Some(pending) = app.browser.pending_passkey.as_ref() else {
        return;
    };

    let (title, is_get, rp_id, rp_name, origin, user_name, user_display_name, candidates, selected) =
        match &pending.kind {
            PendingPasskeyKind::Get {
                rp_id,
                origin,
                candidates,
                selected,
                ..
            } => (
                tr("通行密钥登录确认"),
                true,
                rp_id.clone(),
                String::new(),
                origin.clone(),
                String::new(),
                String::new(),
                candidates.clone(),
                *selected,
            ),
            PendingPasskeyKind::Register {
                rp_id,
                rp_name,
                origin,
                user_name,
                user_display_name,
                ..
            } => (
                tr("创建通行密钥"),
                false,
                rp_id.clone(),
                rp_name.clone(),
                origin.clone(),
                user_name.clone(),
                user_display_name.clone(),
                Vec::new(),
                0,
            ),
        };

    let mut picked: Option<usize> = None;
    let mut decision: Option<bool> = None;
    if is_get && candidates.len() > 1 && ui.is_dialog_open(PASSKEY_DIALOG) {
        if ui.take_key(cpui::Key::Down) {
            picked = Some((selected + 1) % candidates.len());
        } else if ui.take_key(cpui::Key::Up) {
            picked = Some(selected.checked_sub(1).unwrap_or(candidates.len() - 1));
        }
    }

    ui.dialog(PASSKEY_DIALOG).title(title).children(|ui| {
        if is_get {
            ui.text(tr("浏览器正在请求使用以下通行密钥完成身份验证，请核对站点域名后确认。"))
                .text_sm()
                .muted()
                .w_fill();
            key_row(ui, tr("站点 (RP ID)"), &rp_id);
            key_row(ui, tr("来源 (Origin)"), &origin);

            if candidates.len() > 4 {
                ui.scroll().w_fill().h(180.0).scrollbar_gutter().pr(10).gap(6).children(|ui| {
                    render_candidates(ui, &candidates, selected, &mut picked);
                });
            } else {
                ui.column().w_fill().gap(6).children(|ui| {
                    render_candidates(ui, &candidates, selected, &mut picked);
                });
            }

            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui.button(tr("取消（改用浏览器）")).outline().small().clicked() {
                    decision = Some(false);
                }
                if ui
                    .button(tr("确认登录"))
                    .primary()
                    .small()
                    .icon(IconName::ShieldCheck)
                    .clicked()
                {
                    decision = Some(true);
                }
            });
        } else {
            ui.text(tr("浏览器正在请求为以下站点创建并保存新的通行密钥。"))
                .text_sm()
                .muted()
                .w_fill();
            key_row(ui, tr("站点 (RP ID)"), &rp_id);
            if !rp_name.is_empty() && rp_name != rp_id {
                key_row(ui, tr("站点名称"), &rp_name);
            }
            key_row(ui, tr("来源 (Origin)"), &origin);
            key_row(ui, tr("用户名"), &user_name);
            if !user_display_name.is_empty() && user_display_name != user_name {
                key_row(ui, tr("显示名"), &user_display_name);
            }

            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui.button(tr("取消")).outline().small().clicked() {
                    decision = Some(false);
                }
                if ui
                    .button(tr("创建并保存"))
                    .primary()
                    .small()
                    .icon(IconName::ShieldCheck)
                    .clicked()
                {
                    decision = Some(true);
                }
            });
        }
    });

    if let Some(idx) = picked {
        browser::passkeys::select_candidate(app, idx);
    }
    if let Some(approve) = decision {
        browser::passkeys::resolve_pending(app, approve);
        if ui.is_dialog_open(PASSKEY_DIALOG) {
            ui.close_dialog(PASSKEY_DIALOG);
        }
    }
    if ui.dialog_dismissed(PASSKEY_DIALOG) {
        browser::passkeys::resolve_pending(app, false);
    }
}

fn render_candidates(
    ui: &mut Ui<'_>,
    candidates: &[PasskeyCandidate],
    selected: usize,
    picked: &mut Option<usize>,
) {
    for (idx, cand) in candidates.iter().enumerate() {
        let is_selected = idx == selected;
        let label = if !cand.user_display_name.is_empty() && cand.user_display_name != cand.user_name
        {
            format!("{} ({})", cand.user_name, cand.user_display_name)
        } else if cand.user_name.is_empty() {
            tr("（未命名凭据）").to_owned()
        } else {
            cand.user_name.clone()
        };
        ui.key(&cand.id, |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let btn = if is_selected {
                    ui.button(&label).primary().small().icon(IconName::Check)
                } else {
                    ui.button(&label).outline().small()
                };
                if btn.w_fill().clicked() {
                    *picked = Some(idx);
                }
                ui.badge(cand.alg_label).tone(Tone::Neutral);
                let cnt_txt = if is_en() {
                    format!("Signed {} times", cand.sign_count)
                } else {
                    format!("签名 {} 次", cand.sign_count)
                };
                ui.text(cnt_txt).text_sm().muted();
            });
        });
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
//! 设置页「隐私与限制」卡片（Wave 10 Track C / P1-17 + P2-19）：
//! 窗口防截图开关（`cfg.allow_screenshots`，默认禁止）与附件上传上限
//! （`cfg.attachment_max_mb`，默认 16 MiB）。
//!
//! **接线说明（主控）**：本文件经 `views/settings_security.rs` 内
//! `#[path]` 挂载为该模块子模块 `privacy` 并在其 `render` 末尾调用——
//! `settings.rs` 不在本 Track 归属内无需改动；后续如需挪到独立设置节，
//! 把 `views/mod.rs` 加 `pub mod settings_privacy;` 并把这里的 `render`
//! 挂到 `settings.rs` 对应分组即可（签名不变）。依赖的
//! `crate::window_privacy` 需主控在 main.rs 统一声明（Track C 无权改）。

use cpui::{IconName, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::theme::card_style;
use crate::window_privacy;

/// 渲染「隐私与限制」卡片（settings_security.rs 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_screenshots(app, ui);
    render_attachment_limit(app, ui);
}

/// 防截图开关卡：开关即调 `window_privacy::apply` 立即生效（幂等）。
fn render_screenshots(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 快照（闭包内只读，交互延迟派发）。
    let allow = app.cfg.allow_screenshots;
    let mut want_toggle = false;

    ui.container(card).children(|ui| {
        ui.heading("隐私保护");
        ui.text(
            "控制 KeyVault 主窗口是否允许被截图 / 录屏捕获。默认禁止——\
             防止密码明文经屏幕共享、截屏工具或录屏泄露。",
        )
        .text_sm()
        .muted();

        form_row(ui, "允许截图", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let mut draft = allow;
                if ui.checkbox(&mut draft, "允许本窗口被截图 / 录屏捕获").changed() {
                    want_toggle = true;
                }
                if allow {
                    ui.badge("允许捕获").tone(Tone::Warning);
                } else {
                    ui.badge("禁止捕获").success();
                }
            });
        });

        form_row(ui, "当前状态", |ui| {
            let current_note = if allow {
                window_privacy::PrivacyOutcome::Allowed
            } else {
                window_privacy::PrivacyOutcome::Blocked
            }
            .describe();
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.icon(IconName::Eye)
                    .size(14)
                    .text_color(if allow { t.warning } else { t.success });
                ui.text(current_note).text_sm().muted().w_fill();
            });
        });

        ui.text(window_privacy::platform_note()).text_sm().muted();
    });

    // 开关 → 写配置 + 立即应用 + 持久化。
    if want_toggle {
        app.cfg.allow_screenshots = !allow;
        app.save_cfg();
        let outcome = window_privacy::apply(ui, app.cfg.allow_screenshots);
        if let window_privacy::PrivacyOutcome::Unsupported(_)
        | window_privacy::PrivacyOutcome::Failed(_) = outcome
        {
            app.toast_ok(
                "已记录设置",
                outcome.describe(),
            );
        } else {
            app.toast_ok("隐私设置已更新", outcome.describe());
        }
    }
}

/// 附件上传上限卡（P2-19：core `attachments::upload_with_limit` 的消费配置）。
fn render_attachment_limit(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut max_mb = app.cfg.attachment_max_mb;

    ui.container(card).children(|ui| {
        ui.heading("附件上传上限");
        ui.text(
            "单个加密附件的大小上限（MiB）。超出上限的上传会被拒绝，\
             防止超大文件拖慢保存与占用内存。默认 16 MiB。",
        )
        .text_sm()
        .muted();

        form_row(ui, "上限（MiB）", |ui| {
            // 滑条本身维护草稿值；退出卡片后与配置比较落盘（见下方）。
            ui.slider(&mut max_mb, 1..=256).w(200);
            ui.text(format_args!("当前 {} MiB", max_mb))
                .text_sm()
                .mono();
        });
    });

    if max_mb != app.cfg.attachment_max_mb {
        app.cfg.attachment_max_mb = max_mb;
        app.save_cfg();
    }
}

/// 表单行（与 settings_security.rs 同款布局约定）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

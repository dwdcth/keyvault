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
use crate::i18n::{is_en, tr};
use crate::theme::card_style;
use crate::window_privacy;

/// 渲染「隐私与限制」卡片（settings_security.rs 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_screenshots(app, ui);
    render_sleep_and_clipboard(app, ui);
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
        ui.heading(tr("隐私保护"));
        ui.text(tr("控制玄钥主窗口是否允许被截图 / 录屏捕获。默认禁止——防止密码明文经屏幕共享、截屏工具或录屏泄露。"))
        .text_sm()
        .muted();

        form_row(ui, tr("允许截图"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let mut draft = allow;
                if ui.checkbox(&mut draft, tr("允许本窗口被截图 / 录屏捕获")).changed() {
                    want_toggle = true;
                }
                if allow {
                    ui.badge(tr("允许捕获")).tone(Tone::Warning);
                } else {
                    ui.badge(tr("禁止捕获")).success();
                }
            });
        });

        form_row(ui, tr("当前状态"), |ui| {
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
                tr("已记录设置"),
                outcome.describe(),
            );
        } else {
            app.toast_ok(tr("隐私设置已更新"), outcome.describe());
        }
    }
}

/// 休眠 / 系统锁屏自动锁定（P2-12）与剪贴板保活（P2-13）开关卡。
fn render_sleep_and_clipboard(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let lock_on_sleep = app.cfg.lock_on_sleep;
    let keep_alive = app.cfg.clipboard_keep_alive;
    let mut toggle_sleep = false;
    let mut toggle_keep_alive = false;

    ui.container(card).children(|ui| {
        ui.heading(tr("休眠与剪贴板保护"));
        ui.text(tr("控制设备休眠 / 锁屏后是否自动锁定保险库，以及复制秘密后是否在清空倒计时内周期性重申剪贴板所有权（仅在 SHA-256 与原内容一致时刷新，绝不覆盖新内容）。"))
        .text_sm()
        .muted();

        form_row(ui, tr("休眠与锁屏"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let mut draft = lock_on_sleep;
                if ui
                    .checkbox(&mut draft, tr("休眠 / 系统锁屏后自动锁定"))
                    .changed()
                {
                    toggle_sleep = true;
                }
                if lock_on_sleep {
                    ui.badge(tr("已开启")).success();
                } else {
                    ui.badge(tr("未开启")).tone(Tone::Neutral);
                }
            });
        });

        form_row(ui, tr("剪贴板保活"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let mut draft = keep_alive;
                if ui
                    .checkbox(&mut draft, tr("剪贴板保活（到期前每 10 秒重申所有权）"))
                    .changed()
                {
                    toggle_keep_alive = true;
                }
                if keep_alive {
                    ui.badge(tr("已开启")).success();
                } else {
                    ui.badge(tr("未开启")).tone(Tone::Neutral);
                }
            });
        });

        let mut remask_val = app.cfg.auto_remask_secs.to_string();
        let remask_opts = [
            ("0".to_owned(), tr("关闭（不自动遮蔽）").to_owned()),
            ("15".to_owned(), if is_en() { "15 seconds".to_owned() } else { "15 秒".to_owned() }),
            ("30".to_owned(), if is_en() { "30 seconds".to_owned() } else { "30 秒".to_owned() }),
            ("60".to_owned(), if is_en() { "60 seconds".to_owned() } else { "60 秒".to_owned() }),
            ("120".to_owned(), if is_en() { "2 minutes".to_owned() } else { "2 分钟".to_owned() }),
        ];
        form_row(ui, tr("明文自动遮蔽"), |ui| {
            if ui.select(&mut remask_val, &remask_opts).w(200).changed()
                && let Ok(secs) = remask_val.parse::<u32>()
            {
                app.cfg.auto_remask_secs = secs;
                if secs == 0 {
                    app.reveal_deadline = None;
                } else if app.vault_reveal_pw {
                    app.arm_reveal_deadline();
                }
                app.save_cfg();
            }
        });
    });

    if toggle_sleep {
        app.cfg.lock_on_sleep = !lock_on_sleep;
        app.save_cfg();
        app.toast_ok(
            tr("设置已保存"),
            tr(if app.cfg.lock_on_sleep {
                "检测到系统休眠或锁屏时将自动锁定保险库"
            } else {
                "已关闭休眠 / 系统锁屏自动锁定"
            }),
        );
    }
    if toggle_keep_alive {
        app.cfg.clipboard_keep_alive = !keep_alive;
        if !app.cfg.clipboard_keep_alive {
            app.drop_clipboard_keep_alive();
        }
        app.save_cfg();
        app.toast_ok(
            tr("设置已保存"),
            tr(if app.cfg.clipboard_keep_alive {
                "复制秘密后将在到期前每 10 秒重申剪贴板所有权"
            } else {
                "已关闭剪贴板保活并清除驻留副本"
            }),
        );
    }
}

/// 附件上传上限卡（P2-19：core `attachments::upload_with_limit` 的消费配置）。
fn render_attachment_limit(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut max_mb = app.cfg.attachment_max_mb;

    ui.container(card).children(|ui| {
        ui.heading(tr("附件上传上限"));
        ui.text(tr("单个加密附件的大小上限（MiB）。超出上限的上传会被拒绝，防止超大文件拖慢保存与占用内存。默认 16 MiB。"))
        .text_sm()
        .muted();

        form_row(ui, tr("上限（MiB）"), |ui| {
            // 滑条本身维护草稿值；退出卡片后与配置比较落盘（见下方）。
            ui.slider(&mut max_mb, 1..=256).w(200).value_tooltip();
            ui.text(if is_en() {
                format!("Current {max_mb} MiB")
            } else {
                format!("当前 {max_mb} MiB")
            })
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

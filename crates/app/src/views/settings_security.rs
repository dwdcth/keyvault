//! 设置页「安全增强」节：系统密钥环快捷解锁 + 硬件密钥信息卡（Wave 3）。
//!
//! 从 `settings.rs::render` 末尾挂载；交互逻辑在 `crate::keyring_unlock`
//! （子代理 B 实现），本文件只做卡片与按钮接线。快捷解锁**默认关闭**：
//! 只在用户点击「启用」时才把主密码写入系统密钥环（KeePassXC 同款安全模型）。
use cpui::{IconName, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::theme::card_style;

/// 渲染「安全增强」卡片（settings.rs 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_keyring(app, ui);
    render_hardware(app, ui);
}

/// 系统密钥环快捷解锁卡：状态徽章 + 启用（存入当前主密码）/ 清除。
fn render_keyring(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 循环外收集的动作（闭包内只读 app）。
    let mut enable_clicked = false;
    let mut clear_clicked = false;
    let mut test_clicked = false;
    ui.container(card).children(|ui| {
        ui.heading("系统密钥环快捷解锁");
        ui.text(
            "把主密码（或派生解封材料）存入 OS 凭据存储（Linux Secret Service / \
             macOS Keychain / Windows Credential Manager），启动时自动解锁。\
             默认关闭；仅在显式启用后写入。",
        )
        .text_sm()
        .muted();

        // 状态行：已启用（有存凭据）/ 未启用；不可用提示走 toast。
        let stored = crate::keyring_unlock::has_stored(&app.vault_path);
        form_row(ui, "状态", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if stored {
                    ui.badge("已启用").success();
                } else {
                    ui.badge("未启用").tone(Tone::Neutral);
                }
                ui.text("启用后下次启动将免输主密码自动解锁。")
                    .text_sm()
                    .muted()
                    .w_fill();
            });
        });

        // 启用：需要已解锁（取当前主密码）+ 已有保险库文件。
        let can_enable = !app.locked && app.master_password.is_some() && !app.first_run;
        form_row(ui, "快捷解锁", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let mut btn = ui
                    .button("启用并存入主密码")
                    .outline()
                    .small()
                    .icon(IconName::Key);
                if !can_enable {
                    btn = btn.disabled(true).tooltip("需先解锁保险库后再启用");
                }
                if btn.clicked() {
                    enable_clicked = true;
                }
                let mut clear_btn = ui
                    .button("清除已存凭据")
                    .danger()
                    .small()
                    .icon(IconName::Trash);
                if !stored {
                    clear_btn = clear_btn.disabled(true).tooltip("当前未存有任何凭据");
                }
                if clear_btn.clicked() {
                    clear_clicked = true;
                }
            });
        });

        // 手动验证一次（模拟下次启动的自动解锁路径）。
        if stored {
            form_row(ui, "自检", |ui| {
                if ui
                    .button("测试读取凭据")
                    .ghost()
                    .small()
                    .icon(IconName::Search)
                    .clicked()
                {
                    test_clicked = true;
                }
            });
        }

        ui.text("Linux 无 Secret Service 守护（如未装 gnome-keyring）时功能自动降级，不影响其他能力。")
            .text_sm()
            .muted();
    });

    // ===== 循环外统一派发 =====
    if enable_clicked {
        let Some(password) = app.master_password.as_ref().map(|p| p.as_str().to_owned()) else {
            app.toast_err("启用失败", "主密码不可用（请先解锁保险库）");
            return;
        };
        match crate::keyring_unlock::store(&app.vault_path, &password) {
            Ok(()) => app.toast_ok(
                "快捷解锁已启用",
                "主密码已存入系统密钥环，下次启动自动解锁",
            ),
            Err(e) => app.toast_err("启用失败", format!("系统密钥环不可用：{e}")),
        }
    }
    if clear_clicked {
        match crate::keyring_unlock::clear(&app.vault_path) {
            Ok(()) => app.toast_ok("已清除", "快捷解锁凭据已从系统密钥环删除"),
            Err(e) => app.toast_err("清除失败", e),
        }
    }
    if test_clicked {
        match crate::keyring_unlock::load(&app.vault_path) {
            Some(_) => app.toast_ok("自检通过", "系统密钥环凭据可正常读取"),
            None => app.toast_err("自检失败", "凭据缺失或系统密钥环不可用"),
        }
    }
}

/// 硬件密钥信息卡（YubiKey trait 边界说明，Wave 3 无交互）。
fn render_hardware(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let _ = app;
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("硬件密钥");
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("YubiKey Challenge-Response").text_sm().muted();
            ui.badge("接口就绪 · 待硬件接入").tone(Tone::Neutral);
        });
        ui.text(
            "核心已提供统一 Challenge-Response trait（含离线 mock），\
             真实硬件适配（keepass challenge_response / USB HID）在后续版本接入，\
             届时 .kdbx 导入可选用质询响应凭据。",
        )
        .text_sm()
        .muted();
    });
}

/// 表单行：固定宽 156 标签列 + 填充控件区（与 settings.rs 同款布局约定）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

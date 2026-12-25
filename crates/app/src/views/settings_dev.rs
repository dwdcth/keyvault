//! 设置页「开发者工具」节：SSH Agent / GPG 工具卡片（Wave 2）。
//!
//! 从 `settings.rs::render` 末尾一行挂载；本文件独立维护，不撑爆 settings.rs。
//! 交互模型：
//! - 启用开关 changed 即启停守护进程并立即持久化（与浏览器集成卡同款，
//!   监听生命周期必须与开关一致，不走页头「保存设置」草稿流）；
//! - Socket 路径编辑后点「应用并重启监听」生效（路径输入不做每键保存）；
//! - `export SSH_AUTH_SOCK=…` 一键复制走剪贴板自动清空倒计时；
//! - 「签名需确认」changed 即持久化，`ssh_agent_ui::poll` 每帧同步进服务共享开关。

use cpui::{IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::theme::card_style;

/// SSH Agent 卡片副标题（Wave 7 平台分支：Unix socket / Windows 命名管道）。
#[cfg(not(windows))]
const SSH_CHANNEL_DESC: &str = "向 ssh / git 暴露保险库内 Ed25519 密钥（Unix Socket，权限 0600）。";
/// Windows：命名管道监听（DACL 仅当前用户 SID 可访问）。
#[cfg(windows)]
const SSH_CHANNEL_DESC: &str = "向 ssh / git 暴露保险库内 Ed25519 密钥（Windows 命名管道，当前用户 SID 独占）。";

/// Socket 路径输入框 placeholder（Wave 7 平台分支）。
#[cfg(not(windows))]
const SSH_SOCKET_PLACEHOLDER: &str = "留空使用 $XDG_RUNTIME_DIR/keyvault-ssh-agent.sock";
/// Windows：命名管道路径（raw 字符串，反斜杠原样显示）。
#[cfg(windows)]
const SSH_SOCKET_PLACEHOLDER: &str = r"留空使用 \\.\pipe\keyvault-ssh-agent_<USERNAME>";

/// 渲染「开发者工具」卡片（settings.rs 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_ssh_agent(app, ui);
    render_gpg_tools(app, ui);
}

/// SSH Agent 卡片：开关 / Socket 路径 / export 复制 / 密钥数徽章 / 签名确认。
fn render_ssh_agent(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut apply_socket = false;
    ui.container(card).children(|ui| {
        ui.heading("SSH Agent");
        ui.text(SSH_CHANNEL_DESC).text_sm().muted();

        // 启用开关：changed 即启停 + 持久化。
        form_row(ui, "守护进程", |ui| {
            if ui
                .switch(&mut app.cfg.ssh_agent.enabled, "启用 SSH Agent")
                .changed()
            {
                if app.cfg.ssh_agent.enabled {
                    crate::ssh_agent_ui::start(app);
                } else {
                    crate::ssh_agent_ui::stop(app);
                }
                app.save_cfg();
            }
        });

        // 监听状态徽章 + 实际（或预览）socket 路径。
        let socket_disp: String = if app.ssh_agent.socket_path.is_empty() {
            keyvault_ssh_agent::resolve_socket_path(&app.cfg.ssh_agent.socket_path)
                .display()
                .to_string()
        } else {
            app.ssh_agent.socket_path.clone()
        };
        form_row(ui, "监听状态", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                match app.ssh_agent.status.as_deref() {
                    Some("监听中") => {
                        ui.badge("监听中").success();
                    }
                    Some(detail) => {
                        ui.badge(detail).danger();
                    }
                    None => {
                        ui.badge("未启动").tone(Tone::Neutral);
                    }
                }
                // 已加载密钥数徽章。
                ui.badge(format!("{} 把密钥", app.ssh_agent.loaded_keys));
                ui.text(&socket_disp).text_sm().mono().truncate().w_fill();
            });
        });

        // Socket 路径编辑 + 应用重启。
        form_row(ui, "Socket 路径", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text_input(&mut app.cfg.ssh_agent.socket_path)
                    .placeholder(SSH_SOCKET_PLACEHOLDER)
                    .w_fill()
                    .mono();
                if ui.button("应用并重启监听").outline().small().clicked() {
                    apply_socket = true;
                }
            });
        });

        // export SSH_AUTH_SOCK 一键复制（走剪贴板自动清空倒计时）。
        form_row(ui, "环境变量", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("export SSH_AUTH_SOCK={socket_disp}"))
                    .text_sm()
                    .mono()
                    .truncate()
                    .w_fill();
                if ui
                    .button("复制 export")
                    .outline()
                    .small()
                    .icon(IconName::Copy)
                    .clicked()
                {
                    app.copy_secret(
                        &format!("export SSH_AUTH_SOCK={socket_disp}"),
                        "SSH_AUTH_SOCK 导出语句",
                    );
                }
            });
        });

        // 每次签名需桌面确认。
        form_row(ui, "签名审批", |ui| {
            if ui
                .switch(
                    &mut app.cfg.ssh_agent.require_confirm,
                    "每次签名需弹窗确认（30 秒未决策自动拒绝）",
                )
                .changed()
            {
                app.save_cfg();
            }
        });
    });

    // 路径应用：保存配置 + 重启监听（开着才重启；关着只存配置）。
    if apply_socket {
        app.save_cfg();
        if app.cfg.ssh_agent.enabled {
            crate::ssh_agent_ui::stop(app);
            crate::ssh_agent_ui::start(app);
        }
    }
}

/// GPG 工具卡片：OpenPGP 能力说明（rPGP 纯 Rust 引擎，无系统 gpg 依赖）。
fn render_gpg_tools(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let _ = app;
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("GPG 工具");
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("OpenPGP 引擎").text_sm().muted();
            ui.badge("rPGP · 纯 Rust").success();
        });
        ui.text(
            "内置 Ed25519 / Curve25519 密钥生成、ASCII Armor 导入导出、指纹计算、\
             文本签名验签与加解密（keyvault-gpg-tools，rPGP 纯 Rust 引擎，不依赖\
             系统 gpg / gpgme）；已通过 keyvault-cli gpg 提供命令行入口\
             （keygen / fingerprint / sign / verify / encrypt / decrypt）。",
        )
        .text_sm()
        .muted();
    });
}

/// 表单行：固定宽 156 标签列 + 填充控件区（与 settings.rs 同款布局约定）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

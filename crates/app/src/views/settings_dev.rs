//! 设置页「开发者工具」节：SSH Agent / GPG 工具卡片（Wave 2；Wave 7.5
//! Track B 增加工作模式选择器与 Push 模式表单，GPG 卡片委托
//! `settings_gpg.rs`）。
//!
//! 从 `settings.rs::render` 末尾一行挂载；本文件独立维护，不撑爆 settings.rs。
//! 交互模型：
//! - 工作模式选择器 changed 即「停旧（按旧模式）→ 持久化 → 起新」
//!   （监听 / 推送两套生命周期互斥，不走页头「保存设置」草稿流）；
//! - 启用开关 changed 即启停并立即持久化（监听生命周期必须与开关一致）；
//! - Listen 模式：Socket 路径编辑后点「应用并重启监听」生效；
//!   `export SSH_AUTH_SOCK=…` 一键复制走剪贴板自动清空倒计时；
//! - Push 模式：目标管道/Socket 输入框（空 = `default_push_socket()`，
//!   改动即被内容指纹捕捉自动重同步）+「立即同步」手动重试按钮；
//! - 「签名需确认」仅 Listen 模式有意义（Push 模式下签名由系统 Agent
//!   策略控制），changed 即持久化，`ssh_agent_ui::poll` 每帧同步进服务共享开关。

use cpui::{IconName, Style, Tone, Ui};
use keyvault_core::config::SshAgentMode;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::card_style;

#[path = "settings_logs.rs"]
mod logs;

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

/// Push 模式目标输入框 placeholder（平台分支）。
#[cfg(not(windows))]
const PUSH_SOCKET_PLACEHOLDER: &str = "留空使用系统默认（$SSH_AUTH_SOCK）";
/// Windows：系统 OpenSSH Agent 管道。
#[cfg(windows)]
const PUSH_SOCKET_PLACEHOLDER: &str = r"留空使用 \\.\pipe\openssh-ssh-agent";

/// 渲染「开发者工具」卡片（settings.rs 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_ssh_agent(app, ui);
    render_gpg_tools(app, ui);
    crate::views::settings_crypto::render(app, ui);
    logs::render(app, ui);
}

/// SSH Agent 卡片：工作模式 / 开关 / （模式分支）监听或推送表单。
fn render_ssh_agent(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let push_mode = app.cfg.ssh_agent.mode == SshAgentMode::Push;
    let mut apply_socket = false;
    let mut sync_now = false;
    ui.container(card).children(|ui| {
        ui.heading("SSH Agent");
        ui.text(tr(SSH_CHANNEL_DESC)).text_sm().muted();

        // 工作模式选择器：changed 即「停旧 → 持久化 → 起新」
        // （stop/start 按**切换前**的 cfg.mode 分派，先停再改，防串台）。
        let mut mode_val = match app.cfg.ssh_agent.mode {
            SshAgentMode::Listen => "listen".to_owned(),
            SshAgentMode::Push => "push".to_owned(),
        };
        let mode_options = [
            ("listen".to_owned(), tr("独立监听（支持每次签名弹窗）")),
            ("push".to_owned(), tr("推送到系统 OpenSSH Agent（免设 SSH_AUTH_SOCK）")),
        ];
        form_row(ui, tr("工作模式"), |ui| {
            if ui.select(&mut mode_val, &mode_options).w_fill().changed() {
                let new_mode = if mode_val == "push" {
                    SshAgentMode::Push
                } else {
                    SshAgentMode::Listen
                };
                if new_mode != app.cfg.ssh_agent.mode {
                    crate::ssh_agent_ui::stop(app); // 按旧模式停（含 Push 逐钥移除）
                    app.cfg.ssh_agent.mode = new_mode;
                    app.save_cfg();
                    if app.cfg.ssh_agent.enabled {
                        crate::ssh_agent_ui::start(app); // 按新模式起
                    }
                }
            }
        });

        // 启用开关：changed 即启停 + 持久化。
        form_row(ui, tr("守护进程"), |ui| {
            if ui
                .switch(
                    &mut app.cfg.ssh_agent.enabled,
                    tr(if push_mode { "启用密钥推送" } else { "启用 SSH Agent" }),
                )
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

        if push_mode {
            render_push_form(app, ui, &mut sync_now);
        } else {
            render_listen_form(app, ui, &mut apply_socket);
        }
    });

    // Listen：路径应用 = 保存配置 + 重启监听（开着才重启；关着只存配置）。
    if apply_socket {
        app.save_cfg();
        if app.cfg.ssh_agent.enabled {
            crate::ssh_agent_ui::stop(app);
            crate::ssh_agent_ui::start(app);
        }
    }
    // Push：「立即同步」= 保存目标配置 + 手动触发一次推送（也是失败后的重试入口）。
    if sync_now {
        app.save_cfg();
        crate::ssh_agent_ui::request_push_sync();
    }
}

/// Listen 模式表单：监听状态徽章 / Socket 路径 / export 复制 / 签名审批。
fn render_listen_form(app: &mut KeyVaultApp, ui: &mut Ui<'_>, apply_socket: &mut bool) {
    // 监听状态徽章 + 实际（或预览）socket 路径。
    let socket_disp: String = if app.ssh_agent.socket_path.is_empty() {
        keyvault_ssh_agent::resolve_socket_path(&app.cfg.ssh_agent.socket_path)
            .display()
            .to_string()
    } else {
        app.ssh_agent.socket_path.clone()
    };
    form_row(ui, tr("监听状态"), |ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            // Wave 8：错误徽标缩短为固定文案（完整错误经 tooltip 可见），
            // 避免长异常文本撑破徽标 / 挤占同行路径显示。
            match app.ssh_agent.status.as_deref() {
                Some("监听中") => {
                    ui.badge(tr("监听中")).success();
                }
                Some(detail) => {
                    ui.badge(tr("异常"))
                        .danger()
                        .tooltip(detail);
                }
                None => {
                    ui.badge(tr("未启动")).tone(Tone::Neutral);
                }
            }
            // 已加载密钥数徽章。
            ui.badge(if is_en() { format!("{} keys", app.ssh_agent.loaded_keys) } else { format!("{} 把密钥", app.ssh_agent.loaded_keys) });
            ui.text(&socket_disp).text_sm().mono().truncate().w_fill();
        });
    });

    // Socket 路径编辑 + 应用重启（支持回车提交）。
    form_row(ui, tr("Socket 路径"), |ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let submitted = ui
                .text_input(&mut app.cfg.ssh_agent.socket_path)
                .placeholder(tr(SSH_SOCKET_PLACEHOLDER))
                .w_fill()
                .mono()
                .response()
                .submitted();
            if ui.button(tr("应用并重启监听")).outline().small().clicked() || submitted {
                *apply_socket = true;
            }
        });
    });

    // export SSH_AUTH_SOCK 一键复制（Wave 8：改走 platform::copy_text——
    // socket 路径非机密材料，不启动「剪贴板自动清空」倒计时，不打断用户
    // 已复制敏感内容的清空计划）。
    form_row(ui, tr("环境变量"), |ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(format!("export SSH_AUTH_SOCK={socket_disp}"))
                .text_sm()
                .mono()
                .truncate()
                .w_fill();
            if ui
                .button(tr("复制 export"))
                .outline()
                .small()
                .icon(IconName::Copy)
                .clicked()
            {
                if crate::platform::copy_text(&format!("export SSH_AUTH_SOCK={socket_disp}")) {
                    app.toast_ok(
                        tr("已复制"),
                        tr("export 语句已进入剪贴板（不启动自动清空倒计时）"),
                    );
                } else {
                    app.toast_err(tr("复制失败"), tr("剪贴板不可用"));
                }
            }
        });
    });

    // 每次签名需桌面确认。
    form_row(ui, tr("签名审批"), |ui| {
        if ui
            .switch(
                &mut app.cfg.ssh_agent.require_confirm,
                tr("每次签名需弹窗确认（30 秒未决策自动拒绝）"),
            )
            .changed()
        {
            app.save_cfg();
        }
    });
}

/// Push 模式表单：同步状态徽章 / 目标 Agent 输入 + 立即同步 / 策略注脚。
fn render_push_form(app: &mut KeyVaultApp, ui: &mut Ui<'_>, sync_now: &mut bool) {
    // 解析后的推送目标（未配置时给出提示文案）。
    let target = keyvault_ssh_agent::resolve_push_socket(&app.cfg.ssh_agent.push_socket);
    let target_disp = if target.as_os_str().is_empty() {
        tr("（未配置：请设置 $SSH_AUTH_SOCK 或填写下方路径）").to_owned()
    } else {
        target.display().to_string()
    };

    // 同步状态徽章（后台线程回写的文案）+ 已推送密钥数。
    form_row(ui, tr("同步状态"), |ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            match app.ssh_agent.status.as_deref() {
                Some(text) if !text.contains("失败") && !text.contains("未配置") => {
                    ui.badge(text).success();
                }
                Some(text) => {
                    ui.badge(tr("同步异常")).danger().tooltip(text);
                }
                None => {
                    ui.badge(tr("待同步")).tone(Tone::Neutral);
                }
            }
            ui.badge(if is_en() { format!("{} keys", app.ssh_agent.loaded_keys) } else { format!("{} 把密钥", app.ssh_agent.loaded_keys) });
            ui.text(&target_disp).text_sm().mono().truncate().w_fill();
        });
    });

    // 目标系统管道 / Socket 输入（空 = 平台默认）+「立即同步」（支持回车提交）。
    form_row(ui, tr("目标 Agent"), |ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let submitted = ui
                .text_input(&mut app.cfg.ssh_agent.push_socket)
                .placeholder(tr(PUSH_SOCKET_PLACEHOLDER))
                .w_fill()
                .mono()
                .response()
                .submitted();
            if ui
                .button(tr("立即同步"))
                .outline()
                .small()
                .icon(IconName::Sync)
                .clicked()
                || submitted
            {
                *sync_now = true;
            }
        });
    });

    // 推送模式策略注脚（免设 SSH_AUTH_SOCK 的代价：确认策略不在本应用）。
    ui.text(tr("推送模式下签名确认由系统 Agent 策略控制（不支持本应用弹窗确认）；锁定 / 停用 / 退出时将自动从系统 Agent 逐钥移除已推送密钥（不影响您自己加载的其他密钥）。"))
    .text_sm()
    .muted();
}

/// GPG 工具卡片（Wave 7.5 Track A 实装，此处一行委托挂载）。
fn render_gpg_tools(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    super::settings_gpg::render(app, ui);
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

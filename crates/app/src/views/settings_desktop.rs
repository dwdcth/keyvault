//! 桌面集成设置卡片（Wave 10 Track E）：语言切换（i18n）、开机自启、
//! 更新检查（显式联网）、Auto-Type 热键配置与说明。
//!
//! 挂载：`views/settings.rs` 的「常规」子页（`render_hotkeys` 之后调用
//! 本模块 `render`）。立即生效类设置（语言 / 自启 / 热键应用 / 更新检查）
//! changed 即持久化——同 `settings_service.rs` 先例，不走「保存设置」草稿。

use cpui::Ui;

use crate::app::KeyVaultApp;
use crate::autostart;
use crate::i18n::tr;
use crate::platform;
use crate::theme::card_style;
use crate::update_check;

/// 桌面集成卡片 + Auto-Type 卡片。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_desktop_card(app, ui);
    render_autotype_card(app, ui);
}

/// 卡片 1：语言 / 开机自启 / 更新检查。
fn render_desktop_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("桌面集成"));

        // 语言下拉（changed 即生效 + 持久化；选项标签用各自语言原生名）。
        let mut lang_val = app.cfg.language.clone();
        let lang_opts = [
            ("zh-CN".to_owned(), "简体中文".to_owned()),
            ("en-US".to_owned(), "English (US)".to_owned()),
        ];
        form_row(ui, tr("语言"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if ui.select(&mut lang_val, &lang_opts).w(200).changed() {
                    app.cfg.language = lang_val.clone();
                    crate::i18n::set_lang(&lang_val);
                    app.save_cfg();
                }
                ui.text("（英文界面为实验性支持，部分详情与弹窗暂以中文显示）")
                    .text_sm()
                    .muted();
            });
        });

        // 开机自启（文件 / 注册表操作即时生效；失败回滚不持久化，
        // 下一帧开关回弹到 cfg 真值）。
        let mut autostart_on = app.cfg.launch_at_login;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
                ui.text(tr("开机自启")).text_sm().muted();
            });
            if ui.switch(&mut autostart_on, tr("登录系统时自动启动 KeyVault")).changed() {
                match autostart::set_enabled(autostart_on) {
                    Ok(()) => {
                        app.cfg.launch_at_login = autostart_on;
                        app.save_cfg();
                    }
                    Err(e) => {
                        app.toast_err(tr("操作失败"), e);
                    }
                }
            }
        });

        // 更新检查（默认不联网；仅按钮显式触发）。
        let state = update_check::snapshot();
        let mut check_clicked = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
                ui.text(tr("更新检查")).text_sm().muted();
            });
            ui.text(format!("{} v{}", tr("当前版本"), update_check::current_version()))
                .text_sm()
                .muted();
            match &state {
                update_check::CheckState::Busy => {
                    ui.text(tr("检查中…")).text_sm().muted();
                }
                _ => {
                    if ui.button(tr("检查更新")).outline().small().icon(cpui::IconName::Refresh).clicked() {
                        check_clicked = true;
                    }
                }
            }
        });
        // 结果行（Done 才显示；新版本给出下载页入口——外部打开复用
        // detail.rs 的 scheme/host 安全校验 + URL Overrides）。
        if let update_check::CheckState::Done(result) = state {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
                    ui.text("").text_sm();
                });
                match result {
                    Ok(info) => {
                        if update_check::is_newer(&info.tag, update_check::current_version()) {
                            ui.badge(tr("有新版本")).warning();
                            ui.text(format!("{} {}", info.tag, info.name)).text_sm().truncate().w_fill();
                            if ui
                                .button(tr("打开下载页"))
                                .outline()
                                .small()
                                .icon(cpui::IconName::Globe)
                                .clicked()
                            {
                                crate::views::vault::detail::open_url(app, &info.html_url);
                            }
                        } else {
                            ui.badge(tr("已是最新版本")).success();
                        }
                    }
                    Err(text) => {
                        ui.text(format!("{}：{text}", tr("检查更新失败")))
                            .text_sm()
                            .muted()
                            .truncate()
                            .w_fill();
                    }
                }
            });
        }
        ui.text(tr("仅在你点击按钮时联网检查，默认不自动联网")).text_sm().muted();

        if check_clicked
            && let Some(bus) = app.bus.as_ref()
        {
            update_check::begin_check(bus);
        }
    });
}

/// 卡片 2：Auto-Type 说明与热键配置。
fn render_autotype_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 热键草稿（local 承载；种子 = 当前 cfg 值，首帧初始化后不再重置）。
    let seeded = app.cfg.auto_type_hotkey.clone();
    let mut hotkey_draft = ui.local_mut("desktop_at_hotkey", move || seeded, |s| s.clone());
    let mut apply_clicked = false;
    ui.container(card).children(|ui| {
        ui.heading("Auto-Type");

        // 说明行：后端探测 + 默认序列。
        form_row(ui, tr("自动输入序列"), |ui| {
            ui.text(format!(
                "后端 {} · 登录条目默认 {{USERNAME}}{{TAB}}{{PASSWORD}}{{ENTER}}，其余 {{PASSWORD}}；可用全局热键唤起快速搜索的 Auto-Type 模式",
                crate::autotype::probe_backend()
            ))
            .text_sm()
            .muted();
        });

        // 热键行：草稿输入 + 解析徽章 + 「应用」按钮（立即重绑 + 持久化）。
        form_row(ui, tr("Auto-Type 热键"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text_input(&mut hotkey_draft)
                    .placeholder("ctrl-alt-t")
                    .w_fill()
                    .mono();
                hotkey_badge(ui, &hotkey_draft, app.hotkey_autotype.is_some());
                if ui.button(tr("应用")).outline().small().clicked() {
                    apply_clicked = true;
                }
            });
        });

        ui.text("按下热键唤起快速搜索（Auto-Type 模式，仅显示可输入条目，Enter 直接自动输入）。条目级序列在条目详情 / 编辑弹窗的「自动输入序列」下拉配置。")
            .text_sm()
            .muted();
    });
    ui.local_mut("desktop_at_hotkey", String::new, |s| *s = hotkey_draft.clone());
    if apply_clicked {
        let draft = hotkey_draft.trim().to_owned();
        if platform::parse_shortcut(&draft).is_some() {
            app.cfg.auto_type_hotkey = draft;
            app.rebind_hotkeys();
            app.save_cfg();
            app.toast_ok(tr("设置已保存"), format!("Auto-Type {}", tr("热键已应用")));
        } else {
            app.toast_err(tr("无法解析"), "格式如 ctrl-alt-t（mod-key 形式）");
        }
    }
}

/// 热键草稿的解析 / 注册状态徽章（与 `views/settings.rs` 同款视觉）。
fn hotkey_badge(ui: &mut Ui<'_>, draft: &str, registered: bool) {
    if !draft.is_empty() && platform::parse_shortcut(draft).is_none() {
        ui.badge(tr("无法解析")).danger();
    } else if registered {
        ui.badge(tr("已注册")).success();
    } else {
        ui.badge(tr("未注册")).warning();
    }
}

/// 表单行（固定 156 标签列 + 填充控件区；与 settings.rs 布局一致）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

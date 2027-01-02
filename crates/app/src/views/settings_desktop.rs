//! 桌面集成设置卡片（Wave 10 Track E）：语言切换（i18n）、开机自启、
//! 更新检查（显式联网）、Auto-Type 热键配置与说明。
//!
//! 挂载：`views/settings.rs` 的「常规」子页（`render_hotkeys` 之后调用
//! 本模块 `render`）。立即生效类设置（语言 / 自启 / 热键应用 / 更新检查）
//! changed 即持久化——同 `settings_service.rs` 先例，不走「保存设置」草稿。

use cpui::Ui;

use crate::app::KeyVaultApp;
use crate::autostart;
use crate::i18n::{is_en, tr};
use crate::platform;
use crate::theme::card_style;
use crate::update_check;

/// 卡片 1：开机自动启动 / 静默启动 / 桌面快捷方式 / 语言 / 更新检查（置顶于「常规」子页）。
pub fn render_desktop_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // Unix 上首帧按真实文件同步一次外部状态（纯 Path::is_file，不拉起子进程）。
    #[cfg(unix)]
    {
        let synced = ui.local_mut("autostart_synced", || false, |s| {
            let prev = *s;
            *s = true;
            prev
        });
        if !synced {
            let real = autostart::is_enabled();
            if real != app.cfg.launch_at_login {
                app.cfg.launch_at_login = real;
            }
            #[cfg(target_os = "linux")]
            {
                let real_sc = crate::desktop_shortcut::is_enabled();
                if real_sc != app.cfg.desktop_shortcut {
                    app.cfg.desktop_shortcut = real_sc;
                }
            }
        }
    }
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("启动与桌面集成"));

        // 1. 开机自动启动（独立行 + 状态徽章）。
        let mut autostart_on = app.cfg.launch_at_login;
        let minimized_on_snap = app.cfg.launch_minimized;
        ui.row().w_fill().gap(8).items_start().children(|ui| {
            ui.container(cpui::Style::row().w(156).gap(6).items_center()).children(|ui| {
                ui.text(tr("开机自动启动")).text_sm().muted();
                if autostart_on {
                    ui.badge(tr("已启用")).success();
                } else {
                    ui.badge(tr("未启用")).tone(cpui::Tone::Neutral);
                }
            });
            ui.column().w_fill().gap(4).children(|ui| {
                if ui.switch(&mut autostart_on, tr("登录系统时自动启动玄钥")).changed() {
                    match autostart::set_enabled_with(autostart_on, minimized_on_snap) {
                        Ok(()) => {
                            app.cfg.launch_at_login = autostart_on;
                            app.save_cfg();
                            if autostart_on {
                                let msg = if minimized_on_snap {
                                    "登录后将自动静默驻留托盘"
                                } else {
                                    "登录后将自动打开主窗口"
                                };
                                app.toast_ok(tr("开机自启已开启"), tr(msg));
                            } else {
                                app.toast_ok(tr("开机自启已关闭"), tr("已移除系统登录自启项"));
                            }
                        }
                        Err(e) => {
                            app.toast_err(tr("操作失败"), e);
                        }
                    }
                }
                ui.text(if is_en() {
                    format!("Autostart entry: {}", autostart::target_hint())
                } else {
                    format!("自启项位置：{}", autostart::target_hint())
                })
                .text_sm()
                .muted()
                .truncate()
                .w_fill();
            });
        });

        // 2. 静默启动（独立行，手动启动与开机自启均生效）。
        let mut minimized_on = app.cfg.launch_minimized;
        ui.row().w_fill().gap(8).items_start().children(|ui| {
            ui.container(cpui::Style::row().w(156).gap(6).items_center()).children(|ui| {
                ui.text(tr("静默启动")).text_sm().muted();
                if minimized_on {
                    ui.badge(tr("已启用")).success();
                } else {
                    ui.badge(tr("未启用")).tone(cpui::Tone::Neutral);
                }
            });
            ui.column().w_fill().gap(4).children(|ui| {
                if ui
                    .switch(
                        &mut minimized_on,
                        tr("启动时静默驻留托盘（不弹主窗，释放渲染内存；手动启动与开机自启均生效）"),
                    )
                    .changed()
                {
                    if app.cfg.launch_at_login {
                        match autostart::set_enabled_with(true, minimized_on) {
                            Ok(()) => {
                                app.cfg.launch_minimized = minimized_on;
                                app.save_cfg();
                                let msg = if minimized_on {
                                    "启动时将静默驻留托盘"
                                } else {
                                    "启动时将直接打开主窗口"
                                };
                                app.toast_ok(tr("启动方式已更新"), tr(msg));
                            }
                            Err(e) => {
                                app.toast_err(tr("操作失败"), e);
                            }
                        }
                    } else {
                        app.cfg.launch_minimized = minimized_on;
                        app.save_cfg();
                    }
                }
                ui.text(tr("再次点击应用图标或使用托盘/热键可唤出主窗口；传入 --show 可强制显示"))
                    .text_sm()
                    .muted()
                    .truncate()
                    .w_fill();
            });
        });

        // 3. 桌面快捷方式（仅 Linux 与 Windows 显示；macOS 隐藏）。
        #[cfg(not(target_os = "macos"))]
        {
            let mut shortcut_on = app.cfg.desktop_shortcut;
            ui.row().w_fill().gap(8).items_start().children(|ui| {
                ui.container(cpui::Style::row().w(156).gap(6).items_center()).children(|ui| {
                    ui.text(tr("桌面快捷方式")).text_sm().muted();
                    if shortcut_on {
                        ui.badge(tr("已创建")).success();
                    } else {
                        ui.badge(tr("未创建")).tone(cpui::Tone::Neutral);
                    }
                });
                ui.column().w_fill().gap(4).children(|ui| {
                    if ui
                        .switch(&mut shortcut_on, tr("自动在桌面创建快捷方式"))
                        .changed()
                    {
                        match crate::desktop_shortcut::set_enabled(shortcut_on) {
                            Ok(()) => {
                                app.cfg.desktop_shortcut = shortcut_on;
                                app.save_cfg();
                                if shortcut_on {
                                    app.toast_ok(
                                        tr("桌面快捷方式已创建"),
                                        crate::desktop_shortcut::target_hint(),
                                    );
                                } else {
                                    app.toast_ok(
                                        tr("桌面快捷方式已移除"),
                                        tr("已从桌面移除快捷方式"),
                                    );
                                }
                            }
                            Err(e) => app.toast_err(tr("操作失败"), e),
                        }
                    }
                    ui.text(if is_en() {
                        format!("Shortcut path: {}", crate::desktop_shortcut::target_hint())
                    } else {
                        format!("快捷方式位置：{}", crate::desktop_shortcut::target_hint())
                    })
                    .text_sm()
                    .muted()
                    .truncate()
                    .w_fill();
                });
            });
        }

        // 语言下拉（changed 即生效 + 持久化；选项标签用各自语言原生名）。
        let mut lang_val = app.cfg.language.clone();
        let lang_opts = [
            ("zh-CN".to_owned(), "简体中文".to_owned()),
            ("en-US".to_owned(), "English (US)".to_owned()),
        ];
        form_row(ui, tr("语言"), |ui| {
            if ui.select(&mut lang_val, &lang_opts).w(200).changed() {
                app.cfg.language = lang_val.clone();
                crate::i18n::set_lang(&lang_val);
                app.refresh_tray();
                app.save_cfg();
            }
        });

        let mut landing_val = if app.cfg.unlock_landing == "totp" {
            "totp".to_owned()
        } else {
            "vault".to_owned()
        };
        let landing_opts = [
            ("vault".to_owned(), tr("密码库").to_owned()),
            ("totp".to_owned(), tr("二次验证码").to_owned()),
        ];
        form_row(ui, tr("解锁默认页面"), |ui| {
            if ui.select(&mut landing_val, &landing_opts).w(200).changed() {
                app.cfg.unlock_landing = if landing_val == "totp" {
                    "totp".to_owned()
                } else {
                    String::new()
                };
                app.save_cfg();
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
                        ui.text(if is_en() {
                            format!("{}: {text}", tr("检查更新失败"))
                        } else {
                            format!("{}：{text}", tr("检查更新失败"))
                        })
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
pub fn render_autotype_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 热键草稿（local 承载；种子 = 当前 cfg 值，首帧初始化后不再重置）。
    let seeded = app.cfg.auto_type_hotkey.clone();
    let mut hotkey_draft = ui.local_mut("desktop_at_hotkey", move || seeded, |s| s.clone());
    let mut apply_clicked = false;
    let mut req_ax_clicked = false;
    ui.container(card).children(|ui| {
        ui.heading("Auto-Type");

        // 说明行：后端探测 + 默认序列。
        form_row(ui, tr("自动输入序列"), |ui| {
            ui.text(if is_en() {
                format!(
                    "Backend {} · Default {{USERNAME}}{{TAB}}{{PASSWORD}}{{ENTER}} for logins, {{PASSWORD}} otherwise; use the global hotkey to open Auto-Type quick search",
                    crate::autotype::probe_backend()
                )
            } else {
                format!(
                    "后端 {} · 登录条目默认 {{USERNAME}}{{TAB}}{{PASSWORD}}{{ENTER}}，其余 {{PASSWORD}}；可用全局热键唤起快速搜索的 Auto-Type 模式",
                    crate::autotype::probe_backend()
                )
            })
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

        let mut direct_match = app.cfg.auto_type_direct_match;
        form_row(ui, tr("直接输入"), |ui| {
            if ui
                .checkbox(&mut direct_match, tr("全局热键直接输入唯一匹配条目"))
                .changed()
            {
                app.cfg.auto_type_direct_match = direct_match;
                app.save_cfg();
            }
        });

        let mut always_confirm = app.cfg.auto_type_always_confirm;
        form_row(ui, tr("模板确认"), |ui| {
            if ui
                .checkbox(&mut always_confirm, tr("输入前始终弹窗确认模板（不显示明文）"))
                .changed()
            {
                app.cfg.auto_type_always_confirm = always_confirm;
                app.save_cfg();
            }
        });

        if cfg!(target_os = "macos") {
            let trusted = crate::autotype::is_accessibility_trusted();
            form_row(ui, tr("辅助功能权限"), |ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        if trusted {
                            ui.badge(tr("已授权")).success();
                        } else {
                            ui.badge(tr("未授权")).danger();
                            if ui.button(tr("请求辅助功能权限")).outline().small().clicked() {
                                req_ax_clicked = true;
                            }
                        }
                    });
                    if !trusted {
                        ui.text(tr("若更新覆盖安装后仍显示未授权，请在「系统设置 → 隐私与安全性 → 辅助功能」中移除旧项（−）再重新添加"))
                            .text_sm()
                            .muted();
                    }
                });
            });
        }

        #[cfg(target_os = "linux")]
        if crate::autotype::is_wayland_session() {
            use std::sync::atomic::{AtomicBool, Ordering};
            static PORTAL_AUTH_BUSY: AtomicBool = AtomicBool::new(false);
            let has_tok = crate::autotype::wayland::has_portal_token();
            let auth_busy = PORTAL_AUTH_BUSY.load(Ordering::Relaxed);
            let mut want_auth = false;
            let mut want_reset = false;
            form_row(ui, tr("Wayland 输入授权"), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if has_tok {
                        ui.badge(tr("已授权")).success();
                    } else {
                        ui.badge(tr("未授权")).warning();
                    }
                    if ui
                        .button(if auth_busy { tr("授权中…") } else { tr("授权 Wayland 输入") })
                        .outline()
                        .small()
                        .disabled(auth_busy)
                        .clicked()
                    {
                        want_auth = true;
                    }
                    if has_tok && !auth_busy && ui.button(tr("重置授权")).ghost().small().clicked() {
                        want_reset = true;
                    }
                });
            });
            if want_auth && !PORTAL_AUTH_BUSY.swap(true, Ordering::SeqCst) {
                let waker = ui.waker();
                app.push_toast(
                    crate::app::ToastTone::Info,
                    tr("正在请求 Wayland 授权"),
                    tr("请在系统弹出的 RemoteDesktop 授权框中允许键盘控制"),
                );
                std::thread::spawn(move || {
                    struct Reset;
                    impl Drop for Reset {
                        fn drop(&mut self) {
                            PORTAL_AUTH_BUSY.store(false, Ordering::SeqCst);
                        }
                    }
                    let _reset = Reset;
                    let res = crate::autotype::wayland::authorize_interactive();
                    crate::autotype::wayland::store_auth_result(res);
                    waker.wake();
                });
            }
            if want_reset {
                crate::autotype::wayland::clear_portal_token();
                app.cfg.wayland_portal_token.clear();
                app.save_cfg();
                app.toast_ok(tr("授权已重置"), tr("下次自动输入将重新请求 Wayland 权限"));
            }
        }

        ui.text(tr("按下热键时会先记录当前活动窗口；启用直接输入且存在唯一非重验匹配时直接键入，否则唤起快速搜索并按窗口标题置顶排序。条目级序列在条目详情 / 编辑弹窗的「自动输入序列」下拉配置。"))
            .text_sm()
            .muted();
    });
    ui.local_mut("desktop_at_hotkey", String::new, |s| *s = hotkey_draft.clone());
    if req_ax_clicked {
        match crate::autotype::request_accessibility_permission() {
            Ok(true) => app.toast_ok(tr("辅助功能权限已授权"), tr("现在可以直接使用自动输入功能")),
            Ok(false) => app.toast_ok(
                tr("已打开辅助功能设置"),
                tr("请在「系统设置 → 隐私与安全性 → 辅助功能」中勾选玄钥"),
            ),
            Err(e) => app.toast_err(tr("无法打开系统设置"), e),
        }
    }
    if apply_clicked {
        let draft = hotkey_draft.trim().to_owned();
        if platform::parse_shortcut(&draft).is_some() {
            app.cfg.auto_type_hotkey = draft;
            app.rebind_hotkeys();
            app.save_cfg();
            app.toast_ok(tr("设置已保存"), format!("Auto-Type {}", tr("热键已应用")));
        } else {
            app.toast_err(tr("无法解析"), tr("格式如 ctrl-alt-t（mod-key 形式）"));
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

//! 壳层布局：左侧 218px 导航栏 + 1px 竖分割线 + 右侧主工作区
//! （`page_header` + `ui.scroll` 滚动卡片区）+ 底部迷你状态卡。

use cpui::{Color, IconName, Shortcut, Style, Ui};

use crate::app::{KeyVaultApp, Tab};
use crate::theme::{brand_logo, divider_h, page_header};
use crate::views;

/// 壳层主渲染（解锁态调用；锁定态走 `views::lock`）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // Ctrl+F / Cmd+F 打开 Quick Search（Wave 8）：置一次性触发器，同帧稍后
    // 的 `quick_search::render`（app_run 在 shell 之后调用）即消费打开面板。
    if ui.shortcut_pressed(Shortcut::command('f')) {
        app.quick_search_trigger = true;
    }

    let t = ui.theme();
    let surface = t.surface;
    let border = t.border;
    let background = t.background;
    ui.row().w_fill().h_fill().children(|ui| {
        render_sidebar(app, ui);
        // 1px 竖分割线。
        ui.container(Style::column().w(1).h_fill().bg(border))
            .children(|_| {});
        // 右侧主工作区。
        ui.column().w_fill().h_fill().bg(background).children(|ui| {
            render_header(app, ui);
            ui.scroll()
                .w_fill()
                .h_fill()
                .p(24)
                .gap(14)
                .children(|ui| render_body(app, ui));
        });
    });
    let _ = (surface,);
}

/// 页头：标题 / 副标题 + 每页主操作。
fn render_header(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let title = app.tab.label();
    let subtitle = app.tab.subtitle();
    page_header(ui, title, subtitle, |ui| {
        ui.row().gap(8).items_center().children(|ui| {
            // 快捷键说明（全局）。
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Keyboard)
                .icon_only()
                .tooltip("快捷键说明")
                .clicked()
            {
                app.modal_hotkeys_open = true;
            }
            // 页头搜索图标（Wave 8）：打开 Quick Search（与 Ctrl+F 同路径）。
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Search)
                .icon_only()
                .tooltip("快速搜索（Ctrl+F）")
                .clicked()
            {
                app.quick_search_trigger = true;
            }
            match app.tab {
                Tab::Vault => {
                    if ui
                        .button("新建条目")
                        .primary()
                        .small()
                        .icon(IconName::Plus)
                        .clicked()
                    {
                        app.open_edit(None);
                    }
                }
                Tab::Watchtower => {
                    if ui
                        .button("重新体检")
                        .outline()
                        .small()
                        .icon(IconName::Refresh)
                        .clicked()
                    {
                        // Wave 8：经 UiBus 后台扫描（zxcvbn 不再卡 UI 线程）。
                        views::watchtower::spawn_scan(app, ui);
                    }
                }
                Tab::Sends => {
                    // Wave 8：修复失效按钮——置一次性聚焦标志，sends 页的
                    // 「名称」输入框据此 autofocus（滚动定位到新建表单）。
                    // P1-6：改经 thread_local 桥——shell 头部与 sends 表单卡
                    // 不在同一 `ui.local` parent 层级，原 `ui.local_mut` 写入
                    // 的槽 sends 侧永远读不到（聚焦从未生效）。
                    if ui
                        .button("新建发送")
                        .primary()
                        .small()
                        .icon(IconName::Plus)
                        .clicked()
                    {
                        views::sends::queue_focus_new();
                    }
                }
                Tab::Accounts => {
                    if ui.button("添加账户").primary().small().icon(IconName::UserPlus).clicked() {
                        app.modal_add_account = Some(crate::edit::AddAccountDraft {
                            label: String::new(),
                            kind: crate::edit::AddAccountKind::Local,
                        });
                    }
                }
                Tab::Settings => {
                    // 草稿有未保存改动时显示徽标（Wave 8）。
                    if views::settings::unsaved_changes(app) {
                        ui.badge("未保存").warning();
                    }
                    if ui
                        .button("保存设置")
                        .primary()
                        .small()
                        .icon(IconName::Save)
                        .clicked()
                    {
                        app.apply_settings();
                    }
                }
                Tab::Generator => {
                    if ui.button("重新生成").primary().small().icon(IconName::Refresh).clicked() {
                        crate::views::generator::regenerate(app);
                    }
                }
            }
        });
    });
}

/// 页面主体分发。
fn render_body(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    match app.tab {
        Tab::Vault => views::vault::render(app, ui),
        Tab::Generator => views::generator::render(app, ui),
        Tab::Watchtower => views::watchtower::render(app, ui),
        Tab::Sends => views::sends::render(app, ui),
        Tab::Accounts => views::accounts::render(app, ui),
        Tab::Settings => views::settings::render(app, ui),
    }
}

/// 侧边栏：品牌区 / 导航列表（选中项 3×16 强调色指示条）/ 底部迷你状态卡。
fn render_sidebar(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let surface = t.surface;
    let border = t.border;
    let success = t.success;
    ui.container(Style::column().w(218).h_fill().p(14).gap(12).bg(surface))
        .children(|ui| {
            // 品牌抬头。
            let t2 = ui.theme();
            let border2 = t2.border;
            ui.row().w_fill().px(6).py(4).gap(10).items_center().children(|ui| {
                brand_logo(ui, 32.0);
                ui.column().gap(1).children(|ui| {
                    ui.text("KeyVault").text_size(16).font_bold();
                    ui.text(format!("v{} · 原生桌面版", crate::platform::APP_VERSION))
                        .text_size(11)
                        .muted();
                });
            });
            divider_h(ui, border2);

            // 导航列表（栈数组：6 项定长，免每帧堆分配）。
            let nav: [(Tab, IconName, usize); 6] = [
                (Tab::Vault, IconName::ShieldCheck, app.vault.as_ref().map_or(0, |v| v.alive_count())),
                (Tab::Generator, IconName::Key, 0),
                (Tab::Watchtower, IconName::Warning, app
                    .wt_report
                    .as_ref()
                    .map_or(0, |r| r.findings.len())),
                (Tab::Sends, IconName::Send, 0),
                (Tab::Accounts, IconName::Users, 0),
                (Tab::Settings, IconName::Settings, 0),
            ];
            ui.column().w_fill().gap(4).children(|ui| {
                let mut switch = None;
                for (tab, icon, badge) in &nav {
                    let selected = app.tab == *tab;
                    let label = tab.label();
                    ui.key(label, |ui| {
                        let sel = selected;
                        let t3 = ui.theme();
                        let accent3 = t3.accent;
                        let muted_fg3 = t3.muted_foreground;
                        let radius3 = t3.radius;
                        let accent_fg3 = t3.accent_foreground;
                        let sel_bg = if sel {
                            accent3.alpha(0.12)
                        } else {
                            Color::hex(0).alpha(0.0)
                        };
                        let indicator = if sel {
                            accent3
                        } else {
                            Color::hex(0).alpha(0.0)
                        };
                        // Wave 8：整行可点击（children_with_response 捕获容器
                        // 点击），不再只有行内 ghost 按钮响应。
                        let (_, resp) = ui
                            .container(
                                Style::row()
                                    .w_fill()
                                    .px(10)
                                    .py(8)
                                    .gap(9)
                                    .items_center()
                                    .justify_between()
                                    .bg(sel_bg)
                                    .rounded(radius3),
                            )
                            .children_with_response(|ui| {
                                ui.row().gap(9).items_center().w_fill().children(|ui| {
                                    // 选中项左侧 3×16 强调色指示条。
                                    ui.container(
                                        Style::row().w(3).h(16).rounded(999).bg(indicator),
                                    )
                                    .children(|_| {});
                                    ui.icon(*icon)
                                        .size(16)
                                        .text_color(if sel { accent3 } else { muted_fg3 });
                                    ui.text(label).text_sm();
                                });
                                if *badge > 0 {
                                    ui.container(
                                        Style::row().px(7).py(2).bg(accent3).rounded(999),
                                    )
                                    .children(|ui| {
                                        ui.text(badge.to_string())
                                            .text_size(11)
                                            .font_semibold()
                                            .text_color(accent_fg3);
                                    });
                                }
                            });
                        if resp.clicked() {
                            switch = Some(*tab);
                        }
                    });
                }
                if let Some(tab) = switch {
                    app.tab = tab;
                }
            });

            // 弹性空白推底部状态区到底端。
            ui.spacer();

            // 底部迷你状态卡：锁定灯 + 剪贴板倒计时 + 明暗切换 + 快速锁定。
            let t4 = ui.theme();
            let muted_bg = t4.muted;
            let radius_lg4 = t4.radius_lg;
            ui.container(
                Style::column().w_fill().p(11).gap(8).bg(muted_bg).rounded(radius_lg4),
            )
            .children(|ui| {
                let mut toggle_dark: Option<bool> = None;
                let mut quick_lock = false;
                let mut clipboard_left = 0_u64;
                if let Some(deadline) = app.clipboard_deadline {
                    clipboard_left = deadline
                        .checked_duration_since(std::time::Instant::now())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                }
                ui.row().w_fill().justify_between().items_center().children(|ui| {
                    ui.row().gap(6).items_center().children(|ui| {
                        ui.container(Style::row().w(7).h(7).rounded(999).bg(success))
                            .children(|_| {});
                        ui.text("保险库").text_size(11).muted();
                    });
                    ui.text("已解锁").text_size(11).text_color(success);
                });
                divider_h(ui, border);
                ui.row().w_fill().justify_between().items_center().children(|ui| {
                    ui.row().gap(6).items_center().children(|ui| {
                        ui.icon(IconName::Clipboard).size(12);
                        if clipboard_left > 0 {
                            ui.text(format!("剪贴板 {clipboard_left} 秒后清空"))
                                .text_size(11)
                                .muted();
                        } else {
                            ui.text("剪贴板干净").text_size(11).muted();
                        }
                    });
                    ui.row().gap(4).items_center().children(|ui| {
                        // 明暗切换。
                        let dark_next = app.set_theme != keyvault_core::config::ThemeMode::Dark;
                        let (icon, tip) = if dark_next {
                            (IconName::Moon, "切换到深色")
                        } else {
                            (IconName::Sun, "切换到浅色")
                        };
                        if ui.button("")
                            .ghost()
                            .small()
                            .icon(icon)
                            .icon_only()
                            .tooltip(tip)
                            .clicked()
                        {
                            toggle_dark = Some(dark_next);
                        }
                        // 快速锁定。
                        if ui
                            .button("")
                            .ghost()
                            .small()
                            .icon(IconName::Lock)
                            .icon_only()
                            .tooltip("立即锁定")
                            .clicked()
                        {
                            quick_lock = true;
                        }
                    });
                });
                if let Some(dark_next) = toggle_dark {
                    // Wave 8：侧栏明暗切换立即持久化（此前只改草稿，重启
                    // 即丢——与设置页「保存设置」草稿流不同，这是显式切换动作）。
                    app.set_theme = if dark_next {
                        keyvault_core::config::ThemeMode::Dark
                    } else {
                        keyvault_core::config::ThemeMode::Light
                    };
                    app.cfg.theme = app.set_theme;
                    app.save_cfg();
                }
                if quick_lock {
                    app.lock_now();
                }
            });
        });
    let _ = (border,);
}
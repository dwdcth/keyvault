//! 设置页：分段子导航（常规 / 安全与解锁 / 集成与服务 / 规则与备份 /
//! 开发者 / 导入）+ 各子页卡片。
//!
//! 纪律：
//! - 文件选择器结果在 `render()` 顶部**每帧无条件**轮询（任何按钮分支之外）；
//! - 表单统一「固定宽 156 标签列 + 填充控件区」布局；
//! - 探测回填由 `app_run.rs` 的 `ToolDetected` 消息处理，本页只负责
//!   「浏览」选文件直写路径与「恢复自动探测」清空守卫；
//! - 设置草稿改动只在点击页头「保存设置」时写入 config.toml（壳层
//!   `shell.rs` 依据 [`unsaved_changes`] 显示未保存徽标）；例外：立即生效
//!   类开关（浏览器集成 / LAN / 「自动锁定」下拉等）changed 即持久化；
//! - 浏览器集成卡片在 [`super::settings_browser`]（Wave 8 拆分，防撑爆本文件）。

use cpui::{Color, FileDialog, IconName, Style, Tone, Ui};
use keyvault_core::config::ThemeMode;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::platform;
use crate::theme::{ACCENT_PRESETS, card_style};

/// 设置子页签（分段子导航；跨帧状态经 `ui.local_mut("settings_section")` 承载）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Section {
    /// 常规：外观 / 热键 / 外部工具。
    #[default]
    General,
    /// 安全与解锁：自动锁定 / 剪贴板 / 指纹与密钥环（settings_security）。
    Security,
    /// 集成与服务：浏览器集成 / 后台服务与 LAN（settings_service）。
    Services,
    /// 规则与备份：备份导出 / URL 规则与备份策略（settings_rules）。
    Rules,
    /// 开发者：SSH Agent / GPG 工具（settings_dev）。
    Dev,
    /// 导入：多源导入（settings_import）。
    Import,
}

/// 设置页渲染（壳层已包 `ui.scroll`）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框轮询（每帧、无条件、任何按钮分支之前）=====
    poll_file_dialogs(app, ui);

    // 分段子导航（值经 local_mut 跨帧保持）。
    let mut section: Section =
        ui.local_mut("settings_section", Section::default, |s| *s);
    ui.segmented(&mut section).children(|group| {
        group.item(Section::General, crate::i18n::tr("常规"));
        group.item(Section::Security, crate::i18n::tr("安全与解锁"));
        group.item(Section::Services, crate::i18n::tr("集成与服务"));
        group.item(Section::Rules, crate::i18n::tr("规则与备份"));
        group.item(Section::Dev, crate::i18n::tr("开发者"));
        group.item(Section::Import, crate::i18n::tr("导入"));
    });
    ui.local_mut("settings_section", Section::default, |s| *s = section);

    match section {
        Section::General => {
            // 启动与桌面集成置顶（开机自启 / 静默驻留托盘 / 语言 / 更新检查）。
            super::settings_desktop::render_desktop_card(app, ui);
            render_appearance(app, ui);
            render_hotkeys(app, ui);
            render_tools(app, ui);
            super::settings_desktop::render_autotype_card(app, ui);
        }
        Section::Security => {
            render_security(app, ui);
            // 安全增强卡片（指纹 / 密钥环 / 硬件密钥，Wave 3；独立文件）。
            super::settings_security::render(app, ui);
        }
        Section::Services => {
            super::settings_browser::render(app, ui);
            // 后台服务与局域网共享卡片（Wave 5；独立文件）。
            super::settings_service::render(app, ui);
        }
        Section::Rules => {
            render_backup(app, ui);
            // URL 规则与自动备份策略卡片（Wave 5.6；独立文件）。
            super::settings_rules::render(app, ui);
        }
        Section::Dev => {
            // 开发者工具卡片（SSH Agent / GPG，Wave 2；独立文件防撑爆本文件）。
            super::settings_dev::render(app, ui);
        }
        Section::Import => {
            // 多源导入卡片（Bitwarden / 1Password / Chrome / Firefox，Wave 7）。
            super::settings_import::render(app, ui);
        }
    }
}

/// 草稿字段是否有未保存改动（壳层页头「保存设置」旁的未保存徽标依据）。
pub fn unsaved_changes(app: &KeyVaultApp) -> bool {
    app.set_theme != app.cfg.theme
        || app.set_accent != app.cfg.accent
        || app.set_compact != app.cfg.compact
        || app.set_auto_lock != app.cfg.auto_lock_minutes
        || app.set_clip_clear != app.cfg.clipboard_clear_secs
        || app.set_close_tray != app.cfg.close_to_tray
        || app.set_hotkey_show != app.cfg.hotkeys.show_app
        || app.set_hotkey_search != app.cfg.hotkeys.quick_search
        || app.set_git_path.trim() != app.cfg.tools.git_ssh_path
        || app.set_browser_path.trim() != app.cfg.tools.browser_path
}

/// 三个文件选择器的结果轮询：git-ssh / 浏览器路径 / JSON 导出。
fn poll_file_dialogs(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // git-ssh：用户点「浏览」选中的可执行文件直接写路径。
    if let Some(paths) = ui.file_dialog_result("pick_git_tool")
        && let Some(p) = paths.first()
    {
        let s = p.to_string_lossy().into_owned();
        app.set_git_autofilled = true;
        app.set_git_ok = platform::tool_status(&s);
        app.set_git_path = s;
    }
    // 浏览器：同上。
    if let Some(paths) = ui.file_dialog_result("pick_browser_path")
        && let Some(p) = paths.first()
    {
        let s = p.to_string_lossy().into_owned();
        app.set_browser_autofilled = true;
        app.set_browser_ok = platform::tool_status(&s);
        app.set_browser_path = s;
    }
    // JSON 导出：写入用户选择的保存路径。
    if let Some(paths) = ui.file_dialog_result("pick_export_json")
        && let Some(p) = paths.first()
    {
        // 先把导出结果算成 owned 值，避免借用与 toast 的可变借用冲突。
        let exported = app.vault.as_ref().map(keyvault_core::export::export_json);
        match exported {
            Some(Ok(text)) => match std::fs::write(p, text) {
                Ok(()) => app.toast_ok(tr("已导出"), if is_en() { format!("JSON written to {}", p.display()) } else { format!("JSON 已写入 {}", p.display()) }),
                Err(e) => app.toast_err(tr("导出失败"), e.to_string()),
            },
            Some(Err(e)) => app.toast_err(tr("导出失败"), e.to_string()),
            None => app.toast_err(tr("导出失败"), tr("保险库未解锁")),
        }
    }
}

/// 规范化界面字体族配置值（未知值回退 `"system"`）。
fn normalize_font_family(family: &str) -> &'static str {
    match family {
        "sans" => "sans",
        "serif" => "serif",
        "mono" => "mono",
        _ => "system",
    }
}

/// 缩放百分比下拉选项（标准六档；非标准合法值动态补一条目）。
fn zoom_pct_options(cur: u16) -> Vec<(String, String)> {
    let mut opts: Vec<(String, String)> = [85_u16, 90, 100, 110, 125, 140]
        .iter()
        .map(|pct| (pct.to_string(), format!("{pct}%")))
        .collect();
    let clamped = keyvault_core::config::clamp_zoom_pct(cur);
    if !matches!(clamped, 85 | 90 | 100 | 110 | 125 | 140) {
        opts.push((clamped.to_string(), format!("{clamped}%")));
    }
    opts
}

/// 节 1 外观：主题模式 / 六套强调色色板 / 紧凑模式 / AMOLED / 缩放 / 网站图标。
fn render_appearance(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(crate::i18n::tr("外观"));

        // 主题模式（字符串值桥接 `ThemeMode`）。
        let mut theme_val = match app.set_theme {
            ThemeMode::System => "system".to_owned(),
            ThemeMode::Light => "light".to_owned(),
            ThemeMode::Dark => "dark".to_owned(),
        };
        let options = [
            ("system".to_owned(), tr("跟随系统")),
            ("light".to_owned(), tr("浅色")),
            ("dark".to_owned(), tr("深色")),
        ];
        form_row(ui, tr("主题"), |ui| {
            if ui.select(&mut theme_val, &options).w(160).changed() {
                app.set_theme = match theme_val.as_str() {
                    "light" => ThemeMode::Light,
                    "dark" => ThemeMode::Dark,
                    _ => ThemeMode::System,
                };
            }
        });

        // 六套强调色色板：容器自身响应点击（children_with_response）。
        let current_accent = app.set_accent;
        let mut picked: Option<u32> = None;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(Style::row().w(156).items_center()).children(|ui| {
                ui.text(tr("强调色")).text_sm().muted();
            });
            ui.flow().gap(8).children(|ui| {
                for preset in ACCENT_PRESETS {
                    ui.key(preset.name, |ui| {
                        let selected = current_accent == preset.seed;
                        let t2 = ui.theme();
                        let border_strong = t2.border_strong;
                        let radius = t2.radius_sm;
                        let style = Style::row()
                            .w(34)
                            .h(28)
                            .items_center()
                            .justify_center()
                            .bg(Color::hex(preset.seed))
                            .rounded(radius)
                            .when(selected, |s| s.border(2, border_strong));
                        let (_, resp) = ui.container(style).children_with_response(|ui| {
                            if selected {
                                ui.icon(IconName::Check).size(14).text_color(Color::hex(0xFFFFFF));
                            }
                        });
                        if resp.clicked() {
                            picked = Some(preset.seed);
                        }
                    });
                }
            });
        });
        if let Some(seed) = picked {
            app.set_accent = seed;
        }

        // 紧凑模式。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(Style::row().w(156).items_center()).children(|ui| {
                ui.text(tr("密度")).text_sm().muted();
            });
            ui.switch(&mut app.set_compact, tr("紧凑模式（更小的间距与行高）")).changed();
        });

        // AMOLED 纯黑（立即生效并持久化；仅深色模式生效）。
        form_row(ui, tr("AMOLED 纯黑"), |ui| {
            ui.column().w_fill().gap(2).children(|ui| {
                if ui
                    .switch(&mut app.cfg.display.amoled, tr("启用纯黑背景"))
                    .changed()
                {
                    app.save_cfg();
                }
                ui.text(tr("仅在深色模式下生效（背景切换为 #000000），浅色模式不受影响"))
                    .text_sm()
                    .muted();
            });
        });

        // 界面缩放（立即生效并持久化）。
        let cur_zoom = keyvault_core::config::clamp_zoom_pct(app.cfg.display.ui_zoom_pct);
        let mut zoom_val = cur_zoom.to_string();
        let zoom_opts = zoom_pct_options(cur_zoom);
        form_row(ui, tr("界面缩放"), |ui| {
            if ui.select(&mut zoom_val, &zoom_opts).w(160).changed()
                && let Ok(pct) = zoom_val.parse::<u16>()
            {
                app.cfg.display.ui_zoom_pct = keyvault_core::config::clamp_zoom_pct(pct);
                app.save_cfg();
            }
        });

        // 字号缩放（立即生效并持久化）。
        let cur_text = keyvault_core::config::clamp_zoom_pct(app.cfg.display.text_scale_pct);
        let mut text_val = cur_text.to_string();
        let text_opts = zoom_pct_options(cur_text);
        form_row(ui, tr("字号缩放"), |ui| {
            if ui.select(&mut text_val, &text_opts).w(160).changed()
                && let Ok(pct) = text_val.parse::<u16>()
            {
                app.cfg.display.text_scale_pct = keyvault_core::config::clamp_zoom_pct(pct);
                app.save_cfg();
            }
        });

        // 界面字体（立即生效并持久化）。
        let mut font_val = normalize_font_family(&app.cfg.display.font_family).to_owned();
        let font_opts = [
            ("system".to_owned(), tr("系统默认")),
            ("sans".to_owned(), tr("无衬线")),
            ("serif".to_owned(), tr("衬线")),
            ("mono".to_owned(), tr("等宽")),
        ];
        form_row(ui, tr("界面字体"), |ui| {
            ui.column().w_fill().gap(2).children(|ui| {
                if ui.select(&mut font_val, &font_opts).w(160).changed() {
                    app.cfg.display.font_family = normalize_font_family(&font_val).to_owned();
                    app.save_cfg();
                }
                ui.text(tr("按跨平台回退列表切换界面字体；缺少对应字体时自动回退至系统默认"))
                    .text_sm()
                    .muted();
            });
        });

        // 网站图标隐私开关 + 清空缓存按钮（立即生效并持久化）。
        let mut clear_favicons = false;
        form_row(ui, tr("网站图标"), |ui| {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    if ui
                        .switch(
                            &mut app.cfg.display.favicon_enabled,
                            tr("联网拉取网站图标（Favicon）"),
                        )
                        .changed()
                    {
                        crate::favicons::set_enabled(app.cfg.display.favicon_enabled);
                        app.save_cfg();
                    }
                    if ui.button(tr("清空图标缓存")).outline().small().clicked() {
                        clear_favicons = true;
                    }
                });
                ui.text(tr("开启后将向保存的网址域名直连请求图标（仅 HTTPS、拒绝内网/IP），关闭时不产生任何网络或磁盘访问"))
                    .text_sm()
                    .muted();
            });
        });
        if clear_favicons {
            crate::favicons::clear_cache();
            app.toast_ok(tr("已清空图标缓存"), tr("本地 Favicon 缓存已清除"));
        }

        // 单文件资源库（.kvres）状态与手动整理压缩。
        let mut want_compact = false;
        if let Some((_path, st)) = crate::respack_store::active_stats() {
            form_row(ui, tr("资源库 (.kvres)"), |ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        let summary = if is_en() {
                            format!(
                                "{} icons · {} custom · {} attachments · {} (dead {})",
                                st.favicons,
                                st.custom_icons,
                                st.attachments,
                                crate::theme::fmt_bytes(st.file_bytes),
                                crate::theme::fmt_bytes(st.dead_bytes),
                            )
                        } else {
                            format!(
                                "网站图标 {} · 自定义图标 {} · 附件 {} · {}（可回收 {}）",
                                st.favicons,
                                st.custom_icons,
                                st.attachments,
                                crate::theme::fmt_bytes(st.file_bytes),
                                crate::theme::fmt_bytes(st.dead_bytes),
                            )
                        };
                        ui.text(summary).text_sm().muted().w_fill();
                        if ui.button(tr("整理压缩资源库")).outline().small().clicked() {
                            want_compact = true;
                        }
                    });
                    ui.text(tr("网站图标、自定义图标与加密附件统一加密保存在单个 .kvres 文件中（与 .kvlt 密钥解耦）"))
                        .text_sm()
                        .muted();
                });
            });
        }
        if want_compact {
            match crate::respack_store::compact_active() {
                Ok(Some(st)) => {
                    let msg = if is_en() {
                        format!("Compacted to {} ({} entries)", crate::theme::fmt_bytes(st.file_bytes), st.total_entries)
                    } else {
                        format!("已整理为 {}（共 {} 项）", crate::theme::fmt_bytes(st.file_bytes), st.total_entries)
                    };
                    app.toast_ok(tr("资源库已压缩"), msg);
                }
                Ok(None) => app.toast_err(tr("无法压缩"), tr("请先解锁保险库")),
                Err(e) => app.toast_err(tr("压缩失败"), e.to_string()),
            }
        }
    });
}

/// 「自动锁定」下拉选项：数字分钟项 + 「关闭窗口时」（"close"）。
///
/// 非标准分钟数（如 45）动态补一条目；`lock_on_close` 为真时当前值显示为
/// 「关闭窗口时」。
fn auto_lock_options(cur: u32, lock_on_close: bool) -> Vec<(String, String)> {
    let mut opts: Vec<(String, String)> = [
        (0_u32, "永不"),
        (5, "5 分钟"),
        (10, "10 分钟"),
        (15, "15 分钟"),
        (30, "30 分钟"),
        (60, "60 分钟"),
    ]
    .iter()
    .map(|(v, l)| (v.to_string(), tr(l).to_owned()))
    .collect();
    if !lock_on_close && !matches!(cur, 0 | 5 | 10 | 15 | 30 | 60) {
        opts.push((cur.to_string(), if is_en() { format!("{cur} min") } else { format!("{cur} 分钟") }));
    }
    opts.push(("close".to_owned(), tr("关闭窗口时").to_owned()));
    opts
}

/// 应用「自动锁定」下拉选择（值 = `"close"` 或数字分钟文本）。
///
/// 两条路径互斥（Wave 8 合并原「关闭即锁」开关）：
/// - `"close"`：`cfg.lock_on_close = true`、分钟归零、立即保存并停表
///   （`set_auto_lock == 0` 时 `touch_auto_lock` 自动置 `deadline = None`）；
/// - 数字：`cfg.lock_on_close = false`，草稿与持久化字段同步，保存并立即
///   `touch_auto_lock()` 重置计时。
pub(crate) fn apply_auto_lock_choice(app: &mut KeyVaultApp, choice: &str) {
    if choice == "close" {
        app.cfg.lock_on_close = true;
        app.cfg.auto_lock_minutes = 0;
        app.set_auto_lock = 0;
        app.save_cfg();
        // set_auto_lock == 0 → deadline 置 None（停表），无需改 app_run 消费逻辑。
        app.touch_auto_lock();
    } else if let Ok(mins) = choice.parse::<u32>() {
        app.cfg.lock_on_close = false;
        app.set_auto_lock = mins;
        app.cfg.auto_lock_minutes = mins;
        app.save_cfg();
        app.touch_auto_lock();
    }
}

/// 节 2 安全：自动锁定（含「关闭窗口时」）/ 剪贴板清空 / 关闭驻留托盘。
fn render_security(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(crate::i18n::tr("安全"));

        // 自动锁定（Wave 8：「关闭窗口时」并入本下拉，删除独立开关行）。
        // 初始化回显：cfg.lock_on_close == true 时显示「关闭窗口时」。
        let lock_on_close = app.cfg.lock_on_close;
        let mut lock_val = if lock_on_close {
            "close".to_owned()
        } else {
            app.set_auto_lock.to_string()
        };
        let lock_opts = auto_lock_options(app.set_auto_lock, lock_on_close);
        form_row(ui, tr("自动锁定"), |ui| {
            if ui.select(&mut lock_val, &lock_opts).w(160).changed() {
                apply_auto_lock_choice(app, &lock_val);
            }
        });

        // 剪贴板清空秒数（0 = 不清空）。
        let mut clip_secs = app.set_clip_clear;
        form_row(ui, tr("剪贴板清空"), |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut clip_secs, 0..=120).w(220).value_tooltip().changed() {
                    app.set_clip_clear = clip_secs;
                }
                ui.text(if clip_secs == 0 {
                    tr("不清空").to_owned()
                } else if is_en() {
                    format!("{clip_secs} s")
                } else {
                    format!("{clip_secs} 秒")
                })
                .text_sm()
                .muted();
            });
        });

        // 关闭窗口时驻留托盘。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(Style::row().w(156).items_center()).children(|ui| {
                ui.text(tr("窗口关闭")).text_sm().muted();
            });
            ui.switch(&mut app.set_close_tray, tr("关闭窗口时驻留托盘")).changed();
        });

        ui.text(tr("关闭主窗驻留托盘时自动销毁渲染器与字体缓存、清空 UI 缓存并向系统归还堆内存；「自动锁定」选「关闭窗口时」则同时清空明文。其余设置点击页头「保存设置」写入 config.toml。"))
            .text_sm()
            .muted();
    });
}

/// 热键行的注册 / 解析状态徽章。
fn hotkey_badge(ui: &mut Ui<'_>, draft: &str, registered: bool) {
    if !draft.is_empty() && platform::parse_shortcut(draft).is_none() {
        ui.badge(tr("无法解析")).danger();
    } else if registered {
        ui.badge(tr("已注册")).success();
    } else {
        ui.badge(tr("未注册")).warning();
    }
}

/// 节 3 全局热键：唤窗 / 快速搜索（草稿 + 注册状态 + 解析失败可见反馈）。
fn render_hotkeys(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(crate::i18n::tr("全局热键"));

        form_row(ui, tr("唤出主窗"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text_input(&mut app.set_hotkey_show)
                    .placeholder("ctrl-alt-k")
                    .w_fill()
                    .mono();
                hotkey_badge(ui, &app.set_hotkey_show, app.hotkey_show.is_some());
                ui.text(platform::shortcut_display(&app.set_hotkey_show))
                    .text_sm()
                    .mono()
                    .muted();
            });
        });

        form_row(ui, tr("快速搜索"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text_input(&mut app.set_hotkey_search)
                    .placeholder("ctrl-alt-f")
                    .w_fill()
                    .mono();
                hotkey_badge(ui, &app.set_hotkey_search, app.hotkey_search.is_some());
                ui.text(platform::shortcut_display(&app.set_hotkey_search))
                    .text_sm()
                    .mono()
                    .muted();
            });
        });

        ui.text(tr("格式如 ctrl-alt-k；保存设置后重新注册。红色「无法解析」= 格式不合法（需 mod-key 形式，如 ctrl-alt-k / shift-f2）。"))
            .text_sm()
            .muted();
    });
}

/// 节 4 外部工具：git-ssh / 浏览器路径（浏览 + 恢复自动探测）。
fn render_tools(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut open_git_picker = false;
    let mut open_browser_picker = false;
    ui.container(card).children(|ui| {
        ui.heading(crate::i18n::tr("外部工具"));

        // git-ssh 路径行。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.row().w(156).gap(6).items_center().children(|ui| {
                ui.text("git-ssh").text_sm().muted();
                if app.set_git_ok {
                    ui.badge(tr("已识别")).tone(Tone::Success);
                } else {
                    ui.badge(tr("未找到")).tone(Tone::Warning);
                }
            });
            ui.text_input(&mut app.set_git_path).placeholder(tr("留空自动探测")).w_fill();
            if ui.button(tr("浏览")).outline().small().clicked() {
                open_git_picker = true;
            }
            // 恢复自动探测：清空守卫，让下一轮探测重新回填。
            if ui.button(tr("恢复自动探测")).ghost().small().clicked() {
                app.set_git_autofilled = false;
                app.set_git_path.clear();
            }
        });

        // 浏览器路径行。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.row().w(156).gap(6).items_center().children(|ui| {
                ui.text(tr("浏览器")).text_sm().muted();
                if app.set_browser_ok {
                    ui.badge(tr("已识别")).tone(Tone::Success);
                } else {
                    ui.badge(tr("未找到")).tone(Tone::Warning);
                }
            });
            ui.text_input(&mut app.set_browser_path)
                .placeholder(tr("留空自动探测（xdg-open）"))
                .w_fill();
            if ui.button(tr("浏览")).outline().small().clicked() {
                open_browser_picker = true;
            }
            if ui.button(tr("恢复自动探测")).ghost().small().clicked() {
                app.set_browser_autofilled = false;
                app.set_browser_path.clear();
            }
        });

        ui.text(tr("工具路径保存后生效；「浏览」选择本机可执行文件。"))
            .text_sm()
            .muted();
    });

    // 收集到的浏览点击 → 打开文件选择器（下一帧由 poll_file_dialogs 接收结果）。
    if open_git_picker {
        ui.show_file_dialog(
            "pick_git_tool",
            FileDialog::open_file().title(tr("选择 git-ssh 可执行文件")),
        );
    }
    if open_browser_picker {
        ui.show_file_dialog(
            "pick_browser_path",
            FileDialog::open_file().title(tr("选择浏览器可执行文件")),
        );
    }
}

/// 节 5 备份与导出（规则与备份子页）：明文 JSON 导出 / 加密备份弹窗 / 保险库路径。
fn render_backup(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut export_json_clicked = false;
    let mut open_vault_dir = false;
    ui.container(card).children(|ui| {
        ui.heading(crate::i18n::tr("备份与导出"));

        // 明文 JSON 导出（选择保存路径）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.column().w_fill().children(|ui| {
                ui.text(tr("JSON 明文导出包含全部敏感信息，请妥善保管。"))
                    .text_sm()
                    .muted();
            });
            if ui.button(tr("导出 JSON")).outline().small().icon(IconName::Download).clicked() {
                export_json_clicked = true;
            }
        });

        // 创建加密备份（弹窗收口见 modals.rs）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.column().w_fill().children(|ui| {
                ui.text(tr("以口令加密的完整备份文件（.kvbak，Argon2id + XChaCha20）。"))
                    .text_sm()
                    .muted();
            });
            if ui.button(tr("创建加密备份"))
                .primary()
                .small()
                .icon(IconName::Lock)
                .clicked()
            {
                app.modal_export_open = true;
            }
        });

        // 保险库文件路径 + 打开目录。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("保险库文件")).text_sm().muted();
            ui.text(app.vault_path.display().to_string())
                .text_sm()
                .mono()
                .muted()
                .truncate();
            if ui.button(tr("打开目录")).ghost().small().icon(IconName::FolderOpen).clicked() {
                open_vault_dir = true;
            }
        });
    });

    if export_json_clicked {
        ui.show_file_dialog(
            "pick_export_json",
            FileDialog::save_file()
                .title(tr("导出 JSON"))
                .file_name("keyvault-export.json"),
        );
    }
    if open_vault_dir {
        // 跨平台打开目录：Linux/BSD xdg-open、macOS open、Windows explorer；
        // 失败静默（无桌面环境的测试环境安全无副作用）。
        #[cfg(target_os = "macos")]
        let launcher = "open";
        #[cfg(windows)]
        let launcher = "explorer";
        #[cfg(not(any(windows, target_os = "macos")))]
        let launcher = "xdg-open";
        if let Some(dir) = app.vault_path.parent().map(|p| p.to_path_buf()) {
            let _ = std::process::Command::new(launcher).arg(&dir).spawn();
        }
    }
}

/// 表单行：固定宽 156 标签列 + 填充控件区（与固定标签宽规范一致）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

// ===== 单元测试：自动锁定下拉两方向互斥（Wave 8 P0）=====

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Tab;

    /// 选 "close" → lock_on_close=true 且分钟归零、停表；再选 30 → 反向互斥。
    #[test]
    fn auto_lock_choice_close_vs_numeric_mutex() {
        let mut app = crate::visual_tests::make_demo_app(Tab::Settings, false);
        app.cfg.lock_on_close = false;
        app.set_auto_lock = 15;
        app.cfg.auto_lock_minutes = 15;
        app.touch_auto_lock();
        assert!(app.auto_lock_deadline.is_some());

        // 方向一：选「关闭窗口时」。
        apply_auto_lock_choice(&mut app, "close");
        assert!(app.cfg.lock_on_close, "选 close 后 lock_on_close 必须为 true");
        assert_eq!(app.cfg.auto_lock_minutes, 0, "选 close 后分钟必须归零");
        assert_eq!(app.set_auto_lock, 0, "选 close 后草稿分钟必须归零");
        assert!(
            app.auto_lock_deadline.is_none(),
            "选 close 后自动锁定计时必须停表"
        );

        // 方向二：选 30 分钟。
        apply_auto_lock_choice(&mut app, "30");
        assert!(!app.cfg.lock_on_close, "选数字后 lock_on_close 必须为 false");
        assert_eq!(app.set_auto_lock, 30);
        assert_eq!(app.cfg.auto_lock_minutes, 30);
        assert!(
            app.auto_lock_deadline.is_some(),
            "选数字后必须立即 touch 重置计时"
        );
    }

    /// 非法值（解析失败）为 no-op，不破坏现有状态。
    #[test]
    fn auto_lock_choice_invalid_is_noop() {
        let mut app = crate::visual_tests::make_demo_app(Tab::Settings, false);
        app.cfg.lock_on_close = false;
        app.set_auto_lock = 15;
        apply_auto_lock_choice(&mut app, "abc");
        assert_eq!(app.set_auto_lock, 15);
        assert!(!app.cfg.lock_on_close);
    }

    /// 选项表：close 恒在；非标准分钟数动态补条目；lock_on_close 时不含动态条目。
    #[test]
    fn auto_lock_options_table() {
        let opts = auto_lock_options(45, false);
        assert!(opts.iter().any(|(v, _)| v == "45"), "非标准分钟数需动态补条目");
        assert!(opts.iter().any(|(v, _)| v == "close"), "close 选项必须恒在");
        let opts = auto_lock_options(45, true);
        assert!(
            !opts.iter().any(|(v, _)| v == "45"),
            "lock_on_close 时当前值显示为 close，无需动态条目"
        );
        assert!(opts.iter().any(|(v, l)| v == "close" && l == "关闭窗口时"));
    }

    /// 缩放百分比选项：标准六档齐备；非标准值钳制后动态补条目。
    #[test]
    fn zoom_pct_options_table() {
        let std_opts = zoom_pct_options(100);
        assert_eq!(std_opts.len(), 6);
        assert!(std_opts.iter().any(|(v, l)| v == "85" && l == "85%"));
        assert!(std_opts.iter().any(|(v, l)| v == "140" && l == "140%"));
        let custom_opts = zoom_pct_options(105);
        assert!(custom_opts.iter().any(|(v, l)| v == "105" && l == "105%"));
        let zero_opts = zoom_pct_options(0);
        assert_eq!(zero_opts.len(), 6);
    }

    #[test]
    fn normalize_font_family_validates_known_values() {
        assert_eq!(normalize_font_family("system"), "system");
        assert_eq!(normalize_font_family("sans"), "sans");
        assert_eq!(normalize_font_family("serif"), "serif");
        assert_eq!(normalize_font_family("mono"), "mono");
        assert_eq!(normalize_font_family("comic-sans"), "system");
    }
}

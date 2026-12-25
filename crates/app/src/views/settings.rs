//! 设置页：外观 / 安全 / 热键 / 外部工具 / 浏览器集成 / 备份导出六节卡片。
//!
//! 纪律：
//! - 文件选择器结果在 `render()` 顶部**每帧无条件**轮询（任何按钮分支之外）；
//! - 表单统一「固定宽 156 标签列 + 填充控件区」布局；
//! - 探测回填由 `app_run.rs` 的 `ToolDetected` 消息处理，本页只负责
//!   「浏览」选文件直写路径与「恢复自动探测」清空守卫；
//! - 设置草稿改动只在点击页头「保存设置」时写入 config.toml；
//!   例外：浏览器集成开关 changed 即启停桥接并立即持久化（详见 `render_browser`）；
//! - 浏览器清单安装 / 卸载与配对撤销经局部标志收集，在卡片外统一派发
//!   （避免与 pairings 列表循环的不可变借用交叉）。

use cpui::{Color, FileDialog, IconName, Style, Tone, Ui};
use keyvault_core::config::ThemeMode;

use crate::app::KeyVaultApp;
use crate::platform;
use crate::theme::{ACCENT_PRESETS, card_style, fmt_rel_time};

/// 设置页渲染（壳层已包 `ui.scroll`）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框轮询（每帧、无条件、任何按钮分支之前）=====
    poll_file_dialogs(app, ui);

    render_appearance(app, ui);
    render_security(app, ui);
    render_hotkeys(app, ui);
    render_tools(app, ui);
    render_browser(app, ui);
    render_backup(app, ui);
    // 开发者工具卡片（SSH Agent / GPG，Wave 2；独立文件防撑爆本文件）。
    super::settings_dev::render(app, ui);
    // 安全增强卡片（系统密钥环快捷解锁 / 硬件密钥，Wave 3；独立文件）。
    super::settings_security::render(app, ui);
    // 后台服务与局域网共享卡片（Wave 5；独立文件）。
    super::settings_service::render(app, ui);
    // URL 规则（黑名单 / 覆盖改写）与自动备份策略卡片（Wave 5.6；独立文件）。
    super::settings_rules::render(app, ui);
    // 多源导入卡片（Bitwarden / 1Password / Chrome / Firefox，Wave 7；独立文件）。
    super::settings_import::render(app, ui);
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
                Ok(()) => app.toast_ok("已导出", format!("JSON 已写入 {}", p.display())),
                Err(e) => app.toast_err("导出失败", e.to_string()),
            },
            Some(Err(e)) => app.toast_err("导出失败", e.to_string()),
            None => app.toast_err("导出失败", "保险库未解锁"),
        }
    }
}

/// 节 1 外观：主题模式 / 六套强调色色板 / 紧凑模式。
fn render_appearance(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("外观");

        // 主题模式（字符串值桥接 `ThemeMode`）。
        let mut theme_val = match app.set_theme {
            ThemeMode::System => "system".to_owned(),
            ThemeMode::Light => "light".to_owned(),
            ThemeMode::Dark => "dark".to_owned(),
        };
        let options = [
            ("system".to_owned(), "跟随系统"),
            ("light".to_owned(), "浅色"),
            ("dark".to_owned(), "深色"),
        ];
        form_row(ui, "主题", |ui| {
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
                ui.text("强调色").text_sm().muted();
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
                ui.text("密度").text_sm().muted();
            });
            ui.switch(&mut app.set_compact, "紧凑模式（更小的间距与行高）").changed();
        });
    });
}

/// 节 2 安全：自动锁定 / 剪贴板清空 / 关闭驻留托盘。
fn render_security(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("安全");

        // 自动锁定分钟数（字符串值桥接 u32；非标准值动态补一条目）。
        let mut lock_val = app.set_auto_lock.to_string();
        let mut lock_opts: Vec<(String, String)> = [
            (0_u32, "永不"), (5, "5 分钟"), (10, "10 分钟"), (15, "15 分钟"),
            (30, "30 分钟"), (60, "60 分钟"),
        ]
        .iter()
        .map(|(v, l)| (v.to_string(), l.to_string()))
        .collect();
        if !matches!(app.set_auto_lock, 0 | 5 | 10 | 15 | 30 | 60) {
            lock_opts.push((app.set_auto_lock.to_string(), format!("{} 分钟", app.set_auto_lock)));
        }
        form_row(ui, "自动锁定", |ui| {
            if ui.select(&mut lock_val, &lock_opts).w(160).changed() {
                app.set_auto_lock = lock_val.parse().unwrap_or(15);
            }
        });

        // 剪贴板清空秒数（0 = 不清空）。
        let mut clip_secs = app.set_clip_clear;
        form_row(ui, "剪贴板清空", |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut clip_secs, 0..=120).w(220).changed() {
                    app.set_clip_clear = clip_secs;
                }
                ui.text(if clip_secs == 0 {
                    "不清空".to_owned()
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
                ui.text("窗口关闭").text_sm().muted();
            });
            ui.switch(&mut app.set_close_tray, "关闭窗口时驻留托盘").changed();
        });

        // 关闭窗口即锁定（切换后立即生效并落盘，与浏览器集成开关同款）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(Style::row().w(156).items_center()).children(|ui| {
                ui.text("关闭即锁").text_sm().muted();
            });
            if ui
                .switch(&mut app.cfg.lock_on_close, "关闭窗口时立即锁定保险库")
                .changed()
            {
                app.save_cfg();
            }
        });

        ui.text("「关闭即锁」切换后立即生效（驻留托盘时清空内存明文）；其余设置点击页头「保存设置」写入 config.toml。")
            .text_sm()
            .muted();
    });
}

/// 节 3 全局热键：唤窗 / 快速搜索（草稿 + 注册状态 + 展示形式）。
fn render_hotkeys(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("全局热键");

        form_row(ui, "唤出主窗", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text_input(&mut app.set_hotkey_show)
                    .placeholder("ctrl-alt-k")
                    .w_fill()
                    .mono();
                if app.hotkey_show.is_some() {
                    ui.badge("已注册").success();
                } else {
                    ui.badge("未注册").warning();
                }
                ui.text(platform::shortcut_display(&app.set_hotkey_show))
                    .text_sm()
                    .mono()
                    .muted();
            });
        });

        form_row(ui, "快速搜索", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text_input(&mut app.set_hotkey_search)
                    .placeholder("ctrl-alt-f")
                    .w_fill()
                    .mono();
                if app.hotkey_search.is_some() {
                    ui.badge("已注册").success();
                } else {
                    ui.badge("未注册").warning();
                }
                ui.text(platform::shortcut_display(&app.set_hotkey_search))
                    .text_sm()
                    .mono()
                    .muted();
            });
        });

        ui.text("格式如 ctrl-alt-k；保存设置后重新注册。").text_sm().muted();
    });
}

/// 节 4 外部工具：git-ssh / 浏览器路径（浏览 + 恢复自动探测）。
fn render_tools(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut open_git_picker = false;
    let mut open_browser_picker = false;
    ui.container(card).children(|ui| {
        ui.heading("外部工具");

        // git-ssh 路径行。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.row().w(156).gap(6).items_center().children(|ui| {
                ui.text("git-ssh").text_sm().muted();
                if app.set_git_ok {
                    ui.badge("已识别").tone(Tone::Success);
                } else {
                    ui.badge("未找到").tone(Tone::Warning);
                }
            });
            ui.text_input(&mut app.set_git_path).placeholder("留空自动探测").w_fill();
            if ui.button("浏览").outline().small().clicked() {
                open_git_picker = true;
            }
            // 恢复自动探测：清空守卫，让下一轮探测重新回填。
            if ui.button("恢复自动探测").ghost().small().clicked() {
                app.set_git_autofilled = false;
                app.set_git_path.clear();
            }
        });

        // 浏览器路径行。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.row().w(156).gap(6).items_center().children(|ui| {
                ui.text("浏览器").text_sm().muted();
                if app.set_browser_ok {
                    ui.badge("已识别").tone(Tone::Success);
                } else {
                    ui.badge("未找到").tone(Tone::Warning);
                }
            });
            ui.text_input(&mut app.set_browser_path)
                .placeholder("留空自动探测（xdg-open）")
                .w_fill();
            if ui.button("浏览").outline().small().clicked() {
                open_browser_picker = true;
            }
            if ui.button("恢复自动探测").ghost().small().clicked() {
                app.set_browser_autofilled = false;
                app.set_browser_path.clear();
            }
        });

        ui.text("工具路径保存后生效；「浏览」选择本机可执行文件。")
            .text_sm()
            .muted();
    });

    // 收集到的浏览点击 → 打开文件选择器（下一帧由 poll_file_dialogs 接收结果）。
    if open_git_picker {
        ui.show_file_dialog(
            "pick_git_tool",
            FileDialog::open_file().title("选择 git-ssh 可执行文件"),
        );
    }
    if open_browser_picker {
        ui.show_file_dialog(
            "pick_browser_path",
            FileDialog::open_file().title("选择浏览器可执行文件"),
        );
    }
}

/// 节 5 浏览器集成：启用开关（即时生效）/ 监听状态 / 已关联浏览器 / 清单安装卸载。
fn render_browser(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 循环外派发的操作（pairings 列表循环内只做收集，避免借用交叉）。
    let mut pending_revoke: Option<String> = None;
    let mut install_clicked = false;
    let mut uninstall_clicked = false;
    ui.container(card).children(|ui| {
        ui.heading("浏览器集成");
        ui.text("KeePassXC-Browser 协议兼容（路线 A）：官方扩展直连，无需自研插件。")
            .text_sm()
            .muted();

        // 启用开关：changed 即启停桥接并立即持久化（不走「保存设置」草稿流，
        // 因监听的生命周期必须与开关一致而非等到页头保存）。
        form_row(ui, "浏览器桥接", |ui| {
            if ui.switch(&mut app.cfg.browser.enabled, "启用浏览器集成").changed() {
                if app.cfg.browser.enabled {
                    crate::browser::start_bridge(app);
                } else {
                    crate::browser::stop_bridge(app);
                }
                app.save_cfg();
            }
        });

        // 监听状态：徽章（监听中 / 已停止 / 异常详情）+ socket 路径。
        // 未监听时展示「将使用」的路径预览（仅解析显示，不启动监听）。
        let socket_disp: String = if app.browser.socket_path.is_empty() {
            crate::browser::resolve_socket_path(&app.cfg.browser.socket_path)
                .display()
                .to_string()
        } else {
            app.browser.socket_path.clone()
        };
        form_row(ui, "监听状态", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                match app.browser.status.as_deref() {
                    Some("监听中") => {
                        ui.badge("监听中").success();
                    }
                    Some("已停止") => {
                        ui.badge("已停止").tone(Tone::Neutral);
                    }
                    // 启动失败等异常详情（如「启动失败：…」）。
                    Some(detail) => {
                        ui.badge(detail).danger();
                    }
                    None => {
                        ui.badge("未启动").tone(Tone::Neutral);
                    }
                }
                ui.text(&socket_disp).text_sm().mono().truncate().w_fill();
            });
        });

        // 已关联浏览器列表：关联 ID + 识别公钥截断 + 关联时间 + 撤销。
        if !app.browser.pairings.is_empty() {
            ui.text("已关联浏览器").text_sm().muted();
            for pairing in &app.browser.pairings {
                let mut revoke = false;
                ui.key(&pairing.id, |ui| {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        ui.text(&pairing.id).text_sm().mono();
                        ui.text(&pairing.id_key)
                            .text_sm()
                            .muted()
                            .truncate()
                            .w_fill();
                        ui.text(fmt_rel_time(pairing.paired_at)).text_sm().muted();
                        if ui
                            .button("")
                            .danger()
                            .small()
                            .icon(IconName::Trash)
                            .icon_only()
                            .tooltip("撤销关联")
                            .clicked()
                        {
                            revoke = true;
                        }
                    });
                });
                if revoke {
                    pending_revoke = Some(pairing.id.clone());
                }
            }
        }

        // Native Messaging 清单：一键安装 / 卸载（host 与本应用同目录约定）。
        form_row(ui, "清单安装", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("向 Chrome / Chromium / Edge / Brave / Firefox 的用户配置目录写入 Native Messaging 清单。")
                    .text_sm()
                    .muted()
                    .truncate()
                    .w_fill();
                if ui.button("安装浏览器清单")
                    .outline()
                    .small()
                    .icon(IconName::Download)
                    .clicked()
                {
                    install_clicked = true;
                }
            });
        });
        form_row(ui, "清单卸载", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text("删除各浏览器配置目录中已安装的 Native Messaging 清单文件。")
                    .text_sm()
                    .muted()
                    .truncate()
                    .w_fill();
                if ui.button("卸载浏览器清单")
                    .danger()
                    .small()
                    .icon(IconName::Trash)
                    .clicked()
                {
                    uninstall_clicked = true;
                }
            });
        });

        ui.text("安装官方 KeePassXC-Browser 扩展（Chrome/Edge/Firefox 商店）后即可直连。")
            .text_sm()
            .muted();
    });

    // ===== 循环外统一派发（此处才可变借用 app）=====
    if let Some(id) = pending_revoke {
        crate::browser::revoke_pairing(app, &id);
    }
    if install_clicked {
        install_manifests(app);
    }
    if uninstall_clicked {
        uninstall_manifests(app);
    }
}

/// 一键安装 Native Messaging 清单：全部受支持浏览器逐个写入
/// （`install_manifest` 幂等覆盖写），host 二进制取与本应用同目录的
/// `keyvault-browser-host`（Windows 为 `.exe`，见 `host_binary_name`）。
fn install_manifests(app: &mut KeyVaultApp) {
    // Host 二进制路径：与当前可执行文件同目录。
    let host = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(host_binary_name())));
    let Some(exe) = host.filter(|h| h.is_file()) else {
        app.toast_err(
            "找不到宿主二进制",
            format!(
                "{} 需与本应用同目录（先构建 keyvault-browser-host）",
                host_binary_name()
            ),
        );
        return;
    };
    // home 目录（浏览器配置目录的基，见 `home_dir`）。
    let home = home_dir();
    let mut installed = Vec::new();
    for kind in keyvault_browser_bridge::manifest::ALL_KINDS {
        if let Ok(path) = keyvault_browser_bridge::manifest::install_manifest(
            kind,
            &home,
            &exe.to_string_lossy(),
        ) {
            installed.push(path);
        }
    }
    if installed.is_empty() {
        app.toast_err("清单安装失败", "所有浏览器目录的清单写入均失败，请检查主目录权限");
    } else {
        app.toast_ok(
            "清单已安装",
            format!("{} 处 Native Messaging 清单已写入", installed.len()),
        );
    }
}

/// 一键卸载 Native Messaging 清单：统计实际删除数（`Ok(false)` = 本就
/// 不存在，不算删除）；无清单可删时如实提示而非报成功。
fn uninstall_manifests(app: &mut KeyVaultApp) {
    let home = home_dir();
    let (mut removed, mut errors) = (0_usize, 0_usize);
    for kind in keyvault_browser_bridge::manifest::ALL_KINDS {
        match keyvault_browser_bridge::manifest::uninstall_manifest(kind, &home) {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(_) => errors += 1,
        }
    }
    if removed > 0 {
        app.toast_ok(
            "清单已卸载",
            format!("已卸载 {removed} 处 Native Messaging 清单"),
        );
    } else if errors > 0 {
        app.toast_err("卸载失败", "删除清单文件时出错，请检查浏览器配置目录权限");
    } else {
        app.toast_ok("没有可卸载的清单", "未发现已安装的 Native Messaging 清单");
    }
}

/// home 目录（浏览器 Native Messaging 清单所在配置目录的基）：
/// Unix 读 `$HOME`（缺失回退 `.`）；Windows 读 `%LOCALAPPDATA%`（空 /
/// 缺失回退 `%USERPROFILE%`，再缺失回退 `.`，与 `manifest::windows_manifest_path`
/// 的 `local_app_data` 语义一致），保证路径永远可计算（禁 unwrap）。
#[cfg(not(windows))]
fn home_dir() -> std::path::PathBuf {
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

/// Windows home 目录：`LOCALAPPDATA` → `USERPROFILE` → `.`（空串视为缺失）。
#[cfg(windows)]
fn home_dir() -> std::path::PathBuf {
    let pick = |key: &str| {
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
    };
    pick("LOCALAPPDATA")
        .or_else(|| pick("USERPROFILE"))
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

/// 宿主二进制文件名（Windows 带 `.exe` 后缀）。
fn host_binary_name() -> &'static str {
    #[cfg(windows)]
    {
        "keyvault-browser-host.exe"
    }
    #[cfg(not(windows))]
    {
        "keyvault-browser-host"
    }
}

/// 节 6 备份与导出：明文 JSON 导出 / 加密备份弹窗 / 保险库路径。
fn render_backup(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut export_json_clicked = false;
    let mut open_vault_dir = false;
    ui.container(card).children(|ui| {
        ui.heading("备份与导出");

        // 明文 JSON 导出（选择保存路径）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.column().w_fill().children(|ui| {
                ui.text("JSON 明文导出包含全部敏感信息，请妥善保管。")
                    .text_sm()
                    .muted();
            });
            if ui.button("导出 JSON").outline().small().icon(IconName::Download).clicked() {
                export_json_clicked = true;
            }
        });

        // 创建加密备份（弹窗收口见 modals.rs）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.column().w_fill().children(|ui| {
                ui.text("以口令加密的完整备份文件（.kvbak，Argon2id + XChaCha20）。")
                    .text_sm()
                    .muted();
            });
            if ui.button("创建加密备份")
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
            ui.text("保险库文件").text_sm().muted();
            ui.text(app.vault_path.display().to_string())
                .text_sm()
                .mono()
                .muted()
                .truncate();
            if ui.button("打开目录").ghost().small().icon(IconName::FolderOpen).clicked() {
                open_vault_dir = true;
            }
        });
    });

    if export_json_clicked {
        ui.show_file_dialog(
            "pick_export_json",
            FileDialog::save_file()
                .title("导出 JSON")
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
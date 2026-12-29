//! 设置页「浏览器集成」卡片（Wave 8 自 `settings.rs` 拆出，防撑爆原文件）：
//! 启用开关（即时生效）/ 监听状态 / 已关联浏览器 / Native Messaging 清单
//! 安装与卸载。
//!
//! 纪律（与 `settings.rs` 一致）：
//! - 启用开关 changed 即启停桥接并立即持久化（不走「保存设置」草稿流，
//!   因监听的生命周期必须与开关一致而非等到页头保存）；
//! - 清单安装 / 卸载与配对撤销经局部标志收集，在卡片外统一派发
//!   （避免与 pairings 列表循环的不可变借用交叉）。

use cpui::{IconName, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::{card_style, fmt_rel_time};

/// 浏览器集成卡片渲染（settings.rs 的「集成与服务」子页挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 循环外派发的操作（pairings 列表循环内只做收集，避免借用交叉）。
    let mut pending_revoke: Option<String> = None;
    let mut install_clicked = false;
    let mut uninstall_clicked = false;
    let mut copy_flatpak_cmd: Option<String> = None;
    ui.container(card).children(|ui| {
        ui.heading(tr("浏览器集成"));
        ui.text(tr("KeePassXC-Browser 协议兼容（路线 A）：官方扩展直连，无需自研插件。"))
            .text_sm()
            .muted();

        // 启用开关：changed 即启停桥接并立即持久化（不走「保存设置」草稿流，
        // 因监听的生命周期必须与开关一致而非等到页头保存）。
        form_row(ui, tr("浏览器桥接"), |ui| {
            if ui.switch(&mut app.cfg.browser.enabled, tr("启用浏览器集成")).changed() {
                if app.cfg.browser.enabled {
                    crate::browser::start_bridge(app);
                } else {
                    crate::browser::stop_bridge(app);
                }
                app.save_cfg();
            }
        });
        form_row(ui, tr("自动拉起"), |ui| {
            ui.column().w_fill().gap(4).children(|ui| {
                if ui
                    .switch(&mut app.cfg.browser.auto_launch, tr("扩展连接时自动启动 KeyVault"))
                    .changed()
                {
                    app.save_cfg();
                }
                if !app.cfg.browser.enabled {
                    ui.text(tr("需先启用「浏览器桥接」才会自动拉起")).text_sm().muted();
                }
            });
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
        form_row(ui, tr("监听状态"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                match app.browser.status.as_deref() {
                    Some("监听中") => {
                        ui.badge(tr("监听中")).success();
                    }
                    Some("已停止") => {
                        ui.badge(tr("已停止")).tone(Tone::Neutral);
                    }
                    // 启动失败等异常详情（如「启动失败：…」）。
                    Some(detail) => {
                        ui.badge(detail).danger();
                    }
                    None => {
                        ui.badge(tr("未启动")).tone(Tone::Neutral);
                    }
                }
                ui.text(&socket_disp).text_sm().mono().truncate().w_fill();
            });
        });

        // Flatpak 沙箱 socket 状态与浏览器放行命令提示（P2-15）。
        let in_flatpak = keyvault_browser_bridge::server::is_running_in_flatpak();
        let flatpak_sock = keyvault_browser_bridge::server::flatpak_socket_path();
        let flatpak_exists = flatpak_sock.as_ref().is_some_and(|p| p.exists());
        let override_cmd = format!(
            "flatpak override --user --filesystem=xdg-run/app/{}:ro <BROWSER_ID>",
            keyvault_browser_bridge::server::FLATPAK_APP_ID
        );
        form_row(ui, tr("Flatpak 沙箱"), |ui| {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if in_flatpak {
                        ui.badge(tr("运行于 Flatpak")).success();
                    } else if flatpak_exists {
                        ui.badge(tr("检测到 Flatpak Socket")).success();
                    } else if flatpak_sock.is_some() {
                        ui.badge(tr("原生环境")).tone(Tone::Neutral);
                    } else {
                        ui.badge(tr("不适用")).tone(Tone::Neutral);
                    }
                    let fp_disp = flatpak_sock
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| tr("当前平台或会话无 $XDG_RUNTIME_DIR").to_owned());
                    ui.text(fp_disp).text_sm().mono().muted().truncate().w_fill();
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(&override_cmd).text_sm().mono().truncate().w_fill();
                    if ui
                        .button(tr("复制命令"))
                        .outline()
                        .small()
                        .icon(IconName::Copy)
                        .clicked()
                    {
                        copy_flatpak_cmd = Some(override_cmd.clone());
                    }
                });
            });
        });

        // 已关联浏览器列表：关联 ID + 识别公钥截断 + 关联时间 + 撤销。
        if !app.browser.pairings.is_empty() {
            ui.text(tr("已关联浏览器")).text_sm().muted();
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
                            .tooltip(tr("撤销关联"))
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
        form_row(ui, tr("清单安装"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(tr("向 Chrome / Chromium / Edge / Brave / Firefox 的用户配置目录写入 Native Messaging 清单。"))
                    .text_sm()
                    .muted()
                    .truncate()
                    .w_fill();
                if ui.button(tr("安装浏览器清单"))
                    .outline()
                    .small()
                    .icon(IconName::Download)
                    .clicked()
                {
                    install_clicked = true;
                }
            });
        });
        form_row(ui, tr("清单卸载"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(tr("删除各浏览器配置目录中已安装的 Native Messaging 清单文件。"))
                    .text_sm()
                    .muted()
                    .truncate()
                    .w_fill();
                if ui.button(tr("卸载浏览器清单"))
                    .danger()
                    .small()
                    .icon(IconName::Trash)
                    .clicked()
                {
                    uninstall_clicked = true;
                }
            });
        });

        let passkey_count = app.vault.as_ref().map_or(0, |v| v.passkeys.len());
        form_row(ui, tr("通行密钥"), |ui| {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.text(if is_en() {
                    format!("This vault contains {passkey_count} passkeys")
                } else {
                    format!("当前保险库含 {passkey_count} 个通行密钥")
                })
                    .text_sm();
                ui.text(tr("KeePassXC-Browser 默认关闭通行密钥，请在扩展「设置 → 常规 → 通行密钥」中勾选「启用通行密钥」并刷新网页。"))
                    .text_sm()
                    .muted();
            });
        });

        ui.text(tr("安装官方 KeePassXC-Browser 扩展（Chrome/Edge/Firefox 商店）后即可直连。"))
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
    if let Some(cmd) = copy_flatpak_cmd {
        if crate::platform::copy_text(&cmd) {
            app.toast_ok(tr("已复制"), tr("Flatpak 放行命令已进入剪贴板"));
        } else {
            app.toast_err(tr("复制失败"), tr("剪贴板不可用"));
        }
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
            tr("找不到宿主二进制"),
            if is_en() {
                format!("{} must sit in the same directory as this app (build keyvault-browser-host first)", host_binary_name())
            } else {
                format!("{} 需与本应用同目录（先构建 keyvault-browser-host）", host_binary_name())
            },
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
        app.toast_err(tr("清单安装失败"), tr("所有浏览器目录的清单写入均失败，请检查主目录权限"));
    } else {
        app.toast_ok(
            tr("清单已安装"),
            if is_en() {
                format!("Wrote {} Native Messaging manifests", installed.len())
            } else {
                format!("{} 处 Native Messaging 清单已写入", installed.len())
            },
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
            tr("清单已卸载"),
            if is_en() {
                format!("Removed {removed} Native Messaging manifests")
            } else {
                format!("已卸载 {removed} 处 Native Messaging 清单")
            },
        );
    } else if errors > 0 {
        app.toast_err(tr("卸载失败"), tr("删除清单文件时出错，请检查浏览器配置目录权限"));
    } else {
        app.toast_ok(tr("没有可卸载的清单"), tr("未发现已安装的 Native Messaging 清单"));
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

/// 表单行：固定宽 156 标签列 + 填充控件区（与 settings.rs 同款布局约定）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

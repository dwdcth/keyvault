//! 壳层布局：左侧 218px 导航栏 + 1px 竖分割线 + 右侧主工作区
//! （`page_header` + `ui.scroll` 滚动卡片区）+ 底部迷你状态卡。

use cpui::{Color, IconName, Style, Ui};

use crate::app::{KeyVaultApp, Tab};
use crate::i18n::{is_en, tr};
use crate::theme::{brand_logo, divider_h, page_header};
use crate::views;
use crate::views::keyboard::key_hint;

/// 壳层主渲染（解锁态调用；锁定态走 `views::lock`）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 帧首重置页内文本框聚焦标志，仅当本帧 Vault 页确实聚焦搜索/跳页框时置位。
    views::keyboard::set_vault_text_editing(false);
    // 全局键盘快捷键（模态打开时自动跳过）。
    views::keyboard::handle_shell_shortcuts(app, ui);

    let t = ui.theme();
    let surface = t.surface;
    let border = t.border;
    let background = t.background;
    ui.row()
        .w_fill()
        .h_fill()
        .font(crate::theme::app_font_kind(&app.cfg.display.font_family))
        .children(|ui| {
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
                .scrollbar_gutter()
                .p(24)
                .gap(14)
                .children(|ui| render_body(app, ui));
        });
    });
    // 在所有输入框渲染完后再监听撤销/重做，确保聚焦文本框优先消费 Cmd/Ctrl+Z。
    views::keyboard::handle_undo_redo_shortcuts(app, ui);
    let _ = (surface,);
}

/// 页头：标题 / 副标题 + 每页主操作。
fn render_header(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let title = app.tab.label();
    let subtitle = app.tab.subtitle();
    page_header(ui, title, subtitle, |ui| {
        ui.row().gap(8).items_center().children(|ui| {
            let help_tip = if is_en() {
                format!("Keyboard shortcuts ({})", key_hint("/"))
            } else {
                format!("快捷键说明（{}）", key_hint("/"))
            };
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Keyboard)
                .icon_only()
                .tooltip(&help_tip)
                .clicked()
            {
                app.modal_hotkeys_open = true;
            }
            let search_tip = if is_en() {
                format!("Quick search ({})", key_hint("K"))
            } else {
                format!("快速搜索（{}）", key_hint("K"))
            };
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Search)
                .icon_only()
                .tooltip(&search_tip)
                .clicked()
            {
                app.quick_search_trigger = true;
            }
            let new_tip = if is_en() { format!("New ({})", key_hint("N")) } else { format!("新建（{}）", key_hint("N")) };
            let regen_tip = if is_en() { format!("Regenerate ({})", key_hint("R")) } else { format!("重新生成（{}）", key_hint("R")) };
            let scan_tip = if is_en() { format!("Re-run check ({})", key_hint("R")) } else { format!("重新体检（{}）", key_hint("R")) };
            let save_tip = if is_en() { format!("Save settings ({})", key_hint("S")) } else { format!("保存设置（{}）", key_hint("S")) };
            match app.tab {
                Tab::Vault | Tab::Totp => {
                    if ui
                        .button(tr("新建条目"))
                        .primary()
                        .small()
                        .icon(IconName::Plus)
                        .tooltip(&new_tip)
                        .clicked()
                    {
                        app.open_edit(None);
                    }
                }
                Tab::Watchtower => {
                    if ui
                        .button(tr("重新体检"))
                        .outline()
                        .small()
                        .icon(IconName::Refresh)
                        .tooltip(&scan_tip)
                        .clicked()
                    {
                        // Wave 8：经 UiBus 后台扫描（zxcvbn 不再卡 UI 线程）。
                        views::watchtower::spawn_scan(app, ui);
                    }
                }
                Tab::Sends => {
                    if ui
                        .button(tr("新建发送"))
                        .primary()
                        .small()
                        .icon(IconName::Plus)
                        .tooltip(&new_tip)
                        .clicked()
                    {
                        views::sends::queue_focus_new();
                    }
                }
                Tab::Accounts => {
                    if ui
                        .button(tr("添加账户"))
                        .primary()
                        .small()
                        .icon(IconName::UserPlus)
                        .tooltip(&new_tip)
                        .clicked()
                    {
                        app.modal_add_account = Some(crate::edit::AddAccountDraft {
                            label: String::new(),
                            kind: crate::edit::AddAccountKind::Local,
                        });
                    }
                }
                Tab::Settings => {
                    // 草稿有未保存改动时显示徽标（Wave 8）。
                    if views::settings::unsaved_changes(app) {
                        ui.badge(tr("未保存")).warning();
                    }
                    if ui
                        .button(tr("保存设置"))
                        .primary()
                        .small()
                        .icon(IconName::Save)
                        .tooltip(&save_tip)
                        .clicked()
                    {
                        app.apply_settings();
                    }
                }
                Tab::Generator => {
                    if ui
                        .button(tr("重新生成"))
                        .primary()
                        .small()
                        .icon(IconName::Refresh)
                        .tooltip(&regen_tip)
                        .clicked()
                    {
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
        Tab::Totp => views::totp::render(app, ui),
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
                    ui.text(crate::platform::app_display_name()).text_size(16).font_bold();
                    ui.text(if is_en() {
                        format!("v{} · Native desktop", crate::platform::APP_VERSION)
                    } else {
                        format!("v{} · 原生桌面版", crate::platform::APP_VERSION)
                    })
                        .text_size(11)
                        .muted();
                });
            });
            divider_h(ui, border2);

            // 快捷分类 2×2 磁贴（全部 / 收藏 / 验证码 / 通行密钥）。
            render_quick_tiles(app, ui);

            // 导航列表（栈数组：7 项定长，免每帧堆分配）。
            let totp_n = app.vault.as_ref().map_or(0, |v| {
                v.items.iter().filter(|i| !i.deleted && i.has_totp()).count()
            });
            let nav: [(Tab, IconName, usize); 7] = [
                (Tab::Vault, IconName::ShieldCheck, app.vault.as_ref().map_or(0, |v| v.alive_count())),
                (Tab::Totp, IconName::Clock, totp_n),
                (Tab::Generator, IconName::Key, 0),
                (Tab::Watchtower, IconName::Warning, app
                    .wt_report
                    .as_ref()
                    .map_or(0, crate::views::watchtower::state::unread_count)),
                (Tab::Sends, IconName::Send, 0),
                (Tab::Accounts, IconName::Users, 0),
                (Tab::Settings, IconName::Settings, 0),
            ];
            ui.column().w_fill().gap(4).children(|ui| {
                let mut switch = None;
                for (idx, (tab, icon, badge)) in nav.iter().enumerate() {
                    let selected = app.tab == *tab;
                    let label = tab.label();
                    let hk = key_hint(&(idx + 1).to_string());
                    let nav_tip = match (*tab, *badge) {
                        (Tab::Vault, n) if n > 0 => {
                            if is_en() {
                                format!("{label} ({hk}) · {n} active items across all accounts")
                            } else {
                                format!("{label}（{hk}）· 全部账户未删除条目共 {n} 条")
                            }
                        }
                        (Tab::Watchtower, n) if n > 0 => {
                            if is_en() {
                                format!("{label} ({hk}) · {n} findings (an item may match multiple)")
                            } else {
                                format!("{label}（{hk}）· 风险检出项共 {n} 项（单条可命中多项）")
                            }
                        }
                        _ => if is_en() { format!("{label} ({hk})") } else { format!("{label}（{hk}）") },
                    };
                    ui.key(label, |ui| {
                        let sel = selected;
                        let t3 = ui.theme();
                        let accent3 = t3.accent;
                        let warning3 = t3.warning;
                        let muted_fg3 = t3.muted_foreground;
                        let radius3 = t3.radius;
                        let accent_fg3 = t3.accent_foreground;
                        let (badge_bg, badge_fg) = if *tab == Tab::Watchtower {
                            (warning3.alpha(0.18), warning3)
                        } else {
                            (accent3, accent_fg3)
                        };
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
                                        Style::row().px(7).py(2).bg(badge_bg).rounded(999),
                                    )
                                    .children(|ui| {
                                        ui.text(badge.to_string())
                                            .text_size(11)
                                            .font_semibold()
                                            .text_color(badge_fg);
                                    });
                                }
                            });
                        ui.tooltip(&resp, &nav_tip);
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
                let mut quit_completely = false;
                let mut clear_clip_now = false;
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
                        ui.text(tr("保险库")).text_size(11).muted();
                    });
                    ui.text(tr("已解锁")).text_size(11).text_color(success);
                });
                divider_h(ui, border);
                // 剪贴板状态单独一行，避免挤压下方操作按钮或换行。
                ui.row().w_fill().items_center().children(|ui| {
                    if clipboard_left > 0 {
                        let warn_color = ui.theme().warning;
                        let (_, resp) = ui
                            .container(Style::row().w_fill().gap(6).items_center().px(4).py(2).rounded(4).bg(warn_color.alpha(0.10)))
                            .children_with_response(|ui| {
                                ui.icon(IconName::Clipboard).size(12).text_color(warn_color);
                                ui.text(if is_en() {
                                    format!("Clipboard clears in {clipboard_left}s")
                                } else {
                                    format!("剪贴板 {clipboard_left} 秒后清空")
                                })
                                    .text_size(11)
                                    .text_color(warn_color)
                                    .truncate()
                                    .w_fill();
                            });
                        ui.tooltip(&resp, tr("点击立即清空剪贴板"));
                        if resp.clicked() {
                            clear_clip_now = true;
                        }
                    } else {
                        ui.row().w_fill().gap(6).items_center().children(|ui| {
                            ui.icon(IconName::Clipboard).size(12);
                            ui.text(tr("剪贴板干净")).text_size(11).muted().truncate().w_fill();
                        });
                    }
                });
                ui.row().w_fill().justify_between().items_center().children(|ui| {
                    ui.row().gap(4).items_center().children(|ui| {
                        // 明暗切换。
                        let dark_next = app.set_theme != keyvault_core::config::ThemeMode::Dark;
                        let (icon, tip) = if dark_next {
                            (IconName::Moon, tr("切换到深色"))
                        } else {
                            (IconName::Sun, tr("切换到浅色"))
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
                        let lock_tip = if is_en() {
                            format!("Lock now ({})", key_hint("L"))
                        } else {
                            format!("立即锁定（{}）", key_hint("L"))
                        };
                        if ui
                            .button("")
                            .ghost()
                            .small()
                            .icon(IconName::Lock)
                            .icon_only()
                            .tooltip(&lock_tip)
                            .clicked()
                        {
                            quick_lock = true;
                        }
                    });
                    // 完全退出（不驻留托盘）。
                    let quit_tip = if is_en() {
                        format!("Quit KeyVault completely ({})", key_hint("Q"))
                    } else {
                        format!("完全退出玄钥（{}）", key_hint("Q"))
                    };
                    if ui
                        .button(tr("完全退出"))
                        .ghost()
                        .small()
                        .icon(IconName::Power)
                        .tooltip(&quit_tip)
                        .clicked()
                    {
                        quit_completely = true;
                    }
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
                if quit_completely {
                    app.should_quit = true;
                }
                if clear_clip_now {
                    app.clear_clipboard_now();
                    app.push_toast(
                        crate::toast_state::ToastTone::Info,
                        tr("剪贴板已清空"),
                        tr("已手动清除剪贴板内容"),
                    );
                }
            });
        });
    let _ = (border,);
}

/// 侧边栏 2×2 快捷分类磁贴（全部 / 收藏 / 验证码 / 通行密钥）。
fn render_quick_tiles(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let stamp = (app.vault_rev, app.lock_epoch, app.vault.is_some());
    let (all_n, fav_n, totp_n, pk_n) = ui.local_mut(
        "sidebar_quick_tiles_cache",
        || ((0_u64, 0_u64, false), (0_usize, 0_usize, 0_usize, 0_usize)),
        |(cached_stamp, counts)| {
            if *cached_stamp != stamp {
                *cached_stamp = stamp;
                *counts = app.vault.as_ref().map_or((0, 0, 0, 0), |v| {
                    let mut all = 0_usize;
                    let mut fav = 0_usize;
                    let mut totp = 0_usize;
                    for i in &v.items {
                        if !i.deleted {
                            all += 1;
                            if i.favorite { fav += 1; }
                            if i.has_totp() { totp += 1; }
                        }
                    }
                    (all, fav, totp, views::vault::count_active_passkey_items(v))
                });
            }
            *counts
        },
    );
    let t = ui.theme();
    let (muted_bg, accent, warning, success, border, radius) = (
        t.muted, t.accent, t.warning, t.success, t.border, t.radius,
    );
    let mut act: Option<u8> = None;
    let tile = |ui: &mut Ui<'_>, icon: IconName, label: &str, count: usize, col: Color, id: u8, act: &mut Option<u8>| {
        let (_, resp) = ui
            .container(
                Style::column()
                    .w_fill()
                    .p(8)
                    .gap(4)
                    .bg(muted_bg)
                    .border(1, border)
                    .rounded(radius),
            )
            .children_with_response(|ui| {
                ui.row().w_fill().justify_between().items_center().children(|ui| {
                    ui.container(
                        Style::row()
                            .w(20)
                            .h(20)
                            .rounded(5)
                            .bg(col.alpha(0.16))
                            .items_center()
                            .justify_center(),
                    )
                    .children(|ui| {
                        ui.icon(icon).size(12).text_color(col);
                    });
                    ui.text(count.to_string()).text_size(12).font_semibold().mono();
                });
                ui.text(label).text_size(11).muted().truncate();
            });
        if resp.clicked() {
            *act = Some(id);
        }
    };
    ui.column().w_fill().gap(6).children(|ui| {
        ui.row().w_fill().gap(6).children(|ui| {
            tile(ui, IconName::ShieldCheck, tr("全部"), all_n, accent, 0, &mut act);
            tile(ui, IconName::Star, tr("收藏"), fav_n, warning, 1, &mut act);
        });
        ui.row().w_fill().gap(6).children(|ui| {
            tile(ui, IconName::Clock, tr("验证码"), totp_n, success, 2, &mut act);
            tile(ui, IconName::LockKeyhole, tr("通行密钥"), pk_n, success, 3, &mut act);
        });
    });
    match act {
        Some(0) => {
            app.tab = Tab::Vault;
            views::vault::rows_cache::queue_quick_view(views::vault::rows_cache::QuickView::All);
        }
        Some(1) => {
            app.tab = Tab::Vault;
            views::vault::rows_cache::queue_quick_view(views::vault::rows_cache::QuickView::Favorites);
        }
        Some(2) => app.tab = Tab::Totp,
        Some(3) => {
            app.tab = Tab::Vault;
            views::vault::rows_cache::queue_quick_view(views::vault::rows_cache::QuickView::Passkeys);
        }
        _ => {}
    }
}
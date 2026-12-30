//! 专用「二次验证码」（TOTP）视图：收藏置顶 + 全部实时验证码卡片 +
//! 矢量环形倒计时 + 临期红预警 + 宽屏右侧联动详情面板。
//!
//! 安全红线：`reprompt` 条目绝不在卡片上明文渲染验证码（显示 `••• •••`，
//! 仍正常显示倒计时环），点击复制统一走 `modals_reprompt::guard`。

use cpui::{IconName, Style, Tone, Ui};
use keyvault_core::model::VaultItem;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::views::modals_reprompt::{PendingSecret, guard};
use crate::views::totp_ring;
use crate::views::vault::{DetailJump, render_detail, toggle_favorite_and_save};

/// 卡片渲染快照（避免渲染闭包内持有 `&Vault` 借用）。
struct TotpCard {
    id: String,
    name: String,
    subtitle: String,
    favorite: bool,
    reprompt: bool,
    code: String,
    display_code: String,
    remaining: u32,
    period: u16,
    favicon: Option<std::sync::Arc<cpui::Bitmap>>,
    icon_color: cpui::Color,
}

/// 二次验证码视图主渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let Some(vault) = app.vault.as_ref() else {
        return;
    };
    let mut query: String = ui.local_mut("totp_view_search", String::new, |s| s.clone());
    let mut tag_filter: String = ui.local_mut("totp_view_tag", String::new, |s| s.clone());

    let mut all_tags: Vec<String> = Vec::new();
    let mut tag_seen = std::collections::HashSet::new();
    for item in &vault.items {
        if !item.deleted && item.has_totp() {
            for tg in &item.tags {
                if !tg.is_empty() && tag_seen.insert(tg.clone()) {
                    all_tags.push(tg.clone());
                }
            }
        }
    }
    all_tags.sort();

    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let q_trim = query.trim().to_ascii_lowercase();
    let waker = ui.waker();
    let t = ui.theme();
    let muted_fg = t.muted_foreground;

    let mut fav_cards: Vec<TotpCard> = Vec::new();
    let mut rest_cards: Vec<TotpCard> = Vec::new();
    for item in &vault.items {
        if item.deleted || !item.has_totp() {
            continue;
        }
        if !tag_filter.is_empty() && !item.tags.iter().any(|tg| tg == &tag_filter) {
            continue;
        }
        if !q_trim.is_empty() && !matches_query(item, &q_trim) {
            continue;
        }
        let Some(cfg) = item.totp.as_ref() else {
            continue;
        };
        let remaining = keyvault_core::totp::remaining_secs(cfg, now);
        let (code, display_code) = if item.reprompt {
            (String::new(), "••• •••".to_owned())
        } else {
            let raw = keyvault_core::totp::code(cfg, now);
            let disp = totp_ring::format_code(&raw);
            (raw, disp)
        };
        let subtitle = if !item.username.trim().is_empty() {
            item.username.clone()
        } else if let Some(issuer) = cfg.issuer.as_deref().filter(|s| !s.trim().is_empty()) {
            issuer.to_owned()
        } else {
            tr("仅验证码").to_owned()
        };
        let card = TotpCard {
            id: item.id.clone(),
            name: item.name.clone(),
            subtitle,
            favorite: item.favorite,
            reprompt: item.reprompt,
            code,
            display_code,
            remaining,
            period: cfg.period,
            favicon: crate::brand_icons::resolve_icon(app, item, waker.clone()),
            icon_color: muted_fg,
        };
        if card.favorite {
            fav_cards.push(card);
        } else {
            rest_cards.push(card);
        }
    }
    fav_cards.sort_by_key(|a| a.name.to_lowercase());
    rest_cards.sort_by_key(|a| a.name.to_lowercase());

    let total_count = fav_cards.len() + rest_cards.len();
    let mut tag_opts = vec![(String::new(), tr("全部标签").to_owned())];
    for tg in all_tags {
        tag_opts.push((tg.clone(), tg));
    }

    // 工具栏：搜索 + 标签筛选 + 计数。
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text_input(&mut query)
            .placeholder(tr("搜索二次验证码…"))
            .w_fill();
        if tag_opts.len() > 1 {
            ui.select(&mut tag_filter, &tag_opts).w(140);
        }
        ui.badge(if is_en() {
            format!("{total_count} codes")
        } else {
            format!("{total_count} 个验证码")
        })
        .tone(Tone::Neutral);
    });
    ui.local_mut("totp_view_search", String::new, |s| *s = query.clone());
    ui.local_mut("totp_view_tag", String::new, |s| *s = tag_filter.clone());

    let mut pending_select: Option<String> = None;
    let mut pending_fav: Option<String> = None;
    let mut pending_copy: Option<(String, bool, String)> = None;
    let mut detail_jump: Option<DetailJump> = None;
    let selected_id = app.vault_selected.clone();

    if total_count == 0 {
        ui.column().w_fill().py(48).gap(12).items_center().children(|ui| {
            ui.icon(IconName::Clock).size(32).text_color(muted_fg);
            ui.text(tr("暂无匹配的动态验证码")).text_sm().muted();
            if ui
                .button(tr("新建条目"))
                .primary()
                .small()
                .icon(IconName::Plus)
                .clicked()
            {
                app.open_edit(None);
            }
        });
        return;
    }

    let split_open = selected_id.is_some() && ui.available_width() >= 920.0;
    ui.row().w_fill().gap(14).items_start().children(|ui| {
        ui.column().w_fill().gap(12).children(|ui| {
            if !fav_cards.is_empty() {
                ui.text(tr("已收藏")).text_sm().font_semibold().muted();
                render_card_list(
                    ui,
                    &fav_cards,
                    selected_id.as_deref(),
                    &mut pending_select,
                    &mut pending_fav,
                    &mut pending_copy,
                );
            }
            if !rest_cards.is_empty() {
                ui.text(tr("全部")).text_sm().font_semibold().muted();
                render_card_list(
                    ui,
                    &rest_cards,
                    selected_id.as_deref(),
                    &mut pending_select,
                    &mut pending_fav,
                    &mut pending_copy,
                );
            }
        });
        if split_open {
            ui.column()
                .w(400)
                .children(|ui| render_detail(app, ui, &mut detail_jump));
        }
    });
    if !split_open && selected_id.is_some() {
        render_detail(app, ui, &mut detail_jump);
    }

    // 优先执行收藏 / 复制按钮，避免同时触发卡片选中。
    if let Some(id) = pending_fav {
        toggle_favorite_and_save(app, &id);
    } else if let Some((id, reprompt, code)) = pending_copy {
        if guard(ui, app, &id, reprompt, PendingSecret::CopyTotp) && !code.is_empty() {
            app.copy_secret(&code, tr("动态验证码"));
        }
    } else if let Some(id) = pending_select
        && app.vault_selected.as_deref() != Some(id.as_str())
    {
        app.vault_selected = Some(id);
        app.set_reveal_pw(false);
    }

    if let Some(jump) = detail_jump {
        app.tab = crate::app::Tab::Vault;
        app.vault_show_trash = false;
        if let DetailJump::Folder(fid) = jump {
            app.vault_folder = Some(fid);
        }
    }
}

fn render_card_list(
    ui: &mut Ui<'_>,
    cards: &[TotpCard],
    selected_id: Option<&str>,
    pending_select: &mut Option<String>,
    pending_fav: &mut Option<String>,
    pending_copy: &mut Option<(String, bool, String)>,
) {
    let t = ui.theme();
    let (surface, border, accent, warning, muted_fg, radius_lg) = (
        t.surface,
        t.border,
        t.accent,
        t.warning,
        t.muted_foreground,
        t.radius_lg,
    );
    ui.column().w_fill().gap(10).children(|ui| {
        for card in cards {
            let is_sel = selected_id == Some(card.id.as_str());
            let card_bg = if is_sel { accent.alpha(0.08) } else { surface };
            let card_bd = if is_sel { accent.alpha(0.65) } else { border };
            let code_col = totp_ring::code_color(&t, card.remaining);
            ui.key(("totp_card", card.id.as_str()), |ui| {
                let (_, resp) = ui
                    .container(
                        Style::column()
                            .w_fill()
                            .p(14)
                            .gap(10)
                            .bg(card_bg)
                            .border(1, card_bd)
                            .rounded(radius_lg),
                    )
                    .children_with_response(|ui| {
                        // 顶行：图标 + 标题/用户名 + 收藏星标。
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            if let Some(bmp) = &card.favicon {
                                ui.image(bmp.as_ref()).size(26, 26);
                            } else {
                                ui.container(
                                    Style::row()
                                        .w(26)
                                        .h(26)
                                        .rounded(6)
                                        .bg(accent.alpha(0.12))
                                        .items_center()
                                        .justify_center(),
                                )
                                .children(|ui| {
                                    ui.icon(IconName::Clock).size(15).text_color(card.icon_color);
                                });
                            }
                            ui.column().w_fill().gap(1).children(|ui| {
                                ui.text(&card.name).text_sm().font_semibold().truncate();
                                ui.text(&card.subtitle).text_size(12).muted().truncate();
                            });
                            let star_col = if card.favorite { warning } else { muted_fg };
                            let tip = if card.favorite {
                                tr("取消收藏")
                            } else {
                                tr("加入收藏")
                            };
                            let (_, star_resp) = ui
                                .container(Style::row().p(4).rounded(4))
                                .children_with_response(|ui| {
                                    ui.icon(IconName::Star).size(15).text_color(star_col);
                                });
                            ui.tooltip(&star_resp, tip);
                            if star_resp.clicked() {
                                *pending_fav = Some(card.id.clone());
                            }
                        });

                        // 底行：大号分段验证码 + 环形倒计时 + 一键复制按钮。
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            ui.text(&card.display_code)
                                .text_size(22)
                                .font_bold()
                                .mono()
                                .text_color(code_col);
                            ui.spacer();
                            totp_ring::render_ring(ui, card.remaining, card.period, 30.0);
                            if ui
                                .button(tr("复制"))
                                .outline()
                                .small()
                                .icon(IconName::Copy)
                                .clicked()
                            {
                                *pending_copy = Some((
                                    card.id.clone(),
                                    card.reprompt,
                                    card.code.clone(),
                                ));
                            }
                        });
                    });
                if resp.clicked() {
                    *pending_select = Some(card.id.clone());
                }
            });
        }
    });
}

fn matches_query(item: &VaultItem, q_lower: &str) -> bool {
    if item.name.to_lowercase().contains(q_lower)
        || item.username.to_lowercase().contains(q_lower)
        || item.tags.iter().any(|t| t.to_lowercase().contains(q_lower))
    {
        return true;
    }
    if let Some(cfg) = item.totp.as_ref()
        && let Some(issuer) = cfg.issuer.as_deref()
        && issuer.to_lowercase().contains(q_lower)
    {
        return true;
    }
    keyvault_core::pinyin::pinyin_match_score(&item.name, q_lower).is_some()
}

#[cfg(test)]
mod tests {
    use crate::app::Tab;
    use keyvault_core::model::{SecretString, TotpAlgorithm, TotpConfig};

    #[test]
    fn export_totp_wave2_screenshots() {
        let out = std::env::temp_dir().join("keyvault_wave2_png");
        let _ = std::fs::create_dir_all(&out);
        let cfg_with = |sec: &str, period: u16, digits: u8, issuer: &str| {
            Some(TotpConfig {
                algorithm: TotpAlgorithm::Sha1,
                digits,
                period,
                secret: SecretString::new(sec),
                issuer: Some(issuer.to_owned()),
                account_name: Some("ops@example.com".to_owned()),
            })
        };
        let mut app = crate::visual_tests::make_demo_app(Tab::Totp, true);
        if let Some(v) = app.vault.as_mut() {
            let mut count = 0;
            for item in &mut v.items {
                if item.deleted {
                    continue;
                }
                if count == 0 {
                    item.totp = cfg_with("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 30, 8, "GitHub");
                    item.favorite = true;
                    app.vault_selected = Some(item.id.clone());
                } else if count == 1 {
                    item.totp = cfg_with("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U", 30, 6, "Cloudflare");
                    item.favorite = true;
                } else if count == 2 {
                    item.totp = cfg_with("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", 30, 6, "AWS");
                    item.favorite = false;
                } else if count == 3 {
                    item.totp = cfg_with("KRSXG5CTMVRXEZLUKN2XAZLSKNSWG4TFOQ", 30, 6, "npm");
                    item.favorite = false;
                }
                count += 1;
            }
        }
        crate::visual_tests::render_case_png(&mut app, &out.join("totp_view_dark.png"), true);
        app.tab = Tab::Vault;
        app.vault_selected = None;
        crate::visual_tests::render_case_png(&mut app, &out.join("vault_inline_totp_dark.png"), true);
        app.tab = Tab::Totp;
        if let Some(v) = app.vault.as_ref() {
            app.vault_selected = v.items.iter().find(|i| !i.deleted && i.has_totp()).map(|i| i.id.clone());
        }
        app.set_theme = keyvault_core::config::ThemeMode::Light;
        app.cfg.theme = keyvault_core::config::ThemeMode::Light;
        crate::visual_tests::render_case_png(&mut app, &out.join("totp_view_light.png"), false);
        // P0-1 视觉回归：reprompt 条目在卡片与右侧联动详情中必须同步遮蔽为 ••• •••。
        let mut reprompt_app = crate::visual_tests::make_demo_app(Tab::Totp, true);
        if let Some(v) = reprompt_app.vault.as_mut()
            && let Some(it) = v.items.iter_mut().find(|i| !i.deleted)
        {
            it.totp = cfg_with("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 30, 6, "Sensitive");
            it.reprompt = true;
            it.favorite = true;
            reprompt_app.vault_selected = Some(it.id.clone());
        }
        crate::visual_tests::render_case_png(&mut reprompt_app, &out.join("totp_reprompt_dark.png"), true);
        assert!(out.join("totp_view_dark.png").is_file());
        assert!(out.join("vault_inline_totp_dark.png").is_file());
        assert!(out.join("totp_view_light.png").is_file());
        assert!(out.join("totp_reprompt_dark.png").is_file());
    }
}

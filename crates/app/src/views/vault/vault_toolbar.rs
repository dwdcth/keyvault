//! 密码库工具栏（Wave 10 Track B 自 `vault/mod.rs` 拆出，控行数红线）：
//! 过滤胶囊行（类型 / 收藏 / Passkey / TOTP / 归档 / 回收站）与搜索行
//! （搜索框 + 文件夹 / 标签 / 账户 / 体检维度 / 排序 / 方案下拉 + 语法帮助）。
//!
//! `ui.local` 作用域：本文件函数由 `vault::render` 在同一层级调用，key
//! `vault_filter_local` 的读写层级与拆分前完全一致。

use cpui::{IconName, Style, Tone, Ui};
use keyvault_core::model::ItemKindTag;
use keyvault_core::watchtower::Check;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::views::modals_folders;
use crate::views::modals_presets;
use crate::views::watchtower::WT_FILTERS;

use super::{VaultFilters, VaultStamp, KINDS};

/// 跨视图「查看此账户条目」一次性筛选队列（由账户页入队，在 `vault::render` 顶层消费）。
static PENDING_ACCOUNT_FILTER: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// 入队一条待应用的账户筛选 ID。
pub(crate) fn queue_account_filter(account_id: String) {
    *PENDING_ACCOUNT_FILTER
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(account_id);
}

/// 消费待应用的账户筛选 ID（仅 `vault::render` 最外层调用）。
pub(super) fn take_account_filter() -> Option<String> {
    PENDING_ACCOUNT_FILTER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
}

/// 顶部 KPI 卡片点击动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum KpiClick {
    /// 重置全部过滤条件，查看全部条目。
    All,
    /// 切换「仅看收藏」。
    Favorites,
    /// 切换回收站视图。
    Trash,
    /// 切换「弱密码」体检过滤。
    Weak,
}

/// 渲染 4 张可点击 KPI 卡片，激活筛选态带对应色描边。
pub(super) fn render_kpi_strip(
    app: &KeyVaultApp,
    ui: &mut Ui<'_>,
    total: &str,
    favorites: &str,
    trash: &str,
    weak: &str,
    wt_filter: &str,
) -> Option<KpiClick> {
    let mut clicked = None;
    let all_active = !app.vault_favorites_only
        && !app.vault_show_trash
        && app.vault_filter_kind == ItemKindTag::All
        && app.vault_folder.is_none()
        && wt_filter.is_empty();
    let weak_active = !app.vault_show_trash && wt_filter == "weak";
    ui.row().w_fill().gap(12).children(|ui| {
        if kpi_btn(ui, IconName::ShieldCheck, tr("条目总数"), total, tr("全部类型 · 跨账户"), Tone::Accent, all_active, tr("点击查看全部条目")) {
            clicked = Some(KpiClick::All);
        }
        if kpi_btn(ui, IconName::Star, tr("收藏"), favorites, tr("常用快速访问"), Tone::Warning, app.vault_favorites_only && !app.vault_show_trash, tr("点击切换收藏过滤")) {
            clicked = Some(KpiClick::Favorites);
        }
        if kpi_btn(ui, IconName::Trash, tr("回收站"), trash, tr("可恢复 / 可彻底删除"), Tone::Neutral, app.vault_show_trash, tr("点击切换回收站")) {
            clicked = Some(KpiClick::Trash);
        }
        if kpi_btn(ui, IconName::Warning, tr("弱密码"), weak, tr("zxcvbn 检出"), Tone::Danger, weak_active, tr("点击筛选弱密码")) {
            clicked = Some(KpiClick::Weak);
        }
    });
    clicked
}

#[allow(clippy::too_many_arguments)]
fn kpi_btn(
    ui: &mut Ui<'_>,
    icon: IconName,
    label: &str,
    value: &str,
    sub: &str,
    tone: Tone,
    active: bool,
    tip: &str,
) -> bool {
    let t = ui.theme();
    let color = match tone {
        Tone::Accent => t.accent,
        Tone::Warning => t.warning,
        Tone::Danger => t.danger,
        Tone::Success => t.success,
        _ => t.muted_foreground,
    };
    let border = if active { color.alpha(0.55) } else { t.border };
    let (surface, radius_lg) = (t.surface, t.radius_lg);
    let (_, resp) = ui
        .container(
            Style::column()
                .w_fill()
                .p(14)
                .gap(6)
                .bg(surface)
                .border(1, border)
                .rounded(radius_lg),
        )
        .children_with_response(|ui| {
            ui.row().w_fill().items_center().justify_between().children(|ui| {
                ui.text(label).text_sm().muted();
                ui.container(
                    Style::row()
                        .w(28)
                        .h(28)
                        .items_center()
                        .justify_center()
                        .bg(color.alpha(0.12))
                        .rounded(8),
                )
                .children(|ui| {
                    ui.icon(icon).size(15).text_color(color);
                });
            });
            ui.text(value).text_size(20).font_bold().mono();
            ui.text(sub).text_sm().muted().truncate();
        });
    ui.tooltip(&resp, tip);
    resp.clicked()
}

/// 应用 KPI 卡片点击产生的筛选切换（必须在 `vault::render` 顶层调用）。
pub(super) fn apply_kpi_click(
    app: &mut KeyVaultApp,
    pickers: &mut VaultFilters,
    click: KpiClick,
    weak_count_zero: bool,
) {
    match click {
        KpiClick::All => {
            app.vault_filter_kind = ItemKindTag::All;
            app.vault_favorites_only = false;
            app.vault_show_trash = false;
            app.vault_folder = None;
            app.vault_search.clear();
            pickers.tag.clear();
            pickers.account.clear();
            pickers.passkey_only = false;
            pickers.totp_only = false;
            pickers.wt_filter.clear();
        }
        KpiClick::Favorites => {
            app.vault_show_trash = false;
            app.vault_favorites_only = !app.vault_favorites_only;
        }
        KpiClick::Trash => {
            app.vault_show_trash = !app.vault_show_trash;
            if app.vault_show_trash {
                app.vault_favorites_only = false;
            }
        }
        KpiClick::Weak => {
            if weak_count_zero {
                app.push_toast(
                    crate::toast_state::ToastTone::Info,
                    tr("密码状态良好"),
                    tr("当前未检出弱密码"),
                );
            } else {
                app.vault_show_trash = false;
                if pickers.wt_filter == "weak" {
                    pickers.wt_filter.clear();
                } else {
                    pickers.wt_filter = "weak".to_owned();
                }
            }
        }
    }
}

/// 体检 key → `Check`（空 / 未知 → `None` = 不限）。
pub(super) fn wt_check(key: &str) -> Option<Check> {
    WT_FILTERS
        .iter()
        .find(|(k, _, _)| *k == key)
        .filter(|(k, _, _)| !k.is_empty())
        .map(|(_, c, _)| *c)
}

/// 查询串是否带 `is:archived` 归档视图限定。
fn query_has_archived(query: &str) -> bool {
    keyvault_core::search_query::parse(query).is_archived == Some(true)
}

/// 切换查询串中的 `is:archived` token（加 / 去引号安全、保序）。
fn toggle_archived_token(query: &str) -> String {
    if !query_has_archived(query) {
        let mut out = query.trim_end().to_owned();
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("is:archived");
        return out;
    }
    query
        .split_whitespace()
        .filter(|t| !t.eq_ignore_ascii_case("is:archived") && !t.eq_ignore_ascii_case("is:archive"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// 消费方案弹窗内点击「应用」产生的待写回字段，同层写回 `vault_filter_local`。
fn consume_pending_preset(ui: &mut Ui<'_>, local: &mut VaultFilters) {
    let Some(a) = modals_presets::take_pending_apply() else { return; };
    local.tag = a.tag;
    local.account = a.account;
    local.passkey_only = a.passkey_only;
    local.totp_only = a.totp_only;
    local.wt_filter = a.wt_filter;
    local.sort_key = a.sort_key;
    local.sort_desc = a.sort_desc;
    let snap = local.clone();
    ui.local_mut("vault_filter_local", VaultFilters::default, |s| *s = snap);
    ui.request_repaint_after(std::time::Duration::from_millis(16));
}

/// 过滤胶囊行：类型 chips + 「★ 收藏」+ 「Passkey」+ 「TOTP」+ 「归档」+「回收站」。
pub(super) fn chips_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut pending_kind: Option<ItemKindTag> = None;
    let mut pending_fav = false;
    let mut pending_passkey = false;
    let mut pending_totp = false;
    let mut pending_trash = false;
    let mut pending_archived = false;
    let mut local: VaultFilters =
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| s.clone());
    consume_pending_preset(ui, &mut local);
    let passkey_on = local.passkey_only;
    let totp_on = local.totp_only;
    ui.flow().gap(6).children(|ui| {
        // 类型 chips：选中 primary、未选中 outline。
        for kind in KINDS {
            let key_label = kind.label();
            let label = tr(key_label);
            let selected = app.vault_filter_kind == kind;
            ui.key(key_label, |ui| {
                let chip = if selected {
                    ui.button(label).small().primary()
                } else {
                    ui.button(label).small().outline()
                };
                if chip.clicked() {
                    pending_kind = Some(kind);
                }
            });
        }
        // 「★ 收藏」chip。
        let fav_on = app.vault_favorites_only;
        ui.key("chip_favorites", |ui| {
            let chip = if fav_on {
                ui.button(tr("★ 收藏")).small().primary()
            } else {
                ui.button(tr("★ 收藏")).small().outline()
            };
            if chip.clicked() {
                pending_fav = true;
            }
        });
        // 「Passkey」chip。
        ui.key("chip_passkey", |ui| {
            let chip = if passkey_on {
                ui.button("Passkey").small().primary()
            } else {
                ui.button("Passkey").small().outline()
            };
            if chip.clicked() {
                pending_passkey = true;
            }
        });
        // 「TOTP」chip。
        ui.key("chip_totp", |ui| {
            let chip = if totp_on {
                ui.button("TOTP").small().primary()
            } else {
                ui.button("TOTP").small().outline()
            };
            if chip.clicked() {
                pending_totp = true;
            }
        });
        // 「归档」chip（P1-4：切换查询串 is:archived token）。
        let archived_on = query_has_archived(&app.vault_search);
        ui.key("chip_archived", |ui| {
            let chip = if archived_on {
                ui.button(tr("归档")).small().primary()
            } else {
                ui.button(tr("归档")).small().outline()
            };
            if chip.clicked() {
                pending_archived = true;
            }
        });
        // 「回收站」chip：选中 danger、未选中 outline（与全部胶囊保持一致描边）。
        let trash_on = app.vault_show_trash;
        ui.key("chip_trash", |ui| {
            let chip = if trash_on {
                ui.button(tr("回收站")).small().danger()
            } else {
                ui.button(tr("回收站")).small().outline()
            };
            if chip.clicked() {
                pending_trash = true;
            }
        });
    });
    // 退出闭包后统一派发到 app。
    if let Some(kind) = pending_kind {
        app.vault_filter_kind = kind;
    }
    if pending_fav {
        app.vault_favorites_only = !app.vault_favorites_only;
    }
    if pending_passkey {
        local.passkey_only = !local.passkey_only;
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| {
            s.passkey_only = local.passkey_only;
        });
    }
    if pending_totp {
        local.totp_only = !local.totp_only;
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| {
            s.totp_only = local.totp_only;
        });
    }
    if pending_archived {
        app.vault_search = toggle_archived_token(&app.vault_search);
    }
    if pending_trash {
        app.vault_show_trash = !app.vault_show_trash;
    }
}

/// 搜索行：搜索框 + 文件夹 / 标签 / 账户 / 体检 / 排序下拉 + 方案 + 帮助；
/// 返回搜索框当前是否聚焦（用于列表键盘快捷键让位）。
pub(super) fn search_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>) -> bool {
    let mut local: VaultFilters =
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| s.clone());
    consume_pending_preset(ui, &mut local);

    // ===== 下拉选项聚合（签名一致时直接复用缓存，免每帧全量字符串聚合）=====
    let stamp = app
        .vault
        .as_ref()
        .map(super::vault_stamp)
        .unwrap_or_else(VaultStamp::empty);
    let (mut folder_opts, mut tag_opts, mut account_opts) = local
        .opts_cache
        .as_ref()
        .filter(|c| c.stamp == stamp)
        .map(|c| (c.folders.clone(), c.tags.clone(), c.accounts.clone()))
        .unwrap_or_else(|| {
            let mut folders = vec![("".to_owned(), "全部文件夹".to_owned())];
            let mut tags = vec![("".to_owned(), "全部标签".to_owned())];
            let mut accounts = vec![("".to_owned(), "全部账户".to_owned())];
            if let Some(vault) = app.vault.as_ref() {
                for f in &vault.folders {
                    folders.push((f.id.clone(), f.name.clone()));
                }
                let mut set: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
                for item in &vault.items {
                    for t in &item.tags {
                        set.insert(t.as_str());
                    }
                }
                for t in set {
                    tags.push((t.to_owned(), t.to_owned()));
                }
                for a in &vault.accounts {
                    accounts.push((a.id.clone(), a.label.clone()));
                }
            }
            (folders, tags, accounts)
        });
    local.opts_cache = Some(super::OptsCache {
        stamp,
        folders: folder_opts.clone(),
        tags: tag_opts.clone(),
        accounts: account_opts.clone(),
    });
    if let Some(first) = folder_opts.first_mut() { first.1 = tr("全部文件夹").to_owned(); }
    if let Some(first) = tag_opts.first_mut() { first.1 = tr("全部标签").to_owned(); }
    if let Some(first) = account_opts.first_mut() { first.1 = tr("全部账户").to_owned(); }
    // 当前值已不在选项中（标签被改 / 账户被删）→ 静默重置为「全部」。
    if !local.tag.is_empty() && !tag_opts.iter().any(|(v, _)| v == &local.tag) {
        local.tag.clear();
    }
    if !local.account.is_empty() && !account_opts.iter().any(|(v, _)| v == &local.account) {
        local.account.clear();
    }

    let mut folder_sel = app.vault_folder.clone().unwrap_or_default();
    let mut open_folder_mgr = false;
    let mut open_presets = false;
    let mut download_favicons = false;
    let mut cancel_favicons = false;
    if let Some(summary) = crate::favicons::take_batch_finished() {
        let title = if summary.cancelled {
            tr("已停止下载网站图标")
        } else {
            tr("网站图标下载完成")
        };
        let body = if is_en() {
            format!("New {} · Cached {} · Not found {}", summary.downloaded, summary.cached, summary.failed)
        } else {
            format!("新增 {} · 已有缓存 {} · 未找到 {}", summary.downloaded, summary.cached, summary.failed)
        };
        app.push_toast(
            if summary.cancelled {
                crate::toast_state::ToastTone::Info
            } else {
                crate::toast_state::ToastTone::Success
            },
            title,
            body,
        );
    }

    // 预计算补全候选 & 检查搜索框上帧焦点：聚焦态 ↑/↓ 切换高亮、Tab 采纳高亮项、Esc 清空搜索。
    let was_focused: bool = ui.local_mut("vault_search_focused", || false, |v| *v);
    let modal_open = crate::views::keyboard::any_modal_open(ui);
    let ac_items = super::search_ac::suggestions_for(app);
    let (mut ac_query, mut ac_idx) = ui.local_mut(
        "vault_search_ac",
        || (String::new(), 0_usize),
        |s| s.clone(),
    );
    if ac_query != app.vault_search || ac_items.is_empty() {
        ac_query = app.vault_search.clone();
        ac_idx = 0;
    } else if ac_idx >= ac_items.len() {
        ac_idx = ac_items.len() - 1;
    }
    if was_focused && !modal_open {
        if !ac_items.is_empty() && ui.take_key(cpui::Key::Down) {
            ac_idx = (ac_idx + 1) % ac_items.len();
        } else if !ac_items.is_empty() && ui.take_key(cpui::Key::Up) {
            ac_idx = ac_idx.checked_sub(1).unwrap_or(ac_items.len() - 1);
        } else if !ac_items.is_empty() && !ui.input().shift && ui.take_key(cpui::Key::Tab) {
            let pick = &ac_items[ac_idx];
            app.vault_search = super::search_ac::apply_suggestion(
                &app.vault_search,
                &pick.token,
                pick.complete,
            );
            ac_query = app.vault_search.clone();
            ac_idx = 0;
        } else if !app.vault_search.is_empty() && ui.take_key(cpui::Key::Escape) {
            app.vault_search.clear();
            ac_query.clear();
            ac_idx = 0;
        }
    }

    // ===== P1-12：工具栏拆两行——单行 11 个控件在 1000px 窗宽下溢出 =====
    // 第 1 行：充分拉伸的搜索框 + 清空 + 排序 + 升降序 + 语法帮助。
    let mut search_focused = false;
    let hk_f = crate::views::keyboard::key_hint("F");
    let search_tip = if is_en() {
        format!("Advanced syntax (AND combined, {hk_f} or / to focus, Tab accepts): user:alice, site:example.com, name:\"My Bank\", tag:dev, folder:work, type:login, email:, field:, attachment:, has:totp / has:attachment / has:passkey, is:fav / is:trash / is:archived / is:reprompt, -prefix to negate")
    } else {
        format!("高级语法（AND 组合，{hk_f} 或 / 聚焦，Tab 采纳补全）：user:alice、site:example.com、name:\"My Bank\"、tag:dev、folder:工作、type:login、email:、field:、attachment:、has:totp / has:attachment / has:passkey、is:fav / is:trash / is:archived / is:reprompt、-前缀取反")
    };
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        let muted = ui.theme().muted_foreground;
        ui.icon(IconName::Search).size(16).text_color(muted);
        let search_resp = ui
            .text_input(&mut app.vault_search)
            .placeholder(tr("搜索或 user: / site: / field: / -排除词 / is:archived …"))
            .tooltip(&search_tip)
            .w_fill()
            .response();
        if crate::views::keyboard::take_focus_vault_search() {
            ui.focus(&search_resp);
        }
        search_focused = search_resp.focused();
        if !app.vault_search.is_empty()
            && ui
                .button("")
                .ghost()
                .small()
                .icon_only()
                .icon(IconName::Close)
                .tooltip(tr("清空搜索（Esc）"))
                .clicked()
        {
            app.vault_search.clear();
        }
        // 排序：键下拉 + 升降序切换（P1-9）。
        ui.key("sort_key", |ui| {
            let mut key = super::vault_sort::SortKey::parse(&local.sort_key);
            let sort_opts = super::vault_sort::SortKey::OPTS.map(|(k, l)| (k, tr(l)));
            if ui.select(&mut key, &sort_opts).w(122).changed() {
                local.sort_key = key.key().to_owned();
            }
        });
        ui.key("sort_dir", |ui| {
            let label = if local.sort_desc { tr("降序") } else { tr("升序") };
            let icon = if local.sort_desc { IconName::ArrowDown } else { IconName::ArrowUp };
            if ui.button(label).small().outline().icon(icon).clicked() {
                local.sort_desc = !local.sort_desc;
            }
        });
        // 高级语法帮助。
        let help_on = local.help_open;
        let help_button = if help_on {
            ui.button(tr("收起语法")).small().primary()
        } else {
            ui.button(tr("语法帮助")).small().outline()
        };
        if help_button.icon(IconName::Help).clicked() {
            local.help_open = !local.help_open;
        }
    });

    // 第 2 行：体检 / 方案 / 文件夹管理 / 标签 / 账户 / 文件夹筛选——
    // `ui.flow` 可换行芯片条（窄窗自动折行，不再截断）。
    ui.flow().gap(8).children(|ui| {
        // 体检维度（P1-10：Watchtower 报告作为过滤维度）。
        let wt_opts: Vec<(String, String)> = WT_FILTERS
            .iter()
            .map(|(k, _, label)| (k.to_string(), tr(label).to_string()))
            .collect();
        ui.key("wt_filter", |ui| {
            ui.select(&mut local.wt_filter, &wt_opts).w(132).changed();
        });
        // 过滤方案（P1-10）：一键应用已保存组合；「…」打开管理弹窗。
        let presets = modals_presets::list(app);
        let mut preset_opts: Vec<(String, String)> =
            vec![(String::new(), tr("方案：无").to_owned())];
        preset_opts.extend(
            presets
                .iter()
                .map(|p| (p.name.clone(), if is_en() { format!("Preset: {}", p.name) } else { format!("方案：{}", p.name) })),
        );
        let mut preset_sel = String::new();
        ui.key("preset_sel", |ui| {
            if ui.select(&mut preset_sel, &preset_opts).w(148).changed()
                && !preset_sel.is_empty()
                && let Some(p) = presets.iter().find(|p| p.name == preset_sel)
            {
                let back = modals_presets::apply(app, p);
                local.tag = back.tag;
                local.account = back.account;
                local.passkey_only = back.passkey_only;
                local.totp_only = back.totp_only;
                local.wt_filter = back.wt_filter;
                local.sort_key = back.sort_key;
                local.sort_desc = back.sort_desc;
            }
        });
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Layers)
            .tooltip(tr("管理过滤方案（保存 / 应用 / 删除）"))
            .clicked()
        {
            open_presets = true;
        }
        // 文件夹管理入口（P1-7）。
        if ui
            .button(tr("文件夹"))
            .outline()
            .small()
            .icon(IconName::FolderOpen)
            .tooltip(tr("管理文件夹（新建 / 重命名 / 合并 / 删除）"))
            .clicked()
        {
            open_folder_mgr = true;
        }
        // 标签 / 账户下拉。
        ui.select(&mut local.tag, &tag_opts).w(110).changed();
        ui.select(&mut local.account, &account_opts).w(130).changed();
        // 文件夹筛选（容器闭包（非表格闭包）内可直接 `&mut app`）。
        if ui.select(&mut folder_sel, &folder_opts).w(130).changed() {
            app.vault_folder = if folder_sel.is_empty() {
                None
            } else {
                Some(folder_sel.clone())
            };
        }
        // 一键批量下载网站图标（位于「全部文件夹」右侧，后台执行并自动缓存）。
        if let Some(prog) = crate::favicons::batch_progress() {
            if ui
                .button(if is_en() { format!("Icons {}/{}", prog.done, prog.total) } else { format!("图标 {}/{}", prog.done, prog.total) })
                .outline()
                .small()
                .icon(IconName::Close)
                .tooltip(tr("正在后台下载网站图标，点击停止"))
                .clicked()
            {
                cancel_favicons = true;
            }
        } else if ui
            .button(tr("下载图标"))
            .outline()
            .small()
            .icon(IconName::Image)
            .tooltip(tr("联网为全部条目下载网站图标并缓存到本地（已缓存的自动跳过）"))
            .clicked()
        {
            download_favicons = true;
        }
        // 任意筛选生效时提供一键重置按钮。
        let any_filter = !app.vault_search.is_empty()
            || app.vault_filter_kind != ItemKindTag::All
            || app.vault_favorites_only
            || app.vault_show_trash
            || app.vault_folder.is_some()
            || !local.tag.is_empty()
            || !local.account.is_empty()
            || local.passkey_only
            || local.totp_only
            || !local.wt_filter.is_empty();
        if any_filter
            && ui
                .button(tr("重置筛选"))
                .ghost()
                .small()
                .icon(IconName::RotateCcw)
                .tooltip(tr("清空搜索词与全部筛选条件"))
                .clicked()
        {
            app.vault_search.clear();
            app.vault_filter_kind = ItemKindTag::All;
            app.vault_favorites_only = false;
            app.vault_show_trash = false;
            app.vault_folder = None;
            local.tag.clear();
            local.account.clear();
            local.passkey_only = false;
            local.totp_only = false;
            local.wt_filter.clear();
        }
    });

    if open_folder_mgr {
        ui.open_dialog(modals_folders::SHEET_ID);
    }
    if open_presets && !ui.is_dialog_open(modals_presets::DIALOG_ID) {
        ui.open_dialog(modals_presets::DIALOG_ID);
    }
    if cancel_favicons {
        crate::favicons::cancel_batch();
    } else if download_favicons {
        let hosts = app
            .vault
            .as_ref()
            .map(crate::favicons::collect_vault_hosts)
            .unwrap_or_default();
        if hosts.is_empty() {
            app.push_toast(
                crate::toast_state::ToastTone::Info,
                tr("没有可下载的网址"),
                tr("当前密码库中没有可抓取图标的公网 HTTP/HTTPS 站点"),
            );
        } else {
            if !app.cfg.display.favicon_enabled {
                app.cfg.display.favicon_enabled = true;
                app.save_cfg();
            }
            let total = hosts.len();
            if crate::favicons::start_batch(hosts, ui.waker()) > 0 {
                app.push_toast(
                    crate::toast_state::ToastTone::Info,
                    tr("开始下载网站图标"),
                    if is_en() { format!("Downloading icons for {total} sites in the background") } else { format!("共 {total} 个站点，后台下载中，图标将陆续显示") },
                );
            }
        }
    }

    // ===== 寄存当前过滤（过滤方案保存时快照用；每帧刷新）=====
    modals_presets::CURRENT.with(|c| {
        let mut reg = c.borrow_mut();
        reg.query = app.vault_search.clone();
        reg.tag = local.tag.clone();
        reg.account = local.account.clone();
        reg.passkey_only = local.passkey_only;
        reg.totp_only = local.totp_only;
        reg.wt_filter = local.wt_filter.clone();
        reg.sort_key = local.sort_key.clone();
        reg.sort_desc = local.sort_desc;
    });

    // ===== 实时过滤自动补全条（复用预计算结果）=====
    super::search_ac::render_bar(app, ui, &ac_items, ac_idx);

    // ===== 高级语法帮助面板 =====
    if local.help_open {
        let t = ui.theme();
        let (muted_bg, muted_border, radius) = (t.muted, t.border, t.radius);
        ui.container(
            Style::column()
                .w_fill()
                .p(12)
                .gap(4)
                .bg(muted_bg)
                .border(1, muted_border)
                .rounded(radius),
        )
        .children(|ui| {
            ui.text(tr("高级搜索语法（多条件 AND 组合；双引号可含空格值；- 前缀取反）"))
                .text_sm()
                .font_semibold();
            for line in [
                "user:alice          用户名子串（同 username:）",
                "url:example.com      任一 URL 子串（同 site: / domain:）",
                "name:\"My Bank\"      名称子串（同 title:；引号含空格）",
                "note:备忘            备注子串",
                "tag:dev              标签子串（可多值 AND）",
                "folder:工作          文件夹名或 ID 子串",
                "account:公司         账户名或 ID 子串",
                "email:alice          用户名或身份邮箱子串",
                "field:工号           自定义字段名或值子串",
                "attachment:合同      附件名子串",
                "type:login           login/card/…/bank/license/passport/gpg（或中文）",
                "has:totp has:attachment has:passkey   布尔限定",
                "is:fav is:trash is:archived is:reprompt   状态限定",
                "-关键词 -user:x -has:totp   否定前缀（取反）",
            ] {
                ui.text(tr(line)).text_sm().mono().muted();
            }
            ui.text(tr("普通关键词按空白拆分（每词都要命中）、大小写不敏感；未知前缀按普通关键词处理。"))
                .text_sm()
                .muted();
        });
    }

    // 写回局部状态、补全高亮与搜索框焦点态。
    ui.local_mut("vault_filter_local", VaultFilters::default, |s| *s = local);
    ui.local_mut("vault_search_ac", || (String::new(), 0_usize), |s| {
        *s = (ac_query, ac_idx);
    });
    ui.local_mut("vault_search_focused", || false, |v| *v = search_focused);
    search_focused
}

#[cfg(test)]
mod kpi_tests {
    use super::*;

    #[test]
    fn kpi_clicks_and_account_filter_queue_work() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let mut filters = VaultFilters::default();

        apply_kpi_click(&mut app, &mut filters, KpiClick::Favorites, false);
        assert!(app.vault_favorites_only && !app.vault_show_trash);

        apply_kpi_click(&mut app, &mut filters, KpiClick::Trash, false);
        assert!(app.vault_show_trash && !app.vault_favorites_only);

        apply_kpi_click(&mut app, &mut filters, KpiClick::Weak, false);
        assert!(!app.vault_show_trash && filters.wt_filter == "weak");
        apply_kpi_click(&mut app, &mut filters, KpiClick::Weak, false);
        assert!(filters.wt_filter.is_empty());

        app.vault_search = "gh".to_owned();
        app.vault_folder = Some("f1".to_owned());
        filters.tag = "dev".to_owned();
        filters.account = "a1".to_owned();
        apply_kpi_click(&mut app, &mut filters, KpiClick::All, false);
        assert!(app.vault_search.is_empty() && app.vault_folder.is_none());
        assert!(filters.tag.is_empty() && filters.account.is_empty());

        queue_account_filter("acct-1".to_owned());
        assert_eq!(take_account_filter().as_deref(), Some("acct-1"));
        assert!(take_account_filter().is_none());
    }
}

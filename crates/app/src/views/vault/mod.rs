//! 密码库主页：KPI 指标条、类型 / 收藏 / 回收站过滤胶囊、搜索条（文件夹 /
//! 标签 / 账户筛选下拉 + 高级语法帮助面板）、虚拟化条目表格与详情面板
//! （[`detail`]）；宽屏（≥1100px）时表格与详情左右分栏。
//!
//! 铁律（与 `views/mod.rs` 一致）：
//! - 表格 `.show()` 闭包内**严禁** `&mut app`：渲染数据在闭包外快照为
//!   [`RowView`]，行点击收集到 `pending_select`，退出闭包后统一派发；
//! - 循环内交互控件包 `ui.key(稳定 ID, ...)`。

use cpui::{Align, IconName, Style, TableColumn, Ui};

use keyvault_core::model::{ItemKindTag, Vault, VaultItem};

use crate::app::{KeyVaultApp, Tab};
use crate::i18n::{is_en, tr};
use crate::theme::{empty_state, fmt_rel_time};

mod attachments;
mod bulk;
// Wave 10 Track E：`open_url`（含 scheme/host 安全校验）供 quick_search /
// settings_desktop 复用（P2-22 / 更新检查下载页）。
pub(crate) mod detail;
mod detail_fields;
mod env_io;
mod pagination;
mod passkeys;
mod row_actions;
pub(crate) mod rows_cache;
mod search_ac;
mod vault_keys;
mod vault_sort;
mod vault_toolbar;

pub(crate) use attachments::clear_preview;
pub(crate) use attachments::preview as attachments_preview;
pub(crate) use detail::DetailJump;
pub(crate) use detail::render as render_detail;
pub(crate) use row_actions::open_duplicate;
pub(crate) use row_actions::toggle_favorite_and_save;
pub(crate) use rows_cache::clear_rows_cache;
pub(crate) use vault_toolbar::queue_account_filter;
use pagination::PageState;
use row_actions::RowAction;
use rows_cache::{RowView, RowsCacheKey};
// P0-4：reprompt 门控公共辅助与延迟动作出口（模块内部定义，供
// `modals_reprompt::execute` 与 `quick_search`（Track 3 接线）跨模块复用）。
pub(crate) use bulk::export_selected_json;
pub(crate) use detail_fields::copy_expanding;
pub(crate) use detail_fields::needs_reprompt;

/// 类型过滤候选（含「全部」与 Wave 10 四个新类型）。
const KINDS: [ItemKindTag; 11] = [
    ItemKindTag::All,
    ItemKindTag::Login,
    ItemKindTag::Card,
    ItemKindTag::Identity,
    ItemKindTag::Note,
    ItemKindTag::SshKey,
    ItemKindTag::Env,
    ItemKindTag::BankAccount,
    ItemKindTag::DriversLicense,
    ItemKindTag::Passport,
    ItemKindTag::GpgKey,
];

/// 密码库主页渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // Wave 8：删除解锁态 `pick_vault_file` 轮询器——解锁态无法打开该
    // 对话框（仅锁定页可改库路径），每帧空轮询纯属浪费。

    // 切库后若残留的 `vault_folder` 不在新库文件夹列表内，立即复位避免空白过滤视图。
    let stale_folder = app.vault_folder.as_deref().is_some_and(|fid| {
        app.vault
            .as_ref()
            .is_some_and(|v| !v.folders.iter().any(|f| f.id == fid))
    });
    if stale_folder {
        app.vault_folder = None;
    }

    // 解锁态保护：壳层只在解锁态调用本页，理论上不会为空。
    let Some(vault) = app.vault.as_ref() else {
        empty_state(
            ui,
            IconName::FolderOpen,
            tr("保险库未打开"),
            tr("解锁后即可浏览全部条目"),
        );
        return;
    };

    // ===== P1-7：批量选中集合读写统一提升到 render 外层作用域 =====
    // 此前 `item_table` 内层读写 `vault_bulk_sel`：窄屏时 parent 恰好与
    // `bulk::action_bar` 一致，但宽屏（≥1100px）分栏的表格渲染嵌在
    // `ui.row().children` 闭包内——落到**另一个**局部槽，批量勾选与操作
    // 栏互不相见（勾选失灵）。现读写全部收在 render 体同一层级。
    let existing: std::collections::HashSet<&str> =
        vault.items.iter().map(|item| item.id.as_str()).collect();
    let mut bulk_sel: Vec<String> =
        ui.local_mut("vault_bulk_sel", Vec::<String>::new, |sel| {
        // 每帧清理已不存在的条目 ID（条目被删除 / 替换后自动失效）。
        sel.retain(|id| existing.contains(id.as_str()));
        sel.clone()
    });

    // ===== 数据快照（所有闭包渲染只用本地数据，交互延迟派发） =====
    let t = ui.theme();
    let row_h = t.row_height;
    let muted_fg = t.muted_foreground;
    let accent = t.accent;
    let danger = t.danger;

    let kpis = rows_cache::kpi_snapshot(vault, app.wt_report.as_ref());
    // 标签 / 账户下拉与分页状态（均在 render 最外层 local_mut 承载，宽窄屏共享同槽）。
    let mut pickers: VaultFilters =
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| s.clone());
    // 消费侧边栏快捷磁贴跳转指令，同层写回。
    if let Some(qv) = rows_cache::take_quick_view() {
        app.vault_show_trash = false;
        app.vault_filter_kind = ItemKindTag::All;
        app.vault_folder = None;
        pickers.wt_filter.clear();
        app.vault_favorites_only = qv == rows_cache::QuickView::Favorites;
        pickers.passkey_only = qv == rows_cache::QuickView::Passkeys;
        pickers.totp_only = false;
        let snapshot = pickers.clone();
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| *s = snapshot);
    }
    // 消费跨视图（账户页）跳转的账户筛选请求，同层写回。
    if let Some(acct_id) = vault_toolbar::take_account_filter() {
        pickers.account = acct_id;
        app.vault_show_trash = false;
        app.vault_favorites_only = false;
        app.vault_filter_kind = ItemKindTag::All;
        let snapshot = pickers.clone();
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| *s = snapshot);
    }
    let mut page_state: PageState =
        ui.local_mut("vault_page_state", PageState::default, |s| s.clone());
    let fav_enabled = app.cfg.display.favicon_enabled;
    let cache_key = RowsCacheKey {
        vault_rev: app.vault_rev,
        lock_epoch: app.lock_epoch,
        search: app.vault_search.clone(),
        filter_kind: app.vault_filter_kind,
        favorites_only: app.vault_favorites_only,
        show_trash: app.vault_show_trash,
        folder: app.vault_folder.clone(),
        tag: pickers.tag.clone(),
        account: pickers.account.clone(),
        passkey_only: pickers.passkey_only,
        totp_only: pickers.totp_only,
        wt_filter: pickers.wt_filter.clone(),
        sort_key: pickers.sort_key.clone(),
        sort_desc: pickers.sort_desc,
        wt_stamp: app.wt_report.as_ref().map(|r| {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            for f in &r.findings {
                (f.item_id.as_str(), std::mem::discriminant(&f.check)).hash(&mut h);
            }
            (r.findings.len(), r.score, h.finish())
        }),
        minute_bucket: chrono::Utc::now().timestamp().div_euclid(60),
        fav_enabled,
        fav_epoch: crate::favicons::epoch(),
        is_en: crate::i18n::is_en(),
        colors: (muted_fg, accent, danger),
    };
    let cached = if let Some(cached) = rows_cache::get(&cache_key) {
        cached
    } else {
        // 条目索引：单次 O(N) 建 `HashMap`，仅缓存未命中时构建。
        let by_id: std::collections::HashMap<&str, &VaultItem> = vault
            .items
            .iter()
            .map(|item| (item.id.as_str(), item))
            .collect();
        let mut ids = if pickers.tag.is_empty()
            && pickers.account.is_empty()
            && !pickers.passkey_only
            && !pickers.totp_only
            && pickers.wt_filter.is_empty()
        {
            app.filtered_item_ids()
        } else if pickers.passkey_only {
            let stamp = vault_stamp(vault);
            let pk_ids = ui.local_mut(
                "vault_passkey_ids_cache",
                || (VaultStamp::empty(), std::collections::HashSet::<String>::new()),
                |(cached_stamp, set)| {
                    if *cached_stamp != stamp {
                        *cached_stamp = stamp;
                        *set = compute_passkey_item_ids(vault);
                    }
                    set.clone()
                },
            );
            filtered_with_pickers_cached(app, vault, &pickers, &by_id, Some(&pk_ids))
        } else {
            filtered_with_pickers_cached(app, vault, &pickers, &by_id, None)
        };
        // 原地排序并复用强度档缓存（零 HashMap clone/回写）。
        let sort_key = vault_sort::SortKey::parse(&pickers.sort_key);
        let strength_stamp = vault_stamp(vault);
        ui.local_mut(
            "vault_strength_cache",
            || (VaultStamp::empty(), std::collections::HashMap::<String, u8>::new()),
            |(cached, m): &mut (VaultStamp, std::collections::HashMap<String, u8>)| {
                if *cached != strength_stamp {
                    *cached = strength_stamp;
                    m.clear();
                }
                vault_sort::sort_ids(vault, &by_id, &mut ids, sort_key, pickers.sort_desc, m);
            },
        );
        let waker = ui.waker();
        let built = rows_cache::CachedRows {
            rows: std::sync::Arc::new(
            ids.iter()
                .filter_map(|id| {
                    let item = *by_id.get(id.as_str())?;
                    Some(RowView {
                        id: id.clone(),
                        name: item.name.clone(),
                        icon: rows_cache::kind_icon(item.kind_tag()),
                        icon_color: if item.deleted { danger } else { muted_fg },
                        favicon: crate::brand_icons::resolve_icon(app, item, waker.clone()),
                        kind_label: item.kind_tag().label(),
                        username: if item.username.is_empty() {
                            "—".to_owned()
                        } else {
                            item.username.clone()
                        },
                        url: item.primary_url().unwrap_or("—").to_owned(),
                        has_username: !item.username.is_empty(),
                        has_password: !item.password.as_str().is_empty(),
                        has_totp: item.has_totp(),
                        favorite: item.favorite,
                        reprompt: item.reprompt,
                        star_color: if item.favorite { accent } else { muted_fg },
                        updated: fmt_rel_time(item.updated_at),
                        deleted: item.deleted,
                    })
                })
                .collect(),
            ),
            highlight_terms: rows_cache::highlight_terms(&cache_key.search),
        };
        rows_cache::put(cache_key, built.clone());
        built
    };
    let rows = cached.rows;
    let highlight_terms = cached.highlight_terms;

    let filters_active = !app.vault_search.is_empty()
        || app.vault_filter_kind != ItemKindTag::All
        || app.vault_favorites_only
        || app.vault_folder.is_some()
        || !pickers.tag.is_empty()
        || !pickers.account.is_empty()
        || pickers.passkey_only
        || pickers.totp_only
        || !pickers.wt_filter.is_empty();
    let show_trash = app.vault_show_trash;
    // 分页签名刻意不含 `vault_rev`：编辑/收藏/恢复不会重置当前页码。
    let filter_sig = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        app.lock_epoch.hash(&mut h);
        app.vault_search.hash(&mut h);
        std::mem::discriminant(&app.vault_filter_kind).hash(&mut h);
        app.vault_favorites_only.hash(&mut h);
        app.vault_show_trash.hash(&mut h);
        app.vault_folder.hash(&mut h);
        pickers.tag.hash(&mut h);
        pickers.account.hash(&mut h);
        pickers.passkey_only.hash(&mut h);
        pickers.totp_only.hash(&mut h);
        pickers.wt_filter.hash(&mut h);
        pickers.sort_key.hash(&mut h);
        pickers.sort_desc.hash(&mut h);
        h.finish()
    };
    let page_range = pagination::reconcile(&mut page_state, rows.len(), filter_sig);
    let page_rows: &[RowView] = &rows[page_range.clone()];
    let page_ids: Vec<&str> = page_rows.iter().map(|r| r.id.as_str()).collect();
    let all_ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();

    // ===== 可点击 KPI 指标条 =====
    let weak_zero = kpis.weak == "0";
    if let Some(click) = vault_toolbar::render_kpi_strip(
        app,
        ui,
        &kpis.total,
        &kpis.favorites,
        &kpis.trash,
        &kpis.weak,
        &pickers.wt_filter,
    ) {
        vault_toolbar::apply_kpi_click(app, &mut pickers, click, weak_zero);
        let snapshot = pickers.clone();
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| *s = snapshot);
    }

    // ===== 同步冲突提示横幅（队列非空时展示） =====
    let conflict_n = app.sync_conflicts.queue.len();
    if conflict_n > 0 {
        let (bg, bd, rad, warn) = (t.warning.alpha(0.10), t.warning.alpha(0.45), t.radius, t.warning);
        ui.container(
            Style::row().w_fill().px(12).py(8).gap(10).items_center().bg(bg).border(1, bd).rounded(rad),
        )
        .children(|ui| {
            ui.icon(IconName::Warning).size(16).text_color(warn);
            ui.text(if is_en() {
                format!("{conflict_n} sync conflicts require attention")
            } else {
                format!("检测到 {conflict_n} 条同步冲突待处理")
            })
                .text_sm()
                .font_semibold()
                .w_fill()
                .truncate();
            if ui.button(tr("立即处理")).primary().small().clicked() {
                app.sync_conflicts.open = true;
            }
        });
    }

    // ===== 过滤胶囊行 =====
    vault_toolbar::chips_row(app, ui);

    // ===== 搜索 + 过滤 / 排序 / 方案工具栏 =====
    let search_focused = vault_toolbar::search_row(app, ui);

    // ===== 批量操作栏（Wave 4：选中为空时整体不渲染） =====
    bulk::action_bar(app, ui, &mut bulk_sel, &page_ids, &all_ids);

    // ===== 回收站模式提示 =====
    if show_trash {
        ui.alert(tr("正在查看回收站；条目可在详情面板恢复或彻底删除。"))
            .title(tr("回收站模式"))
            .warning();
    }

    let mut jump_focused = false;
    let mut detail_jump: Option<detail::DetailJump> = None;
    if rows.is_empty() {
        if show_trash {
            empty_state(
                ui,
                IconName::Trash,
                tr("回收站是空的"),
                tr("删除的条目会先进入这里，可随时恢复"),
            );
        } else if filters_active {
            empty_state(
                ui,
                IconName::Filter,
                tr("没有符合条件的条目"),
                tr("调整搜索词或过滤器再试试"),
            );
        } else {
            empty_state(
                ui,
                IconName::FolderOpen,
                tr("密码库为空"),
                tr("新建第一个条目，或从其他密码管理工具导入"),
            );
            // 空库快捷操作引导：新建条目 / 跳账户页导入。
            ui.row().gap(10).justify_center().children(|ui| {
                if ui
                    .button(tr("新建条目"))
                    .primary()
                    .small()
                    .icon(IconName::Plus)
                    .clicked()
                {
                    app.open_edit(None);
                }
                if ui
                    .button(tr("导入已有库"))
                    .outline()
                    .small()
                    .icon(IconName::Download)
                    .clicked()
                {
                    app.tab = Tab::Accounts;
                }
            });
        }
    } else {
        // 统一父级层级（始终在 row -> column 内），避免首次点击选中切入宽屏分栏时 ui.table Id 变化导致双击失效。
        let split_open = app.vault_selected.is_some() && ui.available_width() >= 1100.0;
        ui.row().w_fill().gap(14).children(|ui| {
            ui.column().w_fill().gap(8).children(|ui| {
                item_table_hl(app, ui, page_rows, row_h, split_open, &mut bulk_sel, &highlight_terms);
                jump_focused = pagination::render_bar(ui, &mut page_state, rows.len(), &page_range, &page_ids, &mut bulk_sel);
            });
            if split_open {
                ui.column().w(430).children(|ui| detail::render(app, ui, &mut detail_jump));
            }
        });
        if !split_open && app.vault_selected.is_some() {
            detail::render(app, ui, &mut detail_jump);
        }
    }
    if let Some(jump) = detail_jump {
        app.vault_show_trash = false;
        match jump {
            detail::DetailJump::Tag(tag) => pickers.tag = tag,
            detail::DetailJump::Folder(fid) => app.vault_folder = Some(fid),
            detail::DetailJump::Account(aid) => pickers.account = aid,
        }
        let snapshot = pickers.clone();
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| *s = snapshot);
    }
    vault_keys::handle(app, ui, &all_ids, &mut page_state, &mut bulk_sel, search_focused || jump_focused);
    crate::views::keyboard::set_vault_text_editing(search_focused || jump_focused);
    ui.local_mut("vault_bulk_sel", Vec::new, |s| *s = bulk_sel);
    ui.local_mut("vault_page_state", PageState::default, |s| *s = page_state);
}

/// 条目表格（全宽 8 列 / 分栏 5 列：多选 / 名称 / 类型 / 用户名 / URL / 收藏 / 更新 / 操作）。
///
/// 延迟收集铁律：`.show()` 闭包内严禁 `&mut app`，所有行交互收集为
/// [`RowAction`] 后在闭包外统一经 [`row_actions::dispatch`] 执行。
#[cfg(test)]
fn item_table(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    rows: &[RowView],
    row_h: f32,
    split_open: bool,
    bulk_sel: &mut Vec<String>,
) {
    item_table_hl(app, ui, rows, row_h, split_open, bulk_sel, &[]);
}

fn item_table_hl(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    rows: &[RowView],
    row_h: f32,
    split_open: bool,
    bulk_sel: &mut Vec<String>,
    highlight_terms: &[String],
) {
    let cols_full = [
        TableColumn::new("").w(34).align(Align::Center),
        TableColumn::new(tr("名称")).w_fill(),
        TableColumn::new(tr("类型")).w(72),
        TableColumn::new(tr("用户名")).w(122),
        TableColumn::new("URL").w(150),
        TableColumn::new(tr("验证码")).w(136),
        TableColumn::new(tr("收藏")).w(42).align(Align::Center),
        TableColumn::new(tr("更新")).w(80),
        TableColumn::new(tr("操作")).w(126).align(Align::Center),
    ];
    let cols_split = [
        TableColumn::new("").w(34).align(Align::Center),
        TableColumn::new(tr("名称")).w_fill(),
        TableColumn::new(tr("用户名")).w(108),
        TableColumn::new(tr("收藏")).w(40).align(Align::Center),
        TableColumn::new(tr("操作")).w(148).align(Align::Center),
    ];
    let cols: &[TableColumn] = if split_open { &cols_split } else { &cols_full };
    let table_h = ((rows.len() as f32) * row_h + 40.0).clamp(220.0, 340.0);
    let page_keys: Vec<(&str, bool, bool)> = rows.iter().map(|r| (r.id.as_str(), r.has_totp, r.reprompt)).collect();
    let page_totps = crate::views::totp_ring::compute_page_totps(app.vault.as_ref(), &page_keys);

    let selected_id = app.vault_selected.clone();
    let mut row_selected = selected_id
        .as_deref()
        .and_then(|sel| rows.iter().position(|r| r.id == sel));
    let row_selected_before = row_selected;
    let (fg, muted_fg, accent) = (ui.theme().foreground, ui.theme().muted_foreground, ui.theme().accent);
    let selected_set: std::collections::HashSet<&str> = bulk_sel.iter().map(String::as_str).collect();
    let checked: Vec<bool> = rows.iter().map(|r| selected_set.contains(r.id.as_str())).collect();
    let mut pending_action: Option<RowAction> = None;
    let table = ui
        .table(cols, rows.len())
        .h(table_h)
        .row_height(row_h)
        .striped()
        .selected(&mut row_selected)
        .show(|row, idx| {
            let r = &rows[idx];
            let is_selected = selected_id.as_deref() == Some(r.id.as_str());
            if r.deleted { row.tooltip(tr("回收站条目 · 可快捷恢复")); }
            row.cell(|ui| {
                if bulk::checkbox(ui, &r.id, checked[idx]) != checked[idx] {
                    pending_action = Some(RowAction::ToggleBulk(r.id.clone()));
                }
            });
            // 可激活表格行内严禁使用 children_with_response / .selectable()，交由 Kind::Row 统一命中悬停、选中与双击/Enter。
            row.cell(|ui| {
                ui.key(("row_sel", r.id.as_str()), |ui| {
                    ui.row().w_fill().gap(7).items_center().children(|ui| {
                        if is_selected {
                            ui.container(Style::row().w(3).h(14).rounded(999).bg(accent)).children(|_| {});
                        }
                        if let Some(bmp) = &r.favicon {
                            ui.image(bmp.as_ref()).size(16, 16);
                        } else {
                            ui.icon(r.icon).size(14).text_color(r.icon_color);
                        }
                        rows_cache::render_highlighted(ui, r.name.as_str(), highlight_terms, fg, accent, false, is_selected);
                    });
                });
            });
        if !split_open {
            row.text(tr(r.kind_label)).text_sm().muted();
        }
        row.cell(|ui| rows_cache::render_highlighted(ui, r.username.as_str(), highlight_terms, fg, accent, false, false));
        if !split_open {
            row.cell(|ui| rows_cache::render_highlighted(ui, r.url.as_str(), highlight_terms, muted_fg, accent, true, false));
            row.cell(|ui| {
                if let Some((ref code, rem, period)) = page_totps[idx] {
                    let cc = crate::views::totp_ring::code_color(&ui.theme(), rem);
                    ui.key(("row_totp", r.id.as_str()), |ui| {
                        ui.row().w_fill().gap(4).items_center().children(|ui| {
                            ui.text(code.as_str()).text_size(12).mono().text_color(cc).truncate();
                            crate::views::totp_ring::render_ring(ui, rem, period, 22.0);
                            if ui.button("").ghost().small().icon_only().icon(IconName::Copy).tooltip(tr("复制验证码")).clicked() {
                                pending_action = Some(RowAction::CopyTotp { id: r.id.clone(), reprompt: r.reprompt });
                            }
                        });
                    });
                } else {
                    ui.text("—").text_sm().muted();
                }
            });
        }
        row.cell(|ui| {
            ui.key(("row_star", r.id.as_str()), |ui| {
                let tip = if r.favorite { tr("取消收藏") } else { tr("加入收藏") };
                let (_, resp) = ui
                    .container(Style::row().p(4).rounded(4))
                    .children_with_response(|ui| {
                        ui.icon(IconName::Star).size(14).text_color(r.star_color);
                    });
                ui.tooltip(&resp, tip);
                if resp.clicked() {
                    pending_action = Some(RowAction::ToggleFavorite(r.id.clone()));
                }
            });
        });
        if !split_open {
            row.text(r.updated.as_str()).text_sm().muted();
        }
        row.cell(|ui| {
            ui.row().gap(2).items_center().justify_center().children(|ui| {
                ui.key(("row_edit", r.id.as_str()), |ui| {
                    if ui.button("").ghost().small().icon_only().icon(IconName::Edit).tooltip(tr("编辑条目")).clicked() {
                        pending_action = Some(RowAction::Edit { id: r.id.clone(), reprompt: r.reprompt });
                    }
                });
                ui.key(("row_cp_user", r.id.as_str()), |ui| {
                    if ui.button("").ghost().small().icon_only().icon(IconName::User).tooltip(tr("复制用户名")).disabled(!r.has_username).clicked() {
                        pending_action = Some(RowAction::CopyUsername(r.id.clone()));
                    }
                });
                ui.key(("row_cp_pw", r.id.as_str()), |ui| {
                    if ui.button("").ghost().small().icon_only().icon(IconName::Key).tooltip(tr("复制密码")).disabled(!r.has_password).clicked() {
                        pending_action = Some(RowAction::CopyPassword { id: r.id.clone(), reprompt: r.reprompt });
                    }
                });
                if split_open && r.has_totp {
                    ui.key(("row_cp_totp", r.id.as_str()), |ui| {
                        if ui.button("").ghost().small().icon_only().icon(IconName::Clock).tooltip(tr("复制验证码")).clicked() {
                            pending_action = Some(RowAction::CopyTotp { id: r.id.clone(), reprompt: r.reprompt });
                        }
                    });
                }
                ui.key(("row_del", r.id.as_str()), |ui| {
                    let (icon, tip) = if r.deleted { (IconName::Refresh, tr("恢复条目")) } else { (IconName::Trash, tr("移入回收站")) };
                    if ui.button("").ghost().small().icon_only().icon(icon).tooltip(tip).clicked() {
                        pending_action = Some(if r.deleted { RowAction::Restore(r.id.clone()) } else { RowAction::Trash(r.id.clone()) });
                    }
                });
            });
        });
    });
    if let Some(action) = pending_action {
        row_actions::dispatch(app, ui, action, bulk_sel);
    } else if let Some(idx) = table.activated()
        && let Some(r) = rows.get(idx)
    {
        if app.vault_selected.as_deref() != Some(r.id.as_str()) {
            app.vault_selected = Some(r.id.clone());
            app.set_reveal_pw(false);
        }
        if !r.deleted {
            row_actions::dispatch(
                app,
                ui,
                RowAction::Edit { id: r.id.clone(), reprompt: r.reprompt },
                bulk_sel,
            );
        }
    } else if row_selected != row_selected_before
        && let Some(idx) = row_selected
        && let Some(r) = rows.get(idx)
    {
        row_actions::dispatch(app, ui, RowAction::Select(r.id.clone()), bulk_sel);
    }
}

/// 搜索行筛选下拉的跨帧局部状态（`ui.local_mut("vault_filter_local")`；
/// 不进 app.rs——过滤接线见 [`filtered_with_pickers`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct VaultFilters {
    /// 标签筛选（`""` = 全部；值 = 完整标签名，`SearchFilter.tag` 精确包含语义）。
    tag: String,
    /// 账户筛选（`""` = 全部；值 = 账户 ID，`SearchFilter.account` 精确匹配语义）。
    account: String,
    /// 仅显示含 Passkey 的条目。
    passkey_only: bool,
    /// 仅显示含 TOTP 动态验证码的条目。
    totp_only: bool,
    /// 高级语法帮助面板是否展开。
    help_open: bool,
    /// Watchtower 体检维度 key（`""` = 不限；见 `vault_toolbar::WT_FILTERS`）。
    wt_filter: String,
    /// 排序键（`vault_sort::SortKey` 持久化名；空 = 默认 updated）。
    sort_key: String,
    /// 降序（默认 `true`，与 `app.rs::filtered_item_ids` 既有排序一致）。
    sort_desc: bool,
    /// 下拉选项聚合缓存（签名一致时复用，见 [`vault_stamp`]）。
    opts_cache: Option<OptsCache>,
}

impl Default for VaultFilters {
    fn default() -> Self {
        Self {
            tag: String::new(),
            account: String::new(),
            passkey_only: false,
            totp_only: false,
            help_open: false,
            wt_filter: String::new(),
            sort_key: "updated".to_owned(),
            sort_desc: true,
            opts_cache: None,
        }
    }
}

/// 保险库内容签名（含文件夹名、账户标签/更新时间与 Passkey 摘要）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VaultStamp {
    items_len: usize,
    deleted: usize,
    max_updated: i64,
    folders_len: usize,
    accounts_len: usize,
    passkeys_len: usize,
    meta_hash: u64,
}

impl VaultStamp {
    const fn empty() -> Self {
        Self { items_len: 0, deleted: 0, max_updated: i64::MIN, folders_len: 0, accounts_len: 0, passkeys_len: 0, meta_hash: 0 }
    }
}

/// 计算保险库签名：重命名文件夹/账户或增删改 Passkey 也会推进签名。
fn vault_stamp(vault: &Vault) -> VaultStamp {
    use std::hash::{Hash, Hasher};
    let (mut deleted, mut max_updated) = (0_usize, i64::MIN);
    for item in &vault.items {
        if item.deleted { deleted += 1; }
        max_updated = max_updated.max(item.updated_at.timestamp_micros());
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for f in &vault.folders { (f.id.as_str(), f.name.as_str()).hash(&mut hasher); }
    for a in &vault.accounts { (a.id.as_str(), a.label.as_str(), a.updated_at.timestamp_micros()).hash(&mut hasher); }
    for pk in &vault.passkeys { (pk.id.as_str(), pk.rp_id.as_str()).hash(&mut hasher); }
    VaultStamp {
        items_len: vault.items.len(),
        deleted,
        max_updated,
        folders_len: vault.folders.len(),
        accounts_len: vault.accounts.len(),
        passkeys_len: vault.passkeys.len(),
        meta_hash: hasher.finish(),
    }
}

/// 下拉选项聚合缓存（按 [`VaultStamp`] 失效，避免每帧字符串聚合）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct OptsCache {
    stamp: VaultStamp,
    folders: Vec<(String, String)>,
    tags: Vec<(String, String)>,
    accounts: Vec<(String, String)>,
}

/// 判定条目是否关联 Passkey（`passkey://` URL、匹配 RP ID 或 `"passkey"` 字段）。
fn item_has_passkey(vault: &Vault, item: &VaultItem) -> bool {
    item.urls.iter().any(|url| {
        url.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("passkey://"))
            || vault
                .passkeys
                .iter()
                .any(|pk| keyvault_core::passkeys::rp_id_matches(&pk.rp_id, url))
    }) || item.fields.iter().any(|f| f.label == "passkey")
}

/// 预计算包含 Passkey 的条目 ID 集合（按 `VaultStamp` 缓存，纯重绘零 `Url::parse`）。
fn compute_passkey_item_ids(vault: &Vault) -> std::collections::HashSet<String> {
    vault
        .items
        .iter()
        .filter(|item| item_has_passkey(vault, item))
        .map(|item| item.id.clone())
        .collect()
}

/// 统计未删除且关联 Passkey 的条目数量（与侧栏磁贴点击后的 `passkey_only` 过滤严格同源）。
pub(crate) fn count_active_passkey_items(vault: &Vault) -> usize {
    vault
        .items
        .iter()
        .filter(|item| !item.deleted && item_has_passkey(vault, item))
        .count()
}

/// 在 `app.filtered_item_ids()` 之上叠加标签 / 账户 / Passkey / TOTP 过滤（保持原排序）。
fn filtered_with_pickers_cached(
    app: &KeyVaultApp,
    vault: &Vault,
    pickers: &VaultFilters,
    by_id: &std::collections::HashMap<&str, &VaultItem>,
    passkey_ids: Option<&std::collections::HashSet<String>>,
) -> Vec<String> {
    // 体检维度命中集（P1-10：Watchtower 报告映射为过滤维度；单次预计算）。
    let wt_ids: Option<std::collections::HashSet<String>> =
        vault_toolbar::wt_check(&pickers.wt_filter).map(|check| {
            app.wt_report
                .as_ref()
                .map(|r| r.affected_ids(check).into_iter().collect())
                .unwrap_or_default()
        });
    app.filtered_item_ids()
        .into_iter()
        .filter(|id| {
            by_id.get(id.as_str()).is_some_and(|item| {
                let has_pk = !pickers.passkey_only
                    || passkey_ids
                        .map(|set| set.contains(id.as_str()))
                        .unwrap_or_else(|| item_has_passkey(vault, item));
                (pickers.tag.is_empty() || item.tags.iter().any(|t| t == &pickers.tag))
                    && (pickers.account.is_empty() || item.account_id == pickers.account)
                    && has_pk
                    && (!pickers.totp_only || item.has_totp())
                    && wt_ids
                        .as_ref()
                        .is_none_or(|set| set.contains(id.as_str()))
            })
        })
        .collect()
}

#[cfg(test)]
fn filtered_with_pickers(
    app: &KeyVaultApp,
    vault: &Vault,
    pickers: &VaultFilters,
    by_id: &std::collections::HashMap<&str, &VaultItem>,
) -> Vec<String> {
    filtered_with_pickers_cached(app, vault, pickers, by_id, None)
}

#[cfg(test)]
mod tests;

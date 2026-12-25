//! 密码库主页：KPI 指标条、类型 / 收藏 / 回收站过滤胶囊、搜索与文件夹筛选、
//! 虚拟化条目表格与详情面板（[`detail`]）。
//!
//! 铁律（与 `views/mod.rs` 一致）：
//! - 表格 `.show()` 闭包内**严禁** `&mut app`：渲染数据在闭包外快照为
//!   [`RowView`]，行点击收集到 `pending_select`，退出闭包后统一派发；
//! - `pick_vault_file` 文件对话框结果在 `render()` 顶部每帧无条件轮询；
//! - 循环内交互控件包 `ui.key(稳定 ID, ...)`。

use cpui::{Align, Color, IconName, TableColumn, Tone, Ui};

use keyvault_core::model::{ItemKindTag, Vault, VaultItem};
use keyvault_core::watchtower::Check;

use crate::app::KeyVaultApp;
use crate::theme::{empty_state, fmt_rel_time, stat_card};

mod attachments;
mod bulk;
mod detail;

/// 类型过滤候选（含「全部」）。
const KINDS: [ItemKindTag; 7] = [
    ItemKindTag::All,
    ItemKindTag::Login,
    ItemKindTag::Card,
    ItemKindTag::Identity,
    ItemKindTag::Note,
    ItemKindTag::SshKey,
    ItemKindTag::Env,
];

/// 密码库主页渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 每帧无条件轮询文件对话框（与锁定页共用 key）。
    if let Some(paths) = ui.file_dialog_result("pick_vault_file")
        && let Some(p) = paths.first() {
            app.vault_path = p.clone();
            app.first_run = false;
            app.lock_error = None;
        }

    // 解锁态保护：壳层只在解锁态调用本页，理论上不会为空。
    let Some(vault) = app.vault.as_ref() else {
        empty_state(
            ui,
            IconName::FolderOpen,
            "保险库未打开",
            "解锁后即可浏览全部条目",
        );
        return;
    };

    // ===== 数据快照（所有闭包渲染只用本地数据，交互延迟派发） =====
    let t = ui.theme();
    let row_h = t.row_height;
    let muted_fg = t.muted_foreground;
    let accent = t.accent;
    let danger = t.danger;

    let kpis = kpi_snapshot(vault, app.wt_report.as_ref());
    let ids = app.filtered_item_ids();
    // 条目索引：单次 O(N) 建 `HashMap`，替代逐条 `app.item()` 的 O(N²) 线性查找。
    let by_id: std::collections::HashMap<&str, &VaultItem> = vault
        .items
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    let rows: Vec<RowView> = ids
        .iter()
        .filter_map(|id| {
            // 同帧内 `filtered_item_ids` 与保险库状态一致，缺项静默跳过。
            let item = *by_id.get(id.as_str())?;
            Some(RowView {
                id: id.clone(),
                name: item.name.clone(),
                icon: kind_icon(item.kind_tag()),
                icon_color: if item.deleted { danger } else { muted_fg },
                kind_label: item.kind_tag().label(),
                username: if item.username.is_empty() {
                    "—".to_owned()
                } else {
                    item.username.clone()
                },
                url: item.primary_url().unwrap_or("—").to_owned(),
                star_color: if item.favorite { accent } else { muted_fg },
                updated: fmt_rel_time(item.updated_at),
                deleted: item.deleted,
            })
        })
        .collect();

    let filters_active = !app.vault_search.is_empty()
        || app.vault_filter_kind != ItemKindTag::All
        || app.vault_favorites_only
        || app.vault_folder.is_some();
    let show_trash = app.vault_show_trash;

    // ===== KPI 指标条 =====
    ui.row().w_fill().gap(12).children(|ui| {
        stat_card(
            ui,
            IconName::ShieldCheck,
            "条目总数",
            &kpis.total,
            "全部类型 · 跨账户",
            Tone::Accent,
        );
        stat_card(
            ui,
            IconName::Star,
            "收藏",
            &kpis.favorites,
            "常用快速访问",
            Tone::Warning,
        );
        stat_card(
            ui,
            IconName::Trash,
            "回收站",
            &kpis.trash,
            "可恢复 / 可彻底删除",
            Tone::Neutral,
        );
        stat_card(
            ui,
            IconName::Warning,
            "弱密码",
            &kpis.weak,
            "zxcvbn 检出",
            Tone::Danger,
        );
    });

    // ===== 过滤胶囊行 =====
    chips_row(app, ui);

    // ===== 搜索 + 文件夹筛选行 =====
    search_row(app, ui);

    // ===== 批量操作栏（Wave 4：选中为空时整体不渲染） =====
    bulk::action_bar(app, ui);

    // ===== 回收站模式提示 =====
    if show_trash {
        ui.alert("正在查看回收站；条目可在详情面板恢复或彻底删除。")
            .title("回收站模式")
            .warning();
    }

    // ===== 表格 / 空态 =====
    if rows.is_empty() {
        if show_trash {
            empty_state(
                ui,
                IconName::Trash,
                "回收站是空的",
                "删除的条目会先进入这里，可随时恢复",
            );
        } else if filters_active {
            empty_state(
                ui,
                IconName::Filter,
                "没有符合条件的条目",
                "调整搜索词或过滤器再试试",
            );
        } else {
            empty_state(
                ui,
                IconName::FolderOpen,
                "密码库为空",
                "点击右上角新建条目，或从其他应用导入",
            );
        }
    } else {
        item_table(app, ui, &rows, row_h);
    }

    // ===== 详情面板 =====
    if app.vault_selected.is_some() {
        detail::render(app, ui);
    }
}

/// 条目表格（列：多选 / 名称 / 类型 / 用户名 / URL / 收藏 / 更新）。
///
/// 行点击 → `pending_select` → 退出 `.show()` 后统一写回
/// `app.vault_selected` / `app.vault_reveal_pw`；复选框 → `pending_toggle`
/// → 退出闭包后统一写回 `ui.local_mut` 选中集合（由 `bulk` 模块管理）。
fn item_table(app: &mut KeyVaultApp, ui: &mut Ui<'_>, rows: &[RowView], row_h: f32) {
    let cols = [
        TableColumn::new("").w(36).align(Align::Center),
        TableColumn::new("名称").w_fill(),
        TableColumn::new("类型").w(96),
        TableColumn::new("用户名").w(150),
        TableColumn::new("URL").w(230),
        TableColumn::new("收藏").w(52).align(Align::Center),
        TableColumn::new("更新").w(110),
    ];
    let table_h = ((rows.len() as f32) * row_h + 40.0).clamp(220.0, 480.0);

    // 延迟收集铁律：`.show()` 闭包内不触碰 `app`。
    // 复选框状态快照（当前选中集合 → 逐行布尔）。
    let checked: Vec<bool> = rows
        .iter()
        .map(|r| {
            ui.local_mut("vault_bulk_sel", Vec::new, |sel: &mut Vec<String>| {
                sel.contains(&r.id)
            })
        })
        .collect();
    let mut pending_select: Option<usize> = None;
    let mut pending_toggle: Option<usize> = None;
    let _ = ui.table(&cols, rows.len()).h(table_h).show(|row, idx| {
        let r = &rows[idx];
        if r.deleted {
            row.tooltip("回收站条目 · 详情面板可恢复");
        }
        // 多选复选框（Wave 4）。
        row.cell(|ui| {
            if bulk::checkbox(ui, &r.id, checked[idx]) != checked[idx] {
                pending_toggle = Some(idx);
            }
        });
        // 名称：类型图标 + ghost 按钮（整行可点击）。
        row.cell(|ui| {
            ui.row().gap(7).items_center().children(|ui| {
                ui.icon(r.icon).size(14).text_color(r.icon_color);
                if ui
                    .button(r.name.as_str())
                    .ghost()
                    .small()
                    .w_fill()
                    .clicked()
                {
                    pending_select = Some(idx);
                }
            });
        });
        row.text(r.kind_label).text_sm().muted();
        row.text(r.username.as_str()).text_sm().truncate();
        row.text(r.url.as_str()).text_sm().mono().muted().truncate();
        row.cell(|ui| {
            ui.icon(IconName::Star).size(14).text_color(r.star_color);
        });
        row.text(r.updated.as_str()).text_sm().muted();
    });
    // 退出 `.show()` 之后才允许 `&mut app` / 写回选中集合。
    if let Some(i) = pending_toggle
        && let Some(r) = rows.get(i) {
            let id = r.id.clone();
            ui.local_mut("vault_bulk_sel", Vec::new, |sel: &mut Vec<String>| {
                if let Some(pos) = sel.iter().position(|x| *x == id) {
                    sel.remove(pos);
                } else {
                    sel.push(id);
                }
            });
        }
    if let Some(i) = pending_select
        && let Some(r) = rows.get(i) {
            app.vault_selected = Some(r.id.clone());
            app.vault_reveal_pw = false;
        }
}

/// 表格行渲染快照（`.show()` 闭包内只读）。
struct RowView {
    /// 条目 ID。
    id: String,
    /// 名称。
    name: String,
    /// 类型图标。
    icon: IconName,
    /// 类型图标颜色（回收站条目偏红）。
    icon_color: Color,
    /// 类型中文名。
    kind_label: &'static str,
    /// 用户名（空显示为 —）。
    username: String,
    /// 主 URL（空显示为 —）。
    url: String,
    /// 收藏星颜色。
    star_color: Color,
    /// 相对更新时间。
    updated: String,
    /// 是否回收站条目。
    deleted: bool,
}

/// KPI 数值快照。
struct Kpis {
    /// 条目总数文本。
    total: String,
    /// 收藏数文本。
    favorites: String,
    /// 回收站数文本。
    trash: String,
    /// 弱密码数文本（无报告时为 —）。
    weak: String,
}

/// KPI 快照（条目总数 / 收藏 / 回收站 / 弱密码）。
/// KPI 数值快照：**单次遍历**同时统计存活 / 收藏 / 回收站（取代三遍独立全表扫描）。
fn kpi_snapshot(vault: &Vault, wt_report: Option<&keyvault_core::watchtower::WatchtowerReport>) -> Kpis {
    let (mut total, mut favorites, mut trash) = (0usize, 0usize, 0usize);
    for item in &vault.items {
        if item.deleted {
            trash += 1;
        } else {
            total += 1;
            if item.favorite {
                favorites += 1;
            }
        }
    }
    Kpis {
        total: total.to_string(),
        favorites: favorites.to_string(),
        trash: trash.to_string(),
        weak: wt_report
            .map(|r| r.count(Check::WeakPassword).to_string())
            .unwrap_or_else(|| "—".to_owned()),
    }
}

/// 类型标签 → 图标。
fn kind_icon(tag: ItemKindTag) -> IconName {
    match tag {
        ItemKindTag::All => IconName::ShieldCheck,
        ItemKindTag::Login => IconName::Key,
        ItemKindTag::Card => IconName::Card,
        ItemKindTag::Identity => IconName::User,
        ItemKindTag::Note => IconName::FileText,
        ItemKindTag::SshKey => IconName::Terminal,
        ItemKindTag::Env => IconName::Braces,
    }
}

/// 过滤胶囊行：类型 chips + 「★ 收藏」+ 「回收站」。
fn chips_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut pending_kind: Option<ItemKindTag> = None;
    let mut pending_fav = false;
    let mut pending_trash = false;
    ui.flow().gap(6).children(|ui| {
        // 类型 chips：选中 primary、未选中 outline。
        for kind in KINDS {
            let label = kind.label();
            let selected = app.vault_filter_kind == kind;
            ui.key(label, |ui| {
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
                ui.button("★ 收藏").small().primary()
            } else {
                ui.button("★ 收藏").small().outline()
            };
            if chip.clicked() {
                pending_fav = true;
            }
        });
        // 「回收站」chip：选中 danger、未选中 ghost。
        let trash_on = app.vault_show_trash;
        ui.key("chip_trash", |ui| {
            let chip = if trash_on {
                ui.button("回收站").small().danger()
            } else {
                ui.button("回收站").small().ghost()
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
    if pending_trash {
        app.vault_show_trash = !app.vault_show_trash;
    }
}

/// 搜索行：搜索图标 + 搜索框 + 文件夹下拉（"" = 全部文件夹）。
fn search_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 文件夹选项快照（值 = 文件夹名，空串即「全部」）。
    let mut folder_opts: Vec<(String, String)> = vec![("".to_owned(), "全部文件夹".to_owned())];
    if let Some(vault) = app.vault.as_ref() {
        for f in &vault.folders {
            folder_opts.push((f.name.clone(), f.name.clone()));
        }
    }
    let mut folder_sel = app.vault_folder.clone().unwrap_or_default();

    ui.row().w_fill().gap(8).items_center().children(|ui| {
        let t = ui.theme();
        let muted = t.muted_foreground;
        ui.icon(IconName::Search).size(16).text_color(muted);
        ui.text_input(&mut app.vault_search)
            .placeholder("搜索或 user: / site: / tag: / type: / has:totp …")
            .tooltip("高级语法（AND 组合）：user:alice、site:example.com、name:\"My Bank\"、tag:dev、folder:工作、type:login、has:totp / has:attachment / has:passkey、is:fav / is:trash；未知前缀按普通关键词处理")
            .w_fill();
        // 容器闭包（非表格闭包）内可直接 `&mut app`：变化后回写文件夹筛选。
        if ui.select(&mut folder_sel, &folder_opts).w(150).changed() {
            app.vault_folder = if folder_sel.is_empty() {
                None
            } else {
                Some(folder_sel.clone())
            };
        }
    });
}

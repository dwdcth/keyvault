//! 密码库主页：KPI 指标条、类型 / 收藏 / 回收站过滤胶囊、搜索条（文件夹 /
//! 标签 / 账户筛选下拉 + 高级语法帮助面板）、虚拟化条目表格与详情面板
//! （[`detail`]）；宽屏（≥1100px）时表格与详情左右分栏。
//!
//! 铁律（与 `views/mod.rs` 一致）：
//! - 表格 `.show()` 闭包内**严禁** `&mut app`：渲染数据在闭包外快照为
//!   [`RowView`]，行点击收集到 `pending_select`，退出闭包后统一派发；
//! - 循环内交互控件包 `ui.key(稳定 ID, ...)`。

use cpui::{Align, Color, IconName, Style, TableColumn, Tone, Ui};

use keyvault_core::model::{ItemKindTag, Vault, VaultItem};
use keyvault_core::watchtower::Check;

use crate::app::{KeyVaultApp, Tab};
use crate::theme::{empty_state, fmt_rel_time, stat_card};

mod attachments;
mod bulk;
mod detail;
mod detail_fields;
mod env_io;
mod passkeys;
mod search_ac;

pub(crate) use attachments::clear_preview;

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
    // 条目索引：单次 O(N) 建 `HashMap`，替代逐条 `app.item()` 的 O(N²) 线性查找。
    let by_id: std::collections::HashMap<&str, &VaultItem> = vault
        .items
        .iter()
        .map(|item| (item.id.as_str(), item))
        .collect();
    // 标签 / 账户下拉（local_mut 承载，不进 app.rs）激活时在
    // `filtered_item_ids()`（修订号缓存）结果之上做 narrowing——重扫与
    // 排序由 app.rs 缓存承担，重绘帧本模块只付 O(命中数) 的过滤代价。
    let pickers: VaultFilters =
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| s.clone());
    let ids = if pickers.tag.is_empty()
        && pickers.account.is_empty()
        && !pickers.passkey_only
        && !pickers.totp_only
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
        || app.vault_folder.is_some()
        || !pickers.tag.is_empty()
        || !pickers.account.is_empty()
        || pickers.passkey_only
        || pickers.totp_only;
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

    // ===== 同步冲突提示横幅（队列非空时展示） =====
    let conflict_n = app.sync_conflicts.queue.len();
    if conflict_n > 0 {
        let (bg, bd, rad, warn) = (t.warning.alpha(0.10), t.warning.alpha(0.45), t.radius, t.warning);
        ui.container(
            Style::row().w_fill().px(12).py(8).gap(10).items_center().bg(bg).border(1, bd).rounded(rad),
        )
        .children(|ui| {
            ui.icon(IconName::Warning).size(16).text_color(warn);
            ui.text(format!("检测到 {conflict_n} 条同步冲突待处理"))
                .text_sm()
                .font_semibold()
                .w_fill()
                .truncate();
            if ui.button("立即处理").primary().small().clicked() {
                app.sync_conflicts.open = true;
            }
        });
    }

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
                "新建第一个条目，或从其他密码管理工具导入",
            );
            // 空库快捷操作引导：新建条目 / 跳账户页导入。
            ui.row().gap(10).justify_center().children(|ui| {
                if ui
                    .button("新建条目")
                    .primary()
                    .small()
                    .icon(IconName::Plus)
                    .clicked()
                {
                    app.open_edit(None);
                }
                if ui
                    .button("导入已有库")
                    .outline()
                    .small()
                    .icon(IconName::Download)
                    .clicked()
                {
                    app.tab = Tab::Accounts;
                }
            });
        }
    } else if app.vault_selected.is_some() && ui.available_width() >= 1100.0 {
        // 宽屏（≥1100px）主从横向分栏：表格在左、详情在右固定栏——详情
        // 不再以追加卡片形式出现在折叠线以下（Wave 8 性能 / UX 优化）。
        ui.row().w_fill().gap(14).children(|ui| {
            ui.column().w_fill().children(|ui| item_table(app, ui, &rows, row_h));
            ui.column().w(430).children(|ui| detail::render(app, ui));
        });
    } else {
        item_table(app, ui, &rows, row_h);
        // ===== 详情面板（窄屏：表格下方追加卡片） =====
        if app.vault_selected.is_some() {
            detail::render(app, ui);
        }
    }
}

/// 条目表格（列：多选 / 名称 / 类型 / 用户名 / URL / 收藏 / 更新）。
///
/// 行点击 → `pending_select` → 退出 `.show()` 后统一写回
/// `app.vault_selected` / `app.vault_reveal_pw`；复选框 → `pending_toggle`
/// → 退出闭包后统一写回 `ui.local_mut` 选中集合（由 `bulk` 模块管理）。
fn item_table(app: &mut KeyVaultApp, ui: &mut Ui<'_>, rows: &[RowView], row_h: f32) {
    // 对齐约定：首列（多选框）与「收藏」列同为窄图标列，均 Center 居中
    // （cell 容器 justify_center），星标图标与「收藏」表头同中线、无偏移。
    let cols = [
        TableColumn::new("").w(36).align(Align::Center),
        TableColumn::new("名称").w_fill(),
        TableColumn::new("类型").w(96),
        TableColumn::new("用户名").w(150),
        TableColumn::new("URL").w(230),
        // 列宽 56：表头「收藏」（约 28px）与 14px 星标都居中且留出节奏。
        TableColumn::new("收藏").w(56).align(Align::Center),
        TableColumn::new("更新").w(110),
    ];
    let table_h = ((rows.len() as f32) * row_h + 40.0).clamp(220.0, 480.0);

    // 延迟收集铁律：`.show()` 闭包内不触碰 `app`。
    // 复选框状态快照（Wave 8：单次快照进 HashSet，替代逐行 contains 的
    // O(N²) 线性查找）。
    let selected_set: std::collections::HashSet<String> =
        ui.local_mut("vault_bulk_sel", Vec::new, |sel: &mut Vec<String>| {
            sel.iter().cloned().collect()
        });
    let checked: Vec<bool> = rows.iter().map(|r| selected_set.contains(&r.id)).collect();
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
    let mut pending_passkey = false;
    let mut pending_totp = false;
    let mut pending_trash = false;
    let mut local: VaultFilters =
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| s.clone());
    let passkey_on = local.passkey_only;
    let totp_on = local.totp_only;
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
    if pending_trash {
        app.vault_show_trash = !app.vault_show_trash;
    }
}

/// 搜索行筛选下拉的跨帧局部状态（`ui.local_mut("vault_filter_local")`；
/// 不进 app.rs——过滤接线见 [`filtered_with_pickers`]）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    /// 下拉选项聚合缓存（签名一致时复用，见 [`vault_stamp`]）。
    opts_cache: Option<OptsCache>,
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

/// 搜索行：搜索框 + 文件夹（ID）/ 标签 / 账户筛选下拉 + 高级语法帮助。
fn search_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut local: VaultFilters =
        ui.local_mut("vault_filter_local", VaultFilters::default, |s| s.clone());

    // ===== 下拉选项聚合（签名一致时直接复用缓存，免每帧全量字符串聚合）=====
    // 文件夹：值 = 文件夹 ID（`search_filter` 的 folder 维度按 ID 匹配）。
    let stamp = app
        .vault
        .as_ref()
        .map(vault_stamp)
        .unwrap_or_else(VaultStamp::empty);
    let (folder_opts, tag_opts, account_opts) =
        if let Some(cache) = local.opts_cache.as_ref().filter(|c| c.stamp == stamp) {
            (cache.folders.clone(), cache.tags.clone(), cache.accounts.clone())
        } else {
            let mut folders = vec![("".to_owned(), "全部文件夹".to_owned())];
            let mut tags = vec![("".to_owned(), "全部标签".to_owned())];
            let mut accounts = vec![("".to_owned(), "全部账户".to_owned())];
            if let Some(vault) = app.vault.as_ref() {
                for f in &vault.folders {
                    folders.push((f.id.clone(), f.name.clone()));
                }
                // 标签：全部条目 tags 去重排序（BTreeSet 稳定序；值即完整标签名）。
                let mut set: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
                for item in &vault.items {
                    for t in &item.tags {
                        set.insert(t.as_str());
                    }
                }
                for t in set {
                    tags.push((t.to_owned(), t.to_owned()));
                }
                // 账户：值 = 账户 ID（`search_filter` 的 account 维度按 ID 匹配）。
                for a in &vault.accounts {
                    accounts.push((a.id.clone(), a.label.clone()));
                }
            }
            (folders, tags, accounts)
        };
    local.opts_cache = Some(OptsCache {
        stamp,
        folders: folder_opts.clone(),
        tags: tag_opts.clone(),
        accounts: account_opts.clone(),
    });
    // 当前值已不在选项中（标签被改 / 账户被删）→ 静默重置为「全部」。
    if !local.tag.is_empty() && !tag_opts.iter().any(|(v, _)| v == &local.tag) {
        local.tag.clear();
    }
    if !local.account.is_empty() && !account_opts.iter().any(|(v, _)| v == &local.account) {
        local.account.clear();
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
        // 标签 / 账户下拉：状态在 local（不进 app.rs；changed 即生效，
        // 过滤由 render 顶部的 `filtered_with_pickers` 接线）。
        ui.select(&mut local.tag, &tag_opts).w(130).changed();
        ui.select(&mut local.account, &account_opts).w(150).changed();
        // 高级语法帮助：点击展开 / 收起（与过滤胶囊同款选中态样式）。
        let help_on = local.help_open;
        let help_button = if help_on {
            ui.button("收起语法").small().primary()
        } else {
            ui.button("语法帮助").small().outline()
        };
        if help_button.icon(IconName::Help).clicked() {
            local.help_open = !local.help_open;
        }
        // 容器闭包（非表格闭包）内可直接 `&mut app`：变化后回写文件夹筛选。
        if ui.select(&mut folder_sel, &folder_opts).w(150).changed() {
            app.vault_folder = if folder_sel.is_empty() {
                None
            } else {
                Some(folder_sel.clone())
            };
        }
    });

    // ===== 实时过滤自动补全条（末尾正在输入词时显示）=====
    search_ac::render_bar(app, ui);

    // ===== 高级语法帮助面板（列全 `core::search_query` 支持的限定词） =====
    if local.help_open {
        let t = ui.theme();
        let muted_bg = t.muted;
        let muted_border = t.border;
        let radius = t.radius;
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
            ui.text("高级搜索语法（多条件 AND 组合；双引号可含空格值）")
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
                "type:login           login/card/identity/note/ssh/env/all（或中文）",
                "has:totp has:attachment has:passkey   布尔限定",
                "is:fav is:trash      只看收藏 / 回收站",
            ] {
                ui.text(line).text_sm().mono().muted();
            }
            ui.text("普通关键词按空白拆分（每词都要命中）、大小写不敏感；未知前缀按普通关键词处理。")
                .text_sm()
                .muted();
        });
    }

    // 写回局部状态。
    ui.local_mut("vault_filter_local", VaultFilters::default, |s| *s = local);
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

/// 在 `app.filtered_item_ids()` 之上叠加标签 / 账户 / Passkey / TOTP 过滤（保持原排序）。
fn filtered_with_pickers_cached(
    app: &KeyVaultApp,
    vault: &Vault,
    pickers: &VaultFilters,
    by_id: &std::collections::HashMap<&str, &VaultItem>,
    passkey_ids: Option<&std::collections::HashSet<String>>,
) -> Vec<String> {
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

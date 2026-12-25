//! Vault 表格批量操作（Wave 4）：多选复选框列 + 悬浮批量操作栏
//! （移入文件夹 / 标星 / 回收站 / 恢复 / 彻底删除 / 导出 JSON / 全选清空）。
//!
//! 集成契约（`vault/mod.rs` 调用，签名不可改）：
//! - [`checkbox`]：表格 `.show()` 闭包内的行首复选框（无 `&mut app`，
//!   状态由调用方快照 / 回写）；
//! - [`action_bar`]：搜索行与表格之间渲染，选中为空时整体不渲染。
//!
//! 选中集合经 `ui.local_mut("vault_bulk_sel", Vec::new, ..)` 局部状态承载
//! （`Vec<String>` 存条目 ID；不复用 `app.rs` 字段，避免撑爆全局状态）。
//! Wave 8：
//! - 每帧把选中集合**单次快照**进 `HashSet`（成员判断 O(1)，修 O(N²)）；
//! - `MoveToFolder` 直传文件夹 **ID**（此前传名称再查 ID，重名文件夹会
//!   命中错误的那个）；
//! - `Purge`（彻底删除，不可恢复）经二次确认弹窗；
//! - 导出 JSON 改用切片接口 `export::export_items_json`（不再整库克隆）。
//!
//! 铁律：所有表格闭包外延迟收集动作；交互控件包 `ui.key`。
//!
//! 状态同步：每帧先按 `app.vault` 清理已不存在的条目 ID；批量变更动作
//! （移文件夹 / 标星 / 回收站 / 恢复 / 彻底删除）落盘并刷体检，
//! 回收站 / 删除 / 恢复后清空选中集合，标星 / 移文件夹保留选中。

use std::collections::HashSet;

use chrono::Utc;
use cpui::{IconName, Style, Ui};

use crate::app::KeyVaultApp;

/// 文件夹选择器的占位哨兵值（不匹配任何真实文件夹 ID / 空串）。
const FOLDER_PROMPT: &str = "\u{0}bulk_folder_prompt";

/// 彻底删除确认弹窗 key。
const PURGE_DIALOG: &str = "vault_bulk_purge_confirm";

/// 批量操作栏的跨帧局部状态（确认弹窗开关）。
#[derive(Clone, Default)]
struct BulkLocal {
    /// 待确认的彻底删除（`true` = 弹窗打开中）。
    purge_pending: bool,
}

/// 行首复选框（表格闭包内调用；返回点击后的新选中态）。
pub fn checkbox(ui: &mut Ui<'_>, row_id: &str, checked: bool) -> bool {
    let mut value = checked;
    ui.key(("bulk_cb", row_id), |ui| {
        ui.checkbox(&mut value, "");
    });
    value
}

/// 批量操作动作（容器闭包内延迟收集，退出闭包后统一执行）。
enum BulkAction {
    /// 全选当前过滤结果（去重加入选中集合）。
    SelectAll,
    /// 清空选中集合。
    Clear,
    /// 移入文件夹（值 = **文件夹 ID**；空串 = 无文件夹）。
    MoveToFolder(String),
    /// 标星（`true`）/ 取消标星（`false`）。
    Star(bool),
    /// 移入回收站。
    Trash,
    /// 从回收站恢复。
    Restore,
    /// 彻底删除（不可恢复；经确认弹窗二次确认后执行）。
    Purge,
    /// 导出选中条目为 JSON 并复制到剪贴板。
    ExportJson,
}

/// 批量操作栏（选中为空 → 不渲染）。
pub fn action_bar(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 每帧先清理不在 `app.vault.items` 中的 ID（条目被删除 / 替换后自动失效）。
    let existing: HashSet<String> = app
        .vault
        .as_ref()
        .map(|vault| vault.items.iter().map(|item| item.id.clone()).collect())
        .unwrap_or_default();
    let mut selected: Vec<String> =
        ui.local_mut("vault_bulk_sel", Vec::new, |sel: &mut Vec<String>| {
            sel.retain(|id| existing.contains(id.as_str()));
            sel.clone()
        });
    // 视觉验收种子（仅测试构建存在；见 `crate::visual_wave5_tests`）：测试侧
    // 注入批量选中集合，令操作栏与复选框选中态可离屏拍摄；drain 一次即
    // 清空，不跨用例 / 不跨帧残留。生产构建（cfg(test) 外）零变化。
    #[cfg(test)]
    crate::visual_wave5_tests::BULK_SELECTION_SEED.with(|seed| {
        for id in seed.borrow_mut().drain(..) {
            if existing.contains(&id) && !selected.contains(&id) {
                selected.push(id);
            }
        }
    });
    let mut local: BulkLocal =
        ui.local_mut("vault_bulk_local", BulkLocal::default, |s| s.clone());
    if selected.is_empty() {
        // 无选中时不应残留待确认删除（防御：条目被清后弹窗失去意义）。
        if local.purge_pending {
            local.purge_pending = false;
            ui.local_mut("vault_bulk_local", BulkLocal::default, |s| *s = local);
        }
        return;
    }
    // 选中集合的 HashSet 快照（成员判断 O(1)）。
    let selected_set: HashSet<String> = selected.iter().cloned().collect();
    let count = selected.len();

    // 文件夹选项（Wave 8：值 = 文件夹 ID，标签 = 名称；重名文件夹不再歧义）
    // + 标星按钮文案依据（选中集合中存在未标星 → 「标星」，否则「取消标星」）。
    //
    // 首项为占位项（唯一哨兵值，不匹配任何真实选项）：选择器静止时显示
    // 「移入文件夹…」，每次选择真实选项（含「无文件夹」= 空串）都必然触发
    // `changed()`——否则当前值 "" 与「无文件夹」相等会被 select 视为未变。
    let mut folder_opts: Vec<(String, String)> =
        vec![(FOLDER_PROMPT.to_owned(), "移入文件夹…".to_owned())];
    let any_unstarred = match app.vault.as_ref() {
        Some(vault) => {
            folder_opts.extend(
                vault
                    .folders
                    .iter()
                    .map(|f| (f.id.clone(), f.name.clone())),
            );
            selected
                .iter()
                .filter_map(|id| vault.item(id))
                .any(|item| !item.favorite)
        }
        None => false,
    };
    folder_opts.push((String::new(), "无文件夹".to_owned()));

    let t = ui.theme();
    let bg = t.warning.alpha(0.10);
    let border = t.warning.alpha(0.38);
    let radius = t.radius;

    let star_label = if any_unstarred { "标星" } else { "取消标星" };
    let mut folder_choice = FOLDER_PROMPT.to_owned();
    let mut pending: Vec<BulkAction> = Vec::new();

    ui.container(
        Style::row()
            .w_fill()
            .p(10)
            .gap(8)
            .items_center()
            .bg(bg)
            .border(1, border)
            .rounded(radius),
    )
    .children(|ui| {
        ui.badge(format!("已选 {count} 项")).primary();

        ui.key("bulk_select_all", |ui| {
            if ui.button("全选").small().outline().clicked() {
                pending.push(BulkAction::SelectAll);
            }
        });
        ui.key("bulk_clear", |ui| {
            if ui.button("清空").small().ghost().clicked() {
                pending.push(BulkAction::Clear);
            }
        });
        ui.key("bulk_folder", |ui| {
            if ui
                .select(&mut folder_choice, &folder_opts)
                .w(160)
                .small()
                .tooltip("将选中条目移入所选文件夹")
                .changed()
            {
                pending.push(BulkAction::MoveToFolder(folder_choice.clone()));
            }
        });
        ui.key("bulk_star", |ui| {
            if ui
                .button(star_label)
                .small()
                .outline()
                .icon(IconName::Star)
                .clicked()
            {
                pending.push(BulkAction::Star(any_unstarred));
            }
        });
        ui.key("bulk_trash", |ui| {
            if ui.button("移入回收站").small().danger().clicked() {
                pending.push(BulkAction::Trash);
            }
        });
        ui.key("bulk_restore", |ui| {
            if ui.button("恢复").small().outline().clicked() {
                pending.push(BulkAction::Restore);
            }
        });
        ui.key("bulk_purge", |ui| {
            if ui.button("彻底删除").small().danger().clicked() {
                pending.push(BulkAction::Purge);
            }
        });
        ui.key("bulk_export", |ui| {
            if ui
                .button("导出 JSON")
                .small()
                .outline()
                .icon(IconName::Copy)
                .clicked()
            {
                pending.push(BulkAction::ExportJson);
            }
        });
    });

    // ===== 彻底删除二次确认弹窗（不可恢复动作，Wave 8）=====
    if pending.iter().any(|a| matches!(a, BulkAction::Purge)) {
        local.purge_pending = true;
    }
    if local.purge_pending && !ui.is_dialog_open(PURGE_DIALOG) {
        ui.open_dialog(PURGE_DIALOG);
    }
    let mut purge_confirmed = false;
    let mut purge_cancelled = false;
    ui.dialog(PURGE_DIALOG).title("彻底删除确认").children(|ui| {
        let danger = ui.theme().danger;
        ui.text(format!("将永久删除所选 {count} 个条目（含附件引用），无法从回收站恢复。"))
            .text_color(danger);
        ui.row().gap(8).children(|ui| {
            if ui.button("确认彻底删除").danger().icon(IconName::Trash).clicked() {
                purge_confirmed = true;
            }
            if ui.button("取消").outline().clicked() {
                purge_cancelled = true;
            }
        });
    });
    if purge_cancelled {
        local.purge_pending = false;
        ui.close_dialog(PURGE_DIALOG);
    }
    if purge_confirmed {
        local.purge_pending = false;
        if ui.is_dialog_open(PURGE_DIALOG) {
            ui.close_dialog(PURGE_DIALOG);
        }
    }
    if ui.dialog_dismissed(PURGE_DIALOG) {
        local.purge_pending = false;
    }
    // Purge 永远不经 pending 派发（点击帧只开弹窗）；确认帧在循环后直接执行。
    pending.retain(|a| !matches!(a, BulkAction::Purge));

    // 退出容器闭包后统一派发（此时才允许 `&mut app` 与写回选中集合）。
    for action in pending {
        match action {
            BulkAction::SelectAll => {
                for id in app.filtered_item_ids() {
                    if !selected_set.contains(&id) && !selected.contains(&id) {
                        selected.push(id);
                    }
                }
            }
            BulkAction::Clear => {
                selected.clear();
            }
            BulkAction::MoveToFolder(folder_id) => {
                // Wave 8：按文件夹 ID 直写（选择器值即 ID）。
                let dest = if folder_id.is_empty() {
                    None
                } else {
                    Some(folder_id.clone())
                };
                let mut moved = 0usize;
                for id in &selected {
                    if let Some(item) = app.item_mut(id) {
                        item.folder_id = dest.clone();
                        moved += 1;
                    }
                }
                let _ = app.save_vault();
                app.refresh_watchtower();
                let dest_disp = app
                    .vault
                    .as_ref()
                    .and_then(|v| v.folder_name(dest.as_deref()))
                    .unwrap_or("无文件夹")
                    .to_owned();
                app.toast_ok("已移入文件夹", format!("{moved} 项已移入「{dest_disp}」"));
            }
            BulkAction::Star(star) => {
                let mut changed = 0usize;
                for id in &selected {
                    if let Some(item) = app.item_mut(id) {
                        item.favorite = star;
                        changed += 1;
                    }
                }
                let _ = app.save_vault();
                app.refresh_watchtower();
                if star {
                    app.toast_ok("已标星", format!("{changed} 项已添加星标"));
                } else {
                    app.toast_ok("已取消标星", format!("{changed} 项已取消星标"));
                }
            }
            BulkAction::Trash => {
                let now = Utc::now();
                let mut moved = 0usize;
                for id in &selected {
                    if let Some(item) = app.item_mut(id) {
                        item.deleted = true;
                        item.deleted_at = Some(now);
                        moved += 1;
                    }
                }
                selected.clear();
                let _ = app.save_vault();
                app.refresh_watchtower();
                app.toast_ok("已移入回收站", format!("{moved} 项已移入回收站，可随时恢复"));
            }
            BulkAction::Restore => {
                let mut restored = 0usize;
                for id in &selected {
                    if let Some(item) = app.item_mut(id) {
                        item.deleted = false;
                        item.deleted_at = None;
                        restored += 1;
                    }
                }
                selected.clear();
                let _ = app.save_vault();
                app.refresh_watchtower();
                app.toast_ok("已恢复", format!("{restored} 项已从回收站恢复"));
            }
            BulkAction::Purge => {} // 经确认弹窗执行（见下方 purge_confirmed 块）。
            BulkAction::ExportJson => {
                // Wave 8：切片导出（不再整库克隆后过滤）。
                let exported = app.vault.as_ref().map(|vault| {
                    let refs: Vec<&keyvault_core::model::VaultItem> = selected
                        .iter()
                        .filter_map(|id| vault.item(id))
                        .collect();
                    keyvault_core::export::export_items_json(&refs)
                });
                match exported {
                    Some(Ok(json)) => {
                        let exported_count = selected.len();
                        app.copy_secret(&json, "批量导出 JSON");
                        app.toast_ok(
                            "批量导出完成",
                            format!("已复制 {exported_count} 条 JSON 到剪贴板"),
                        );
                    }
                    Some(Err(e)) => app.toast_err("导出失败", e.to_string()),
                    None => app.toast_err("导出失败", "保险库未打开"),
                }
            }
        }
    }

    // ===== 确认帧执行彻底删除（作用于当帧选中集合）=====
    if purge_confirmed {
        let purged = selected.len();
        if let Some(vault) = app.vault.as_mut() {
            vault.items.retain(|item| !selected_set.contains(&item.id));
        }
        if app
            .vault_selected
            .as_ref()
            .is_some_and(|id| selected_set.contains(id))
        {
            app.vault_selected = None;
        }
        selected.clear();
        let _ = app.save_vault();
        app.refresh_watchtower();
        app.toast_ok("已彻底删除", format!("{purged} 项已永久删除，无法恢复"));
    }

    // 写回选中集合（清理与各动作产生的新选中态落回局部状态）。
    ui.local_mut("vault_bulk_sel", Vec::new, |sel: &mut Vec<String>| {
        *sel = selected;
    });
    ui.local_mut("vault_bulk_local", BulkLocal::default, |s| *s = local);
}

#[cfg(test)]
mod tests {
    /// 文件夹哨兵值不与真实 ID / 空串冲突（选择器占位语义的前提）。
    #[test]
    fn folder_prompt_sentinel_is_unique() {
        assert_ne!(super::FOLDER_PROMPT, "");
        assert!(super::FOLDER_PROMPT.starts_with('\u{0}'));
    }
}

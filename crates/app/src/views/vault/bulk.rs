//! Vault 表格批量操作（Wave 4）：多选复选框列 + 悬浮批量操作栏
//! （移入文件夹 / 标星 / 回收站 / 恢复 / 彻底删除 / 导出 JSON / 全选清空）。
//!
//! 集成契约（`vault/mod.rs` 调用）：
//! - [`checkbox`]：表格 `.show()` 闭包内的行首复选框（无 `&mut app`，
//!   状态由调用方快照 / 回写）；
//! - [`action_bar`]：搜索行与表格之间渲染，选中为空时整体不渲染；
//!   **选中集合经 `&mut Vec<String>` 参数传入**（P1-7：读写统一发生在
//!   `vault::render` 外层作用域——宽屏分栏下旧的内层 `ui.local` 槽与
//!   操作栏不同 parent，勾选失灵）。
//! - Wave 8 审查修复：每帧把选中集合**单次快照**进 `HashSet`（成员判断 O(1)，修 O(N²)）；
//! - `MoveToFolder` 直传文件夹 **ID**（此前传名称再查 ID，重名文件夹会
//!   命中错误的那个）；
//! - `Purge`（彻底删除，不可恢复）经二次确认弹窗；
//! - 导出 JSON 改用切片接口 `export::export_items_json`（不再整库克隆）。
//!
//! 铁律：所有表格闭包外延迟收集动作；交互控件包 `ui.key`。
//!
//! 状态同步：每帧先按 `app.vault` 清理已不存在的条目 ID（`vault::render`
//! 读取时执行）；批量变更动作（移文件夹 / 标星 / 回收站 / 恢复 / 彻底
//! 删除）落盘并刷体检，回收站 / 删除 / 恢复后清空选中集合，标星 / 移
//! 文件夹保留选中。P0-4：导出 JSON 在选中集合含 `reprompt` 条目时整批
//! 先过主密码重验门控。

use std::collections::HashSet;

use chrono::Utc;
use cpui::{IconName, Style, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::views::modals_reprompt::{guard, PendingSecret};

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
    /// 全选当前页条目（去重加入选中集合）。
    SelectPage,
    /// 全选全部过滤结果（去重加入选中集合）。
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
    /// 归档（P1-4：列表默认排除，`is:archived` 可见）。
    Archive,
    /// 取消归档。
    Unarchive,
    /// 导出选中条目为 JSON 并复制到剪贴板。
    ExportJson,
}

/// 批量操作栏（选中为空 → 不渲染）。
///
/// P1-7：选中集合经 `sel` 参数传入 / 传回（读写都在 `vault::render`
/// 外层作用域的同一 `ui.local` 槽）。
pub fn action_bar(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    sel: &mut Vec<String>,
    page_ids: &[&str],
    all_ids: &[&str],
) {
    // 视觉验收种子（仅测试构建存在；见 `crate::visual_wave5_tests`）：测试侧
    // 注入批量选中集合，令操作栏与复选框选中态可离屏拍摄；drain 一次即
    // 清空，不跨用例 / 不跨帧残留。生产构建（cfg(test) 外）零变化。
    #[cfg(test)]
    {
        let existing: HashSet<String> = app
            .vault
            .as_ref()
            .map(|vault| vault.items.iter().map(|item| item.id.clone()).collect())
            .unwrap_or_default();
        crate::visual_wave5_tests::BULK_SELECTION_SEED.with(|seed| {
            for id in seed.borrow_mut().drain(..) {
                if existing.contains(&id) && !sel.contains(&id) {
                    sel.push(id);
                }
            }
        });
    }
    let selected = sel;
    let mut local: BulkLocal =
        ui.local_mut("vault_bulk_local", BulkLocal::default, |s| s.clone());
    if selected.is_empty() {
        // 无选中时不应残留待确认删除（防御：条目被清后弹窗失去意义）。
        if local.purge_pending {
            local.purge_pending = false;
            if ui.is_dialog_open(PURGE_DIALOG) {
                ui.close_dialog(PURGE_DIALOG);
            }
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
        vec![(FOLDER_PROMPT.to_owned(), tr("移入文件夹…").to_owned())];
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
    folder_opts.push((String::new(), tr("无文件夹").to_owned()));

    let t = ui.theme();
    let bg = t.warning.alpha(0.10);
    let border = t.warning.alpha(0.38);
    let radius = t.radius;

    let star_label = if any_unstarred { tr("标星") } else { tr("取消标星") };
    let mut folder_choice = FOLDER_PROMPT.to_owned();
    let mut pending: Vec<BulkAction> = Vec::new();

    // P1-12：操作栏改 flow 布局（外层卡片容器 + 内层可换行芯片流）——
    // 1000px 窄窗下单行排列会溢出截断末尾按钮。
    ui.container(
        Style::column()
            .w_fill()
            .p(10)
            .bg(bg)
            .border(1, border)
            .rounded(radius),
    )
    .children(|ui| {
        ui.flow().gap(8).children(|ui| {
            ui.badge(if is_en() { format!("{count} selected") } else { format!("已选 {count} 项") }).primary();

            let paginated = all_ids.len() > page_ids.len();
            if paginated {
                ui.key("bulk_select_page", |ui| {
                    if ui.button(tr("全选本页")).small().outline().clicked() {
                        pending.push(BulkAction::SelectPage);
                    }
                });
            }
            ui.key("bulk_select_all", |ui| {
                let label = if paginated { tr("全选全部") } else { tr("全选") };
                if ui.button(label).small().outline().clicked() {
                    pending.push(BulkAction::SelectAll);
                }
            });
            ui.key("bulk_clear", |ui| {
                if ui.button(tr("清空")).small().ghost().clicked() {
                    pending.push(BulkAction::Clear);
                }
            });
            ui.key("bulk_folder", |ui| {
                if ui
                    .select(&mut folder_choice, &folder_opts)
                    .w(160)
                    .small()
                    .tooltip(tr("将选中条目移入所选文件夹"))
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
                if ui.button(tr("移入回收站")).small().danger().clicked() {
                    pending.push(BulkAction::Trash);
                }
            });
            ui.key("bulk_restore", |ui| {
                if ui.button(tr("恢复")).small().outline().clicked() {
                    pending.push(BulkAction::Restore);
                }
            });
            ui.key("bulk_archive", |ui| {
                if ui.button(tr("归档")).small().outline().icon(IconName::Archive).clicked() {
                    pending.push(BulkAction::Archive);
                }
            });
            ui.key("bulk_unarchive", |ui| {
                if ui.button(tr("取消归档")).small().outline().icon(IconName::Undo).clicked() {
                    pending.push(BulkAction::Unarchive);
                }
            });
            ui.key("bulk_purge", |ui| {
                if ui.button(tr("彻底删除")).small().danger().clicked() {
                    pending.push(BulkAction::Purge);
                }
            });
            ui.key("bulk_export", |ui| {
                if ui
                    .button(tr("导出 JSON"))
                    .small()
                    .outline()
                    .icon(IconName::Copy)
                    .clicked()
                {
                    pending.push(BulkAction::ExportJson);
                }
            });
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
    ui.dialog(PURGE_DIALOG).title(tr("彻底删除确认")).children(|ui| {
        let danger = ui.theme().danger;
        ui.text(if is_en() {
            format!("Permanently delete {count} selected items (including attachment refs)? This cannot be undone.")
        } else {
            format!("将永久删除所选 {count} 个条目（含附件引用），无法从回收站恢复。")
        })
            .text_color(danger);
        ui.row().gap(8).children(|ui| {
            if ui.button(tr("确认彻底删除")).danger().icon(IconName::Trash).clicked() {
                purge_confirmed = true;
            }
            if ui.button(tr("取消")).outline().clicked() {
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
            BulkAction::SelectPage => {
                let mut seen = selected_set.clone();
                for &id in page_ids {
                    if seen.insert(id.to_owned()) {
                        selected.push(id.to_owned());
                    }
                }
            }
            BulkAction::SelectAll => {
                let mut seen = selected_set.clone();
                for &id in all_ids {
                    if seen.insert(id.to_owned()) {
                        selected.push(id.to_owned());
                    }
                }
            }
            BulkAction::Clear => {
                selected.clear();
            }
            BulkAction::MoveToFolder(folder_id) => {
                let dest = (!folder_id.is_empty()).then_some(folder_id);
                let now = Utc::now();
                let mut touched = Vec::new();
                for id in selected.iter() {
                    if let Some(item) = app.item_mut(id) {
                        item.folder_id = dest.clone();
                        item.updated_at = now;
                        touched.push(id.clone());
                    }
                }
                mark_dirty_ids(app, &touched);
                let dest_disp = app
                    .vault
                    .as_ref()
                    .and_then(|v| v.folder_name(dest.as_deref()))
                    .unwrap_or(tr("无文件夹"))
                    .to_owned();
                let moved = touched.len();
                save_and_toast(
                    app,
                    tr("已移入文件夹"),
                    if is_en() {
                        format!("Moved {moved} items to \"{dest_disp}\"")
                    } else {
                        format!("{moved} 项已移入「{dest_disp}」")
                    },
                );
            }
            BulkAction::Star(star) => {
                let now = Utc::now();
                let mut touched = Vec::new();
                for id in selected.iter() {
                    if let Some(item) = app.item_mut(id) {
                        item.favorite = star;
                        item.updated_at = now;
                        touched.push(id.clone());
                    }
                }
                mark_dirty_ids(app, &touched);
                let changed = touched.len();
                if star {
                    save_and_toast(
                        app,
                        tr("已标星"),
                        if is_en() { format!("Starred {changed} items") } else { format!("{changed} 项已添加星标") },
                    );
                } else {
                    save_and_toast(
                        app,
                        tr("已取消标星"),
                        if is_en() { format!("Unstarred {changed} items") } else { format!("{changed} 项已取消星标") },
                    );
                }
            }
            BulkAction::Trash => {
                let now = Utc::now();
                let mut touched = Vec::new();
                for id in selected.iter() {
                    if let Some(item) = app.item_mut(id) {
                        item.deleted = true;
                        item.deleted_at = Some(now);
                        item.updated_at = now;
                        touched.push(id.clone());
                    }
                }
                mark_dirty_ids(app, &touched);
                let moved = touched.len();
                selected.clear();
                if save_and_toast(
                    app,
                    tr("已移入回收站"),
                    if is_en() { format!("Moved {moved} items to trash") } else { format!("{moved} 项已移入回收站，可随时恢复") },
                ) {
                    crate::views::accounts_sync::queue_remote_trash(app, &touched);
                }
            }
            BulkAction::Restore => {
                let now = Utc::now();
                let mut touched = Vec::new();
                for id in selected.iter() {
                    if let Some(item) = app.item_mut(id) {
                        item.deleted = false;
                        item.deleted_at = None;
                        item.updated_at = now;
                        touched.push(id.clone());
                    }
                }
                mark_dirty_ids(app, &touched);
                let restored = touched.len();
                selected.clear();
                if save_and_toast(
                    app,
                    tr("已恢复"),
                    if is_en() { format!("Restored {restored} items from trash") } else { format!("{restored} 项已从回收站恢复") },
                ) {
                    crate::views::accounts_sync::queue_remote_restore(app, &touched);
                }
            }
            BulkAction::Archive => {
                let now = Utc::now();
                let mut touched = Vec::new();
                for id in selected.iter() {
                    if let Some(item) = app.item_mut(id)
                        && !item.is_archived()
                    {
                        item.archived_at = Some(now);
                        item.updated_at = now;
                        touched.push(id.clone());
                    }
                }
                mark_dirty_ids(app, &touched);
                let moved = touched.len();
                selected.clear();
                save_and_toast(
                    app,
                    tr("已归档"),
                    if is_en() { format!("Archived {moved} items (view via is:archived)") } else { format!("{moved} 项已归档（is:archived 可查看）") },
                );
            }
            BulkAction::Unarchive => {
                let now = Utc::now();
                let mut touched = Vec::new();
                for id in selected.iter() {
                    if let Some(item) = app.item_mut(id)
                        && item.is_archived()
                    {
                        item.archived_at = None;
                        item.updated_at = now;
                        touched.push(id.clone());
                    }
                }
                mark_dirty_ids(app, &touched);
                let restored = touched.len();
                save_and_toast(
                    app,
                    tr("已取消归档"),
                    if is_en() { format!("Unarchived {restored} items") } else { format!("{restored} 项已恢复到默认列表") },
                );
            }
            BulkAction::Purge => {} // 经确认弹窗执行（见下方 purge_confirmed 块）。
            BulkAction::ExportJson => {
                // P0-4：选中集合含 reprompt 条目 → 整批先过主密码重验门控
                //（以首个 reprompt 条目为验证目标；验证通过后按快照导出）。
                match reprompt_anchor(app, selected) {
                    Some(anchor_id) => {
                        if guard(
                            ui,
                            app,
                            &anchor_id,
                            true,
                            PendingSecret::BulkExportJson(selected.to_vec()),
                        ) {
                            export_selected_json(app, selected);
                        }
                    }
                    None => export_selected_json(app, selected),
                }
            }
        }
    }

    // ===== 确认帧执行彻底删除（作用于当帧选中集合）=====
    if purge_confirmed {
        let purge_ids: Vec<String> = selected.to_vec();
        let purge_plan = crate::views::accounts_sync::prepare_remote_purge(app, &purge_ids);
        let removed_attachments: Vec<keyvault_core::model::AttachmentMeta> = app
            .vault
            .as_ref()
            .map(|vault| {
                vault
                    .items
                    .iter()
                    .filter(|item| selected_set.contains(&item.id))
                    .flat_map(|item| item.attachments.iter().cloned())
                    .collect()
            })
            .unwrap_or_default();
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
        if save_and_toast(
            app,
            tr("已彻底删除"),
            if is_en() { format!("Permanently deleted {purged} items") } else { format!("{purged} 项已永久删除，无法恢复") },
        ) {
            app.cleanup_purged_attachments(&removed_attachments);
            if let Some(plan) = purge_plan {
                plan.dispatch();
            }
        }
    }

    // 写回确认弹窗局部状态（P1-7：选中集合由调用方经参数统一回写）。
    ui.local_mut("vault_bulk_local", BulkLocal::default, |s| *s = local);
}

/// 批量标记 Bitwarden 同步脏位。
fn mark_dirty_ids(app: &mut KeyVaultApp, ids: &[String]) {
    if let Some(vault) = app.vault.as_mut() {
        for id in ids {
            keyvault_core::bitwarden::sync::mark_dirty(vault, id);
        }
    }
}

/// 保存保险库并刷新体检，失败时显式 toast 报错；返回保存是否成功。
fn save_and_toast(app: &mut KeyVaultApp, ok_title: &str, ok_body: String) -> bool {
    let ok = match app.save_vault() {
        Ok(()) => {
            app.toast_ok(ok_title, ok_body);
            true
        }
        Err(e) => {
            app.toast_err(tr("保存失败"), e.to_string());
            false
        }
    };
    app.refresh_watchtower();
    ok
}

/// 批量导出选中条目为 JSON 并复制到剪贴板（P0-4 抽出：操作栏直接路径与
/// `modals_reprompt::execute` 验证通过后的重放路径共用同一实现）。
pub(crate) fn export_selected_json(app: &mut KeyVaultApp, selected: &[String]) {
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
            app.copy_secret(&json, tr("批量导出 JSON"));
            app.toast_ok(
                tr("批量导出完成"),
                if is_en() {
                    format!("Copied {exported_count} items as JSON to clipboard")
                } else {
                    format!("已复制 {exported_count} 条 JSON 到剪贴板")
                },
            );
        }
        Some(Err(e)) => app.toast_err(tr("导出失败"), e.to_string()),
        None => app.toast_err(tr("导出失败"), tr("保险库未打开")),
    }
}

/// 选中集合中首个开启 reprompt 的条目 ID（P0-4：批量导出门控锚点；
/// `None` = 集合无需门控，可直接导出）。
fn reprompt_anchor(app: &KeyVaultApp, selected: &[String]) -> Option<String> {
    selected
        .iter()
        .find(|id| app.item(Some(id)).is_some_and(|it| it.reprompt))
        .cloned()
}

#[cfg(test)]
mod tests {
    /// 文件夹哨兵值不与真实 ID / 空串冲突（选择器占位语义的前提）。
    #[test]
    fn folder_prompt_sentinel_is_unique() {
        assert_ne!(super::FOLDER_PROMPT, "");
        assert!(super::FOLDER_PROMPT.starts_with('\u{0}'));
    }

    /// P0-4 回归：选中集合含 reprompt 条目时锚定首个此类条目（None = 免门控）。
    #[test]
    fn export_reprompt_anchor_picks_first_gated_item() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let ids: Vec<String> = app
            .vault
            .as_ref()
            .expect("演示库")
            .items
            .iter()
            .take(3)
            .map(|i| i.id.clone())
            .collect();
        assert_eq!(
            super::reprompt_anchor(&app, &ids),
            None,
            "默认演示条目未开 reprompt → 免门控"
        );
        // 第二个条目开启 reprompt → 锚定它（不是第一个）。
        app.item_mut(&ids[1]).expect("条目").reprompt = true;
        assert_eq!(super::reprompt_anchor(&app, &ids), Some(ids[1].clone()));
        // 选中集合不含该条目 → 免门控。
        assert_eq!(super::reprompt_anchor(&app, &ids[0..1]), None);
        // 不存在的 ID 不参与锚定。
        assert_eq!(
            super::reprompt_anchor(&app, &[String::from("no-such-id")]),
            None
        );
    }

    #[test]
    fn mark_dirty_ids_sets_mapping_dirty_flags() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let ids: Vec<String> = app
            .vault
            .as_ref()
            .expect("演示库")
            .items
            .iter()
            .take(2)
            .map(|i| i.id.clone())
            .collect();
        let vault = app.vault.as_mut().expect("演示库");
        for (idx, id) in ids.iter().enumerate() {
            vault.sync_state.mappings.insert(
                id.clone(),
                keyvault_core::model::CipherMapping {
                    cipher_id: format!("c-{idx}"),
                    revision_date: chrono::Utc::now(),
                    dirty: false,
                },
            );
        }
        super::mark_dirty_ids(&mut app, &ids);
        let mappings = &app.vault.as_ref().expect("演示库").sync_state.mappings;
        assert!(ids.iter().all(|id| mappings.get(id).is_some_and(|m| m.dirty)));
    }
}

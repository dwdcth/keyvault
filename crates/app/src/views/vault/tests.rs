//! 密码库主页过滤 / narrowing / 签名单元测试（自 `mod.rs` 拆出，守 800 行红线）。

use std::collections::HashMap;

use super::*;
use crate::app::Tab;

/// 标签 narrowing 与 core `filter_items_named` 全量参考结果逐 ID 相等
/// （顺序继承 app.rs tie-break：更新时间倒序 → 名称倒序）。
#[test]
fn pickers_narrowing_matches_core_filter_and_order() {
    let app = crate::visual_tests::make_demo_app(Tab::Vault, false);
    let vault = app.vault.as_ref().expect("演示保险库");
    let tag = vault
        .items
        .iter()
        .flat_map(|i| i.tags.iter())
        .next()
        .map(|t| t.to_owned())
        .expect("演示库含标签");
    let by_id: HashMap<&str, &VaultItem> =
        vault.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let pickers = VaultFilters {
        tag: tag.clone(),
        ..Default::default()
    };
    let narrowed = filtered_with_pickers(&app, vault, &pickers, &by_id);

    // 全量参考：core 语义 + 回收站收窄 + app.rs 同款排序。
    let filter = keyvault_core::search::SearchFilter {
        tag: Some(tag.clone()),
        ..app.search_filter()
    };
    let mut hits: Vec<&VaultItem> = keyvault_core::search::filter_items_named(vault, &filter);
    hits.retain(|item| !item.deleted);
    hits.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| b.name.cmp(&a.name))
    });
    let expected: Vec<String> = hits.iter().map(|i| i.id.clone()).collect();
    assert_eq!(narrowed, expected, "narrowing 结果须与全量参考一致");
}

/// 保险库签名：回收站切换 / 条目更新 / 删条目任一都推进签名。
#[test]
fn vault_stamp_advances_on_mutations() {
    let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
    let base = app.vault.as_ref().map(vault_stamp).unwrap();
    // 回收站切换（条目数不变）。
    let id = app.vault.as_ref().unwrap().items[0].id.clone();
    app.item_mut(&id).unwrap().deleted = true;
    let trashed = app.vault.as_ref().map(vault_stamp).unwrap();
    assert_ne!(base, trashed, "回收站切换必须推进签名");
    // 条目更新（updated_at 推进）。
    app.item_mut(&id).unwrap().updated_at = chrono::Utc::now();
    let updated = app.vault.as_ref().map(vault_stamp).unwrap();
    assert_ne!(trashed, updated, "条目更新必须推进签名");
}

#[test]
fn pickers_filter_totp_and_passkey_only() {
    let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
    let pk = keyvault_core::passkeys::generate(
        keyvault_core::passkeys::PasskeyAlg::Es256,
        "github.com",
        "alice",
        "Alice",
        vec![1, 2],
    )
    .expect("generate passkey");
    app.vault.as_mut().expect("vault").passkeys.push(pk);

    let vault = app.vault.as_ref().expect("演示保险库");
    let by_id: HashMap<&str, &VaultItem> =
        vault.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let totp_ids = filtered_with_pickers(
        &app,
        vault,
        &VaultFilters {
            totp_only: true,
            ..Default::default()
        },
        &by_id,
    );
    assert!(!totp_ids.is_empty());
    assert!(totp_ids.iter().all(|id| by_id[id.as_str()].has_totp()));

    let pk_ids = filtered_with_pickers(
        &app,
        vault,
        &VaultFilters {
            passkey_only: true,
            ..Default::default()
        },
        &by_id,
    );
    assert!(!pk_ids.is_empty(), "应命中 URL 匹配 github.com 的条目");
    assert!(
        pk_ids
            .iter()
            .all(|id| item_has_passkey(vault, by_id[id.as_str()]))
    );
}

// ===== 离屏 Offscreen 整行选中 / 双击打开回归测试 =====

struct TableHarness {
    app: KeyVaultApp,
    rows: Vec<RowView>,
    row_h: f32,
    bulk_sel: Vec<String>,
}

impl cpui::App for TableHarness {
    fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
        item_table(
            &mut self.app,
            ui,
            &self.rows,
            self.row_h,
            false,
            &mut self.bulk_sel,
        );
    }
}

fn make_table_harness(deleted_row0: bool, reprompt_row1: bool) -> (cpui::Offscreen, cpui::Context, TableHarness) {
    let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
    app.vault_selected = None;
    app.modal_edit_open = false;
    let theme = crate::theme::build_theme(false, app.set_accent, false);
    let row_h = theme.row_height;
    let items: Vec<(String, String, String)> = {
        let vault = app.vault.as_mut().expect("demo vault");
        vault.items[0].deleted = deleted_row0;
        vault.items[1].reprompt = reprompt_row1;
        vault.items[1].deleted = false;
        vault.items[..2]
            .iter()
            .map(|it| (it.id.clone(), it.name.clone(), it.username.clone()))
            .collect()
    };
    let rows = items
        .into_iter()
        .enumerate()
        .map(|(i, (id, name, username))| RowView {
            id,
            name,
            icon: IconName::Key,
            icon_color: theme.muted_foreground,
            favicon: None,
            kind_label: "登录",
            username: if username.is_empty() { "—".to_owned() } else { username },
            url: "https://example.com".to_owned(),
            has_username: true,
            has_password: true,
            has_totp: false,
            favorite: false,
            reprompt: i == 1 && reprompt_row1,
            star_color: theme.muted_foreground,
            updated: "刚刚".to_owned(),
            deleted: i == 0 && deleted_row0,
        })
        .collect();
    let target = cpui::Offscreen::new(1000.0, 400.0, 1.0).expect("offscreen");
    let ctx = cpui::Context::new(theme);
    let harness = TableHarness {
        app,
        rows,
        row_h,
        bulk_sel: Vec::new(),
    };
    (target, ctx, harness)
}

fn send_click(target: &mut cpui::Offscreen, ctx: &mut cpui::Context, h: &mut TableHarness, x: f32, y: f32) {
    // 悬停帧 → 按下帧 → 抬起帧。
    ctx.input = cpui::Input::default();
    ctx.input.pointer = Some((x, y));
    let _ = ctx.frame(target, h);

    ctx.input = cpui::Input::default();
    ctx.input.pointer = Some((x, y));
    ctx.input.pressed = true;
    ctx.input.down = true;
    let _ = ctx.frame(target, h);

    ctx.input = cpui::Input::default();
    ctx.input.pointer = Some((x, y));
    ctx.input.released = true;
    let _ = ctx.frame(target, h);
}

fn send_double_click(target: &mut cpui::Offscreen, ctx: &mut cpui::Context, h: &mut TableHarness, x: f32, y: f32) {
    send_click(target, ctx, h, x, y);
    std::thread::sleep(std::time::Duration::from_millis(80));
    send_click(target, ctx, h, x, y);
    ctx.input = cpui::Input::default();
    ctx.input.pointer = Some((x, y));
    let _ = ctx.frame(target, h);
}

/// 单击用户名列应选中整行但不触发编辑弹窗。
#[test]
fn table_single_click_username_col_selects_without_opening_edit() {
    let (mut target, mut ctx, mut h) = make_table_harness(false, false);
    let _ = ctx.frame(&mut target, &mut h);
    let y1 = 2.0 + h.row_h + 1.0 + h.row_h * 1.5;
    send_click(&mut target, &mut ctx, &mut h, 420.0, y1);
    assert_eq!(h.app.vault_selected.as_deref(), Some(h.rows[1].id.as_str()));
    assert!(!h.app.modal_edit_open, "单击不得打开编辑弹窗");
}

/// 双击名称列应打开对应条目编辑弹窗。
#[test]
fn table_double_click_name_col_opens_edit() {
    let (mut target, mut ctx, mut h) = make_table_harness(false, false);
    let _ = ctx.frame(&mut target, &mut h);
    let y0 = 2.0 + h.row_h + 1.0 + h.row_h * 0.5;
    send_double_click(&mut target, &mut ctx, &mut h, 155.0, y0);
    assert!(h.app.modal_edit_open, "双击名称列应打开编辑弹窗");
    assert_eq!(h.app.edit_draft.editing_id.as_deref(), Some(h.rows[0].id.as_str()));
}

/// 双击用户名列（非名称列）也应触发整行激活打开编辑弹窗。
#[test]
fn table_double_click_username_col_opens_edit() {
    let (mut target, mut ctx, mut h) = make_table_harness(false, false);
    let _ = ctx.frame(&mut target, &mut h);
    let y1 = 2.0 + h.row_h + 1.0 + h.row_h * 1.5;
    send_double_click(&mut target, &mut ctx, &mut h, 420.0, y1);
    assert!(h.app.modal_edit_open, "双击用户名列应整行触发打开编辑弹窗");
    assert_eq!(h.app.edit_draft.editing_id.as_deref(), Some(h.rows[1].id.as_str()));
}

/// 双击回收站条目应仅选中，不得直接打开编辑弹窗。
#[test]
fn table_double_click_trash_row_does_not_open_edit() {
    let (mut target, mut ctx, mut h) = make_table_harness(true, false);
    let _ = ctx.frame(&mut target, &mut h);
    let y0 = 2.0 + h.row_h + 1.0 + h.row_h * 0.5;
    send_double_click(&mut target, &mut ctx, &mut h, 420.0, y0);
    assert_eq!(h.app.vault_selected.as_deref(), Some(h.rows[0].id.as_str()));
    assert!(!h.app.modal_edit_open, "回收站条目双击不得打开编辑弹窗");
}

/// 双击开启了 reprompt 的条目须被主密码重验拦截，不得直接打开编辑弹窗。
#[test]
fn table_double_click_reprompt_row_is_guarded() {
    let (mut target, mut ctx, mut h) = make_table_harness(false, true);
    let _ = ctx.frame(&mut target, &mut h);
    let y1 = 2.0 + h.row_h + 1.0 + h.row_h * 1.5;
    send_double_click(&mut target, &mut ctx, &mut h, 420.0, y1);
    assert_eq!(h.app.vault_selected.as_deref(), Some(h.rows[1].id.as_str()));
    assert!(!h.app.modal_edit_open, "reprompt 条目双击不得绕过主密码重验");
}

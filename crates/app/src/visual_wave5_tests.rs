//! Wave 5 视觉验收补拍（离屏 PNG）+ 千条目过滤性能测试。
//!
//! `main.rs` 已声明 `#[cfg(test)] mod visual_wave5_tests;`，本文件不再包一层
//! `cfg(test)`。渲染 / 存盘断言与 `visual_tests.rs` 同一契约：`cpui::Offscreen`
//! 渲染两帧稳定 → `target/visual-review/` PNG 落盘，去重颜色数 > 15 防空白帧。
//!
//! 覆盖（6 用例 × 明暗 = 12 张）：
//! 1. `quick_search`：Quick Search 悬浮面板（`quick_search_trigger` 置位 →
//!    本模块首帧消费 → `open_dialog`；面板有淡入动画 → 首帧后 sleep 500ms
//!    跳过半透明帧，参照 `visual_tests.rs` modal_edit 先例）；
//! 2. `vault_bulk`：Vault 批量操作栏（选中非空才渲染——`vault_bulk_sel` 是
//!    `ui.local_mut` 局部状态、外部不可注入，经 [`BULK_SELECTION_SEED`]
//!    种子仓由 `bulk::action_bar` 的 cfg(test) 钩子合并，见该文件）；
//! 3. `generator_relay`：生成器「邮箱别名」分段（`GenTab::EmailRelay`）；
//! 4. `settings_service` / `settings_rules`：设置页全页（1280×4200 加长
//!    视口消除滚动遮挡——设置页卡片叠到 17+ 张、内容高 ≈3100px：1800 与
//!    3000 两轮实测均在「URL Overrides」卡中部截断（自动备份卡不进画面），
//!    参照 `visual_tests.rs` settings_browser 先例两度加高；前者侧重后台
//!    服务 / 局域网共享卡，后者侧重 Wave 5.6 规则三卡完整渲染；
//! 5. `modal_sync_conflict`：Bitwarden 同步冲突对比弹窗（`push_all` 构造
//!    演示 `ConflictPair`，字段按 `bitwarden::conflict` 真实结构）。
//!
//! 另：`thousand_item_filter_under_50ms`——1000 条目完整过滤路径（缓存
//! 必失效）实测 3 轮取最大值断言 < 50ms（验证 `app.rs` FilteredCache 效果）。

use std::cell::RefCell;
use std::path::Path;

use cpui::{Context, Offscreen};
use keyvault_core::bitwarden::{CipherMapping, ConflictPair};
use keyvault_core::model::{ItemKind, LoginData, SecretString, VaultItem};

use crate::app::{KeyVaultApp, Tab};
use crate::generator_state::GenTab;
use crate::visual_tests::{make_demo_app, render_case_png, save_png};

// ===== 批量选中种子仓（`bulk.rs` 的 cfg(test) 钩子读取） =====

thread_local! {
    /// 批量选中种子仓（仅测试构建存在）：`vault_bulk` 视觉用例经
    /// [`seed_bulk_selection`] 注入条目 ID，`views::vault::bulk::action_bar`
    /// 的 cfg(test) 钩子在下一帧读取合并进 `vault_bulk_sel` 局部状态
    /// （drain 一次即清空，不跨用例残留）。
    ///
    /// 存在意义：`vault_bulk_sel` 是 `ui.local_mut` 承载的局部状态，key 带
    /// 渲染位置 parent 链，从测试侧无法直接注入；模拟点击行首复选框又需
    /// 精确像素坐标（离屏布局不可预知）。种子钩子是唯一稳定通路。
    pub static BULK_SELECTION_SEED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// 注入批量选中集合（3 条演示条目 ID）：下一帧 `bulk::action_bar`
/// 合并进 `vault_bulk_sel`，令批量操作栏与复选框选中态可离屏拍摄。
pub fn seed_bulk_selection(ids: Vec<String>) {
    BULK_SELECTION_SEED.with(|seed| *seed.borrow_mut() = ids);
}

// ===== 渲染辅助（复用 visual_tests 的 save_png；此处只加弹窗 / 加长视口变体） =====

/// 弹窗用例渲染：首帧触发打开（含淡入半透明帧）→ sleep 500ms 跳过 →
/// 两帧稳定 → 存盘（参照 `visual_tests.rs:172-199` modal_edit 先例）。
fn render_dialog_case_png(app: &mut KeyVaultApp, file: &Path, dark: bool) {
    let mut target = Offscreen::new(1280.0, 800.0, 1.0).expect(
        "离屏目标创建失败：本机需有可用系统字体（含 CJK，如 Noto Sans CJK）",
    );
    let mut ctx = Context::new(crate::theme::build_theme(
        dark,
        app.set_accent,
        app.set_compact,
    ));
    // 第一帧：触发器消费 / open_dialog（快速搜索与冲突弹窗同款流程）。
    let _ = ctx.frame(&mut target, app);
    // 推进多帧让 dialog 淡入 / sheet 滑入动画完全收敛到 shown == 1.0。
    for _ in 0..16 {
        std::thread::sleep(std::time::Duration::from_millis(35));
        let _ = ctx.frame(&mut target, app);
    }
    save_png(target.snapshot(), file);
    assert!(file.is_file());
}

/// 加长视口（1280×4200）设置页全页渲染：两帧稳定后存盘（参照
/// `visual_tests.rs:154-170` settings_browser 先例，消除滚动遮挡、
/// 确认底部卡片完整渲染无截断）。
///
/// 视口高度两度加高：1800（先例）→ 3000 → 4200。设置页自 Wave 5 起
/// 新增 SSH Agent / GPG、密钥环、后台服务，Wave 5.6 再挂规则三卡，
/// 全页内容高 ≈3100px——3000 视口实测在「URL Overrides」卡中部截断
/// （「自动备份策略」卡不进画面），4200 起留足余量（尾部空白无妨）。
fn render_tall_case_png(app: &mut KeyVaultApp, file: &Path, dark: bool) {
    let mut target = Offscreen::new(1280.0, 4200.0, 1.0)
        .expect("离屏目标创建失败：本机需有可用系统字体（含 CJK）");
    let mut ctx = Context::new(crate::theme::build_theme(
        dark,
        app.set_accent,
        app.set_compact,
    ));
    let _ = ctx.frame(&mut target, app);
    let _ = ctx.frame(&mut target, app);
    save_png(target.snapshot(), file);
    assert!(file.is_file());
}

// ===== 同步冲突弹窗的演示数据 =====

/// 冲突演示条目（字段结构与 `views::modals_sync.rs` 测试 fixture 同构；
/// `updated_at` 取恒定 Unix 秒使「修改时间」行稳定可读）。
fn conflict_item(id: &str, name: &str) -> VaultItem {
    let at = ts(1_800_000_000);
    VaultItem {
        id: id.to_owned(),
        account_id: "acc-demo".to_owned(),
        name: name.to_owned(),
        username: "banshan".to_owned(),
        password: SecretString::new("v9Xk-2mPz"),
        urls: vec!["https://github.com".to_owned()],
        totp: None,
        notes: "演示冲突条目（本地与云端各一份）".to_owned(),
        tags: vec!["代码".to_owned()],
        fields: vec![],
        attachments: vec![],
        kind: ItemKind::Login(LoginData::default()),
        folder_id: None,
        favorite: true,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: at,
        updated_at: at,
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    }
}

/// 构造一对本地 / 远端冲突（名称与时间不同 → 对比行有「差异」高亮；
/// `ConflictPair` 字段按 `keyvault_core::bitwarden::conflict` 真实结构）。
fn conflict_pair(id: &str, local_name: &str, remote_name: &str) -> ConflictPair {
    ConflictPair {
        local: conflict_item(id, local_name),
        remote: conflict_item(id, remote_name),
        mapping: CipherMapping {
            cipher_id: format!("cipher-{id}"),
            revision_date: ts(1_800_000_000),
            dirty: true,
        },
        remote_revision: ts(1_900_000_000),
    }
}

/// 测试用固定时间戳（Unix 秒）。
fn ts(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
}

// ===== 补拍用例（12 张 PNG） =====

/// 6 用例 × 明暗 → `target/visual-review/`（`save_png` 内含去重色与落盘断言）。
#[test]
fn export_wave5_screenshots() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/visual-review");
    std::fs::create_dir_all(&out).expect("创建 visual-review 目录失败");
    let suffix = |dark: bool| if dark { "dark" } else { "light" };

    // ===== 1. Quick Search 悬浮面板（Wave 4）× 明暗 =====
    // 流程：置位一次性触发器 → 首帧 `quick_search::render` 消费并 open_dialog
    // → sleep 500ms 跳过淡入 → 两帧稳定 → 存盘。
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        app.quick_search_trigger = true;
        let file = out.join(format!("quick_search_{}.png", suffix(dark)));
        render_dialog_case_png(&mut app, &file, dark);
    }

    // ===== 2. Vault 批量操作栏（3 条选中）× 明暗 =====
    // 种子在 `action_bar` 读取合并后写回 `vault_bulk_sel`，同帧复选框选中态
    // 与操作栏（「已选 3 项」）一并入画；两帧渲染足够（无动画）。
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        let selected: Vec<String> = app
            .vault
            .as_ref()
            .map(|v| v.items.iter().take(3).map(|i| i.id.clone()).collect())
            .unwrap_or_default();
        assert_eq!(selected.len(), 3, "demo 保险库条目不足 3 条");
        seed_bulk_selection(selected);
        let file = out.join(format!("vault_bulk_{}.png", suffix(dark)));
        render_case_png(&mut app, &file, dark);
    }

    // ===== 3. 生成器「邮箱别名」分段（Wave 4）× 明暗 =====
    // `make_demo_app` 已按 Tab::Generator 调 `regenerate`；此处切到
    // EmailRelay 子页（`generator.rs` 整段委托 `generator_relay::render`）。
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Generator, dark);
        app.gen_tab = GenTab::EmailRelay;
        let file = out.join(format!("generator_relay_{}.png", suffix(dark)));
        render_case_png(&mut app, &file, dark);
    }

    // ===== 4. 设置页全页（后台服务 / 局域网共享卡完整无截断）× 明暗 =====
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Settings, dark);
        let file = out.join(format!("settings_service_{}.png", suffix(dark)));
        render_tall_case_png(&mut app, &file, dark);
    }

    // ===== 5. 设置页全页（规则卡视角；Wave 5.6 规则三卡验收）× 明暗 =====
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Settings, dark);
        let file = out.join(format!("settings_rules_{}.png", suffix(dark)));
        render_tall_case_png(&mut app, &file, dark);
    }

    // ===== 6. Bitwarden 同步冲突对比弹窗（两条演示冲突）× 明暗 =====
    // 流程：`push_all` 推入队列并置 open → 首帧 `render_conflicts` open_dialog
    // → sleep 500ms 跳过淡入 → 两帧稳定 → 存盘（离屏无输入，不触发决策分支）。
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        app.sync_conflicts.push_all(vec![
            conflict_pair("bw-github", "GitHub（本地已改）", "GitHub（云端新版）"),
            conflict_pair("bw-vault", "Vaultwarden 管理台", "Vaultwarden 管理台（云端）"),
        ]);
        let file = out.join(format!("modal_sync_conflict_{}.png", suffix(dark)));
        render_dialog_case_png(&mut app, &file, dark);
    }
}

// ===== 千条目过滤性能 =====

/// 千条目完整过滤路径实测：demo 保险库扩至 1000 条 → 空查询全量过滤
/// （`filter_items_named` + 回收站收窄 + 排序 + ID 克隆），3 轮取最大值
/// 断言 < 50ms。
///
/// 缓存失效方式：每轮 `save_vault()`（`vault_rev += 1`；demo 构造
/// `vault_file = None` → relock 分支跳过，零磁盘 IO、零 toast），保证
/// 3 轮都走**完整**过滤路径而非 FilteredCache 命中克隆。
#[test]
fn thousand_item_filter_under_50ms() {
    const TARGET_ITEMS: usize = 1000;

    let mut app = make_demo_app(Tab::Vault, false);
    {
        let vault = app.vault.as_mut().expect("demo 保险库应在场");
        // 先移除 demo 的回收站条目（1 条）：空查询的 alive 全集可控，
        // 便于精确断言 `ids.len() == 1000`。
        vault.items.retain(|item| !item.deleted);
        let base: Vec<VaultItem> = vault.items.clone();
        assert!(base.len() >= 11, "demo 条目意外不足");
        let account_id = vault
            .accounts
            .first()
            .map(|a| a.id.clone())
            .unwrap_or_default();
        let now = chrono::Utc::now();
        let mut seq = 0usize;
        while vault.items.len() < TARGET_ITEMS {
            // 循环复用原型条目改字段：名称 / 用户名带序号（可被空查询
            // 全量命中），时间戳递减保证排序路径真实工作。
            let proto = &base[seq % base.len()];
            let mut item = proto.clone();
            item.id = keyvault_core::model::Vault::new_uuid();
            item.name = format!("{} · 批量 #{:04}", proto.name, seq);
            item.username = format!("user{seq:04}@example.net");
            item.account_id = account_id.clone();
            item.updated_at = now - chrono::Duration::seconds(seq as i64);
            item.deleted = false;
            item.deleted_at = None;
            vault.items.push(item);
            seq += 1;
        }
        assert_eq!(vault.items.len(), TARGET_ITEMS);
    }

    let mut worst = std::time::Duration::ZERO;
    for round in 0..3 {
        // Wave 8 P0：demo 无 vault_file → Err 向上传播（不再静默零落盘成功）；
        // `vault_rev` 仍在 save_vault 入口递增，缓存失效目的不受影响。
        assert!(app.save_vault().is_err(), "无 vault_file 应向上报错");
        let start = std::time::Instant::now();
        let ids = app.filtered_item_ids();
        let elapsed = start.elapsed();
        assert_eq!(ids.len(), TARGET_ITEMS, "空查询应命中全部条目");
        println!("千条目完整过滤 round {round}: {elapsed:?}");
        worst = worst.max(elapsed);
    }
    println!("千条目完整过滤实测（3 轮最大值）: {worst:?}");
    assert!(
        worst < std::time::Duration::from_millis(50),
        "千条目完整过滤 {worst:?} 超出 50ms 预算"
    );
}
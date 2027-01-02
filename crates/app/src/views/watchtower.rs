//! 安全体检页：总分 KPI + 14 类风险分类卡网格 + 下钻表格（Wave 10 扩容：
//! 目录数据状态栏、逐检查开关、行内忽略）。
//!
//! 数据流：`wt_report` 为空时懒刷新 → 指标闭包外快照 → 交互收集
//! `pending_*` 退出闭包后统一派发。表格 `.show()` 闭包内严禁 `&mut app`；
//! 循环内卡片按 `check.label()` 包 `ui.key(...)`。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use cpui::{IconName, Style, TableColumn, Tone, Ui};
use zeroize::Zeroizing;

use keyvault_core::hibp::HibpClient;
use keyvault_core::model::VaultItem;
use keyvault_core::watchtower::extra::{self, DirectoryMeta};
use keyvault_core::watchtower::{Check, WatchtowerOptions};

use crate::app::{KeyVaultApp, Tab};
use crate::bus::AppMsg;
use crate::i18n::{is_en, tr};
use crate::theme::{card_style, empty_state, fmt_rel_time, stat_card};

// 持久化 / 已读未读 / 逐条忽略 / 增量缓存 / 高危通知（行数红线；挂载为
// `crate::views::watchtower::state`）。
#[path = "../watchtower_state.rs"]
pub mod state;

// 纯逻辑部件（cfg ↔ extras 组装 / 开关映射 / 描述文案 / HIBP 快照缩减 / 设置卡）
// 拆分至子模块（行数红线）。
#[path = "watchtower_parts.rs"]
mod parts;

// P1-9 主控接线点：`app.rs::refresh_watchtower` 复用本函数（配置开关 +
// 目录缓存不丢弃），勿改私有。
pub use parts::{WT_FILTERS, extras_from_cfg, normalized_rp_ids};
use parts::{check_desc, checks_settings_card, dismissed_findings_card, is_critical, reduced_for_hibp, score_card};

/// 14 项体检的固定顺序（Wave 10 Track C 扩容）。
const CHECKS: [Check; 14] = [
    Check::WeakPassword,
    Check::DuplicatePassword,
    Check::MissingTfa,
    Check::InsecureUrl,
    Check::ExpiringSoon,
    Check::DuplicateItem,
    Check::Incomplete,
    Check::Compromised,
    Check::WebsitePwned,
    Check::DuplicateUris,
    Check::BroadUri,
    Check::TotpUnusable,
    Check::WeakSshKey,
    Check::PasskeyAvailable,
];

/// 目录更新结果槽（worker → 视图下一帧取用；drain 即清）。
static DIR_UPDATE_RESULT: Mutex<Option<extra::DirectoryUpdate>> = Mutex::new(None);

/// 后台体检进行中标志（P2：模块级静态量——`clear_on_lock` 可在无 `ui`
/// 句柄的 `lock_now` 里复位；此前挂 `ui.local` 锁定后悬挂）。
static WT_SCANNING: AtomicBool = AtomicBool::new(false);

/// 目录更新进行中标志（P2：与扫描标志同款静态量——锁定时可复位，防
/// 「锁定时更新完成、结果被 clear_on_lock 丢弃、busy 永久悬挂」）。
static WT_DIR_BUSY: AtomicBool = AtomicBool::new(false);

/// 锁定清理（`app_security::lock_now` 接线调用）：复位扫描 / 目录 busy
/// 标志、丢弃在途目录更新结果并清空内存体检缓存（P2 / P2-4）。
pub fn clear_on_lock() {
    WT_SCANNING.store(false, Ordering::Relaxed);
    WT_DIR_BUSY.store(false, Ordering::Relaxed);
    *DIR_UPDATE_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = None;
    state::clear_on_lock();
}

/// 后台体检是否进行中（防重入派发）。
fn scanning() -> bool {
    WT_SCANNING.load(Ordering::Relaxed)
}

/// 置位 / 复位后台体检进行中标志（供 `app_vault::refresh_watchtower` 与
/// `app_run` 的 `WatchtowerDone` 臂同步更新）。
pub fn set_scanning(active: bool) {
    WT_SCANNING.store(active, Ordering::Relaxed);
}

/// 目录 meta 的帧级缓存（P2：避免每帧读盘 + 解析 JSON——首帧 / 目录更新
/// 完成后重读一次，期间快照复用）。
fn cached_meta(ui: &mut Ui<'_>) -> DirectoryMeta {
    let loaded: bool = ui.local_mut("wt_meta_loaded", || false, |v| *v);
    if loaded {
        return ui.local_mut("wt_meta_cache", DirectoryMeta::default, |s| s.clone());
    }
    let meta = extra::load_meta(&extra::cache_default_dir());
    ui.local_mut("wt_meta_loaded", || false, |v| *v = true);
    ui.local_mut("wt_meta_cache", DirectoryMeta::default, |s| *s = meta.clone());
    meta
}

/// 使目录 meta 缓存失效（目录更新完成 / 重新进入本页时调用）。
fn invalidate_meta_cache(ui: &mut Ui<'_>) {
    ui.local_mut("wt_meta_loaded", || false, |v| *v = false);
}

/// 派发后台体检（Wave 8：zxcvbn 全量扫描移出 UI 线程；扩展上下文组装见
/// `watchtower_parts::extras_from_cfg`，pub 供 `app.rs` 复用）。
///
/// worker 持一次性条目快照运行 `watchtower::scan_with`，经
/// `AppMsg::WatchtowerDone` 整体替换 `wt_report`。core 的扫描是整体式
/// API（无按检查项拆分的入口），worker 需完整条目克隆（与既有 HIBP
/// worker 同一快照模式）。
pub fn spawn_scan(app: &mut KeyVaultApp, _ui: &mut Ui<'_>) {
    // 注：`ui` 参数保留（`shell.rs` 等外部调用点签名冻结）；busy 标志已
    // 迁至模块级 `WT_SCANNING` 静态量（可在 lock_now 中复位）。
    if scanning() {
        return;
    }
    let Some(bus) = app.bus.clone() else {
        // 总线未就绪（极早期帧）：退回同步扫描，保证首屏有报告。
        app.refresh_watchtower();
        return;
    };
    let items: Vec<VaultItem> = app
        .vault
        .as_ref()
        .map(|v| v.items.iter().filter(|item| !item.deleted).cloned().collect())
        .unwrap_or_default();
    let opts = WatchtowerOptions {
        weak_score_max: app.wt_weak_score_max,
        expiring_days: app.wt_expiring_days,
        compromised_prefixes: Default::default(),
        compromised_items: app.wt_hibp_items.clone(),
    };
    // 目录索引与开关上下文在 worker 侧组装（缓存 IO 不占 UI 线程）。
    let watch_opts = app.cfg.watchtower_opts.clone();
    // P1-9：RP ID 归一（完整 URL / 大写 / 尾点 → 裸小写 host）。
    let passkey_rp_ids: BTreeSet<String> = app
        .vault
        .as_ref()
        .map(normalized_rp_ids)
        .unwrap_or_default();
    let epoch = app.lock_epoch;
    WT_SCANNING.store(true, Ordering::Relaxed);
    bus.spawn(move |bus| {
        let extras = extras_from_cfg(&watch_opts, passkey_rp_ids);
        let report = keyvault_core::watchtower::scan_with(&items, &opts, &extras);
        bus.send(AppMsg::WatchtowerDone { epoch, report });
    });
}

/// 安全体检页渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 目录更新结果槽（任何早退之前消费，防 busy 标志悬挂）=====
    {
        let mut slot = DIR_UPDATE_RESULT.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(update) = slot.take() {
            WT_DIR_BUSY.store(false, Ordering::Relaxed);
            // 目录已更新：meta 缓存失效（下一帧重读新时间戳）。
            invalidate_meta_cache(ui);
            if update.all_ok() {
                app.toast_ok(tr("目录已更新"), update.summary());
            } else {
                app.toast_err(tr("目录部分更新失败"), update.summary());
            }
        }
    }

    // 懒刷新：首次进入本页补跑一次体检（Wave 8 起为后台异步）。
    if app.wt_report.is_none() {
        spawn_scan(app, ui);
    }
    // 后台扫描回报由 `AppMsg::WatchtowerDone` 写入 `wt_report`；此处读取。
    let Some(raw_report) = app.wt_report.as_ref() else {
        // 尚无报告（首扫进行中）：给出进行中提示。
        empty_state(
            ui,
            IconName::Shield,
            tr("正在体检…"),
            tr("后台扫描弱密码与 14 类风险，完成后自动展示"),
        );
        ui.spinner();
        ui.request_repaint_after(std::time::Duration::from_millis(200));
        return;
    };

    // 报告去重记账 + 未读高危发现系统通知（P2-4）。
    state::on_report_ready(raw_report, app.notifications.as_ref());
    let unread = state::unread_count(raw_report);
    let dismissed_total = state::dismissed_entries().len();
    let report = state::filter_report(raw_report);

    // ===== 数据快照（report / app 只读借用，交互全部延迟派发） =====
    let score = report.score;
    let findings_total = report.findings.len();
    // Wave 8：体检通过（零发现）时清掉过期的下钻焦点，防下次进入页面
    // 仍残留旧类目的下钻表。
    if findings_total == 0 && app.wt_focus.is_some() {
        app.wt_focus = None;
    }
    let counts: Vec<(Check, usize)> = CHECKS.iter().map(|&c| (c, report.count(c))).collect();
    // 受影响条目去重数。
    let mut affected_all: Vec<String> = report.findings.iter().map(|f| f.item_id.clone()).collect();
    affected_all.sort();
    affected_all.dedup();
    let affected_total = affected_all.len();
    let focus = app.wt_focus;

    // 下钻行快照（当前 focus 的受影响条目：ID / 名称 / 详情 / 相对更新）。
    let drill_rows: Vec<(String, String, String, String)> = focus
        .map(|check| {
            let by_id: std::collections::HashMap<&str, &VaultItem> = app
                .vault
                .as_ref()
                .map(|v| v.items.iter().map(|i| (i.id.as_str(), i)).collect())
                .unwrap_or_default();
            let details: std::collections::HashMap<&str, &str> = report
                .findings
                .iter()
                .filter(|f| f.check == check)
                .map(|f| (f.item_id.as_str(), f.detail.as_str()))
                .collect();
            report
                .affected_ids(check)
                .into_iter()
                .map(|id| {
                    let item = by_id.get(id.as_str()).copied();
                    let name = item.map(|i| i.name.clone()).unwrap_or_else(|| id.clone());
                    let updated = item.map(|i| fmt_rel_time(i.updated_at)).unwrap_or_default();
                    let detail = details.get(id.as_str()).copied().unwrap_or("").to_owned();
                    (id, name, detail, updated)
                })
                .collect()
        })
        .unwrap_or_default();

    // ===== 总分卡行 =====
    ui.row().w_fill().gap(12).children(|ui| {
        score_card(ui, score);
        stat_card(
            ui,
            IconName::Warning,
            tr("风险条目"),
            &affected_total.to_string(),
            tr("去重后受影响条目"),
            Tone::Warning,
        );
        stat_card(
            ui,
            IconName::Search,
            tr("检出项"),
            &findings_total.to_string(),
            tr("14 类风险合计发现"),
            Tone::Neutral,
        );
    });

    // ===== 未读提示与「全部已读」（P2-4）=====
    let mut want_mark_read = false;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        if unread > 0 {
            let unread_text = if is_en() { format!("Unread {unread}") } else { format!("未读 {unread}") };
            ui.badge(unread_text).warning();
        } else {
            ui.badge(tr("全部已读")).success();
        }
        if dismissed_total > 0 {
            let dim_text = if is_en() { format!("Dismissed {dismissed_total}") } else { format!("已忽略发现 {dismissed_total}") };
            ui.badge(dim_text).tone(Tone::Neutral);
        }
        ui.spacer();
        if unread > 0
            && ui
                .button(tr("全部已读"))
                .outline()
                .small()
                .icon(IconName::Check)
                .clicked()
        {
            want_mark_read = true;
        }
    });
    if want_mark_read {
        state::mark_all_read(raw_report);
    }

    // ===== 目录数据状态栏 + 「更新目录」（P1-11 / P1-12 / P1-13）=====
    directory_card(app, ui);

    // ===== HIBP 在线检测操作条（k-Anonymity：明文密码与完整哈希绝不出网） =====
    let mut start_hibp = false;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        let t = ui.theme();
        ui.icon(IconName::Cloud).size(15).text_color(t.accent);
        ui.text(tr("HIBP 在线泄露检测（仅发送 SHA-1 前 5 位）"))
            .text_sm()
            .muted()
            .w_fill()
            .truncate();
        // 检测进行中：禁用 + 文案切换（防并发重复请求）。
        let clicked = if app.hibp_busy {
            ui.button(tr("检测中…")).outline().small().disabled(true).clicked()
        } else {
            ui.button(tr("开始检测")).outline().small().icon(IconName::Search).clicked()
        };
        start_hibp = clicked;
    });
    // 点击 → 快照 + 后台 worker（`HibpDone` 回报命中条目 ID 集）。
    if start_hibp
        && let Some(bus) = app.bus.clone()
    {
        // Wave 8：后台线程只拿 (id, password)（含 deleted 标记）——
        // `compromised_item_ids` 只读这三个字段，缩减快照最小化 worker
        // 上的明文暴露面（名称 / URL / 备注等不进后台线程）。
        let items: Vec<VaultItem> = app
            .vault
            .as_ref()
            .map(|v| {
                v.items
                    .iter()
                    .filter(|item| !item.deleted)
                    .map(reduced_for_hibp)
                    .collect()
            })
            .unwrap_or_default();
        let epoch = app.lock_epoch;
        app.hibp_busy = true;
        bus.spawn(move |bus| {
            let result = HibpClient::new()
                .and_then(|client| client.compromised_item_ids(&items))
                .map_err(|e| e.to_string());
            bus.send(AppMsg::HibpDone { epoch, result });
        });
    }

    // ===== 检查项设置卡（P2-5 / P2-6；改动 → cfg 持久化 + 重扫）=====
    checks_settings_card(app, ui);

    // ===== 无风险：整体通过空态（不再渲染网格与下钻） =====
    if findings_total == 0 {
        empty_state(
            ui,
            IconName::ShieldCheck,
            tr("安全体检通过"),
            tr("未发现弱密码 / 重复 / 泄露等 14 类风险"),
        );
        dismissed_findings_card(app, ui);
        return;
    }

    // ===== 分类卡网格 =====
    let mut pending_focus: Option<Check> = None;
    ui.grid(200).gap(14).children(|ui| {
        for (check, count) in &counts {
            let check = *check;
            let count = *count;
            let focused = focus == Some(check);
            ui.key(check.label(), |ui| {
                let t = ui.theme();
                // 受影响 > 0 → danger 边框；当前下钻 → 强调色边框。
                let border = if focused {
                    t.accent.alpha(0.55)
                } else if count > 0 {
                    t.danger.alpha(0.4)
                } else {
                    t.border
                };
                // 数值颜色：高危类 danger、其余 > 0 warning、0 muted。
                let count_color = if count > 0 && is_critical(check) {
                    t.danger
                } else if count > 0 {
                    t.warning
                } else {
                    t.muted_foreground
                };
                let surface = t.surface;
                let radius_lg = t.radius_lg;
                // Wave 8：整卡可点击（children_with_response），标题不再是
                // 卡内局部按钮——点卡片任意处即可下钻。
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
                        ui.text(tr(check.label())).text_sm().font_semibold();
                        ui.text(count.to_string())
                            .text_size(18)
                            .font_bold()
                            .mono()
                            .text_color(count_color);
                        ui.text(tr(check_desc(check))).text_sm().muted().line_clamp(2);
                    });
                if resp.clicked() {
                    pending_focus = Some(check);
                }
            });
        }
    });
    // 退出网格闭包后统一派发。
    if let Some(check) = pending_focus {
        app.wt_focus = Some(check);
    }

    // ===== 下钻卡 =====
    if let Some(check) = focus {
        drill_card(app, ui, check, &drill_rows);
    }

    // ===== 可折叠「已忽略发现」恢复面板（P2-4）=====
    dismissed_findings_card(app, ui);
}

/// 目录数据状态卡：三源时间戳 + 「更新目录」+ HIBP API Key 输入（P1-11 / P1-12 / P1-13）。
fn directory_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // P2：meta 经帧级缓存读取（首帧 / 更新完成后才落盘重读，不逐帧 IO）。
    let meta = cached_meta(ui);
    let busy: bool = WT_DIR_BUSY.load(Ordering::Relaxed);
    let cfg_hibp = app.cfg.watchtower_opts.hibp_api_key.clone();
    // ui.local_mut 读写保持同一层级；仅当外部 cfg 变化时重同步，不覆盖用户编辑草稿。
    let (mut hibp_draft, mut hibp_synced): (String, String) = ui.local_mut(
        "wt_hibp_api_key_draft",
        || (cfg_hibp.clone(), cfg_hibp.clone()),
        |s| s.clone(),
    );
    if cfg_hibp != hibp_synced {
        hibp_draft = cfg_hibp.clone();
        hibp_synced = cfg_hibp;
    }
    let mut want_update = false;
    let mut want_save_key = false;
    let t = ui.theme();
    let card = card_style(&t);
    let tfa_snap_count = extra::embedded_tfa_domains().len();
    let pk_snap_count = extra::embedded_passkey_domains().len();

    ui.container(card).children(|ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.icon(IconName::Database)
                .size(15)
                .text_color(t.accent);
            ui.text(tr("站点目录数据（2fa.directory · passkeys.directory · HIBP）"))
                .text_sm()
                .font_semibold()
                .w_fill()
                .truncate();
            let mut btn = ui
                .button(tr("更新目录"))
                .outline()
                .small()
                .icon(IconName::Download);
            if busy {
                btn = btn.disabled(true).tooltip(tr("正在后台拉取目录数据…"));
            }
            if btn.clicked() {
                want_update = true;
            }
        });
        let stamp = |s: &Option<extra::IndexStamp>, fallback: Option<usize>| match (s, fallback) {
            (Some(stamp), _) if is_en() => format!("{} ({} entries)", stamp.fetched_at.format("%Y-%m-%d"), stamp.count),
            (Some(stamp), _) => format!("{}（{} 条）", stamp.fetched_at.format("%Y-%m-%d"), stamp.count),
            (None, Some(n)) if is_en() => format!("Built-in snapshot ({n} entries)"),
            (None, Some(n)) => format!("内置快照（{n} 条）"),
            (None, None) => tr("未拉取").to_owned(),
        };
        let (s_tfa, s_pk, s_br) = (stamp(&meta.tfa, Some(tfa_snap_count)), stamp(&meta.passkeys, Some(pk_snap_count)), stamp(&meta.breaches, None));
        let dir_line = if is_en() {
            format!("2FA dir: {s_tfa} · Passkey dir: {s_pk} · HIBP breaches: {s_br}")
        } else {
            format!("2FA 目录：{s_tfa} · Passkey 目录：{s_pk} · HIBP 泄露：{s_br}")
        };
        ui.text(dir_line).text_sm().muted();
        if meta.tfa.is_none() || meta.passkeys.is_none() {
            ui.text(tr("当前使用内置离线快照作为基线；点击「更新目录」联网获取完整目录并缓存。"))
                .text_sm()
                .muted();
        }
        // P1-13：HIBP API Key 掩码输入与保存（仅用于网站级泄露 API 鉴权头）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("HIBP API Key").text_sm().muted();
            ui.text_input(&mut hibp_draft)
                .password()
                .revealable()
                .placeholder(tr("可选：填写后带 hibp-api-key 头拉取网站泄露列表"))
                .w_fill();
            if ui
                .button(tr("保存 Key"))
                .outline()
                .small()
                .icon(IconName::Save)
                .clicked()
            {
                want_save_key = true;
            }
        });
        if busy {
            ui.row().gap(6).items_center().children(|ui| {
                ui.spinner();
                ui.text(tr("后台拉取中（每源最长 60 秒，失败自动降级跳过）"))
                    .text_sm()
                    .muted();
            });
        }
    });

    if want_save_key {
        let trimmed = hibp_draft.trim().to_owned();
        app.cfg.watchtower_opts.hibp_api_key = trimmed.clone();
        app.save_cfg();
        hibp_draft = trimmed.clone();
        hibp_synced = trimmed;
        app.toast_ok(tr("已保存"), tr("HIBP API Key 已写入配置文件"));
    }
    ui.local_mut(
        "wt_hibp_api_key_draft",
        || (String::new(), String::new()),
        |s| *s = (hibp_draft, hibp_synced),
    );

    if want_update
        && let Some(bus) = app.bus.clone()
    {
        WT_DIR_BUSY.store(true, Ordering::Relaxed);
        // P2：Key 摘要经 `Zeroizing` 承载（Drop 擦除；cfg 原串不动）。
        let hibp_key = Zeroizing::new(app.cfg.watchtower_opts.hibp_api_key.trim().to_owned());
        // 重扫快照：更新完成后立即用新缓存出报告。
        let items: Vec<VaultItem> = app
            .vault
            .as_ref()
            .map(|v| v.items.iter().filter(|item| !item.deleted).cloned().collect())
            .unwrap_or_default();
        let opts = WatchtowerOptions {
            weak_score_max: app.wt_weak_score_max,
            expiring_days: app.wt_expiring_days,
            compromised_prefixes: Default::default(),
            compromised_items: app.wt_hibp_items.clone(),
        };
        let watch_opts = app.cfg.watchtower_opts.clone();
        // P1-9：RP ID 归一后再进扫描上下文。
        let passkey_rp_ids: BTreeSet<String> = app
            .vault
            .as_ref()
            .map(normalized_rp_ids)
            .unwrap_or_default();
        let epoch = app.lock_epoch;
        bus.spawn(move |bus| {
            // 三源独立更新：成功落盘，失败降级。
            let update = extra::update_all(
                &extra::cache_default_dir(),
                (!hibp_key.is_empty()).then_some(hibp_key.as_str()),
            );
            DIR_UPDATE_RESULT
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replace(update);
            let extras = extras_from_cfg(&watch_opts, passkey_rp_ids);
            let report = keyvault_core::watchtower::scan_with(&items, &opts, &extras);
            bus.send(AppMsg::WatchtowerDone { epoch, report });
        });
    }
}

/// 下钻卡：标题（分类 · 受影响 N）+ 表格（名称 / 详情 / 更新）+ 关闭。
///
/// 行点击 → 跳转密码库并选中条目（`pending_jump` 延迟派发）。
fn drill_card(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    check: Check,
    drill_rows: &[(String, String, String, String)],
) {
    let t = ui.theme();
    let card = card_style(&t);
    let row_h = t.row_height;
    let label = tr(check.label());
    let total = drill_rows.len().to_string();

    let mut pending_jump: Option<usize> = None;
    let mut pending_dismiss: Option<(String, Check)> = None;
    let mut pending_ignore: Option<String> = None;
    let mut pending_close = false;
    ui.container(card).children(|ui| {
        // 标题行 + 关闭按钮。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let title = if is_en() {
                format!("{label} · Affected items: {total}")
            } else {
                format!("{label} · 受影响条目 {total}")
            };
            ui.heading(title).w_fill().truncate();
            let closed = ui
                .button("")
                .ghost()
                .small()
                .icon_only()
                .icon(IconName::Close)
                .tooltip(tr("收起下钻"))
                .clicked();
            if closed {
                pending_close = true;
            }
        });

        if drill_rows.is_empty() {
            empty_state(ui, IconName::Success, tr("这一项没有发现问题"), tr("继续保持"));
        } else {
            let mut drill_sel = ui.local_mut(
                "wt_drill_sel",
                || (None::<Check>, None::<usize>),
                |(prev_check, sel)| {
                    if *prev_check != Some(check) {
                        *prev_check = Some(check);
                        *sel = None;
                    }
                    sel.filter(|&i| i < drill_rows.len())
                },
            );
            let cols = [
                TableColumn::new(tr("名称")).w_fill(),
                TableColumn::new(tr("详情")).w_fill(),
                TableColumn::new(tr("更新")).w(110),
            ];
            let table_h = ((drill_rows.len() as f32) * row_h + 40.0).clamp(160.0, 320.0);
            // `.show()` 闭包内不触碰 `app`：行点击与忽略动作延迟收集。
            let table = ui
                .table(&cols, drill_rows.len())
                .h(table_h)
                .row_height(row_h)
                .striped()
                .selected(&mut drill_sel)
                .show(|row, idx| {
                    let r = &drill_rows[idx];
                    // 名称 + 「忽略此项」（单发现级）+ 「忽略条目」（整条级）。
                    row.cell(|ui| {
                        ui.row().w_fill().gap(4).items_center().children(|ui| {
                            if ui.button(r.1.as_str()).ghost().small().w_fill().clicked() {
                                pending_jump = Some(idx);
                            }
                            if ui
                                .button(tr("忽略此项"))
                                .ghost()
                                .small()
                                .tooltip(tr("仅忽略此条发现（可在下方「已忽略发现」中恢复）"))
                                .clicked()
                            {
                                pending_dismiss = Some((r.0.clone(), check));
                            }
                            if ui
                                .button("")
                                .ghost()
                                .small()
                                .icon_only()
                                .icon(IconName::EyeOff)
                                .tooltip(tr("忽略此条目的全部体检提醒（可在「检查项设置」清空名单）"))
                                .clicked()
                            {
                                pending_ignore = Some(r.0.clone());
                            }
                        });
                    });
                    row.text(r.2.as_str()).text_sm().muted().truncate();
                    row.text(r.3.as_str()).text_sm().muted();
                });
            if pending_jump.is_none()
                && pending_dismiss.is_none()
                && pending_ignore.is_none()
                && let Some(i) = table.activated()
            {
                pending_jump = Some(i);
            }
            ui.local_mut(
                "wt_drill_sel",
                || (None::<Check>, None::<usize>),
                |s| *s = (Some(check), drill_sel),
            );
        }
    });
    // 退出容器闭包后统一派发。
    if let Some(i) = pending_jump
        && let Some(r) = drill_rows.get(i)
    {
        app.vault_selected = Some(r.0.clone());
        app.vault_reveal_pw = false;
        app.tab = Tab::Vault;
    }
    if let Some((item_id, check)) = pending_dismiss {
        state::dismiss_finding(&item_id, check);
    }
    if let Some(item_id) = pending_ignore {
        app.cfg.watchtower_opts.ignored_item_ids.insert(item_id);
        app.save_cfg();
        // 重扫（忽略名单生效后该条目从全部检查中消失）。
        app.wt_report = None;
    }
    if pending_close {
        app.wt_focus = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P2 回归：clear_on_lock 复位扫描标志并丢弃在途目录更新结果
    ///（锁定后残留结果不得在解锁后被误采纳）。
    #[test]
    fn clear_on_lock_resets_scanning_and_dir_result() {
        WT_SCANNING.store(true, Ordering::Relaxed);
        DIR_UPDATE_RESULT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(extra::DirectoryUpdate {
                tfa: Ok(1),
                passkeys: Ok(1),
                breaches: Ok(1),
            });
        clear_on_lock();
        assert!(!scanning(), "扫描标志必须复位");
        assert!(
            DIR_UPDATE_RESULT.lock().unwrap_or_else(|e| e.into_inner()).is_none(),
            "在途目录结果必须丢弃"
        );
    }
}

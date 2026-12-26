//! 安全体检页：总分 KPI + 8 类风险分类卡网格 + 下钻表格。
//!
//! 数据流：`wt_report` 为空时顶部懒刷新一次 → 全部指标在闭包外快照
//! （`score` / `counts` / 下钻行）→ 网格卡点击收集 `pending_focus`、
//! 下钻表行点击收集 `pending_jump`，退出对应闭包后统一派发
//! （`wt_focus` / 跳转密码库并选中条目）。
//!
//! 表格 `.show()` 闭包内严禁 `&mut app`；循环内卡片按 `check.label()`
//! 包 `ui.key(...)`。

use cpui::{IconName, Style, TableColumn, Tone, Ui};

use keyvault_core::hibp::HibpClient;
use keyvault_core::model::VaultItem;
use keyvault_core::watchtower::Check;

use crate::app::{KeyVaultApp, Tab};
use crate::bus::AppMsg;
use crate::theme::{card_style, empty_state, fmt_rel_time, stat_card};

/// 8 项体检的固定顺序。
const CHECKS: [Check; 8] = [
    Check::WeakPassword,
    Check::DuplicatePassword,
    Check::MissingTfa,
    Check::InsecureUrl,
    Check::ExpiringSoon,
    Check::DuplicateItem,
    Check::Incomplete,
    Check::Compromised,
];

/// 后台体检是否进行中（`ui.local_mut` 局部标志，防重入派发）。
fn scanning(ui: &mut Ui<'_>) -> bool {
    ui.local_mut("wt_scanning", || false, |v| *v)
}

/// 派发后台体检（Wave 8：zxcvbn 全量扫描移出 UI 线程）。
///
/// worker 持一次性条目快照运行 `watchtower::scan`，经 `AppMsg::WatchtowerDone`
/// 整体替换 `wt_report`。core 的 `scan` 是整体式 API（无按检查项拆分的
/// 入口），worker 需完整条目克隆（与既有 HIBP worker 同一快照模式）；
/// 「只拿 (id, password)」的细粒度 API 属 Track A 后续项（见报告）。
pub fn spawn_scan(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if scanning(ui) {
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
    let opts = keyvault_core::watchtower::WatchtowerOptions {
        weak_score_max: app.wt_weak_score_max,
        expiring_days: app.wt_expiring_days,
        compromised_prefixes: Default::default(),
        compromised_items: app.wt_hibp_items.clone(),
    };
    let epoch = app.lock_epoch;
    ui.local_mut("wt_scanning", || false, |v| *v = true);
    bus.spawn(move |bus| {
        let report = keyvault_core::watchtower::scan(&items, &opts);
        bus.send(AppMsg::WatchtowerDone { epoch, report });
    });
}

/// 安全体检页渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 报告已就绪 → 清除后台扫描标志（WatchtowerDone 由 app_run 写入报告，
    // 本视图无从挂钩其时机，以「有报告」为完成信号）。
    if app.wt_report.is_some() {
        ui.local_mut("wt_scanning", || false, |v| *v = false);
    }
    // 懒刷新：首次进入本页补跑一次体检（Wave 8 起为后台异步）。
    if app.wt_report.is_none() {
        spawn_scan(app, ui);
    }
    // 后台扫描回报由 `AppMsg::WatchtowerDone` 写入 `wt_report`；此处读取。
    let Some(report) = app.wt_report.as_ref() else {
        // 尚无报告（首扫进行中）：给出进行中提示。
        empty_state(
            ui,
            IconName::Shield,
            "正在体检…",
            "后台扫描弱密码与 8 类风险，完成后自动展示",
        );
        ui.spinner();
        ui.request_repaint_after(std::time::Duration::from_millis(200));
        return;
    };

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
    // 单次索引替代双重线性扫描：条目 ID → 条目引用 + (item, check) → 详情。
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
            "风险条目",
            &affected_total.to_string(),
            "去重后受影响条目",
            Tone::Warning,
        );
        stat_card(
            ui,
            IconName::Search,
            "检出项",
            &findings_total.to_string(),
            "8 类风险合计发现",
            Tone::Neutral,
        );
    });

    // ===== HIBP 在线检测操作条（k-Anonymity：明文密码与完整哈希绝不出网） =====
    let mut start_hibp = false;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        let t = ui.theme();
        ui.icon(IconName::Cloud).size(15).text_color(t.accent);
        ui.text("HIBP 在线泄露检测（仅发送 SHA-1 前 5 位）")
            .text_sm()
            .muted()
            .w_fill()
            .truncate();
        // 检测进行中：禁用 + 文案切换（防并发重复请求）。
        let clicked = if app.cloud_busy {
            ui.button("检测中…").outline().small().disabled(true).clicked()
        } else {
            ui.button("开始检测").outline().small().icon(IconName::Search).clicked()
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
        app.cloud_busy = true;
        bus.spawn(move |bus| {
            let result = HibpClient::new()
                .and_then(|client| client.compromised_item_ids(&items))
                .map_err(|e| e.to_string());
            bus.send(AppMsg::HibpDone { epoch, result });
        });
    }

    // ===== 无风险：整体通过空态（不再渲染网格与下钻） =====
    if findings_total == 0 {
        empty_state(
            ui,
            IconName::ShieldCheck,
            "安全体检通过",
            "未发现弱密码 / 重复 / 泄露等 8 类风险",
        );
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
                        ui.text(check.label()).text_sm().font_semibold();
                        ui.text(count.to_string())
                            .text_size(18)
                            .font_bold()
                            .mono()
                            .text_color(count_color);
                        ui.text(check_desc(check)).text_sm().muted().line_clamp(2);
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
}

/// 大号安全评分卡（score/100，按分数取色）。
fn score_card(ui: &mut Ui<'_>, score: u32) {
    let t = ui.theme();
    let (color, icon) = if score >= 80 {
        (t.success, IconName::ShieldCheck)
    } else if score >= 60 {
        (t.warning, IconName::Shield)
    } else {
        (t.danger, IconName::Warning)
    };
    let surface = t.surface;
    let border = t.border;
    let radius_lg = t.radius_lg;
    ui.container(
        Style::column()
            .w_fill()
            .p(14)
            .gap(6)
            .bg(surface)
            .border(1, border)
            .rounded(radius_lg),
    )
    .children(|ui| {
        ui.row()
            .w_fill()
            .items_center()
            .justify_between()
            .children(|ui| {
                ui.text("安全评分").text_sm().muted();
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
        ui.text(format!("{score}/100"))
            .text_size(20)
            .font_bold()
            .mono()
            .text_color(color);
        ui.text("满分 100 · 越高越安全")
            .text_sm()
            .muted()
            .truncate();
    });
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
    let label = check.label();
    let total = drill_rows.len().to_string();

    let mut pending_jump: Option<usize> = None;
    let mut pending_close = false;
    ui.container(card).children(|ui| {
        // 标题行 + 关闭按钮。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.heading(format!("{label} · 受影响条目 {total}"))
                .w_fill()
                .truncate();
            let closed = ui
                .button("")
                .ghost()
                .small()
                .icon_only()
                .icon(IconName::Close)
                .tooltip("收起下钻")
                .clicked();
            if closed {
                pending_close = true;
            }
        });

        if drill_rows.is_empty() {
            empty_state(ui, IconName::Success, "这一项没有发现问题", "继续保持");
        } else {
            let cols = [
                TableColumn::new("名称").w_fill(),
                TableColumn::new("详情").w_fill(),
                TableColumn::new("更新").w(110),
            ];
            let table_h = ((drill_rows.len() as f32) * row_h + 40.0).clamp(160.0, 320.0);
            // `.show()` 闭包内不触碰 `app`：行点击延迟收集。
            let _ = ui
                .table(&cols, drill_rows.len())
                .h(table_h)
                .show(|row, idx| {
                    let r = &drill_rows[idx];
                    // 名称：ghost 按钮点击跳转。
                    row.cell(|ui| {
                        if ui.button(r.1.as_str()).ghost().small().w_fill().clicked() {
                            pending_jump = Some(idx);
                        }
                    });
                    row.text(r.2.as_str()).text_sm().muted().truncate();
                    row.text(r.3.as_str()).text_sm().muted();
                });
        }
    });
    // 退出容器闭包后统一派发。
    if let Some(i) = pending_jump
        && let Some(r) = drill_rows.get(i) {
            app.vault_selected = Some(r.0.clone());
            app.vault_reveal_pw = false;
            app.tab = Tab::Vault;
        }
    if pending_close {
        app.wt_focus = None;
    }
}

/// 每类风险的一行说明。
fn check_desc(check: Check) -> &'static str {
    match check {
        Check::WeakPassword => "zxcvbn 强度评分偏低的弱密码",
        Check::DuplicatePassword => "多个条目共用同一个密码",
        Check::MissingTfa => "重要站点未配置动态验证码",
        Check::InsecureUrl => "仍以 http 明文访问的地址",
        Check::ExpiringSoon => "设定了到期时间且临近过期",
        Check::DuplicateItem => "名称与用户名高度重复的条目",
        Check::Incomplete => "关键字段缺失的不完整条目",
        Check::Compromised => "密码命中已泄露前缀库",
    }
}

/// 高危类：弱密码 / 已泄露（计数与边框着色更重）。
fn is_critical(check: Check) -> bool {
    matches!(check, Check::WeakPassword | Check::Compromised)
}

/// HIBP worker 的缩减条目快照：仅保留 (id, password, deleted)。
///
/// `HibpClient::compromised_item_ids` 只读这三个字段；其余字段置空默认，
/// 最小化后台线程上的明文暴露面（名称 / URL / 备注不进 worker）。
fn reduced_for_hibp(item: &VaultItem) -> VaultItem {
    VaultItem {
        id: item.id.clone(),
        account_id: String::new(),
        name: String::new(),
        username: String::new(),
        password: item.password.clone(),
        urls: Vec::new(),
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: keyvault_core::model::ItemKind::Note,
        folder_id: None,
        favorite: false,
        deleted: item.deleted,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
        updated_at: chrono::DateTime::<chrono::Utc>::UNIX_EPOCH,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HIBP 缩减快照保留 (id, password, deleted)，其余字段为空。
    #[test]
    fn hibp_snapshot_keeps_only_id_password_deleted() {
        let mut item = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false)
            .vault
            .unwrap()
            .items
            .remove(0);
        item.name = "敏感名称".to_owned();
        item.notes = "敏感备注".to_owned();
        item.urls = vec!["https://secret.example".to_owned()];
        let reduced = reduced_for_hibp(&item);
        assert_eq!(reduced.id, item.id);
        assert_eq!(reduced.password.as_str(), item.password.as_str());
        assert_eq!(reduced.deleted, item.deleted);
        assert!(reduced.name.is_empty() && reduced.notes.is_empty() && reduced.urls.is_empty());
    }
}

//! 多账户管理页：账户卡片网格 + 同步 / 锁定 / 删除行内操作。
//!
//! 交互纪律：循环控件 `ui.key(账户ID)` 包裹、操作经 `pending_*` 收集后统一派发；
//! 删除账户会连同其名下条目一并移除并清理悬空选中。
//!
//! Wave 10 审查拆分：同步 / 推送机制（批次收集、手动 / 自动派发、
//! 登录与推送 worker）移居 `accounts_sync.rs`；下方 `pub use` 再导出
//! 维持 `bw_auto_sync.rs` / `app_run.rs` / `modals_sync.rs` 的既有路径。

use cpui::{Color, IconName, Style, Tone, Ui};
use keyvault_core::model::{Account, AccountKind, SyncMode};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::{card_style, empty_state, fmt_rel_time};

// 拆分兼容层：外部调用点零改动（见模块文档）。
pub use super::accounts_sync::{start_auto_push_if_ready, start_sync_worker};
pub(crate) use super::accounts_sync::matches_passkey;

/// 账户类型标签（用于同步按钮的按类型文案派发；`accounts_sync` 派发共用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CardKind {
    /// 本地保险库。
    Local,
    /// Bitwarden / Vaultwarden。
    Bitwarden,
    /// KeePass (.kdbx)。
    Kdbx,
}

/// 一张账户卡片的渲染快照（渲染前构造，循环内只读）。
struct AccountCard {
    /// 账户 ID。
    id: String,
    /// 显示名。
    label: String,
    /// 类型中文名（`Account::type_label`）。
    type_label: &'static str,
    /// 类型标签。
    kind: CardKind,
    /// Bitwarden 服务器域名展示。
    server_domain: Option<String>,
    /// 品牌色种子。
    color_seed: u32,
    /// 是否锁定。
    locked: bool,
    /// 同步方向（单向只读 / 双向全库同步；Local 忽略）。
    sync_mode: SyncMode,
    /// 本账户名下未删除原始条目数。
    origin_count: usize,
    /// Bitwarden 双向同步模式下，全库未删除条目中已映射至该账户的数量。
    synced_count: usize,
    /// 本软件全部未删除条目总数。
    total_alive: usize,
    /// 账户总数（单账户时不允许删除最后一个本地主库）。
    can_delete: bool,
    /// 上次同步展示文案。
    last_sync: String,
}

/// 从领域对象构造渲染快照。
fn into_card(
    account: &Account,
    sync_mode: SyncMode,
    origin_count: usize,
    synced_count: usize,
    total_alive: usize,
    can_delete: bool,
) -> AccountCard {
    let (kind, server_domain) = match &account.kind {
        AccountKind::Local => (CardKind::Local, None),
        AccountKind::Bitwarden { server_url, .. } => {
            (CardKind::Bitwarden, Some(server_domain(server_url)))
        }
        AccountKind::Kdbx { .. } => (CardKind::Kdbx, None),
    };
    AccountCard {
        id: account.id.clone(),
        label: account.label.clone(),
        type_label: account.type_label(),
        kind,
        server_domain,
        color_seed: account.color_seed,
        locked: account.locked,
        sync_mode,
        origin_count,
        synced_count,
        total_alive,
        can_delete,
        last_sync: account
            .last_sync_at
            .map(fmt_rel_time)
            .unwrap_or_else(|| tr("从未同步").to_owned()),
    }
}

/// 从服务器地址提取域名展示（去协议前缀与路径）。
fn server_domain(url: &str) -> String {
    let no_scheme = url
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    no_scheme.split('/').next().unwrap_or_default().to_owned()
}

/// 多账户管理页渲染：顶部冲突提示 + 说明 + 卡片网格（或空态）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let conflict_count = app.sync_conflicts.queue.len();
    if conflict_count > 0 {
        let t = ui.theme();
        let warn = t.warning;
        let radius = t.radius_lg;
        let mut open_conflicts = false;
        ui.container(
            Style::row()
                .w_fill()
                .px(14)
                .py(10)
                .gap(10)
                .items_center()
                .justify_between()
                .bg(warn.alpha(0.10))
                .border(1, warn.alpha(0.45))
                .rounded(radius),
        )
        .children(|ui| {
            ui.row().gap(8).items_center().w_fill().children(|ui| {
                ui.icon(IconName::Warning).size(16).text_color(warn);
                let msg = if is_en() {
                    format!("{conflict_count} sync conflict(s) need attention")
                } else {
                    format!("检测到 {conflict_count} 条同步冲突待处理")
                };
                ui.text(msg)
                    .text_sm()
                    .font_semibold()
                    .truncate();
            });
            if ui.button(tr("立即处理")).primary().small().clicked() {
                open_conflicts = true;
            }
        });
        if open_conflicts {
            app.sync_conflicts.open = true;
        }
    }

    // 渲染快照：循环内不借用保险库可变引用。
    let (cards, total_alive): (Vec<AccountCard>, usize) = app
        .vault
        .as_ref()
        .map(|v| {
            let mut counts = std::collections::HashMap::<&str, usize>::new();
            for item in &v.items {
                if !item.deleted {
                    *counts.entry(item.account_id.as_str()).or_insert(0) += 1;
                }
            }
            let total: usize = counts.values().sum();
            let can_delete = v.accounts.len() > 1;
            let list = v
                .accounts
                .iter()
                .map(|a| {
                    let origin_count = counts.get(a.id.as_str()).copied().unwrap_or(0);
                    let sync_mode = v.sync_mode(&a.id);
                    let synced_count = if matches!(a.kind, AccountKind::Bitwarden { .. }) {
                        v.items
                            .iter()
                            .filter(|i| !i.deleted && v.item_mapping(&a.id, &i.id).is_some())
                            .count()
                    } else {
                        total
                    };
                    into_card(a, sync_mode, origin_count, synced_count, total, can_delete)
                })
                .collect();
            (list, total)
        })
        .unwrap_or_default();

    let alert_text = if is_en() {
        format!(
            "Total {total_alive} password(s) (not deleted). Each sync account can be set to \
             \"One-way (read-only)\" to pull only, or \"Bidirectional sync\" to sync all passwords to that account."
        )
    } else {
        format!(
            "本软件共 {total_alive} 条密码（未删除）。每个同步账户可设为「单向（只读）」仅拉取，\
             或「双向同步」将本软件全部密码同步至该账户。"
        )
    };
    ui.alert(alert_text).primary();

    if cards.is_empty() {
        empty_state(
            ui,
            IconName::Users,
            tr("尚无账户"),
            tr("点击页头「添加账户」创建本地 / Bitwarden / KeePass 账户"),
        );
        return;
    }

    let mut pending_edit: Vec<String> = Vec::new();
    let mut pending_view: Option<(String, CardKind)> = None;
    let mut pending_mode: Option<(String, SyncMode)> = None;
    let mut pending_sync: Vec<(String, CardKind)> = Vec::new();
    let mut pending_push: Vec<(String, CardKind)> = Vec::new();
    let mut pending_auth_req: Vec<String> = Vec::new();
    let mut pending_lock: Vec<String> = Vec::new();
    let mut pending_delete: Vec<String> = Vec::new();
    let mut pending_kdbx_export: Vec<(String, String)> = Vec::new();

    ui.grid(340).gap(16).children(|ui| {
        for card in &cards {
            let mut view = false;
            let mut switch_mode: Option<SyncMode> = None;
            let mut edit = false;
            let mut sync = false;
            let mut push = false;
            let mut auth_req = false;
            let mut lock = false;
            let mut delete = false;
            let mut export_kdbx = false;
            ui.key(&card.id, |ui| {
                render_card(
                    card,
                    ui,
                    &mut view,
                    &mut switch_mode,
                    &mut edit,
                    &mut sync,
                    &mut push,
                    &mut auth_req,
                    &mut lock,
                    &mut delete,
                    &mut export_kdbx,
                );
            });
            if view {
                pending_view = Some((card.id.clone(), card.kind));
            }
            if let Some(mode) = switch_mode {
                pending_mode = Some((card.id.clone(), mode));
            }
            if edit {
                pending_edit.push(card.id.clone());
            }
            if sync {
                pending_sync.push((card.id.clone(), card.kind));
            }
            if push {
                pending_push.push((card.id.clone(), card.kind));
            }
            if auth_req {
                pending_auth_req.push(card.id.clone());
            }
            if lock {
                pending_lock.push(card.id.clone());
            }
            if delete {
                pending_delete.push(card.id.clone());
            }
            if export_kdbx {
                pending_kdbx_export.push((card.id.clone(), card.label.clone()));
            }
        }
    });

    // ===== 循环外统一派发（此处才可变借用保险库）=====
    if let Some((id, kind)) = pending_view {
        if kind != CardKind::Local {
            super::vault::queue_account_filter(id);
        }
        app.tab = crate::app::Tab::Vault;
    }
    if let Some((id, mode)) = pending_mode {
        let info = app.vault.as_mut().and_then(|v| {
            let acc = v.accounts.iter().find(|a| a.id == id)?;
            let label = acc.label.clone();
            let is_bw = matches!(acc.kind, AccountKind::Bitwarden { .. });
            v.set_sync_mode(&id, mode);
            Some((label, is_bw, v.alive_count()))
        });
        if let Some((label, is_bw, total)) = info {
            if let Err(e) = app.save_vault() {
                app.toast_err(tr("保存失败"), e.to_string());
            } else if mode == SyncMode::Bidirectional {
                let pushed = is_bw && super::accounts_sync::start_auto_push_if_ready(app, &id);
                let msg = if is_en() {
                    if pushed {
                        format!("Syncing all {total} password(s) to \"{label}\"")
                    } else {
                        format!("Next sync/push will sync all {total} password(s) to \"{label}\"")
                    }
                } else if pushed {
                    format!("正在将本软件全部 {total} 条密码同步到「{label}」")
                } else {
                    format!("下次同步 / 推送将把本软件全部 {total} 条密码同步到「{label}」")
                };
                app.toast_ok(tr("已设为双向同步"), msg);
            } else {
                let msg = if is_en() {
                    format!("Pull-only from \"{label}\"; no changes will be pushed back")
                } else {
                    format!("仅从「{label}」拉取到本软件，不向该账户推送或写回")
                };
                app.toast_ok(tr("已设为单向（只读）"), msg);
            }
        }
    }
    if let Some(vault) = app.vault.as_ref() {
        for id in pending_edit {
            if let Some(account) = vault.accounts.iter().find(|a| a.id == id) {
                super::modals_account_edit::request_edit(account);
            }
        }
    }
    // 同步 / 推送派发在 `accounts_sync`（行数红线拆分）。
    super::accounts_sync::dispatch_sync(app, pending_sync);
    super::accounts_sync::dispatch_push(app, pending_push);
    for id in pending_auth_req {
        if app.bw_session_account.as_deref() == Some(id.as_str())
            && let (Some(bus), Some(client)) = (app.bus.clone(), app.bw_session.clone())
        {
            super::modals_auth_request::open(id, &bus, client, app.lock_epoch);
        } else {
            app.push_toast(
                crate::app::ToastTone::Info,
                tr("需要先登录同步"),
                tr("请先完成 Bitwarden 同步登录再审批登录请求"),
            );
            app.bw_sync_target = Some(id);
        }
    }
    dispatch_lock(app, pending_lock);
    dispatch_delete(app, pending_delete);
    // KeePass 账户「导出 .kdbx4」：转 modals_kdbx 弹窗收集路径与口令。
    for (id, label) in pending_kdbx_export {
        super::modals_kdbx::request_export(&id, &label);
    }
}

/// 锁定 / 解锁切换 + 托盘刷新 + 落盘。
fn dispatch_lock(app: &mut KeyVaultApp, pending: Vec<String>) {
    for id in pending {
        let next = app.vault.as_mut().and_then(|v| {
            v.accounts
                .iter_mut()
                .find(|a| a.id == id)
                .map(|a| {
                    a.locked = !a.locked;
                    a.locked
                })
        });
        if let Some(locked) = next {
            app.refresh_tray();
            if let Err(e) = app.save_vault() {
                app.toast_err(tr("保存失败"), e.to_string());
            }
            app.toast_ok(
                if locked { tr("账户已锁定") } else { tr("账户已解锁") },
                if locked {
                    tr("已停用该账户的凭据读取，重新解锁恢复")
                } else {
                    tr("该账户已恢复可读取")
                },
            );
        }
    }
}

/// 删除账户（Wave 8：**只置确认弹窗状态**，真正删除见
/// [`confirm_delete_account`]——危险操作必须二次确认）。
fn dispatch_delete(app: &mut KeyVaultApp, pending: Vec<String>) {
    for id in pending {
        app.modal_confirm_delete_account = Some(id);
    }
}

/// 确认删除账户：连同名下条目一并移除，修剪同步映射与匹配的云端会话，
/// 清理悬空选中并落盘（`render_delete_confirm` 的确认按钮调用）。
pub fn confirm_delete_account(app: &mut KeyVaultApp, id: &str) {
    let mut removed_attachments = Vec::new();
    if let Some(vault) = app.vault.as_mut() {
        let removed: Vec<&keyvault_core::model::VaultItem> = vault
            .items
            .iter()
            .filter(|item| item.account_id == id)
            .collect();
        removed_attachments = removed
            .iter()
            .flat_map(|item| item.attachments.iter().cloned())
            .collect();
        // 修剪同步映射：被删条目的 cipher 映射一并移除（防悬空映射在下次
        // 同步 / 推送时复活幽灵条目）。
        vault
            .sync_state
            .mappings
            .retain(|item_id, _| !removed.iter().any(|item| &item.id == item_id));
        vault.sync_state.account_prefs.remove(id);
        vault.sync_state.account_sync_modes.remove(id);
        vault.sync_state.account_mappings.remove(id);
        vault.items.retain(|item| item.account_id != id);
        vault.accounts.retain(|a| a.id != id);
    }
    // 匹配的 Bitwarden 会话、待处理冲突与自动同步追踪状态一并清理。
    app.sync_conflicts.queue.retain(|p| p.local.account_id != id);
    app.sync_conflicts.sources.retain(|item_id, _| {
        app.sync_conflicts
            .queue
            .iter()
            .any(|p| &p.local.id == item_id)
    });
    if app.sync_conflicts.queue.is_empty() {
        app.sync_conflicts.open = false;
    }
    crate::bw_auto_sync::clear_account(id);
    if app.bw_session_account.as_deref() == Some(id) {
        app.bw_session = None;
        app.bw_session_account = None;
        super::modals_auth_request::clear_on_lock();
    }
    // 右侧详情可能正指向被删除的条目 → 清空。
    if let Some(sel) = app.vault_selected.clone() {
        let still = app.vault.as_ref().is_some_and(|v| v.item(&sel).is_some());
        if !still {
            app.vault_selected = None;
        }
    }
    match app.save_vault() {
        Ok(()) => app.cleanup_purged_attachments(&removed_attachments),
        Err(e) => app.toast_err(tr("保存失败"), e.to_string()),
    }
    app.refresh_watchtower();
    app.toast_ok(tr("账户已删除"), tr("账户、条目与同步映射已一并移除"));
}

/// 账户删除确认弹窗（key = "confirm_delete_account"；`modals::render_all`
/// 每帧调用，Wave 8 危险操作统一确认模式）。
pub fn render_delete_confirm(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // Option 持有型触发器。
    if app.modal_confirm_delete_account.is_some() && !ui.is_dialog_open("confirm_delete_account")
    {
        ui.open_dialog("confirm_delete_account");
    }
    let Some(id) = app.modal_confirm_delete_account.clone() else {
        return;
    };
    // 账户快照（名称 + 条目数；账户已被删则收弹窗）。
    let snapshot = app.vault.as_ref().and_then(|v| {
        v.accounts
            .iter()
            .find(|a| a.id == id)
            .map(|a| (a.label.clone(), v.items.iter().filter(|i| i.account_id == id).count()))
    });
    let Some((label, count)) = snapshot else {
        app.modal_confirm_delete_account = None;
        return;
    };
    ui.dialog("confirm_delete_account")
        .title(tr("删除账户"))
        .children(|ui| {
            let warn_text = if is_en() {
                format!("This will delete account \"{label}\" along with {count} item(s) and sync mappings. This cannot be undone.")
            } else {
                format!("将删除账户「{label}」及其名下 {count} 条条目与同步映射，此操作不可恢复。")
            };
            ui.alert(warn_text).danger();
            let mut cancel = false;
            let mut confirmed = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button(tr("取消")).outline().small().clicked();
                confirmed = ui.button(tr("删除账户")).danger().small().clicked();
            });
            if cancel {
                app.modal_confirm_delete_account = None;
                ui.close_dialog("confirm_delete_account");
            } else if confirmed {
                confirm_delete_account(app, &id);
                app.modal_confirm_delete_account = None;
                ui.close_dialog("confirm_delete_account");
            }
        });
    if ui.dialog_dismissed("confirm_delete_account") {
        app.modal_confirm_delete_account = None;
    }
}

/// 单张账户卡：头行（色点 + 名称 + 锁定徽章）/ 类型行 / 底行（同步时间 + 操作组）。
#[allow(clippy::too_many_arguments)]
fn render_card(
    card: &AccountCard,
    ui: &mut Ui<'_>,
    view: &mut bool,
    switch_mode: &mut Option<SyncMode>,
    edit: &mut bool,
    sync: &mut bool,
    push: &mut bool,
    auth_req: &mut bool,
    lock: &mut bool,
    delete: &mut bool,
    export_kdbx: &mut bool,
) {
    let t = ui.theme();
    let style = card_style(&t);
    ui.container(style).children(|ui| {
        // 头行：左侧（品牌色点 + 显示名），右侧（条目数 + 锁定徽章），避免徽章遮挡名称。
        ui.row()
            .w_fill()
            .gap(8)
            .items_center()
            .justify_between()
            .children(|ui| {
                ui.row().gap(8).items_center().min_w(0).w_fill().children(|ui| {
                    ui.container(
                        Style::row()
                            .w(12)
                            .h(12)
                            .rounded(999)
                            .bg(Color::hex(card.color_seed)),
                    )
                    .children(|_| {});
                    ui.text(&card.label).font_semibold().truncate();
                });
                ui.row().gap(6).items_center().children(|ui| {
                    let count_text = match (card.kind, card.sync_mode) {
                        (CardKind::Local, _) if is_en() => format!("{} total", card.total_alive),
                        (CardKind::Local, _) => format!("全库 {} 条", card.total_alive),
                        (CardKind::Bitwarden, SyncMode::Bidirectional)
                            if card.synced_count < card.total_alive && is_en() =>
                        {
                            format!("{}/{} items", card.synced_count, card.total_alive)
                        }
                        (CardKind::Bitwarden, SyncMode::Bidirectional)
                            if card.synced_count < card.total_alive =>
                        {
                            format!("{}/{} 条", card.synced_count, card.total_alive)
                        }
                        (_, SyncMode::Bidirectional) if is_en() => format!("{} items", card.total_alive),
                        (_, SyncMode::Bidirectional) => format!("{} 条", card.total_alive),
                        (_, SyncMode::ReadOnly) if is_en() => format!("{} items", card.origin_count),
                        (_, SyncMode::ReadOnly) => format!("{} 条", card.origin_count),
                    };
                    ui.badge(count_text).tone(Tone::Neutral);
                    if card.locked {
                        ui.badge(tr("已锁定")).warning();
                    }
                });
            });

        // 类型行：类型名 + 同步语义说明 / Bitwarden 服务器域名（等宽字体）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            if card.kind == CardKind::Local {
                ui.text(tr("本机加密主库（.kvlt）· 汇总全部密码")).text_sm().muted().truncate();
            } else {
                ui.text(tr(card.type_label)).text_sm().muted();
                if let Some(domain) = &card.server_domain {
                    ui.text(domain).text_sm().mono().truncate();
                }
            }
        });

        // 角色 / 同步方向行：固定最小行高，确保本地主库与 Bitwarden / KeePass 卡片底边严格对齐。
        if card.kind != CardKind::Local {
            ui.row().w_fill().min_h(32).gap(6).items_center().children(|ui| {
                ui.text(tr("方向")).text_sm().muted();
                let ro_btn = ui.button(tr("单向（只读）")).small();
                let ro_hit = if card.sync_mode == SyncMode::ReadOnly {
                    ro_btn.primary().clicked()
                } else {
                    ro_btn.outline().clicked()
                };
                if ro_hit && card.sync_mode != SyncMode::ReadOnly {
                    *switch_mode = Some(SyncMode::ReadOnly);
                }
                let bi_btn = ui.button(tr("双向同步")).small();
                let bi_hit = if card.sync_mode == SyncMode::Bidirectional {
                    bi_btn.primary().clicked()
                } else {
                    bi_btn.outline().clicked()
                };
                if bi_hit && card.sync_mode != SyncMode::Bidirectional {
                    *switch_mode = Some(SyncMode::Bidirectional);
                }
            });
        } else {
            ui.row().w_fill().min_h(32).gap(6).items_center().children(|ui| {
                ui.text(tr("角色")).text_sm().muted();
                ui.badge(tr("全库主库 · 实时保存")).tone(Tone::Neutral);
            });
        }

        // 底行：上次同步时间 + 操作按钮组。
        ui.row().w_fill().gap(8).items_center().justify_between().children(|ui| {
            ui.text(&card.last_sync).text_sm().muted().truncate();
            ui.row().gap(2).items_center().children(|ui| {
                let view_tip = if card.kind == CardKind::Local {
                    tr("在密码库中查看全部条目")
                } else {
                    tr("在密码库中查看此账户条目")
                };
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon(IconName::FolderOpen)
                    .icon_only()
                    .tooltip(view_tip)
                    .clicked()
                {
                    *view = true;
                }
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon(IconName::Edit)
                    .icon_only()
                    .tooltip(tr("修改账户"))
                    .clicked()
                {
                    *edit = true;
                }
                if card.kind != CardKind::Local {
                    let sync_tip = match (card.kind, card.sync_mode) {
                        (CardKind::Bitwarden, SyncMode::Bidirectional) => {
                            tr("拉取并双向同步全部密码到 Bitwarden")
                        }
                        (CardKind::Bitwarden, SyncMode::ReadOnly) => {
                            tr("从 Bitwarden 单向拉取（只读）")
                        }
                        (CardKind::Kdbx, SyncMode::Bidirectional) => {
                            tr("拉取并双向写回全部密码到 KeePass 文件")
                        }
                        (CardKind::Kdbx, SyncMode::ReadOnly) => {
                            tr("从 KeePass 文件单向拉取（只读）")
                        }
                        (CardKind::Local, _) => "",
                    };
                    if ui
                        .button("")
                        .ghost()
                        .small()
                        .icon(IconName::Refresh)
                        .icon_only()
                        .tooltip(sync_tip)
                        .clicked()
                    {
                        *sync = true;
                    }
                }
                // 推送按钮仅在 Bitwarden 双向同步模式展示。
                if card.kind == CardKind::Bitwarden
                    && card.sync_mode == SyncMode::Bidirectional
                    && ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::Upload)
                        .tooltip(tr("立即推送全部待同步密码到 Bitwarden"))
                        .clicked()
                {
                    *push = true;
                }
                if card.kind == CardKind::Bitwarden
                    && ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::ShieldCheck)
                        .tooltip(tr("审批无密码登录请求"))
                        .clicked()
                {
                    *auth_req = true;
                }
                // 导出 .kdbx4 只在 KeePass 卡（Wave 7：弹窗收集路径与口令）。
                if card.kind == CardKind::Kdbx
                    && ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::Download)
                        .tooltip(tr("导出 .kdbx4（该账户全部条目）"))
                        .clicked()
                {
                    *export_kdbx = true;
                }
                let (lock_icon, lock_tip) = if card.locked {
                    (IconName::Unlock, tr("解锁账户"))
                } else {
                    (IconName::Lock, tr("锁定账户"))
                };
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon(lock_icon)
                    .icon_only()
                    .tooltip(lock_tip)
                    .clicked()
                {
                    *lock = true;
                }
                if card.can_delete
                    && ui
                        .button("")
                        .danger()
                        .small()
                        .icon(IconName::Trash)
                        .icon_only()
                        .tooltip(tr("删除账户及其条目"))
                        .clicked()
                {
                    *delete = true;
                }
            });
        });
    });
}

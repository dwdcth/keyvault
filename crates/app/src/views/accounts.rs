//! 多账户管理页：账户卡片网格 + 同步 / 锁定 / 删除行内操作。
//!
//! 交互纪律：循环控件 `ui.key(账户ID)` 包裹、操作经 `pending_*` 收集后统一派发；
//! 删除账户会连同其名下条目一并移除并清理悬空选中。

use std::collections::HashSet;

use cpui::{Color, IconName, Style, Ui};
use keyvault_core::bitwarden::{BitwardenClient, dirty_items};
use keyvault_core::model::{Account, AccountKind, Vault, VaultItem};

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, SyncOutcome, UiBus};
use crate::theme::{card_style, empty_state, fmt_rel_time};

/// 账户类型标签（用于同步按钮的按类型文案派发）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CardKind {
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
    /// 上次同步展示文案。
    last_sync: String,
}

/// 从领域对象构造渲染快照。
fn into_card(account: &Account) -> AccountCard {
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
        last_sync: account
            .last_sync_at
            .map(fmt_rel_time)
            .unwrap_or_else(|| "从未同步".to_owned()),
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
                ui.text(format!("检测到 {conflict_count} 条同步冲突待处理"))
                    .text_sm()
                    .font_semibold()
                    .truncate();
            });
            if ui.button("立即处理").primary().small().clicked() {
                open_conflicts = true;
            }
        });
        if open_conflicts {
            app.sync_conflicts.open = true;
        }
    }

    ui.alert(
        "账户在此集中管理；Bitwarden 支持云端拉取同步与推送写回，KeePass .kdbx \
         支持全量导入与导出 .kdbx4。",
    )
    .primary();

    // 渲染快照：循环内不借用保险库可变引用。
    let cards: Vec<AccountCard> = app
        .vault
        .as_ref()
        .map(|v| v.accounts.iter().map(into_card).collect())
        .unwrap_or_default();

    if cards.is_empty() {
        empty_state(
            ui,
            IconName::Users,
            "尚无账户",
            "点击页头「添加账户」创建本地 / Bitwarden / KeePass 账户",
        );
        return;
    }

    let mut pending_edit: Vec<String> = Vec::new();
    let mut pending_sync: Vec<(String, CardKind)> = Vec::new();
    let mut pending_push: Vec<(String, CardKind)> = Vec::new();
    let mut pending_lock: Vec<String> = Vec::new();
    let mut pending_delete: Vec<String> = Vec::new();
    let mut pending_kdbx_export: Vec<(String, String)> = Vec::new();

    ui.grid(300).gap(16).children(|ui| {
        for card in &cards {
            let mut edit = false;
            let mut sync = false;
            let mut push = false;
            let mut lock = false;
            let mut delete = false;
            let mut export_kdbx = false;
            ui.key(&card.id, |ui| {
                render_card(
                    card,
                    ui,
                    &mut edit,
                    &mut sync,
                    &mut push,
                    &mut lock,
                    &mut delete,
                    &mut export_kdbx,
                );
            });
            if edit {
                pending_edit.push(card.id.clone());
            }
            if sync {
                pending_sync.push((card.id.clone(), card.kind));
            }
            if push {
                pending_push.push((card.id.clone(), card.kind));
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
    if let Some(vault) = app.vault.as_ref() {
        for id in pending_edit {
            if let Some(account) = vault.accounts.iter().find(|a| a.id == id) {
                super::modals_account_edit::request_edit(account);
            }
        }
    }
    dispatch_sync(app, pending_sync);
    dispatch_push(app, pending_push);
    dispatch_lock(app, pending_lock);
    dispatch_delete(app, pending_delete);
    // KeePass 账户「导出 .kdbx4」：转 modals_kdbx 弹窗收集路径与口令。
    for (id, label) in pending_kdbx_export {
        super::modals_kdbx::request_export(&id, &label);
    }
}

fn is_account_locked(app: &KeyVaultApp, id: &str) -> bool {
    app.vault
        .as_ref()
        .and_then(|v| v.accounts.iter().find(|a| a.id == id))
        .is_some_and(|a| a.locked)
}

pub(crate) fn matches_passkey(
    item: &VaultItem,
    passkeys: &[keyvault_core::passkeys::PasskeyCredential],
) -> bool {
    matches!(item.kind, keyvault_core::model::ItemKind::Login(_))
        && item.urls.iter().any(|url| {
            passkeys
                .iter()
                .any(|pk| keyvault_core::passkeys::rp_id_matches(&pk.rp_id, url))
        })
}

/// 收集某 Bitwarden 账户待推送的安全条目批（手动与双向自动推送共用）。
///
/// 跳过 `item.deleted`、`skip_item_ids`、关联 Passkey 的登录条目，以及
/// 未映射的 `SshKey`/`Env`/`Card`/`Identity`。
pub fn collect_push_batch(
    vault: &Vault,
    account_id: &str,
    skip_item_ids: &HashSet<String>,
) -> (Vec<(VaultItem, String)>, Vec<VaultItem>, usize, usize) {
    let mut skipped_unsupported = 0_usize;
    let mut skipped_passkey = 0_usize;
    let mut dirty = Vec::new();
    for item in dirty_items(vault, account_id) {
        if item.deleted || skip_item_ids.contains(&item.id) {
            continue;
        }
        if matches_passkey(&item, &vault.passkeys) {
            skipped_passkey += 1;
            continue;
        }
        let cipher_id = vault
            .sync_state
            .mappings
            .get(&item.id)
            .map(|mapping| mapping.cipher_id.clone())
            .unwrap_or_default();
        dirty.push((item, cipher_id));
    }
    let mut unmapped = Vec::new();
    for item in &vault.items {
        if item.account_id != account_id
            || item.deleted
            || skip_item_ids.contains(&item.id)
            || vault.sync_state.mappings.contains_key(&item.id)
        {
            continue;
        }
        if matches!(
            item.kind,
            keyvault_core::model::ItemKind::SshKey(_)
                | keyvault_core::model::ItemKind::Env(_)
                | keyvault_core::model::ItemKind::Card(_)
                | keyvault_core::model::ItemKind::Identity(_)
        ) {
            skipped_unsupported += 1;
            continue;
        }
        if matches_passkey(item, &vault.passkeys) {
            skipped_passkey += 1;
            continue;
        }
        unmapped.push(item.clone());
    }
    (dirty, unmapped, skipped_unsupported, skipped_passkey)
}

/// 若会话匹配且空闲，为指定 Bitwarden 账户发起无冲突后台推送。
///
/// 跳过 `app.sync_conflicts.queue` 中的全部冲突条目；启动成功返回 `true`。
pub fn start_auto_push_if_ready(app: &mut KeyVaultApp, account_id: &str) -> bool {
    if app.sync_busy || is_account_locked(app, account_id) {
        return false;
    }
    if app.bw_session_account.as_deref() != Some(account_id) {
        return false;
    }
    let (Some(bus), Some(client), Some(vault)) = (
        app.bus.clone(),
        app.bw_session.clone(),
        app.vault.as_ref(),
    ) else {
        return false;
    };
    let skip_ids: HashSet<String> = app
        .sync_conflicts
        .queue
        .iter()
        .map(|pair| pair.local.id.clone())
        .collect();
    let (dirty, unmapped, _, _) = collect_push_batch(vault, account_id, &skip_ids);
    if dirty.is_empty() && unmapped.is_empty() {
        return false;
    }
    crate::bw_auto_sync::clear_push_due(account_id);
    app.sync_busy = true;
    start_push_worker(&bus, app.lock_epoch, client, dirty, unmapped);
    true
}

/// 同步按钮：按账户类型派发——Bitwarden 打开同步口令弹窗（`modals_sync`
/// 消费 `bw_sync_target`）；Kdbx 提示写回能力；Local 实时保存无需同步。
/// Wave 8：同步进行中（`sync_busy`）一律拒绝并提示。
fn dispatch_sync(app: &mut KeyVaultApp, pending: Vec<(String, CardKind)>) {
    for (id, kind) in pending {
        if is_account_locked(app, &id) {
            app.push_toast(ToastTone::Warning, "账户已锁定", "请先解锁该账户后再执行同步");
            continue;
        }
        if app.sync_busy {
            app.push_toast(ToastTone::Info, "云端操作进行中", "请等待当前同步 / 推送完成后再试");
            continue;
        }
        match kind {
            CardKind::Bitwarden => {
                // 打开同步口令弹窗（登录 + 拉取云端后建立会话）。
                app.bw_sync_target = Some(id);
            }
            CardKind::Kdbx => app.push_toast(
                ToastTone::Info,
                "KDBX 账户",
                ".kdbx 条目已全量导入本地保险库（写回引擎在 core 层就绪）",
            ),
            CardKind::Local => app.push_toast(
                ToastTone::Info,
                "本地账户",
                "本地保险库实时保存，无需手动同步",
            ),
        }
    }
}

/// 推送按钮：已有**该账户**的登录会话 → 直接推送；否则打开口令弹窗
/// （登录并拉取云端后即可推送本地修改）。Wave 8：`sync_busy` 门控。
fn dispatch_push(app: &mut KeyVaultApp, pending: Vec<(String, CardKind)>) {
    for (id, kind) in pending {
        if kind != CardKind::Bitwarden {
            continue;
        }
        if is_account_locked(app, &id) {
            app.push_toast(ToastTone::Warning, "账户已锁定", "请先解锁该账户后再执行推送");
            continue;
        }
        if app.sync_busy {
            app.push_toast(ToastTone::Info, "云端操作进行中", "请等待当前同步 / 推送完成后再试");
            continue;
        }
        let session_ready =
            app.bw_session.is_some() && app.bw_session_account.as_deref() == Some(id.as_str());
        if !session_ready {
            app.push_toast(
                ToastTone::Info,
                "需要先登录同步",
                "将打开主密码弹窗：登录并拉取云端后即可推送本地修改",
            );
            app.bw_sync_target = Some(id);
            continue;
        }
        let Some(bus) = app.bus.clone() else { continue };
        let Some(client) = app.bw_session.clone() else { continue };
        let skip_ids: HashSet<String> = app
            .sync_conflicts
            .queue
            .iter()
            .map(|pair| pair.local.id.clone())
            .collect();
        let (dirty, unmapped, skipped_unsupported, skipped_passkey) = app
            .vault
            .as_ref()
            .map(|vault| collect_push_batch(vault, &id, &skip_ids))
            .unwrap_or_default();
        if skipped_unsupported > 0 || skipped_passkey > 0 {
            let mut reasons = Vec::new();
            if skipped_unsupported > 0 {
                reasons.push(format!(
                    "{skipped_unsupported} 条暂不支持的类型（SSH/环境变量/支付卡/身份）"
                ));
            }
            if skipped_passkey > 0 {
                reasons.push(format!(
                    "{skipped_passkey} 条关联 Passkey 的登录条目（防覆盖远端凭据）"
                ));
            }
            app.push_toast(
                ToastTone::Warning,
                "已跳过部分条目",
                format!("推送跳过 {}", reasons.join("、")),
            );
        }
        if dirty.is_empty() && unmapped.is_empty() {
            if skipped_unsupported == 0 && skipped_passkey == 0 {
                if !skip_ids.is_empty() {
                    app.push_toast(
                        ToastTone::Warning,
                        "请先处理同步冲突",
                        "待推送条目均处于冲突队列中，解决后再推送",
                    );
                } else {
                    app.toast_ok("无需推送", "没有待推送的本地修改");
                }
            }
            continue;
        }
        crate::bw_auto_sync::clear_push_due(&id);
        app.sync_busy = true;
        start_push_worker(&bus, app.lock_epoch, client, dirty, unmapped);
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
                app.toast_err("保存失败", e.to_string());
            }
            app.toast_ok(
                if locked { "账户已锁定" } else { "账户已解锁" },
                if locked {
                    "已停用该账户的凭据读取，重新解锁恢复"
                } else {
                    "该账户已恢复可读取"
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
    if let Some(vault) = app.vault.as_mut() {
        let removed: Vec<&keyvault_core::model::VaultItem> = vault
            .items
            .iter()
            .filter(|item| item.account_id == id)
            .collect();
        // 修剪同步映射：被删条目的 cipher 映射一并移除（防悬空映射在下次
        // 同步 / 推送时复活幽灵条目）。
        vault
            .sync_state
            .mappings
            .retain(|item_id, _| !removed.iter().any(|item| &item.id == item_id));
        vault.sync_state.account_prefs.remove(id);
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
    }
    // 右侧详情可能正指向被删除的条目 → 清空。
    if let Some(sel) = app.vault_selected.clone() {
        let still = app.vault.as_ref().is_some_and(|v| v.item(&sel).is_some());
        if !still {
            app.vault_selected = None;
        }
    }
    if let Err(e) = app.save_vault() {
        app.toast_err("保存失败", e.to_string());
    }
    app.refresh_watchtower();
    app.toast_ok("账户已删除", "账户、条目与同步映射已一并移除");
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
        .title("删除账户")
        .children(|ui| {
            ui.alert(format!(
                "将删除账户「{label}」及其名下 {count} 条条目与同步映射，此操作不可恢复。"
            ))
            .danger();
            let mut cancel = false;
            let mut confirmed = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button("取消").outline().small().clicked();
                confirmed = ui.button("删除账户").danger().small().clicked();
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
    edit: &mut bool,
    sync: &mut bool,
    push: &mut bool,
    lock: &mut bool,
    delete: &mut bool,
    export_kdbx: &mut bool,
) {
    let t = ui.theme();
    let style = card_style(&t);
    ui.container(style).children(|ui| {
        // 头行：品牌色点 + 显示名 + 锁定徽章。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(
                Style::row()
                    .w(12)
                    .h(12)
                    .rounded(999)
                    .bg(Color::hex(card.color_seed)),
            )
            .children(|_| {});
            ui.text(&card.label).font_semibold().truncate();
            if card.locked {
                ui.badge("已锁定").warning();
            }
        });

        // 类型行：类型名 + Bitwarden 服务器域名（等宽字体）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(card.type_label).text_sm().muted();
            if let Some(domain) = &card.server_domain {
                ui.text(domain).text_sm().mono().truncate();
            }
        });

        // 底行：上次同步时间 + 操作按钮组。
        ui.row().w_fill().gap(8).items_center().justify_between().children(|ui| {
            ui.text(&card.last_sync).text_sm().muted().truncate();
            ui.row().gap(2).items_center().children(|ui| {
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon(IconName::Edit)
                    .icon_only()
                    .tooltip("修改账户")
                    .clicked()
                {
                    *edit = true;
                }
                let sync_tip = match card.kind {
                    CardKind::Local => "本地账户实时保存",
                    CardKind::Bitwarden => "从 Bitwarden 云端拉取同步",
                    CardKind::Kdbx => "KeePass 账户（导出请点下载按钮）",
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
                // 推送按钮只在 Bitwarden 卡（无会话时点击走口令弹窗）。
                if card.kind == CardKind::Bitwarden
                    && ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::Upload)
                        .tooltip("推送本地修改到 Bitwarden")
                        .clicked()
                {
                    *push = true;
                }
                // 导出 .kdbx4 只在 KeePass 卡（Wave 7：弹窗收集路径与口令）。
                if card.kind == CardKind::Kdbx
                    && ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::Download)
                        .tooltip("导出 .kdbx4（该账户全部条目）")
                        .clicked()
                {
                    *export_kdbx = true;
                }
                let (lock_icon, lock_tip) = if card.locked {
                    (IconName::Unlock, "解锁账户")
                } else {
                    (IconName::Lock, "锁定账户")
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
                if ui
                    .button("")
                    .danger()
                    .small()
                    .icon(IconName::Trash)
                    .icon_only()
                    .tooltip("删除账户及其条目")
                    .clicked()
                {
                    *delete = true;
                }
            });
        });
    });
}

// ===== 云端 worker（后台线程 → UiBus 回报；UI 线程零阻塞） =====

/// 同步 worker：prelogin → 密码登录 → 拉取解密 → `BitwardenSyncDone` 回报。
///
/// 无 2FA UI：服务器要求两步验证时以错误文本回报（回调传 `None`）；
/// `modals_sync::render_bw_sync` 确认后调用。
#[allow(clippy::too_many_arguments)]
pub fn start_sync_worker(
    bus: &UiBus,
    epoch: u64,
    account_id: String,
    server_url: String,
    email: String,
    password: String,
    pending_prefs: Option<keyvault_core::model::SyncAccountPrefs>,
    is_auto: bool,
) {
    let expected_endpoint = (server_url.clone(), email.clone());
    bus.spawn(move |bus| {
        let result = Box::new(sync_worker_body(&server_url, &email, &password));
        bus.send(AppMsg::BitwardenSyncDone {
            epoch,
            account_id,
            expected_endpoint,
            pending_prefs,
            is_auto,
            result,
        });
    });
}

/// 同步 worker 主体（错误文本统一带中文上下文）。
fn sync_worker_body(server_url: &str, email: &str, password: &str) -> Result<SyncOutcome, String> {
    let mut client = BitwardenClient::new(server_url)
        .map_err(|e| format!("Bitwarden 客户端构建失败: {e}"))?;
    let kdf = client
        .prelogin(email)
        .map_err(|e| format!("获取登录参数失败: {e}"))?;
    client
        .login_with_password(email, password, &kdf, None)
        .map_err(|e| format!("Bitwarden 登录失败: {e}"))?;
    let sync = client.sync().map_err(|e| format!("拉取云端数据失败: {e}"))?;
    Ok(SyncOutcome { client, sync })
}

/// 推送 worker：已映射脏条目 `update_cipher` + 未映射条目 `create_cipher`
/// → acks（`BitwardenPushDone`；映射推进由 UI 层 `set_mapping` 完成）。
fn start_push_worker(
    bus: &UiBus,
    epoch: u64,
    client: BitwardenClient,
    dirty: Vec<(VaultItem, String)>,
    unmapped: Vec<VaultItem>,
) {
    bus.spawn(move |bus| {
        let result = push_worker_body(&client, dirty, unmapped);
        bus.send(AppMsg::BitwardenPushDone { epoch, result });
    });
}

/// 推送 worker 主体：逐条更新 / 创建；任一失败**不回滚已成功条目**——
/// Wave 8：`Err` 载荷携带已确认的部分 ack（UI 层照样 `set_mapping` 落盘，
/// 重推幂等，丢弃会造成映射漂移），成功则整体 `Ok(acks)`。
fn push_worker_body(
    client: &BitwardenClient,
    dirty: Vec<(VaultItem, String)>,
    unmapped: Vec<VaultItem>,
) -> Result<crate::bus::PushAcks, (crate::bus::PushAcks, String)> {
    let mut acks = Vec::new();
    // 已映射脏条目 → PUT 更新（cipher UUID 已在映射中）。
    for (item, cipher_id) in dirty {
        if let Err(e) = client.update_cipher(&cipher_id, &item) {
            return Err((acks, format!("更新条目「{}」失败: {e}", item.name)));
        }
        acks.push((item.id, cipher_id));
    }
    // 未映射条目 → POST 创建（新 cipher UUID 回填映射）。
    for item in unmapped {
        match client.create_cipher(&item) {
            Ok(cipher_id) => acks.push((item.id, cipher_id)),
            Err(e) => return Err((acks, format!("创建条目「{}」失败: {e}", item.name))),
        }
    }
    Ok(acks)
}
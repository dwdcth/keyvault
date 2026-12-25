//! 多账户管理页：账户卡片网格 + 同步 / 锁定 / 删除行内操作。
//!
//! 交互纪律：循环控件 `ui.key(账户ID)` 包裹、操作经 `pending_*` 收集后统一派发；
//! 删除账户会连同其名下条目一并移除并清理悬空选中。

use cpui::{Color, IconName, Style, Ui};
use keyvault_core::model::{Account, AccountKind};

use crate::app::{KeyVaultApp, ToastTone};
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

/// 多账户管理页渲染：顶部说明 + 卡片网格（或空态）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.alert("账户在此集中管理；Bitwarden 云端同步与 .kdbx 全量写回在后续路线图中。").primary();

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

    let mut pending_sync: Vec<(String, CardKind)> = Vec::new();
    let mut pending_lock: Vec<String> = Vec::new();
    let mut pending_delete: Vec<String> = Vec::new();

    ui.grid(300).gap(16).children(|ui| {
        for card in &cards {
            let mut sync = false;
            let mut lock = false;
            let mut delete = false;
            ui.key(&card.id, |ui| {
                render_card(card, ui, &mut sync, &mut lock, &mut delete);
            });
            if sync {
                pending_sync.push((card.id.clone(), card.kind));
            }
            if lock {
                pending_lock.push(card.id.clone());
            }
            if delete {
                pending_delete.push(card.id.clone());
            }
        }
    });

    // ===== 循环外统一派发（此处才可变借用保险库）=====
    dispatch_sync(app, pending_sync);
    dispatch_lock(app, pending_lock);
    dispatch_delete(app, pending_delete);
}

/// 同步按钮：本阶段按类型只弹说明 Toast（云端 / 重导入属路线图）。
fn dispatch_sync(app: &mut KeyVaultApp, pending: Vec<(String, CardKind)>) {
    for (_id, kind) in pending {
        match kind {
            CardKind::Bitwarden => app.push_toast(
                ToastTone::Info,
                "Bitwarden 同步",
                "云端同步将在后续版本接入",
            ),
            CardKind::Kdbx => app.push_toast(
                ToastTone::Info,
                "KDBX 同步",
                "重新导入 .kdbx 将在后续版本接入",
            ),
            CardKind::Local => app.push_toast(
                ToastTone::Info,
                "本地账户",
                "本地保险库实时保存，无需手动同步",
            ),
        }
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
            let _ = app.save_vault();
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

/// 删除账户：连同名下条目一并移除，清理悬空选中并落盘。
fn dispatch_delete(app: &mut KeyVaultApp, pending: Vec<String>) {
    for id in pending {
        if let Some(vault) = app.vault.as_mut() {
            vault.items.retain(|item| item.account_id != id);
            vault.accounts.retain(|a| a.id != id);
        }
        // 右侧详情可能正指向被删除的条目 → 清空。
        if let Some(sel) = app.vault_selected.clone() {
            let still = app.vault.as_ref().is_some_and(|v| v.item(&sel).is_some());
            if !still {
                app.vault_selected = None;
            }
        }
        let _ = app.save_vault();
        app.refresh_watchtower();
        app.toast_ok("账户已删除", "账户及其条目已一并移除");
    }
}

/// 单张账户卡：头行（色点 + 名称 + 锁定徽章）/ 类型行 / 底行（同步时间 + 操作组）。
fn render_card(card: &AccountCard, ui: &mut Ui<'_>, sync: &mut bool, lock: &mut bool, delete: &mut bool) {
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
                let sync_tip = match card.kind {
                    CardKind::Local => "本地账户实时保存",
                    CardKind::Bitwarden => "云端同步（路线图）",
                    CardKind::Kdbx => "重新导入 .kdbx（路线图）",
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
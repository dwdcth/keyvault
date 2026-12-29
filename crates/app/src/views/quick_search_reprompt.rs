//! Quick Search 的 reprompt 门控部件（Wave 10 Track 2 P0-4 补派，
//! 经 `#[path]` 挂载为 `quick_search::reprompt_gate`）。
//!
//! 开启 `reprompt` 的条目在快搜面板触发 **复制主字段 / 复制 TOTP /
//! Auto-Type** 前必须先过主密码重验弹窗（`modals_reprompt`）。门控旗标
//! 统一由 **Track 2 公共判定** `crate::views::vault::needs_reprompt(app, id)`
//! 计算（条目开启 reprompt 且不在验证宽限期内），守卫入口为
//! `modals_reprompt::guard(ui, app, id, needs, action)`；本模块不含平行
//! 判定实现。
//!
//! 三个动作中前两个与弹窗的一等变体语义完全一致，直接委托：
//!
//! - 登录条目主字段（= 密码）→ `PendingSecret::CopyPassword`：验证通过后
//!   由弹窗执行侧**逐字**复制密码（与 P1-11 一致）；
//! - 复制 TOTP → `PendingSecret::CopyTotp`；Auto-Type → `PendingSecret::AutoType`
//!   （执行侧 `crate::autotype::trigger`，与面板原路径相同）。
//!
//! **非登录**条目的主字段（卡号 / 备注 / 账号…）值类型相关，在快搜侧提取，
//! 走本模块的本地延迟槽：以 `RevealRow` 哨兵触发弹窗（其执行侧仅在
//! `REVEALED_ROWS` 行内显隐表切换一个无读者的条目，无剪贴板 / 全局
//! 副作用），验证通过后由面板侧**本地逐字复制**——不走 `CopyField`
//! 变体（其执行侧做 `{...}` 占位符展开，会违反 P1-11「原始秘密不做
//! 二次展开」）。
//!
//! **收口注记（主控）**：若 `modals_reprompt.rs` 日后加一等
//! `QuickSearchMainField { value, label }` 变体，可删除哨兵路径。

use std::sync::Mutex;

use keyvault_core::model::VaultItem;

use crate::app::KeyVaultApp;
use crate::views::modals_reprompt::{self, PendingSecret};

/// 哨兵行标签（`RevealRow` 执行侧只切换 `(item, 行)` 粒度的行内显隐表
/// 条目——本标签无任何读者，切换即无害空操作）。
pub(super) const REPROMPT_SENTINEL_ROW: &str = "__quick_search_main_field__";

/// reprompt 条目主字段复制的门控路径决策（纯函数，可测）。
///
/// `needs` = 公共判定 [`crate::views::vault::needs_reprompt`] 的结果
///（条目开启 reprompt 且不在验证宽限期内）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum MainFieldGate {
    /// 直通：无需门控（未开启 reprompt / 宽限期内已验证 / 主字段为空——
    /// 空值走面板原有「无可复制主字段」提示路径），不经弹窗。
    Direct,
    /// 登录条目：委托弹窗 `CopyPassword` 变体（验证后其执行侧复制密码）。
    DelegateCopyPassword,
    /// 其余类型：值入本地延迟槽，`RevealRow` 哨兵触发弹窗，验证通过后
    /// 本地逐字复制。
    DeferLocally { label: String, value: String },
}

/// 主字段复制的门控决策（`needs` 经公共判定
/// `crate::views::vault::needs_reprompt` 计算）。
pub(super) fn main_field_gate(needs: bool, item: &VaultItem) -> MainFieldGate {
    if !needs {
        return MainFieldGate::Direct;
    }
    if matches!(item.kind, keyvault_core::model::ItemKind::Login(_)) {
        // 登录条目主字段 = 密码；空密码走直通（面板提示无可复制主字段）。
        if item.password.is_empty() {
            return MainFieldGate::Direct;
        }
        return MainFieldGate::DelegateCopyPassword;
    }
    match super::main_field(item) {
        Some((value, label)) if !value.trim().is_empty() => {
            MainFieldGate::DeferLocally { label: label.to_owned(), value }
        }
        _ => MainFieldGate::Direct,
    }
}

/// 非登录主字段的本地延迟槽条目。
struct DeferredMainField {
    /// 目标条目 ID。
    item_id: String,
    /// 主字段值（验证通过后逐字复制）。
    value: String,
    /// 主字段标签（Toast 用）。
    label: String,
    /// 挂起时的锁定纪元（失配即丢弃）。
    epoch: u64,
}

/// 本地延迟槽（单条：后触发覆盖先触发）。
static DEFERRED_MAIN_FIELD: Mutex<Option<DeferredMainField>> = Mutex::new(None);

/// 挂起非登录主字段复制，并以哨兵触发重验弹窗（`false` = 本次不得执行，
/// 验证通过后经 [`take_deferred_if_verified`] 放行）。`needs` 为公共判定
/// 结果（调用方已计算；此处仅作用于 `guard` 的门控旗标）。
pub(super) fn defer_main_field(
    ui: &mut cpui::Ui<'_>,
    app: &KeyVaultApp,
    item_id: &str,
    needs: bool,
    value: String,
    label: String,
) -> bool {
    *DEFERRED_MAIN_FIELD.lock().unwrap_or_else(|e| e.into_inner()) = Some(DeferredMainField {
        item_id: item_id.to_owned(),
        value,
        label,
        epoch: app.lock_epoch,
    });
    modals_reprompt::guard(
        ui,
        app,
        item_id,
        needs,
        PendingSecret::RevealRow(REPROMPT_SENTINEL_ROW.to_owned()),
    )
}

/// 取出已过验证的延迟主字段（未验证返回 `None`；跨锁定纪元 / 条目消失
/// 时丢弃槽位）。用户取消验证时槽位保留——仅在**同一条目**此后通过
/// 验证（含详情页等其它入口）时才会放行，语义仍是「验证后才复制」；
/// 重新触发同动作会覆盖槽位。
pub(super) fn take_deferred_if_verified(app: &KeyVaultApp) -> Option<(String, String)> {
    let mut slot = DEFERRED_MAIN_FIELD.lock().unwrap_or_else(|e| e.into_inner());
    let deferred = slot.as_ref()?;
    if deferred.epoch != app.lock_epoch
        || app.item(Some(&deferred.item_id)).is_none()
    {
        *slot = None;
        return None;
    }
    if modals_reprompt::verified(app, &deferred.item_id) {
        let deferred = slot.take().expect("上方已确认存在");
        Some((deferred.value, deferred.label))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use keyvault_core::model::{CardData, ItemKind, LoginData, SecretString};

    /// 测试底稿（与 `quick_search::tests::base_item` 同形状）。
    fn gate_test_item(kind: ItemKind) -> VaultItem {
        let at = Utc::now();
        VaultItem {
            id: "i1".to_owned(),
            account_id: "a1".to_owned(),
            name: "条目".to_owned(),
            username: "alice".to_owned(),
            password: SecretString::new("s3cr3t"),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind,
            folder_id: None,
            favorite: false,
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

    /// P0-4 回归：门控路径决策——无需门控直通 / 登录委托 CopyPassword /
    /// 非登录本地延迟 / 空主字段直通。`needs` 由公共判定
    /// `vault::needs_reprompt` 提供（此处以布尔直驱纯函数）。
    #[test]
    fn main_field_gate_dispatches_by_kind_and_needs() {
        let login = gate_test_item(ItemKind::Login(LoginData::default()));
        assert_eq!(main_field_gate(false, &login), MainFieldGate::Direct, "无需门控直通");
        assert_eq!(main_field_gate(true, &login), MainFieldGate::DelegateCopyPassword);

        let card = gate_test_item(ItemKind::Card(CardData {
            number: SecretString::new("4111111111111111"),
            ..CardData::default()
        }));
        assert_eq!(main_field_gate(false, &card), MainFieldGate::Direct, "无需门控直通");
        assert_eq!(
            main_field_gate(true, &card),
            MainFieldGate::DeferLocally { label: "卡号".to_owned(), value: "4111111111111111".to_owned() }
        );

        // 空主字段（无内容笔记）：直通（走「无可复制主字段」提示）。
        let note = gate_test_item(ItemKind::Note);
        assert_eq!(main_field_gate(true, &note), MainFieldGate::Direct);
    }

    /// P0-4 回归：公共判定 `vault::needs_reprompt` 与 `main_field_gate`
    /// 的协作——实测 app 条目开 reprompt 且未验证时 needs=true。
    #[test]
    fn needs_reprompt_drives_gate_decision() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        assert!(!crate::views::vault::needs_reprompt(&app, &id), "默认未开 reprompt");
        app.item_mut(&id).unwrap().reprompt = true;
        assert!(crate::views::vault::needs_reprompt(&app, &id), "开启且未验证 → 需要门控");
        let item = app.item(Some(&id)).unwrap();
        assert_eq!(
            main_field_gate(crate::views::vault::needs_reprompt(&app, &id), item),
            MainFieldGate::DelegateCopyPassword,
            "演示条目为登录类型 → 委托 CopyPassword"
        );
        crate::views::modals_reprompt::set_verified_for_test(&app, &id);
        assert!(!crate::views::vault::needs_reprompt(&app, &id), "宽限期内免门控");
    }

    /// P0-4 回归：本地延迟槽只在验证通过后放行一次；跨锁定纪元丢弃。
    #[test]
    fn deferred_main_field_completes_only_after_verification() {
        let app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        stash_for_test(&id, "4111", "卡号", app.lock_epoch);
        assert!(take_deferred_if_verified(&app).is_none(), "未验证不得放行");

        // 验证宽限置入（弹窗模块的测试钩子）→ 放行且槽清空。
        crate::views::modals_reprompt::set_verified_for_test(&app, &id);
        let (value, label) = take_deferred_if_verified(&app).expect("验证后放行");
        assert_eq!((value.as_str(), label.as_str()), ("4111", "卡号"));
        assert!(take_deferred_if_verified(&app).is_none(), "放行一次后槽清空");

        // 跨锁定纪元（挂起后锁定）→ 即使宽限匹配新纪元也必须丢弃。
        stash_for_test(&id, "x", "卡号", app.lock_epoch + 1);
        crate::views::modals_reprompt::set_verified_for_test(&app, &id);
        assert!(
            take_deferred_if_verified(&app).is_none(),
            "跨锁定纪元的延迟动作必须丢弃"
        );
    }

    /// 测试直填槽位（绕过需要 `Ui` 的 defer_main_field）。
    fn stash_for_test(id: &str, value: &str, label: &str, epoch: u64) {
        *DEFERRED_MAIN_FIELD.lock().unwrap_or_else(|e| e.into_inner()) = Some(DeferredMainField {
            item_id: id.to_owned(),
            value: value.to_owned(),
            label: label.to_owned(),
            epoch,
        });
    }
}

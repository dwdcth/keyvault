//! 主密码重验（Reprompt，Wave 10 Track B P1-3）：开启 `reprompt` 的条目在
//! 显示明文 / 复制密码 / 复制 TOTP / 复制历史密码前，先经本弹窗验证主密码
//! （复用解锁同款 Argon2id 派生路径，绝不落明文比较缓存外的口令副本）。
//!
//! 跨作用域状态说明：cpui 的 `ui.local` 以容器 parent 为作用域，详情面板
//! 行内与顶层弹窗声明点不在同一 parent；`app.rs` 本轮不可加字段，故门状态
//! 用 `thread_local` 承载（演示先例：`visual_wave5_tests::BULK_SELECTION_SEED`）。
//! 锁定纪元（`lock_epoch`）失配即失效——锁屏后必须重新验证；验证通过后有
//! 5 分钟宽限（同一解锁会话内不必反复输入）。

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use cpui::{IconName, Ui};
use keyvault_core::crypto::MasterKey;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};

/// 验证弹窗 dialog key（全局命名空间，详情行经 `ui.open_dialog` 触发）。
const DIALOG: &str = "reprompt_verify";

/// 验证通过后的宽限期（避免同一详情页反复弹验证）。
const GRACE: Duration = Duration::from_secs(300);

/// 待放行的敏感动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PendingSecret {
    /// 显示明文（详情面板显隐开关）。
    Reveal,
    /// 复制密码。
    CopyPassword,
    /// 复制 TOTP 当前码。
    CopyTotp,
    /// 复制密码历史条目（下标）。
    CopyHistory(usize),
    /// 行内显隐切换（P0-4：reprompt 条目的机密行**不得**翻转全局
    /// `vault_reveal_pw`——那会连带露出同条目未过门控的密码行；本变体
    /// 只切换 `(item_id, 行标签)` 粒度的行内显隐状态）。
    RevealRow(String),
    /// 复制含安全占位符的字段值（P0-4：`{PASSWORD}` 等展开会把明文带出，
    /// 展开前必须过门控；`value` 为展开前的原始文本，仅驻留内存槽）。
    CopyField { label: String, value: String },
    /// 触发 Auto-Type（键入序列含密码，等同明文出口）。
    AutoType,
    /// 打开条目编辑器（编辑表单内可见明文：密码 / 私钥 / TOTP）。
    EditItem,
    /// 复制条目为新草稿（编辑器内可见明文，须先过门控）。
    DuplicateItem,
    /// 批量导出 JSON（P0-4：选中集合含 reprompt 条目时整批先过门控；
    /// 携带选中 ID 快照——验证通过后按快照导出）。
    BulkExportJson(Vec<String>),
}

/// 跨作用域门状态。
struct RepromptGate {
    /// 待放行动作的目标条目 ID。
    item_id: String,
    /// 待放行动作（`None` = 弹窗关闭态）。
    pending: Option<PendingSecret>,
    /// 通过验证时的锁定纪元（失配即失效）。
    verified_epoch: u64,
    /// 验证宽限截止时刻。
    verified_until: Option<Instant>,
}

thread_local! {
    static GATE: RefCell<RepromptGate> = const {
        RefCell::new(RepromptGate {
            item_id: String::new(),
            pending: None,
            verified_epoch: u64::MAX,
            verified_until: None,
        })
    };
}

// reprompt 条目的行内显隐状态（`item_id` → 已显露行标签集合；与
// `vault_reveal_pw` 全局开关分离——机密行眼睛按钮只切本表自身行）。
thread_local! {
    static REVEALED_ROWS: RefCell<BTreeMap<String, BTreeSet<String>>> =
        const { RefCell::new(BTreeMap::new()) };
    /// 当前聚焦条目（切换选中时清旧条目的行显隐）。
    static ROW_ITEM: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// 行是否已显露（reprompt 条目机密行专用；非 reprompt 条目走全局开关）。
pub(crate) fn row_revealed(item_id: &str, label: &str) -> bool {
    REVEALED_ROWS.with(|rows| {
        rows.borrow()
            .get(item_id)
            .is_some_and(|labels| labels.contains(label))
    })
}

/// 切换行显隐（guard 放行后调用；验证通过的 `RevealRow` 动作同此）。
pub(crate) fn toggle_row_reveal(item_id: &str, label: &str) {
    REVEALED_ROWS.with(|rows| {
        let mut rows = rows.borrow_mut();
        let labels = rows.entry(item_id.to_owned()).or_default();
        if !labels.insert(label.to_owned()) {
            labels.remove(label);
        }
    });
}

/// 清空全部行内显隐（锁定 / 切条目 / 自动重新遮蔽）。
pub(crate) fn clear_row_reveals() {
    REVEALED_ROWS.with(|rows| rows.borrow_mut().clear());
}

/// 聚焦条目收敛（详情面板每帧调用）：切换选中条目时清旧条目的行显隐，
/// 防上一条目的显露状态泄漏到下一条目。
pub(crate) fn focus_item(item_id: &str) {
    let same = ROW_ITEM.with(|last| last.borrow().as_deref() == Some(item_id));
    if !same {
        // 只清旧条目的行显隐（新条目自身状态保留）。
        let prev = ROW_ITEM.with(|last| last.borrow().clone());
        if let Some(prev) = prev {
            REVEALED_ROWS.with(|rows| {
                rows.borrow_mut().remove(&prev);
            });
        }
        ROW_ITEM.with(|last| *last.borrow_mut() = Some(item_id.to_owned()));
    }
}

/// 锁定清理（`app_security::lock_now` 接线点，主控侧调用）：清待决动作、
/// 验证宽限与行内显隐——锁定后一切已验证状态归零（P0-1 / P1-8 同款语义）。
#[cfg_attr(not(test), allow(dead_code))] // app_security.rs（主控）接线前的预留钩子
pub fn clear_on_lock() {
    GATE.with(|g| {
        let mut g = g.borrow_mut();
        g.pending = None;
        g.verified_until = None;
        g.verified_epoch = u64::MAX;
        g.item_id.clear();
    });
    clear_row_reveals();
    ROW_ITEM.with(|last| *last.borrow_mut() = None);
}

/// 敏感动作守卫：条目未开启 reprompt 或验证仍在宽限期内 → `true` 放行；
/// 否则记录待放行动作并打开验证弹窗，返回 `false`（调用方本次不执行）。
pub(crate) fn guard(
    ui: &mut Ui<'_>,
    app: &KeyVaultApp,
    item_id: &str,
    reprompt: bool,
    action: PendingSecret,
) -> bool {
    if !reprompt {
        return true;
    }
    if verified(app, item_id) {
        return true;
    }
    GATE.with(|g| {
        let mut g = g.borrow_mut();
        g.item_id = item_id.to_owned();
        g.pending = Some(action);
    });
    if !ui.is_dialog_open(DIALOG) {
        ui.open_dialog(DIALOG);
    }
    false
}

/// 该条目是否处于验证宽限期内（同解锁会话）。
pub(crate) fn verified(app: &KeyVaultApp, item_id: &str) -> bool {
    GATE.with(|g| {
        let g = g.borrow();
        g.verified_epoch == app.lock_epoch
            && g.item_id == item_id
            && g.verified_until.is_some_and(|t| t > Instant::now())
    })
}

/// 测试专用：置入验证宽限（模拟「本解锁会话内已验证」；生产代码禁用）。
#[cfg(test)]
pub(crate) fn set_verified_for_test(app: &KeyVaultApp, item_id: &str) {
    GATE.with(|g| {
        let mut g = g.borrow_mut();
        g.item_id = item_id.to_owned();
        g.verified_epoch = app.lock_epoch;
        g.verified_until = Some(Instant::now() + GRACE);
    });
}

/// 清空门状态（取消 / 关闭弹窗）。
fn clear() {
    GATE.with(|g| {
        let mut g = g.borrow_mut();
        g.pending = None;
        g.verified_until = None;
    });
}

/// 验证弹窗（`modals::render_all` 每帧声明；密码缓冲与错误文案用
/// `ui.local`——声明点为顶层，跨帧稳定；弹窗关闭帧 children 跳过、局部
/// 槽随之释放，输入明文自动清零）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let Some(pending) = GATE.with(|g| g.borrow().pending.clone()) else {
        // 无待验证动作：消费遮罩 / Esc 关闭后的残留 dismissal。
        if ui.dialog_dismissed(DIALOG) {
            clear();
        }
        return;
    };
    ui.dialog(DIALOG).title(tr("验证主密码")).children(|ui| {
        let gate_item = GATE.with(|g| g.borrow().item_id.clone());
        let item_name = app
            .item(Some(gate_item.as_str()))
            .map(|i| i.name.clone())
            .unwrap_or_default();
        let prompt_msg = if is_en() {
            format!("\"{item_name}\" requires master password verification before viewing or copying sensitive info.")
        } else {
            format!("「{item_name}」开启了主密码重验：查看 / 复制敏感信息前需再次验证主密码。")
        };
        ui.text(prompt_msg).text_sm().muted();
        let mut pw: String = ui.local("reprompt_pw", String::new);
        let mut err: Option<String> = ui.local("reprompt_err", || None);
        let mut submitted = false;
        let mut pw_edited = false;
        super::modals::field(ui, tr("主密码"), |ui| {
            let resp = ui
                .text_input(&mut pw)
                .password()
                .revealable()
                .autofocus()
                .w_fill()
                .response();
            submitted = resp.submitted();
            pw_edited = resp.changed();
        });
        if let Some(e) = &err {
            ui.alert(e).danger();
        }
        let mut cancel = false;
        let mut confirm = false;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            cancel = ui.button(tr("取消")).outline().small().clicked();
            confirm = ui
                .button(tr("验证"))
                .primary()
                .small()
                .icon(IconName::ShieldCheck)
                .disabled(pw.is_empty())
                .clicked();
        });
        if cancel || ui.dialog_dismissed(DIALOG) {
            clear();
            ui.close_dialog(DIALOG);
            // P0-1：取消 / 遮罩关闭一并清空口令与错误（与读取处同层写回）。
            ui.local_mut("reprompt_pw", String::new, |s| s.clear());
            ui.local_mut("reprompt_err", || None::<String>, |s| *s = None);
            return;
        }
        if confirm || submitted {
            if verify_master_password(app, &pw) {
                let item_id = GATE.with(|g| g.borrow().item_id.clone());
                GATE.with(|g| {
                    let mut g = g.borrow_mut();
                    g.verified_epoch = app.lock_epoch;
                    g.verified_until = Some(Instant::now() + GRACE);
                });
                execute(app, &item_id, &pending);
                g_clear_pending();
                pw.clear();
                err = None;
                ui.close_dialog(DIALOG);
            } else {
                err = Some(tr("主密码不正确，请重试。").to_owned());
            }
        } else if pw_edited && err.is_some() {
            // 输入变化时清除旧错误提示。
            err = None;
        }
        // P0-1 同层回写（与上方 `ui.local` 读取处完全相同的 dialog children
        // 层级）：`ui.local` 只返回克隆，text_input 的编辑必须显式写回槽位，
        // 否则输入跨帧丢失（弹窗形同无法输入）；成功 / 取消路径已先清 `pw`。
        ui.local_mut("reprompt_pw", String::new, |s| *s = pw);
        ui.local_mut("reprompt_err", || None::<String>, |s| *s = err);
    });
}

/// 读取指定历史密码下标（正向存储序；供 `CopyHistory` 重放与单测复用）。
pub(crate) fn history_password_at(app: &KeyVaultApp, item_id: &str, idx: usize) -> Option<String> {
    app.item(Some(item_id))
        .and_then(|i| i.password_history.get(idx))
        .map(|e| e.password.as_str().to_owned())
}

/// 仅清 pending（保留验证宽限）。
fn g_clear_pending() {
    GATE.with(|g| g.borrow_mut().pending = None);
}

/// 验证通过后执行原敏感动作（值先克隆快照，避免与 `&mut app` 借用交叉）。
fn execute(app: &mut KeyVaultApp, item_id: &str, action: &PendingSecret) {
    match action {
        PendingSecret::Reveal => app.set_reveal_pw(true),
        PendingSecret::CopyPassword => {
            let pw = app
                .item(Some(item_id))
                .map(|i| i.password.as_str().to_owned());
            if let Some(pw) = pw {
                app.copy_secret(&pw, tr("密码"));
            }
        }
        PendingSecret::CopyTotp => {
            let code = app.item(Some(item_id)).and_then(|i| {
                i.totp.as_ref().map(|cfg| {
                    let now: u64 = chrono::Utc::now().timestamp().max(0) as u64;
                    keyvault_core::totp::code(cfg, now)
                })
            });
            if let Some(code) = code {
                app.copy_secret(&code, tr("动态验证码"));
            }
        }
        PendingSecret::CopyHistory(idx) => {
            if let Some(pw) = history_password_at(app, item_id, *idx) {
                app.copy_secret(&pw, tr("历史密码"));
            }
        }
        PendingSecret::RevealRow(label) => {
            toggle_row_reveal(item_id, label);
            if row_revealed(item_id, label) {
                app.arm_reveal_deadline();
            }
        }
        PendingSecret::CopyField { label, value } => {
            // 展开安全占位符后复制（与 `detail_fields::copy_expanding` 同语义；
            // 经 `vault` 模块 re-export 访问）。
            crate::views::vault::copy_expanding(app, value, label, item_id);
        }
        PendingSecret::AutoType => crate::autotype::trigger(app, item_id),
        PendingSecret::EditItem => app.open_edit(Some(item_id)),
        PendingSecret::DuplicateItem => crate::views::vault::open_duplicate(app, item_id),
        PendingSecret::BulkExportJson(selected) => {
            crate::views::vault::export_selected_json(app, selected);
        }
    }
}

/// 主密码验证（复用解锁同款 Argon2id 路径）：按库文件盐派生 32 字节密钥，
/// 与缓存主密钥常数时间比对；缓存缺失时直接尝试解库（与 `try_unlock`
/// 相同语义，但不改动任何状态）。
pub(crate) fn verify_master_password(app: &KeyVaultApp, input: &str) -> bool {
    let Some(file) = app.vault_file.as_ref() else {
        return false;
    };
    let Ok(derived) = MasterKey::derive(input, &file.salt, &file.kdf) else {
        return false;
    };
    match app.cached_master_key.as_ref() {
        Some(cached) => fixed_time_eq(derived.as_array(), cached.as_array()),
        None => file.unlock_with_key(&derived).is_ok(),
    }
}

/// 常数时间字节比对（长度相同前提；防时序侧信道）。
fn fixed_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_time_eq_basic() {
        let a = [1u8, 2, 3, 4];
        assert!(fixed_time_eq(&a, &[1, 2, 3, 4]));
        assert!(!fixed_time_eq(&a, &[1, 2, 3, 5]));
        assert!(!fixed_time_eq(&a, &[1, 2, 3]));
        assert!(fixed_time_eq(&[], &[]));
    }

    /// P0-1 回归：锁定清理清空待决动作与验证宽限（`lock_now` 接线语义）。
    #[test]
    fn clear_on_lock_resets_gate_and_rows() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        // 人为置入待决 + 宽限 + 行显隐（生产路径由 guard / execute 写入）。
        GATE.with(|g| {
            let mut g = g.borrow_mut();
            g.item_id = "item-1".to_owned();
            g.pending = Some(PendingSecret::CopyPassword);
            g.verified_epoch = app.lock_epoch;
            g.verified_until = Some(Instant::now() + GRACE);
        });
        toggle_row_reveal("item-1", "卡号");
        assert!(row_revealed("item-1", "卡号"));
        assert!(verified(&app, "item-1"), "置入的宽限应生效");
        clear_on_lock();
        assert!(GATE.with(|g| g.borrow().pending.is_none()), "待决动作清空");
        assert!(!verified(&app, "item-1"), "宽限随清理失效");
        assert!(!row_revealed("item-1", "卡号"), "行内显隐一并清空");
        // 纪元推进同样使宽限失效（lock_now 的 lock_epoch += 1 路径）。
        GATE.with(|g| {
            let mut g = g.borrow_mut();
            g.item_id = "item-1".to_owned();
            g.verified_epoch = app.lock_epoch;
            g.verified_until = Some(Instant::now() + GRACE);
        });
        app.lock_epoch += 1;
        assert!(!verified(&app, "item-1"), "纪元失配 → 宽限失效");
        clear_on_lock();
    }

    /// P0-4 回归：行内显隐按 (条目, 行) 粒度toggle，切条目清旧状态。
    #[test]
    fn row_reveal_scoped_per_item_and_cleared_on_switch() {
        clear_on_lock();
        focus_item("a"); // 初态聚焦 a（同条目再聚焦不清）。
        toggle_row_reveal("a", "私钥");
        toggle_row_reveal("a", "私钥"); // 再切一次 = 收起。
        assert!(!row_revealed("a", "私钥"));
        toggle_row_reveal("a", "卡号");
        toggle_row_reveal("b", "卡号");
        assert!(row_revealed("a", "卡号"));
        assert!(row_revealed("b", "卡号"), "不同条目互不影响");
        focus_item("a");
        assert!(row_revealed("a", "卡号"), "聚焦同条目不清");
        focus_item("b");
        assert!(!row_revealed("a", "卡号"), "切条目清旧条目行显隐");
        assert!(row_revealed("b", "卡号"));
        clear_on_lock();
        assert!(!row_revealed("b", "卡号"));
    }

    /// 端到端：临时库文件上验证主密码（缓存与解库两条路径）。
    #[test]
    fn verify_master_password_against_temp_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("t.kvlt");
        let vault = crate::demo::demo_vault();
        keyvault_core::store::create(&path, "master-pw", &vault).expect("create");
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        app.vault_file = Some(keyvault_core::store::open(&path).expect("open"));
        app.cached_master_key = None;
        // 解库路径：正确口令成功、错误口令失败。
        assert!(verify_master_password(&app, "master-pw"));
        assert!(!verify_master_password(&app, "wrong-pw"));
        // 缓存路径：派生缓存密钥后比对。
        let file = app.vault_file.as_ref().expect("file");
        app.cached_master_key =
            Some(MasterKey::derive("master-pw", &file.salt, &file.kdf).expect("derive"));
        assert!(verify_master_password(&app, "master-pw"));
        assert!(!verify_master_password(&app, "wrong-pw"));
        // 无库文件 → 恒拒绝。
        app.vault_file = None;
        assert!(!verify_master_password(&app, "master-pw"));
    }

    /// Wave 11：`drop_ciphertext` 后 `cached_master_key = None` 时验证主密码仍经透明重读工作。
    #[test]
    fn verify_master_password_works_after_drop_ciphertext() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("dropped.kvlt");
        keyvault_core::store::create(&path, "master-pw", &crate::demo::demo_vault()).expect("create");
        let mut file = keyvault_core::store::open(&path).expect("open");
        file.drop_ciphertext();
        assert_eq!(file.ciphertext.capacity(), 0);
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        app.vault_file = Some(file);
        app.cached_master_key = None;
        assert!(verify_master_password(&app, "master-pw"));
        assert!(!verify_master_password(&app, "wrong-pw"));
    }
}

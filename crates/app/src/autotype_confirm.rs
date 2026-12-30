//! Auto-Type 模板确认弹窗（key = `"autotype_confirm"`）。
//!
//! 安全契约：
//! - **仅展示未展开的占位符模板**（如 `{USERNAME}{TAB}{PASSWORD}{ENTER}`），绝不展示明文密码；
//! - 绑定捕获时间戳 TTL（60s）与 `lock_epoch`，锁库或超时自动关闭且清空目标；
//! - 确认后调用 `autotype::trigger_with_sequence` 切回原窗口并执行安全注入。

use std::sync::Mutex;

use cpui::{IconName, Style, Ui};

use crate::app::KeyVaultApp;
use crate::autotype::window::{SESSION_TTL_MS, WindowTarget, now_ms};
use crate::i18n::{is_en, tr};

const DIALOG_KEY: &str = "autotype_confirm";

#[derive(Clone)]
struct PendingConfirm {
    item_id: String,
    title: String,
    username: String,
    sequence_template: String,
    matched_rule: Option<String>,
    target: Option<WindowTarget>,
    created_ms: u64,
    lock_epoch: u64,
}

static PENDING: Mutex<Option<PendingConfirm>> = Mutex::new(None);
static OPEN_REQ: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn lock_pending() -> std::sync::MutexGuard<'static, Option<PendingConfirm>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

/// 打开模板确认弹窗（仅接收占位符模板，不传明文密码）。
pub fn open(
    item_id: String,
    title: String,
    username: String,
    sequence_template: String,
    matched_rule: Option<String>,
    target: Option<WindowTarget>,
    lock_epoch: u64,
) {
    *lock_pending() = Some(PendingConfirm {
        item_id,
        title,
        username,
        sequence_template,
        matched_rule,
        target,
        created_ms: now_ms(),
        lock_epoch,
    });
    OPEN_REQ.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// 当前是否有待确认的 Auto-Type 会话。
pub fn is_pending() -> bool {
    lock_pending().is_some()
}

/// 锁库或取消时清空待确认会话。
pub fn clear() {
    *lock_pending() = None;
    OPEN_REQ.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// 渲染确认弹窗（`app_run.rs` 在解锁态每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let want_open = OPEN_REQ.swap(false, std::sync::atomic::Ordering::Relaxed);
    let snapshot = {
        let mut guard = lock_pending();
        if let Some(p) = guard.as_ref() {
            let now = now_ms();
            let expired = p.lock_epoch != app.lock_epoch
                || now < p.created_ms
                || now.saturating_sub(p.created_ms) > SESSION_TTL_MS;
            if expired || app.locked {
                *guard = None;
            }
        }
        guard.clone()
    };

    if snapshot.is_none() {
        if ui.is_dialog_open(DIALOG_KEY) {
            ui.close_dialog(DIALOG_KEY);
        }
        return;
    }
    if want_open {
        ui.open_dialog(DIALOG_KEY);
    }
    // 每秒唤醒刷新一次，确保 60 秒 TTL 到期即使无鼠键交互也能准时自动关闭。
    ui.request_repaint_after(std::time::Duration::from_secs(1));
    let Some(p) = snapshot else { return };

    let mut confirm = false;
    let mut cancel = false;
    let t = ui.theme();
    let surface = t.surface;
    let border = t.border;

    ui.dialog(DIALOG_KEY).title(tr("确认自动输入")).children(|ui| {
        if ui.take_key(cpui::Key::Escape) {
            cancel = true;
        }
        if ui.take_key(cpui::Key::Enter) {
            confirm = true;
        }

        ui.column().w(440).gap(12).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(tr("目标条目")).text_sm().muted().w(84);
                ui.text(&p.title).font_semibold().w_fill().truncate();
            });
            if !p.username.is_empty() {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(tr("用户名")).text_sm().muted().w(84);
                    ui.text(&p.username).mono().w_fill().truncate();
                });
            }
            if let Some(ref target) = p.target {
                let win_label = if !target.title.trim().is_empty() {
                    target.title.clone()
                } else if !target.app_name.trim().is_empty() {
                    target.app_name.clone()
                } else {
                    target.app_id.clone()
                };
                if !win_label.is_empty() {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(tr("目标窗口")).text_sm().muted().w(84);
                        ui.text(win_label).text_sm().w_fill().truncate();
                    });
                }
            }
            if let Some(ref rule) = p.matched_rule {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(tr("命中规则")).text_sm().muted().w(84);
                    ui.badge(rule.as_str()).primary();
                });
            }

            ui.column().w_fill().gap(4).children(|ui| {
                ui.text(tr("输入模板（仅显示占位符，不显示明文密码）"))
                    .text_sm()
                    .muted();
                ui.container(
                    Style::row()
                        .w_fill()
                        .p(10)
                        .rounded(6)
                        .bg(surface)
                        .border(1, border),
                )
                .children(|ui| {
                    ui.text(&p.sequence_template).mono().text_sm().w_fill();
                });
            });

            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui.button(tr("取消")).outline().clicked() {
                    cancel = true;
                }
                if ui
                    .button(tr("确认输入"))
                    .primary()
                    .icon(IconName::Play)
                    .clicked()
                {
                    confirm = true;
                }
            });
        });
    });

    if confirm {
        if let Some(ref target) = p.target {
            crate::autotype::window::set_last_target(target.clone());
        }
        clear();
        ui.close_dialog(DIALOG_KEY);
        crate::autotype::trigger_with_sequence(app, &p.item_id, Some(&p.sequence_template));
    } else if cancel {
        clear();
        crate::autotype::window::clear_last_target();
        ui.close_dialog(DIALOG_KEY);
        if is_en() {
            app.push_toast(crate::app::ToastTone::Info, "Auto-Type cancelled", "");
        } else {
            app.push_toast(crate::app::ToastTone::Info, "已取消自动输入", "");
        }
    }
}

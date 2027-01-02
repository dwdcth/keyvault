//! `App::update` 周期轮询与到期守卫（自 `app_run.rs` 拆出，控行数红线）。

use crate::app::{KeyVaultApp, ToastTone};

/// 每次 `App::update` 周期执行的自动同步、远端回执、剪贴板与自动锁定检查。
pub(crate) fn tick(app: &mut KeyVaultApp) {
    crate::bw_auto_sync::poll(app);
    crate::views::accounts_sync::poll_remote_op_toast(app);
    crate::views::accounts_sync::drain_attachment_events(app);
    crate::remote_sync_ui::poll(app);
    crate::views::modals_kdbx::poll_runtime(app);
    app.poll_clipboard_keep_alive();
    if crate::sleep_monitor::poll_lock_needed() && app.cfg.lock_on_sleep && !app.locked {
        app.lock_now();
        app.push_toast(ToastTone::Warning, "已自动锁定", "检测到系统休眠或锁屏");
    }
    if let Some(deadline) = app.clipboard_deadline
        && std::time::Instant::now() >= deadline
    {
        app.clear_clipboard_now();
        app.push_toast(ToastTone::Info, "剪贴板已清空", "敏感内容已按设置自动清除");
    }
    if !app.locked
        && let Some(deadline) = app.auto_lock_deadline
        && std::time::Instant::now() >= deadline
    {
        app.lock_now();
        app.push_toast(ToastTone::Warning, "已自动锁定", "长时间无操作");
    }
}

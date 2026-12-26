//! 锁定页底部后台服务（`keyvaultd`）入口（自 `lock.rs` 拆出，守 800 行红线）。

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use cpui::{IconName, Style, Ui};

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::daemon_client::{self, DaemonClient};

/// 锁定页 keyvaultd 探测发起节流间隔（探测在后台线程，此处只控发起频率）。
const DAEMON_PROBE_INTERVAL: Duration = Duration::from_secs(10);

/// 服务模式密码局部状态的默认值 `(password, lock_epoch, vault_path)`。
fn daemon_pw_default() -> (String, u64, PathBuf) {
    (String::new(), 0, PathBuf::new())
}

/// 切换锁定页模式或目标库时立即清空服务模式局部明文密码。
pub(super) fn clear_daemon_pw(ui: &mut Ui<'_>) {
    ui.local_mut("lock_daemon_pw", daemon_pw_default, |s| {
        s.0.clear();
    });
}

/// 锁定页底部服务模式入口：keyvaultd 在跑且已锁定时，输入主密码
/// `client.unlock` 成功后直接 `daemon_vault::activate` 进入轻量代理视图
/// （本进程零解密副本）。Wave 8：探测卸载到 UiBus 后台线程（经
/// `AppMsg::DaemonProbed` 回写 `app.daemon_status`），本函数只做 10 秒
/// 节流的**发起**与结果消费——UI 线程不再有 socket 往返。
pub(super) fn daemon_entry(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 节流：未探测过或距上次发起 >10s 才起后台探测线程。
    let last: Option<Instant> = ui.local_mut("lock_daemon_probe_at", || None, |s| *s);
    if last.is_none_or(|t| t.elapsed() > DAEMON_PROBE_INTERVAL) {
        ui.local_mut("lock_daemon_probe_at", || None, |s| {
            *s = Some(Instant::now())
        });
        if let Some(bus) = app.bus.clone() {
            bus.spawn(|bus| {
                bus.send(AppMsg::DaemonProbed(daemon_client::probe_default()));
            });
        }
    }
    // 仅「运行中且已锁定」展示入口（已解锁的接管由启动流程负责）。
    let Some(daemon_vault_path) = app
        .daemon_status
        .as_ref()
        .filter(|status| status.locked)
        .map(|status| status.vault_path.clone())
    else {
        return;
    };

    let border = ui.theme().border;
    // 服务模式密码（弹窗局部）：跟随 lock_epoch 与当前库路径失效（Wave 8 P0-9）。
    let (mut pw, seen_epoch, seen_path): (String, u64, PathBuf) =
        ui.local_mut("lock_daemon_pw", daemon_pw_default, |s| s.clone());
    if seen_epoch != app.lock_epoch || seen_path != app.vault_path {
        pw.clear();
    }
    let daemon_path_str = daemon_vault_path.trim();
    let daemon_note = if daemon_path_str.is_empty() {
        Some("注意：后台服务可能正在服务于其他保险库文件。".to_owned())
    } else if Path::new(daemon_path_str) != app.vault_path.as_path() {
        Some(format!(
            "注意：后台服务指向 {daemon_path_str}，与当前所选文件不同。"
        ))
    } else {
        None
    };
    let mut want_unlock = false;
    ui.container(Style::column().w_fill().gap(8).pt(6))
        .children(|ui| {
            // 1px 分割线。
            ui.container(Style::row().h(1).w_fill().bg(border))
                .children(|_| {});
            ui.text("检测到后台服务 keyvaultd（已锁定）——可不解锁本地库，直接进入服务模式：")
                .text_sm()
                .muted()
                .line_clamp(2);
            if let Some(note) = &daemon_note {
                ui.text(note).text_sm().muted().line_clamp(2);
            }
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let submitted = ui
                    .text_input(&mut pw)
                    .placeholder("主密码（解锁后台服务）")
                    .password()
                    .revealable()
                    .mono()
                    .w_fill()
                    .response()
                    .submitted();
                if ui
                    .button("解锁后台服务并进入")
                    .outline()
                    .small()
                    .icon(IconName::Server)
                    .disabled(pw.is_empty())
                    .clicked()
                    || (submitted && !pw.is_empty())
                {
                    want_unlock = true;
                }
            });
        });
    let password = pw.clone();
    let vp_now = app.vault_path.clone();
    ui.local_mut("lock_daemon_pw", daemon_pw_default, |s| {
        *s = (pw, app.lock_epoch, vp_now);
    });
    if !want_unlock {
        return;
    }
    // 新连接：unlock → status → activate 进入服务代理视图。
    match DaemonClient::connect(&daemon_client::default_socket_path())
        .and_then(|mut c| c.unlock(&password).map(|_| c))
        .and_then(|mut c| c.status())
    {
        Ok(status) => {
            app.lock_password.clear();
            app.lock_confirm.clear();
            crate::views::daemon_vault::activate(status);
            clear_daemon_pw(ui);
            app.toast_ok(
                "已进入服务代理模式",
                "本窗口未解密本地库；全部数据经 keyvaultd 现取",
            );
        }
        Err(e) => app.toast_err("解锁服务失败", e),
    }
}

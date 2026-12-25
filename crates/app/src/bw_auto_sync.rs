//! Bitwarden 自动同步调度器（解锁后一次性拉取 + 可选定时间隔后台拉取）。
//!
//! 仅对「记住密码 + 自动同步已开启 + 加密密码非空」的 Bitwarden 账户生效；
//! 与手动同步共用 `app.cloud_busy` 门控与 `start_sync_worker` 后台通道，
//! 零 UI 线程阻塞；失败后按间隔退避（`interval == 0` 仅解锁时尝试一次），
//! 避免离线时连续刷错。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use keyvault_core::model::{AccountKind, SyncAccountPrefs};

use crate::app::KeyVaultApp;
use crate::views::accounts::start_sync_worker;

#[derive(Default)]
struct Tracker {
    epoch: u64,
    attempts: HashMap<String, Instant>,
}

static TRACKER: Mutex<Option<Tracker>> = Mutex::new(None);

fn lock_tracker() -> std::sync::MutexGuard<'static, Option<Tracker>> {
    TRACKER.lock().unwrap_or_else(|e| e.into_inner())
}

/// 手动触发同步时登记尝试时间，避免下一帧自动同步立刻重复拉取。
pub fn mark_attempted(lock_epoch: u64, account_id: &str) {
    let mut guard = lock_tracker();
    let tracker = guard.get_or_insert_with(|| Tracker {
        epoch: lock_epoch,
        attempts: HashMap::new(),
    });
    if tracker.epoch != lock_epoch {
        tracker.epoch = lock_epoch;
        tracker.attempts.clear();
    }
    tracker.attempts.insert(account_id.to_owned(), Instant::now());
}

/// 判定某 Bitwarden 账户当前时刻是否需要自动发起同步。
fn is_account_due(prefs: &SyncAccountPrefs, last_attempt: Option<Instant>, now: Instant) -> bool {
    if !prefs.auto_sync || !prefs.remember_password {
        return false;
    }
    if prefs.saved_password.as_ref().is_none_or(|s| s.is_empty()) {
        return false;
    }
    let Some(last) = last_attempt else {
        return true;
    };
    if prefs.auto_sync_interval_mins == 0 {
        return false;
    }
    let interval = Duration::from_secs(u64::from(prefs.auto_sync_interval_mins) * 60);
    now.duration_since(last) >= interval
}

/// 当前已解锁保险库是否存在开启定时自动同步（`interval_mins > 0`）的账户。
pub fn has_periodic_enabled(app: &KeyVaultApp) -> bool {
    if app.locked || app.first_run || crate::views::daemon_vault::is_active() {
        return false;
    }
    let Some(vault) = app.vault.as_ref() else {
        return false;
    };
    vault.accounts.iter().any(|acc| {
        matches!(acc.kind, AccountKind::Bitwarden { .. })
            && vault.sync_state.account_prefs.get(&acc.id).is_some_and(|p| {
                p.auto_sync
                    && p.remember_password
                    && p.auto_sync_interval_mins > 0
                    && p.saved_password.as_ref().is_some_and(|s| !s.is_empty())
            })
    })
}

/// 每帧在 `App::update` 末尾调用：解锁态且空闲时检查并派发一个到期自动同步。
pub fn poll(app: &mut KeyVaultApp) {
    if app.locked || app.first_run || app.cloud_busy || crate::views::daemon_vault::is_active() {
        return;
    }
    let (Some(vault), Some(bus)) = (app.vault.as_ref(), app.bus.clone()) else {
        return;
    };
    let now = Instant::now();
    let candidate = {
        let mut guard = lock_tracker();
        let tracker = guard.get_or_insert_with(|| Tracker {
            epoch: app.lock_epoch,
            attempts: HashMap::new(),
        });
        if tracker.epoch != app.lock_epoch {
            tracker.epoch = app.lock_epoch;
            tracker.attempts.clear();
        }
        let mut picked = None;
        for account in &vault.accounts {
            let AccountKind::Bitwarden { server_url, email } = &account.kind else {
                continue;
            };
            let Some(prefs) = vault.sync_state.account_prefs.get(&account.id) else {
                continue;
            };
            let last = tracker.attempts.get(&account.id).copied();
            if is_account_due(prefs, last, now)
                && let Some(pw) = prefs.saved_password.as_ref()
            {
                tracker.attempts.insert(account.id.clone(), now);
                picked = Some((
                    account.id.clone(),
                    server_url.clone(),
                    email.clone(),
                    pw.as_str().to_owned(),
                ));
                break;
            }
        }
        picked
    };

    if let Some((account_id, server_url, email, password)) = candidate {
        app.cloud_busy = true;
        start_sync_worker(&bus, server_url, email, password, account_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::SecretString;

    fn prefs(remember: bool, auto: bool, mins: u32, pw: Option<&str>) -> SyncAccountPrefs {
        SyncAccountPrefs {
            remember_password: remember,
            auto_sync: auto,
            auto_sync_interval_mins: mins,
            saved_password: pw.map(SecretString::new),
        }
    }

    #[test]
    fn due_logic_respects_flags_password_and_interval() {
        let t0 = Instant::now();
        let t_14m = t0 + Duration::from_secs(14 * 60);
        let t_15m = t0 + Duration::from_secs(15 * 60);

        // 未启用或缺少密码 → 永不触发。
        assert!(!is_account_due(&prefs(false, true, 15, Some("pw")), None, t0));
        assert!(!is_account_due(&prefs(true, false, 15, Some("pw")), None, t0));
        assert!(!is_account_due(&prefs(true, true, 15, None), None, t0));
        assert!(!is_account_due(&prefs(true, true, 15, Some("")), None, t0));

        // 解锁后首次必触发；interval = 0 仅触发一次。
        assert!(is_account_due(&prefs(true, true, 0, Some("pw")), None, t0));
        assert!(!is_account_due(&prefs(true, true, 0, Some("pw")), Some(t0), t_15m));

        // interval = 15 分钟：未满不触发，满 15 分钟触发。
        let p = prefs(true, true, 15, Some("pw"));
        assert!(is_account_due(&p, None, t0));
        assert!(!is_account_due(&p, Some(t0), t_14m));
        assert!(is_account_due(&p, Some(t0), t_15m));
    }
}

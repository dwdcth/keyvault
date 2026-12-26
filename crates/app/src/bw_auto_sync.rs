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

const MAX_AUTO_SYNC_FAILURES: u32 = 3;
const MIN_BACKOFF_MINS: u32 = 5;
const MAX_BACKOFF_SECS: u64 = 60 * 60;

#[derive(Debug, Clone, Copy)]
struct AttemptState {
    last_attempt: Instant,
    consecutive_failures: u32,
}

#[derive(Default)]
struct Tracker {
    epoch: u64,
    attempts: HashMap<String, AttemptState>,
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
    tracker.attempts.insert(
        account_id.to_owned(),
        AttemptState {
            last_attempt: Instant::now(),
            consecutive_failures: 0,
        },
    );
}

/// 同步成功：清零连续失败计数并刷新尝试时间。
pub fn record_success(account_id: &str) {
    if let Some(tracker) = lock_tracker().as_mut()
        && let Some(entry) = tracker.attempts.get_mut(account_id)
    {
        entry.consecutive_failures = 0;
        entry.last_attempt = Instant::now();
    }
}

/// 自动同步失败记账：连续失败达 3 次时熔断并移除该账户 `account_prefs`，
/// 返回 `true` 提示调用方落盘并 Toast 通知用户。
pub fn record_failure(app: &mut KeyVaultApp, account_id: &str) -> bool {
    let failures = {
        let mut guard = lock_tracker();
        let tracker = guard.get_or_insert_with(|| Tracker {
            epoch: app.lock_epoch,
            attempts: HashMap::new(),
        });
        if tracker.epoch != app.lock_epoch {
            tracker.epoch = app.lock_epoch;
            tracker.attempts.clear();
        }
        let now = Instant::now();
        let entry = tracker
            .attempts
            .entry(account_id.to_owned())
            .or_insert(AttemptState {
                last_attempt: now,
                consecutive_failures: 0,
            });
        entry.last_attempt = now;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.consecutive_failures
    };
    if failures >= MAX_AUTO_SYNC_FAILURES {
        clear_account(account_id);
        if let Some(vault) = app.vault.as_mut() {
            return vault.sync_state.account_prefs.remove(account_id).is_some();
        }
    }
    false
}

/// 清理指定账户的自动同步追踪状态（删除账户 / 修改端点 / 清除密码 / 熔断时调用）。
pub fn clear_account(account_id: &str) {
    if let Some(tracker) = lock_tracker().as_mut() {
        tracker.attempts.remove(account_id);
    }
}

/// 计算失败退避间隔：`interval.max(5min) * 2^(failures - 1)`，上限 60 分钟。
fn backoff_duration(interval_mins: u32, consecutive_failures: u32) -> Duration {
    let base_secs = u64::from(interval_mins.max(MIN_BACKOFF_MINS)) * 60;
    let shift = consecutive_failures.saturating_sub(1).min(10);
    Duration::from_secs(base_secs.saturating_mul(1_u64 << shift).min(MAX_BACKOFF_SECS))
}

/// 判定某 Bitwarden 账户当前时刻是否需要自动发起同步。
fn is_account_due(prefs: &SyncAccountPrefs, state: Option<AttemptState>, now: Instant) -> bool {
    if !prefs.auto_sync || !prefs.remember_password {
        return false;
    }
    if prefs.saved_password.as_ref().is_none_or(|s| s.is_empty()) {
        return false;
    }
    let Some(state) = state else {
        return true;
    };
    if state.consecutive_failures >= MAX_AUTO_SYNC_FAILURES {
        return false;
    }
    let interval = if state.consecutive_failures > 0 {
        backoff_duration(prefs.auto_sync_interval_mins, state.consecutive_failures)
    } else if prefs.auto_sync_interval_mins == 0 {
        return false;
    } else {
        Duration::from_secs(u64::from(prefs.auto_sync_interval_mins) * 60)
    };
    now.duration_since(state.last_attempt) >= interval
}

/// 当前已解锁保险库是否存在开启定时自动同步（`interval_mins > 0`）或退避重试中的未锁定账户。
pub fn has_periodic_enabled(app: &KeyVaultApp) -> bool {
    if app.locked || app.first_run || crate::views::daemon_vault::is_active() {
        return false;
    }
    let Some(vault) = app.vault.as_ref() else {
        return false;
    };
    let guard = lock_tracker();
    let active_tracker = guard.as_ref().filter(|t| t.epoch == app.lock_epoch);
    vault.accounts.iter().any(|acc| {
        if acc.locked || !matches!(acc.kind, AccountKind::Bitwarden { .. }) {
            return false;
        }
        let Some(p) = vault.sync_state.account_prefs.get(&acc.id) else {
            return false;
        };
        if !p.auto_sync
            || !p.remember_password
            || p.saved_password.as_ref().is_none_or(|s| s.is_empty())
        {
            return false;
        }
        let failures = active_tracker
            .and_then(|t| t.attempts.get(&acc.id))
            .map_or(0, |s| s.consecutive_failures);
        if failures >= MAX_AUTO_SYNC_FAILURES {
            return false;
        }
        p.auto_sync_interval_mins > 0 || failures > 0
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
            if account.locked {
                continue;
            }
            let AccountKind::Bitwarden { server_url, email } = &account.kind else {
                continue;
            };
            let Some(prefs) = vault.sync_state.account_prefs.get(&account.id) else {
                continue;
            };
            let state = tracker.attempts.get(&account.id).copied();
            if is_account_due(prefs, state, now)
                && let Some(pw) = prefs.saved_password.as_ref()
            {
                let failures = state.map_or(0, |s| s.consecutive_failures);
                tracker.attempts.insert(
                    account.id.clone(),
                    AttemptState {
                        last_attempt: now,
                        consecutive_failures: failures,
                    },
                );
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
        start_sync_worker(
            &bus,
            app.lock_epoch,
            account_id,
            server_url,
            email,
            password,
            None,
            true,
        );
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

    fn attempt(last_attempt: Instant, consecutive_failures: u32) -> AttemptState {
        AttemptState {
            last_attempt,
            consecutive_failures,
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

        // 解锁后首次必触发；interval = 0 成功后仅触发一次。
        assert!(is_account_due(&prefs(true, true, 0, Some("pw")), None, t0));
        assert!(!is_account_due(&prefs(true, true, 0, Some("pw")), Some(attempt(t0, 0)), t_15m));

        // interval = 15 分钟：未满不触发，满 15 分钟触发。
        let p = prefs(true, true, 15, Some("pw"));
        assert!(is_account_due(&p, None, t0));
        assert!(!is_account_due(&p, Some(attempt(t0, 0)), t_14m));
        assert!(is_account_due(&p, Some(attempt(t0, 0)), t_15m));
    }

    #[test]
    fn backoff_and_circuit_breaker_respect_caps() {
        let t0 = Instant::now();
        // interval=0 失败后按 min 5m 指数退避：5m, 10m；3 次熔断。
        let p0 = prefs(true, true, 0, Some("pw"));
        assert!(!is_account_due(&p0, Some(attempt(t0, 1)), t0 + Duration::from_secs(4 * 60)));
        assert!(is_account_due(&p0, Some(attempt(t0, 1)), t0 + Duration::from_secs(5 * 60)));
        assert!(!is_account_due(&p0, Some(attempt(t0, 2)), t0 + Duration::from_secs(9 * 60)));
        assert!(is_account_due(&p0, Some(attempt(t0, 2)), t0 + Duration::from_secs(10 * 60)));
        assert!(!is_account_due(&p0, Some(attempt(t0, 3)), t0 + Duration::from_secs(120 * 60)));

        // interval=45 失败 2 次应封顶 60 分钟。
        assert_eq!(backoff_duration(45, 1), Duration::from_secs(45 * 60));
        assert_eq!(backoff_duration(45, 2), Duration::from_secs(60 * 60));
    }
}

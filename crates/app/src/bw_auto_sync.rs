//! Bitwarden 自动同步调度器（解锁后拉取 + 定时间隔拉取 + 双向防抖推送）。
//!
//! 仅对「记住密码 + 自动同步已开启 + 加密密码非空」的 Bitwarden 账户生效；
//! 开启 `bidirectional` 后，本地可推送条目变化会触发 5 秒防抖后台推送。
//! 与手动同步共用 `app.sync_busy` 门控，零 UI 线程阻塞；失败后按间隔退避
//! （`interval == 0` 仅解锁时尝试一次），避免离线时连续刷错。

use std::collections::{HashMap, HashSet};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use keyvault_core::model::{AccountKind, ItemKind, SyncAccountPrefs, SyncMode, Vault};

use crate::app::KeyVaultApp;
use crate::views::accounts::{matches_passkey, start_auto_push_if_ready};
use crate::views::accounts_sync::start_sync_worker_with_session;

const MAX_AUTO_SYNC_FAILURES: u32 = 3;
const MIN_BACKOFF_MINS: u32 = 5;
const MAX_BACKOFF_SECS: u64 = 60 * 60;
const PUSH_DEBOUNCE: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy)]
struct AttemptState {
    last_attempt: Instant,
    consecutive_failures: u32,
}

#[derive(Default)]
struct Tracker {
    epoch: u64,
    last_poll: Option<Instant>,
    attempts: HashMap<String, AttemptState>,
    push_fingerprints: HashMap<String, u64>,
    push_due: HashMap<String, Instant>,
}

impl Tracker {
    fn sync_epoch(&mut self, lock_epoch: u64) {
        if self.epoch != lock_epoch {
            self.epoch = lock_epoch;
            self.last_poll = None;
            self.attempts.clear();
            self.push_fingerprints.clear();
            self.push_due.clear();
        }
    }

    /// 更新指定双向同步账户的防抖推送计划；返回到期可推送状态。
    fn update_push_schedule(
        &mut self,
        account_id: &str,
        has_pushable: bool,
        fingerprint: u64,
        now: Instant,
    ) -> bool {
        if !has_pushable {
            self.push_fingerprints.remove(account_id);
            self.push_due.remove(account_id);
            return false;
        }
        if self.push_fingerprints.get(account_id).copied() != Some(fingerprint) {
            self.push_fingerprints
                .insert(account_id.to_owned(), fingerprint);
            self.push_due
                .insert(account_id.to_owned(), now + PUSH_DEBOUNCE);
            return false;
        }
        self.push_due
            .get(account_id)
            .is_some_and(|&due| now >= due)
    }

    fn clear_account(&mut self, account_id: &str) {
        self.attempts.remove(account_id);
        self.push_fingerprints.remove(account_id);
        self.push_due.remove(account_id);
    }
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
        ..Tracker::default()
    });
    tracker.sync_epoch(lock_epoch);
    tracker.attempts.insert(
        account_id.to_owned(),
        AttemptState {
            last_attempt: Instant::now(),
            consecutive_failures: 0,
        },
    );
}

/// 取消指定账户的待发防抖推送（手动 / 拉取后推送触发时调用）。
pub fn clear_push_due(account_id: &str) {
    if let Some(tracker) = lock_tracker().as_mut() {
        tracker.push_due.remove(account_id);
    }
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

/// 自动同步失败记账：连续失败达 3 次时熔断并暂停 `auto_sync` / `bidirectional`，
/// **保留** `remember_password` 与 `saved_password`（避免网络抖动或临时错误丢失密码）；
/// 返回 `true` 提示调用方落盘并 Toast 通知用户。
pub fn record_failure(app: &mut KeyVaultApp, account_id: &str) -> bool {
    let failures = {
        let mut guard = lock_tracker();
        let tracker = guard.get_or_insert_with(|| Tracker {
            epoch: app.lock_epoch,
            ..Tracker::default()
        });
        tracker.sync_epoch(app.lock_epoch);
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
        if let Some(vault) = app.vault.as_mut()
            && let Some(prefs) = vault.sync_state.account_prefs.get_mut(account_id)
            && (prefs.auto_sync || prefs.bidirectional)
        {
            prefs.auto_sync = false;
            prefs.bidirectional = false;
            return true;
        }
    }
    false
}

/// 清理指定账户的自动同步追踪状态（删除账户 / 修改端点 / 清除密码 / 熔断时调用）。
pub fn clear_account(account_id: &str) {
    if let Some(tracker) = lock_tracker().as_mut() {
        tracker.clear_account(account_id);
    }
}

/// 计算指定账户待推送安全条目的轻量指纹（零克隆、顺序无关；双向同步覆盖全库条目）。
fn push_fingerprint(vault: &Vault, account_id: &str, skip_ids: &HashSet<String>) -> (bool, u64) {
    if vault.sync_mode(account_id) != SyncMode::Bidirectional {
        return (false, 0);
    }
    let mut has_pushable = false;
    let mut digest = 0_u64;
    for item in &vault.items {
        if item.deleted || skip_ids.contains(&item.id) {
            continue;
        }
        let is_dirty = match vault.item_mapping(account_id, &item.id) {
            Some(mapping) if mapping.dirty => true,
            Some(_) => continue,
            None => {
                // Wave 10：Card / Identity / SshKey 已建模远端载荷，解除跳过；
                // 仅本地专属类型（Env / 银行账户 / 驾照 / 护照 / GPG）不推。
                if matches!(
                    item.kind,
                    ItemKind::Env(_)
                        | ItemKind::BankAccount(_)
                        | ItemKind::DriversLicense(_)
                        | ItemKind::Passport(_)
                        | ItemKind::GpgKey(_)
                ) {
                    continue;
                }
                false
            }
        };
        has_pushable = true;
        let mut h = DefaultHasher::new();
        item.id.hash(&mut h);
        item.updated_at.timestamp_millis().hash(&mut h);
        is_dirty.hash(&mut h);
        // P1-22：不再跳过关联 Passkey 的登录条目；将匹配 Passkey 的数量、ID 与计数器纳入指纹，
        // 新增 / 更新 / 移除 Passkey 时自动触发防抖推送。
        if matches_passkey(item, &vault.passkeys) {
            let mut pk_count = 0_usize;
            let mut pk_digest = 0_u64;
            for pk in &vault.passkeys {
                if item
                    .urls
                    .iter()
                    .any(|url| keyvault_core::passkeys::rp_id_matches(&pk.rp_id, url))
                {
                    pk_count += 1;
                    let mut ph = DefaultHasher::new();
                    pk.id.hash(&mut ph);
                    pk.sign_count.hash(&mut ph);
                    pk_digest = pk_digest.wrapping_add(ph.finish());
                }
            }
            pk_count.hash(&mut h);
            pk_digest.hash(&mut h);
        }
        digest = digest.wrapping_add(h.finish());
    }
    (has_pushable, digest)
}

/// 是否存在活跃双向同步会话的待发防抖推送（供 `app_run` 决定 5 秒唤醒）。
pub fn has_pending_push(app: &KeyVaultApp) -> bool {
    if app.locked || app.first_run || app.bw_session.is_none() || crate::views::daemon_vault::is_active() {
        return false;
    }
    let (Some(vault), Some(sess_acc)) = (app.vault.as_ref(), app.bw_session_account.as_deref()) else {
        return false;
    };
    let guard = lock_tracker();
    let Some(tracker) = guard.as_ref().filter(|t| t.epoch == app.lock_epoch) else {
        return false;
    };
    if !tracker.push_due.contains_key(sess_acc) {
        return false;
    }
    vault.accounts.iter().any(|acc| {
        acc.id == sess_acc
            && !acc.locked
            && matches!(acc.kind, AccountKind::Bitwarden { .. })
            && vault.sync_mode(&acc.id) == SyncMode::Bidirectional
            && vault
                .sync_state
                .account_prefs
                .get(&acc.id)
                .is_some_and(|p| p.auto_sync)
    })
}

/// 计算失败退避间隔：`interval.max(5min) * 2^(failures - 1)`，上限 60 分钟。
fn backoff_duration(interval_mins: u32, consecutive_failures: u32) -> Duration {
    let base_secs = u64::from(interval_mins.max(MIN_BACKOFF_MINS)) * 60;
    let shift = consecutive_failures.saturating_sub(1).min(10);
    Duration::from_secs(base_secs.saturating_mul(1_u64 << shift).min(MAX_BACKOFF_SECS))
}

/// 判定某 Bitwarden 账户当前时刻是否需要自动发起同步（测试辅助）。
#[cfg(test)]
fn is_account_due(prefs: &SyncAccountPrefs, state: Option<AttemptState>, now: Instant) -> bool {
    is_account_due_with_refresh(prefs, state, now, false)
}

/// 同 [`is_account_due`]，但在持有匹配 `refresh_token` 会话时免 `saved_password` 续期拉取。
fn is_account_due_with_refresh(
    prefs: &SyncAccountPrefs,
    state: Option<AttemptState>,
    now: Instant,
    has_refresh_session: bool,
) -> bool {
    if !prefs.auto_sync {
        return false;
    }
    let has_saved_pw =
        prefs.remember_password && prefs.saved_password.as_ref().is_some_and(|s| !s.is_empty());
    if !has_saved_pw && !has_refresh_session {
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
        if acc.locked {
            return false;
        }
        let AccountKind::Bitwarden { server_url, .. } = &acc.kind else {
            return false;
        };
        let Some(p) = vault.sync_state.account_prefs.get(&acc.id) else {
            return false;
        };
        let has_saved_pw =
            p.remember_password && p.saved_password.as_ref().is_some_and(|s| !s.is_empty());
        let has_refresh = app.bw_session_account.as_deref() == Some(acc.id.as_str())
            && app.bw_session.as_ref().is_some_and(|c| {
                c.refresh_token().is_some()
                    && c.base_url().trim_end_matches('/') == server_url.trim_end_matches('/')
            });
        if !p.auto_sync || (!has_saved_pw && !has_refresh) {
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

/// 每帧在 `App::update` 末尾调用：先检查到期拉取，空闲时再检查双向防抖推送。
pub fn poll(app: &mut KeyVaultApp) {
    if app.locked || app.first_run || app.sync_busy || crate::views::daemon_vault::is_active() {
        return;
    }
    let (Some(vault), Some(bus)) = (app.vault.as_ref(), app.bus.clone()) else {
        return;
    };
    let now = Instant::now();
    let skip_ids: HashSet<String> = app
        .sync_conflicts
        .queue
        .iter()
        .map(|pair| pair.local.id.clone())
        .collect();
    let (pull_candidate, push_candidate) = {
        let mut guard = lock_tracker();
        let tracker = guard.get_or_insert_with(|| Tracker {
            epoch: app.lock_epoch,
            ..Tracker::default()
        });
        tracker.sync_epoch(app.lock_epoch);
        // 节流：每秒最多扫描一次待推送指纹，避免 60fps 帧循环空转 O(N)。
        if tracker.last_poll.is_some_and(|t| now.saturating_duration_since(t) < POLL_INTERVAL) {
            return;
        }
        tracker.last_poll = Some(now);
        let mut picked_pull = None;
        let mut picked_push = None;
        for account in &vault.accounts {
            if account.locked {
                continue;
            }
            let AccountKind::Bitwarden { server_url, email } = &account.kind else {
                continue;
            };
            let Some(prefs) = vault.sync_state.account_prefs.get(&account.id) else {
                tracker.clear_account(&account.id);
                continue;
            };
            let state = tracker.attempts.get(&account.id).copied();
            let matching_session = (app.bw_session_account.as_deref() == Some(account.id.as_str()))
                .then_some(app.bw_session.as_ref())
                .flatten()
                .filter(|c| {
                    c.refresh_token().is_some()
                        && c.base_url().trim_end_matches('/') == server_url.trim_end_matches('/')
                })
                .cloned();
            if picked_pull.is_none()
                && is_account_due_with_refresh(prefs, state, now, matching_session.is_some())
            {
                let pw = if prefs.remember_password {
                    prefs.saved_password.clone().unwrap_or_default()
                } else {
                    keyvault_core::model::SecretString::default()
                };
                let failures = state.map_or(0, |s| s.consecutive_failures);
                tracker.attempts.insert(
                    account.id.clone(),
                    AttemptState {
                        last_attempt: now,
                        consecutive_failures: failures,
                    },
                );
                picked_pull = Some((
                    account.id.clone(),
                    server_url.clone(),
                    email.clone(),
                    pw,
                    matching_session,
                ));
            }
            if prefs.auto_sync && vault.sync_mode(&account.id) == SyncMode::Bidirectional {
                let (has_pushable, fp) = push_fingerprint(vault, &account.id, &skip_ids);
                if tracker.update_push_schedule(&account.id, has_pushable, fp, now)
                    && picked_push.is_none()
                    && app.bw_session.is_some()
                    && app.bw_session_account.as_deref() == Some(account.id.as_str())
                {
                    picked_push = Some(account.id.clone());
                }
            } else {
                tracker.push_fingerprints.remove(&account.id);
                tracker.push_due.remove(&account.id);
            }
        }
        (picked_pull, picked_push)
    };

    if let Some((account_id, server_url, email, password, existing_session)) = pull_candidate {
        app.sync_busy = true;
        start_sync_worker_with_session(
            &bus,
            app.lock_epoch,
            account_id,
            server_url,
            email,
            password,
            existing_session,
            None,
            true,
        );
    } else if let Some(account_id) = push_candidate {
        let _ = start_auto_push_if_ready(app, &account_id);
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
            bidirectional: false,
            saved_password: pw.map(SecretString::new),
            bw_refresh_token: None,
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

    #[test]
    fn push_debounce_schedules_resets_and_clears() {
        let mut tracker = Tracker::default();
        let t0 = Instant::now();
        // 首次检测到可推送变化 → 安排 5s 防抖，不立即触发。
        assert!(!tracker.update_push_schedule("acc-1", true, 100, t0));
        assert!(tracker.push_due.contains_key("acc-1"));
        assert!(!tracker.update_push_schedule("acc-1", true, 100, t0 + Duration::from_secs(4)));
        // 连续编辑（指纹改变）→ 重置防抖截止时间。
        let t_edit = t0 + Duration::from_secs(4);
        assert!(!tracker.update_push_schedule("acc-1", true, 200, t_edit));
        assert!(!tracker.update_push_schedule("acc-1", true, 200, t_edit + Duration::from_secs(4)));
        assert!(tracker.update_push_schedule("acc-1", true, 200, t_edit + Duration::from_secs(5)));
        // 无可推送条目 → 取消计划并清理指纹。
        assert!(!tracker.update_push_schedule("acc-1", false, 0, t_edit + Duration::from_secs(6)));
        assert!(tracker.push_due.is_empty());
        assert!(tracker.push_fingerprints.is_empty());
        // clear_account 一并清空推送调度状态。
        assert!(!tracker.update_push_schedule("acc-2", true, 42, t0));
        tracker.clear_account("acc-2");
        assert!(!tracker.push_due.contains_key("acc-2"));
        assert!(!tracker.push_fingerprints.contains_key("acc-2"));
    }

    #[test]
    fn record_failure_pauses_auto_sync_without_wiping_saved_password() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Accounts, false);
        let acc_id = "bw-keep-pw".to_owned();
        if let Some(vault) = app.vault.as_mut() {
            vault.sync_state.account_prefs.insert(
                acc_id.clone(),
                SyncAccountPrefs {
                    remember_password: true,
                    auto_sync: true,
                    auto_sync_interval_mins: 15,
                    bidirectional: true,
                    saved_password: Some(SecretString::new("kept-secret")),
                    bw_refresh_token: None,
                },
            );
        }
        assert!(!record_failure(&mut app, &acc_id));
        assert!(!record_failure(&mut app, &acc_id));
        assert!(record_failure(&mut app, &acc_id), "第 3 次失败应暂停自动同步");
        let saved = app
            .vault
            .as_ref()
            .unwrap()
            .sync_state
            .account_prefs
            .get(&acc_id)
            .expect("已记住的密码与偏好不得被移除");
        assert!(saved.remember_password);
        assert_eq!(saved.saved_password.as_ref().map(SecretString::as_str), Some("kept-secret"));
        assert!(!saved.auto_sync);
        assert!(!saved.bidirectional);
        clear_account(&acc_id);
    }

    #[test]
    fn push_fingerprint_includes_passkeys_and_refresh_due_works() {
        let t0 = Instant::now();
        assert!(is_account_due_with_refresh(&prefs(false, true, 15, None), None, t0, true));
        assert!(!is_account_due_with_refresh(&prefs(false, false, 15, None), None, t0, true));

        let mut vault = Vault::default();
        vault.set_sync_mode("bw", SyncMode::Bidirectional);
        let app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let mut item = app.vault.as_ref().unwrap().items[0].clone();
        item.urls = vec!["https://example.com".to_owned()];
        item.kind = ItemKind::Login(Default::default());
        vault.items.push(item);

        let (has0, fp0) = push_fingerprint(&vault, "bw", &HashSet::new());
        assert!(has0);
        vault.passkeys.push(keyvault_core::passkeys::PasskeyCredential {
            id: "pk-1".to_owned(),
            raw_id: vec![1],
            rp_id: "example.com".to_owned(),
            user_name: "u".to_owned(),
            user_display_name: "U".to_owned(),
            user_id: vec![1],
            alg: keyvault_core::passkeys::PasskeyAlg::Es256,
            private_key: SecretString::new("pem"),
            cose_public_key: vec![],
            sign_count: 1,
            created_at: chrono::Utc::now(),
        });
        let (has1, fp1) = push_fingerprint(&vault, "bw", &HashSet::new());
        assert!(has1, "关联 Passkey 的登录条目不得从自动推送指纹中跳过");
        assert_ne!(fp0, fp1, "新增 Passkey 应改变指纹以触发防抖推送");
        vault.passkeys[0].sign_count = 2;
        let (_, fp2) = push_fingerprint(&vault, "bw", &HashSet::new());
        assert_ne!(fp1, fp2, "更新 Passkey 应改变指纹以触发防抖推送");
    }
}

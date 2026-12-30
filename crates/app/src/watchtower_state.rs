//! Watchtower 持久化状态、已读/未读、逐项忽略、增量单条目缓存与高危通知（P2-4）。
//!
//! 经 `views/watchtower.rs` 顶部 `#[path = "../watchtower_state.rs"]` 挂载为
//! `crate::views::watchtower::state`。
//!
//! ## 安全边界
//!
//! `watchtower_state.json` **仅**保存条目 ID、检查键、时间戳、已读/忽略集合、
//! 计数摘要与通知签名哈希——**绝不落盘任何密码、密钥或条目明文内容**。
//! Unix 下以临时文件 `0o600` + `sync_all` + `rename` 原子写入。

use std::collections::{BTreeSet, HashMap};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::Utc;
use cpui_notify::{Notification, Notifications};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use keyvault_core::config::WatchtowerOpts;
use keyvault_core::store::vault_default_path;
use keyvault_core::watchtower::{Check, WatchtowerFinding, WatchtowerOptions, WatchtowerReport};

/// 持久化文件名（位于数据目录 `<data_dir>/watchtower_state.json`）。
const STATE_FILE_NAME: &str = "watchtower_state.json";

/// 持久化数据结构（零秘密字段）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WatchtowerState {
    /// 逐条忽略的发现键（`"{item_id}::{check_key}"`）。
    pub dismissed: BTreeSet<String>,
    /// 已读的发现键（`"{item_id}::{check_key}"`）。
    pub read: BTreeSet<String>,
    /// 最近一次扫描 Unix 毫秒时间戳。
    pub last_scan_at: Option<i64>,
    /// 最近一次扫描各维度发现数（`check_key -> count`）。
    pub last_summary: Vec<(String, usize)>,
    /// 最近一次已发送系统通知的高危发现签名哈希。
    pub last_notified_sig: Option<u64>,
}

/// 增量单条目检查缓存键：`(item_id, updated_at_millis, opts_hash)`。
pub type ItemCacheKey = (String, i64, u64);

/// 进程内运行时状态（含可丢弃的增量缓存与去重签名）。
#[derive(Default)]
struct RuntimeState {
    data: WatchtowerState,
    last_report_sig: Option<u64>,
    item_cache: HashMap<ItemCacheKey, Vec<(Check, String)>>,
}

static STATE: Mutex<Option<RuntimeState>> = Mutex::new(None);

/// `Check` → 稳定持久化字符串键（与 `WT_FILTERS` 键对齐）。
pub fn check_key(check: Check) -> &'static str {
    match check {
        Check::WeakPassword => "weak",
        Check::DuplicatePassword => "dup",
        Check::MissingTfa => "tfa",
        Check::InsecureUrl => "insecure",
        Check::ExpiringSoon => "expiring",
        Check::DuplicateItem => "dupitem",
        Check::Incomplete => "incomplete",
        Check::Compromised => "compromised",
        Check::WebsitePwned => "pwned",
        Check::DuplicateUris => "dupuri",
        Check::BroadUri => "broaduri",
        Check::TotpUnusable => "totpbad",
        Check::WeakSshKey => "weakssh",
        Check::PasskeyAvailable => "passkey",
    }
}

/// 持久化字符串键 → `Check`（未知键返回 `None`）。
pub fn check_from_key(key: &str) -> Option<Check> {
    Some(match key {
        "weak" => Check::WeakPassword,
        "dup" => Check::DuplicatePassword,
        "tfa" => Check::MissingTfa,
        "insecure" => Check::InsecureUrl,
        "expiring" => Check::ExpiringSoon,
        "dupitem" => Check::DuplicateItem,
        "incomplete" => Check::Incomplete,
        "compromised" => Check::Compromised,
        "pwned" => Check::WebsitePwned,
        "dupuri" => Check::DuplicateUris,
        "broaduri" => Check::BroadUri,
        "totpbad" => Check::TotpUnusable,
        "weakssh" => Check::WeakSshKey,
        "passkey" => Check::PasskeyAvailable,
        _ => return None,
    })
}

/// 组合发现唯一键：`"{item_id}::{check_key}"`。
pub fn finding_key(item_id: &str, check: Check) -> String {
    format!("{item_id}::{}", check_key(check))
}

/// 拆分发现唯一键（使用 `rsplit_once` 兼容含 `::` 的条目 ID）。
pub fn parse_finding_key(key: &str) -> Option<(String, Check)> {
    let (item_id, check_str) = key.rsplit_once("::")?;
    let check = check_from_key(check_str)?;
    (!item_id.is_empty()).then(|| (item_id.to_owned(), check))
}

/// 是否为需发系统通知的高危/严重检查项。
fn is_high_severity(check: Check) -> bool {
    matches!(
        check,
        Check::WeakPassword | Check::Compromised | Check::WebsitePwned | Check::WeakSshKey
    )
}

/// 默认持久化路径（`<data_dir>/watchtower_state.json`）。
pub fn default_path() -> PathBuf {
    vault_default_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|dir| dir.join(STATE_FILE_NAME))
        .unwrap_or_else(|| PathBuf::from(STATE_FILE_NAME))
}

/// 从指定路径读取状态（缺失或损坏返回默认空值）。
pub fn load_from(path: &Path) -> WatchtowerState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// 加载当前进程状态快照（测试构建不读写用户真实数据目录）。
#[allow(dead_code)]
pub fn load() -> WatchtowerState {
    with_runtime(|rt| rt.data.clone())
}

/// 原子写盘（Unix 下强制 `0o600` 权限）。
pub fn save_to(path: &Path, state: &WatchtowerState) -> std::io::Result<()> {
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        std::fs::create_dir_all(dir)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "缺少文件名"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    let write_res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        {
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp_path, path)
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// 将内存状态保存至默认路径（测试构建跳过真实落盘）。
#[allow(dead_code)]
pub fn save() {
    let data = load();
    save_default(&data);
}

fn save_default(data: &WatchtowerState) {
    if cfg!(test) {
        return;
    }
    let _ = save_to(&default_path(), data);
}

fn with_runtime<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
    let mut slot = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let rt = slot.get_or_insert_with(|| {
        let data = if cfg!(test) {
            WatchtowerState::default()
        } else {
            load_from(&default_path())
        };
        RuntimeState {
            data,
            last_report_sig: None,
            item_cache: HashMap::new(),
        }
    });
    f(rt)
}

/// 锁定时清空内存缓存与运行时状态（不删除磁盘上的已读/忽略记录）。
pub fn clear_on_lock() {
    *STATE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 忽略单条发现（`item_id` + `check`）并落盘。
pub fn dismiss_finding(item_id: &str, check: Check) {
    let data = with_runtime(|rt| {
        rt.data.dismissed.insert(finding_key(item_id, check));
        rt.data.clone()
    });
    save_default(&data);
}

/// 恢复单条已忽略发现并落盘。
pub fn restore_finding(item_id: &str, check: Check) {
    let data = with_runtime(|rt| {
        rt.data.dismissed.remove(&finding_key(item_id, check));
        rt.data.clone()
    });
    save_default(&data);
}

/// 清空全部已忽略的逐条发现并落盘。
pub fn clear_dismissed() {
    let data = with_runtime(|rt| {
        rt.data.dismissed.clear();
        rt.data.clone()
    });
    save_default(&data);
}

/// 判定某条发现是否已被逐条忽略。
#[allow(dead_code)]
pub fn is_dismissed(item_id: &str, check: Check) -> bool {
    with_runtime(|rt| rt.data.dismissed.contains(&finding_key(item_id, check)))
}

/// 列出全部已忽略发现 `(item_id, check)`（按字典序稳定返回）。
pub fn dismissed_entries() -> Vec<(String, Check)> {
    with_runtime(|rt| {
        rt.data
            .dismissed
            .iter()
            .filter_map(|k| parse_finding_key(k))
            .collect()
    })
}

/// 将报告中全部未忽略发现标记为已读并落盘。
pub fn mark_all_read(report: &WatchtowerReport) {
    let data = with_runtime(|rt| {
        for finding in &report.findings {
            let key = finding_key(&finding.item_id, finding.check);
            if !rt.data.dismissed.contains(&key) {
                rt.data.read.insert(key);
            }
        }
        rt.data.clone()
    });
    save_default(&data);
}

/// 统计报告中未忽略且未读的发现条数。
pub fn unread_count(report: &WatchtowerReport) -> usize {
    with_runtime(|rt| unread_count_in(&rt.data, report))
}

fn unread_count_in(state: &WatchtowerState, report: &WatchtowerReport) -> usize {
    report
        .findings
        .iter()
        .filter(|f| {
            let key = finding_key(&f.item_id, f.check);
            !state.dismissed.contains(&key) && !state.read.contains(&key)
        })
        .count()
}

/// 过滤掉逐条忽略的发现，并按剩余发现重算健康分。
pub fn filter_report(report: &WatchtowerReport) -> WatchtowerReport {
    with_runtime(|rt| filter_report_in(&rt.data, report))
}

fn filter_report_in(state: &WatchtowerState, report: &WatchtowerReport) -> WatchtowerReport {
    let findings: Vec<WatchtowerFinding> = report
        .findings
        .iter()
        .filter(|f| !state.dismissed.contains(&finding_key(&f.item_id, f.check)))
        .cloned()
        .collect();
    let score = 100u32.saturating_sub((findings.len() * 5) as u32);
    WatchtowerReport { findings, score }
}

/// 汇总报告中各维度发现数（`check_key -> count`，仅含非零项）。
fn summarize_report(report: &WatchtowerReport) -> Vec<(String, usize)> {
    let mut counts: HashMap<&'static str, usize> = HashMap::new();
    for f in &report.findings {
        *counts.entry(check_key(f.check)).or_default() += 1;
    }
    let mut out: Vec<(String, usize)> = counts
        .into_iter()
        .map(|(k, n)| (k.to_owned(), n))
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

/// 计算集合哈希（SHA-256 前 8 字节小端 u64）。
fn sig_hash(mut keys: Vec<String>) -> u64 {
    keys.sort();
    keys.dedup();
    let mut hasher = Sha256::new();
    for k in keys {
        hasher.update(k.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().unwrap_or([0u8; 8]))
}

/// 计算当前扫描选项指纹（不存储明文密钥，供增量缓存键使用）。
#[allow(dead_code)]
pub fn opts_hash(opts: &WatchtowerOptions, watch_opts: &WatchtowerOpts) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update([opts.weak_score_max]);
    hasher.update(opts.expiring_days.to_le_bytes());
    hasher.update([u8::from(watch_opts.skip_pin_passwords)]);
    for flag in [
        watch_opts.check_weak_password,
        watch_opts.check_duplicate_password,
        watch_opts.check_missing_tfa,
        watch_opts.check_insecure_url,
        watch_opts.check_expiring,
        watch_opts.check_duplicate_item,
        watch_opts.check_incomplete,
        watch_opts.check_compromised,
        watch_opts.check_website_pwned,
        watch_opts.check_duplicate_uris,
        watch_opts.check_broad_uris,
        watch_opts.check_totp_unusable,
        watch_opts.check_weak_ssh_key,
        watch_opts.check_passkey_available,
    ] {
        hasher.update([u8::from(flag)]);
    }
    hasher.update((opts.compromised_items.len() as u64).to_le_bytes());
    let digest = hasher.finalize();
    u64::from_le_bytes(digest[..8].try_into().unwrap_or([0u8; 8]))
}

/// 增量缓存读取：命中 `(item_id, updated_at_millis, opts_hash)` 返回缓存结果。
#[allow(dead_code)]
pub fn get_cached_item(
    item_id: &str,
    updated_at_millis: i64,
    opts_hash: u64,
) -> Option<Vec<(Check, String)>> {
    let key = (item_id.to_owned(), updated_at_millis, opts_hash);
    with_runtime(|rt| rt.item_cache.get(&key).cloned())
}

/// 增量缓存写入（仅存进程内存，锁定时由 [`clear_on_lock`] 清除）。
#[allow(dead_code)]
pub fn put_cached_item(
    item_id: String,
    updated_at_millis: i64,
    opts_hash: u64,
    findings: Vec<(Check, String)>,
) {
    with_runtime(|rt| {
        rt.item_cache
            .insert((item_id, updated_at_millis, opts_hash), findings);
    });
}

/// 清理已删除条目的内存增量缓存。
#[allow(dead_code)]
pub fn prune_item_cache(alive_ids: &BTreeSet<String>) {
    with_runtime(|rt| rt.item_cache.retain(|(id, _, _), _| alive_ids.contains(id)));
}

/// 报告就绪钩子：按签名去重后记录扫描时间戳 / 摘要，并在出现新未读高危项时发送通知。
pub fn on_report_ready(report: &WatchtowerReport, notifications: Option<&Notifications>) {
    let report_sig = sig_hash(
        report
            .findings
            .iter()
            .map(|f| finding_key(&f.item_id, f.check))
            .collect(),
    );
    let to_save = with_runtime(|rt| {
        if rt.last_report_sig == Some(report_sig) {
            return None;
        }
        rt.last_report_sig = Some(report_sig);
        rt.data.last_scan_at = Some(Utc::now().timestamp_millis());
        rt.data.last_summary = summarize_report(report);
        maybe_notify_critical_locked(&mut rt.data, notifications, report);
        Some(rt.data.clone())
    });
    if let Some(data) = to_save {
        save_default(&data);
    }
}

/// 若出现新的未读高危/严重发现且签名不同于 `last_notified_sig`，发送一次系统通知。
#[allow(dead_code)]
pub fn maybe_notify_critical(
    notifications: Option<&Notifications>,
    report: &WatchtowerReport,
) -> bool {
    let (sent, to_save) = with_runtime(|rt| {
        let sent = maybe_notify_critical_locked(&mut rt.data, notifications, report);
        (sent, sent.then(|| rt.data.clone()))
    });
    if let Some(data) = to_save {
        save_default(&data);
    }
    sent
}

fn critical_unread_keys(state: &WatchtowerState, report: &WatchtowerReport) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| is_high_severity(f.check))
        .map(|f| finding_key(&f.item_id, f.check))
        .filter(|k| !state.dismissed.contains(k) && !state.read.contains(k))
        .collect()
}

fn maybe_notify_critical_locked(
    state: &mut WatchtowerState,
    notifications: Option<&Notifications>,
    report: &WatchtowerReport,
) -> bool {
    let keys = critical_unread_keys(state, report);
    if keys.is_empty() {
        return false;
    }
    let count = keys.len();
    let sig = sig_hash(keys);
    if state.last_notified_sig == Some(sig) {
        return false;
    }
    if cfg!(test) {
        return false;
    }
    let Some(notifications) = notifications else {
        return false;
    };
    let body = format!("发现 {count} 项未读高危安全风险，请前往安全体检查看");
    let _ = notifications.send(
        "keyvault-watchtower-critical",
        Notification::new(crate::i18n::tr("玄钥安全提醒")).body(body),
    );
    state.last_notified_sig = Some(sig);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> WatchtowerReport {
        WatchtowerReport {
            findings: vec![
                WatchtowerFinding {
                    check: Check::WeakPassword,
                    item_id: "i-1".to_owned(),
                    detail: "zxcvbn 评分 1/4".to_owned(),
                },
                WatchtowerFinding {
                    check: Check::Incomplete,
                    item_id: "i-2".to_owned(),
                    detail: "缺少：URL".to_owned(),
                },
            ],
            score: 90,
        }
    }

    #[test]
    fn finding_key_roundtrips_including_colons() {
        let key = finding_key("ns::item-1", Check::WeakSshKey);
        assert_eq!(parse_finding_key(&key), Some(("ns::item-1".to_owned(), Check::WeakSshKey)));
        assert_eq!(parse_finding_key("badkey"), None);
    }

    #[test]
    fn save_and_load_roundtrip_with_0600_mode_and_no_secrets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("watchtower_state.json");
        let mut st = WatchtowerState::default();
        st.dismissed.insert(finding_key("i-1", Check::WeakPassword));
        st.read.insert(finding_key("i-2", Check::Incomplete));
        st.last_scan_at = Some(1_750_000_000_000);
        st.last_summary = vec![("weak".to_owned(), 1)];
        st.last_notified_sig = Some(42);
        save_to(&path, &st).expect("保存失败");

        let loaded = load_from(&path);
        assert_eq!(loaded, st);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "状态文件权限必须为 0o600，实际 {mode:o}");
        }
    }

    #[test]
    fn filter_and_unread_respect_dismissed_and_read() {
        let report = sample_report();
        let mut st = WatchtowerState::default();
        assert_eq!(unread_count_in(&st, &report), 2);
        st.dismissed.insert(finding_key("i-1", Check::WeakPassword));
        let filtered = filter_report_in(&st, &report);
        assert_eq!(filtered.findings.len(), 1);
        assert_eq!(filtered.score, 95);
        assert_eq!(unread_count_in(&st, &report), 1);

        st.read.insert(finding_key("i-2", Check::Incomplete));
        assert_eq!(unread_count_in(&st, &report), 0);
        assert!(critical_unread_keys(&st, &report).is_empty());
    }

    #[test]
    fn notify_is_safe_noop_without_notifier_or_in_tests() {
        let report = sample_report();
        assert!(!maybe_notify_critical(None, &report));
        clear_on_lock();
    }
}

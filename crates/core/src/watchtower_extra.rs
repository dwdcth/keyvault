//! Watchtower 目录数据基础设施（Wave 10 Track C / P1-11 P1-12 P1-13）：
//! `2fa.directory`、`passkeys.directory` 域名索引与 HIBP 网站级泄露索引的
//! 联网拉取、本地缓存与解析。
//!
//! 经 `watchtower.rs` 顶部 `#[path]` 挂载为 `watchtower::extra`（lib.rs 不动，
//! 照 `config.rs → config_tests.rs` 先例）。
//!
//! ## 数据源（2026-12 实测核验，形状见各解析函数测试）
//!
//! - **2fa.directory**：`https://api.2fa.directory/v4/all.json`——`域名 →
//!   { "methods": ["totp", ...], ... }` 映射（3374 条）；v3 兼容形态为
//!   `[名称, { "domain": ..., "tfa": [...] }]` 数组。**仅当 `totp` 出现在
//!   methods/tfa 中才计入索引**（对齐 keyguard `WatchtowerSyncerImpl` 语义，
//!   避免"仅短信 2FA 站点"误报）。
//! - **passkeys.directory**：`https://passkeys-api.2fa.directory/v1/supported.json`
//!   ——`域名 → { "passwordless": "allowed"|"required", "mfa": ..., ... }`
//!   （410 条）。**仅 `passwordless` 键存在**（可用 Passkey 登录）才计入。
//! - **HIBP Breaches**：`https://haveibeenpwned.com/api/v3/breaches`——泄露
//!   对象数组（`Name`/`Title`/`Domain`/`BreachDate`/`PwnCount`/`IsRetired`/
//!   `IsFabricated`…）。**绝不硬编码 API Key**：`hibp_api_key` 为空时裸请求
//!   （该端点当前免 Key，未来 401 时按网络失败降级跳过）；非空时带
//!   `hibp-api-key` 头。
//!
//! ## 铁律
//!
//! - 内置离线快照（`crates/core/data/{tfa,passkeys}_snapshot.json`）仅作为
//!   无在线缓存时的基线；完整实时索引来自网络拉取并缓存到本地；
//! - 缓存目录参数化（默认 `$XDG_DATA_HOME/keyvault/watchtower/`），
//!   测试一律 tempdir 隔离，严禁读写真实用户数据目录；
//! - 网络失败 / 解析失败全部 `Err(CoreError)` 上抛由调用方降级，**绝不 panic**。

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// 2fa.directory v4 全量数据端点（含非 TOTP 站点，解析时过滤）。
pub const TFA_DIRECTORY_URL: &str = "https://api.2fa.directory/v4/all.json";
/// 2fa.directory v3 TOTP 预过滤端点（v4 不可用时的回退形态，解析兼容）。
pub const TFA_DIRECTORY_URL_V3: &str = "https://api.2fa.directory/v3/totp.json";
/// passkeys.directory 支持站点点集端点。
pub const PASSKEYS_DIRECTORY_URL: &str = "https://passkeys-api.2fa.directory/v1/supported.json";
/// HIBP 网站级泄露全量 JSON 端点。
pub const HIBP_BREACHES_URL: &str = "https://haveibeenpwned.com/api/v3/breaches";

/// 目录拉取单请求超时（目录 JSON 较大，放宽到 60 秒）。
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

/// 单响应体大小上限（正常目录 ≤ 2 MiB 量级；防异常超大响应 OOM）。
const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// 缓存文件名（位于缓存目录内）。
const TFA_INDEX_FILE: &str = "2fa_index.json";
const PASSKEYS_INDEX_FILE: &str = "passkeys_index.json";
const BREACHES_INDEX_FILE: &str = "breaches_index.json";
const META_FILE: &str = "meta.json";

/// 内置离线 2FA（TOTP）域名快照 JSON（无在线缓存时作为基线）。
const TFA_SNAPSHOT_JSON: &str = include_str!("../data/tfa_snapshot.json");
/// 内置离线 Passkey（无密码登录）域名快照 JSON（无在线缓存时作为基线）。
const PASSKEYS_SNAPSHOT_JSON: &str = include_str!("../data/passkeys_snapshot.json");

/// 解析快照 JSON 字符串数组为归一域名集合。
fn parse_snapshot(json: &str) -> BTreeSet<String> {
    serde_json::from_str::<Vec<String>>(json)
        .unwrap_or_default()
        .into_iter()
        .map(|d| normalize_domain(&d))
        .filter(|d| !d.is_empty())
        .collect()
}

/// 内置离线 2FA（TOTP）支持站点域名集（`OnceLock` 单次解析缓存）。
pub fn embedded_tfa_domains() -> BTreeSet<String> {
    static SNAPSHOT: OnceLock<BTreeSet<String>> = OnceLock::new();
    SNAPSHOT.get_or_init(|| parse_snapshot(TFA_SNAPSHOT_JSON)).clone()
}

/// 内置离线 Passkey（无密码登录）支持站点域名集（`OnceLock` 单次解析缓存）。
pub fn embedded_passkey_domains() -> BTreeSet<String> {
    static SNAPSHOT: OnceLock<BTreeSet<String>> = OnceLock::new();
    SNAPSHOT
        .get_or_init(|| parse_snapshot(PASSKEYS_SNAPSHOT_JSON))
        .clone()
}

/// 单一数据源的域名索引（2fa / passkeys 共用形态）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainIndex {
    /// 数据源标识（"2fa.directory" / "passkeys.directory"；String 以便
    /// serde 反序列化——`&'static str` 无法从借用的 JSON 文本构造）。
    pub source: String,
    /// 拉取时间。
    pub fetched_at: DateTime<Utc>,
    /// 域名集合（统一小写）。
    pub domains: BTreeSet<String>,
}

impl DomainIndex {
    /// 空索引（UI 判定"无数据跳过检查"用）。
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }
}

/// 一条网站级泄露记录（HIBP Breach 的裁剪视图）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreachInfo {
    /// 泄露事件名（HIBP `Name`）。
    pub name: String,
    /// 泄露日期（HIBP `BreachDate`，`YYYY-MM-DD`；缺失为 `None`）。
    pub date: Option<String>,
    /// 受影响账号数（HIBP `PwnCount`）。
    pub pwn_count: u64,
}

/// HIBP 网站级泄露索引：域名（小写）→ 泄露列表（按日期升序）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreachIndex {
    /// 拉取时间。
    pub fetched_at: DateTime<Utc>,
    /// 域名 → 泄露列表。
    pub by_domain: BTreeMap<String, Vec<BreachInfo>>,
}

impl BreachIndex {
    /// 空索引判定。
    pub fn is_empty(&self) -> bool {
        self.by_domain.is_empty()
    }

    /// 域名的最新一次泄露（列表按日期升序，取末位；空 → `None`）。
    pub fn latest(&self, domain: &str) -> Option<&BreachInfo> {
        self.by_domain.get(domain).and_then(|list| list.last())
    }
}

/// 目录缓存元信息（小文件，供 UI 每帧轻量读取展示数据时间戳）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryMeta {
    /// 2fa.directory 索引拉取时间与条数。
    pub tfa: Option<IndexStamp>,
    /// passkeys.directory 索引拉取时间与条数。
    pub passkeys: Option<IndexStamp>,
    /// HIBP 泄露索引拉取时间与域名条数。
    pub breaches: Option<IndexStamp>,
}

/// 单个索引的时间戳 + 条数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexStamp {
    /// 拉取时间。
    pub fetched_at: DateTime<Utc>,
    /// 条目数。
    pub count: usize,
}

/// 一次「更新目录」的汇总结果（逐源成败独立，失败带中文原因）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryUpdate {
    /// 2fa.directory：成功为收录条数。
    pub tfa: Result<usize, String>,
    /// passkeys.directory：成功为收录条数。
    pub passkeys: Result<usize, String>,
    /// HIBP 泄露：成功为收录域名数。
    pub breaches: Result<usize, String>,
}

impl DirectoryUpdate {
    /// 三源是否全部成功。
    pub fn all_ok(&self) -> bool {
        self.tfa.is_ok() && self.passkeys.is_ok() && self.breaches.is_ok()
    }

    /// 汇总为一条人读文本（UI Toast 用）。
    pub fn summary(&self) -> String {
        let fmt = |label: &str, r: &Result<usize, String>| match r {
            Ok(n) => format!("{label} {n} 条"),
            Err(e) => format!("{label} 失败：{e}"),
        };
        format!(
            "{}；{}；{}",
            fmt("2FA 目录", &self.tfa),
            fmt("Passkey 目录", &self.passkeys),
            fmt("HIBP 泄露", &self.breaches),
        )
    }
}

/// 默认缓存目录（Unix：`$XDG_DATA_HOME/keyvault/watchtower`，回退
/// `$HOME/.local/share`；Windows：`%APPDATA%\keyvault\watchtower`）。
pub fn cache_default_dir() -> PathBuf {
    cache_dir_for(&data_home())
}

/// 缓存目录的纯函数形式（测试注入 tempdir）。
pub fn cache_dir_for(data_home: &Path) -> PathBuf {
    data_home.join("keyvault").join("watchtower")
}

/// 数据目录基（与 `store::vault_default_path` 同语义；store.rs 的 `data_home`
/// 为私有，此处按相同规则独立实现并保持一致）。
fn data_home() -> PathBuf {
    #[cfg(not(windows))]
    {
        if let Some(dir) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(dir);
        }
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty());
        match home {
            Some(home) => PathBuf::from(home).join(".local").join("share"),
            None => PathBuf::from("."),
        }
    }
    #[cfg(windows)]
    {
        [std::env::var_os("APPDATA"), std::env::var_os("LOCALAPPDATA")]
            .into_iter()
            .flatten()
            .find(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

// ============================ 加载与缓存 ============================

/// 读取 2fa.directory 域名索引缓存（缺失 / 损坏 → `None`，不报错）。
pub fn load_tfa_index(dir: &Path) -> Option<DomainIndex> {
    load_index(dir, TFA_INDEX_FILE)
}

/// 读取 passkeys.directory 域名索引缓存。
pub fn load_passkeys_index(dir: &Path) -> Option<DomainIndex> {
    load_index(dir, PASSKEYS_INDEX_FILE)
}

/// 读取 HIBP 泄露索引缓存。
pub fn load_breach_index(dir: &Path) -> Option<BreachIndex> {
    let text = std::fs::read_to_string(dir.join(BREACHES_INDEX_FILE)).ok()?;
    serde_json::from_str(&text).ok()
}

/// 读取目录元信息（缺失 → 默认空值）。
pub fn load_meta(dir: &Path) -> DirectoryMeta {
    std::fs::read_to_string(dir.join(META_FILE))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn load_index(dir: &Path, file: &str) -> Option<DomainIndex> {
    let text = std::fs::read_to_string(dir.join(file)).ok()?;
    serde_json::from_str(&text).ok()
}

/// 原子写小文件（同目录 `.tmp.<pid>.<seq>` → rename；失败上抛 `Io`）。
///
/// P2：后缀追加进程内原子计数——并发更新多源（或同进程内重复触发）时
/// 临时文件互不覆盖，rename 失败方的清理不会误删他方临时文件。
fn write_atomic(path: &Path, text: &str) -> Result<(), CoreError> {
    /// 临时文件序号（进程内单调递增）。
    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp.{}.{}", std::process::id(), seq));
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, text)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// 保存域名索引缓存并刷新 meta（`stamp` 为本源的新时间戳）。
pub fn save_domain_index(
    dir: &Path,
    index: &DomainIndex,
    file: &str,
    stamp: IndexStamp,
) -> Result<(), CoreError> {
    write_atomic(
        &dir.join(file),
        &serde_json::to_string(index).map_err(CoreError::Json)?,
    )?;
    update_meta(dir, |meta| match file {
        TFA_INDEX_FILE => meta.tfa = Some(stamp),
        PASSKEYS_INDEX_FILE => meta.passkeys = Some(stamp),
        _ => {}
    })
}

/// 保存泄露索引缓存并刷新 meta。
pub fn save_breach_index(dir: &Path, index: &BreachIndex) -> Result<(), CoreError> {
    let stamp = IndexStamp {
        fetched_at: index.fetched_at,
        count: index.by_domain.len(),
    };
    write_atomic(
        &dir.join(BREACHES_INDEX_FILE),
        &serde_json::to_string(index).map_err(CoreError::Json)?,
    )?;
    update_meta(dir, |meta| meta.breaches = Some(stamp))
}

/// 读-改-写 meta（损坏时从空值重建）。P2：经模块级 `Mutex` 串行化——
/// 多源并发更新（tfa / passkeys / breaches）时的读-改-写不再互相丢写。
fn update_meta(dir: &Path, f: impl FnOnce(&mut DirectoryMeta)) -> Result<(), CoreError> {
    /// meta 读-改-写串行锁。
    static META_LOCK: Mutex<()> = Mutex::new(());
    let _guard = META_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut meta = load_meta(dir);
    f(&mut meta);
    write_atomic(
        &dir.join(META_FILE),
        &serde_json::to_string(&meta).map_err(CoreError::Json)?,
    )
}

// ============================ 拉取 ============================

/// 阻塞拉取一个 JSON 文本（非 2xx / 网络失败 / JSON 过大 → `Err`）。
///
/// P1-8：HIBP 鉴权用**专用头 `hibp-api-key`**（Bearer 会被 HIBP 拒收），
/// 且 HIBP 强制要求 `User-Agent`——两个头都带上；响应体经
/// `take(max + 1) + read_to_end` 限量读取（chunked 传输无 Content-Length
/// 时同样受控，防异常超大响应 OOM）。
fn fetch_json(url: &str, api_key: Option<&str>) -> Result<String, CoreError> {
    fetch_json_limited(url, api_key, MAX_BODY_BYTES)
}

/// [`fetch_json`] 的可注入上限版本（测试用小上限验证 chunked 限额）。
fn fetch_json_limited(url: &str, api_key: Option<&str>, max_bytes: u64) -> Result<String, CoreError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .build()
        .map_err(|e| {
            CoreError::Io(std::io::Error::other(format!("目录拉取客户端构建失败: {e}")))
        })?;
    let mut request = client
        .get(url)
        // HIBP API 强制要求 User-Agent（无 UA 直接 403）。
        .header(
            "User-Agent",
            format!("KeyVault/{} watchtower", env!("CARGO_PKG_VERSION")),
        );
    if let Some(key) = api_key.filter(|k| !k.trim().is_empty()) {
        request = request.header("hibp-api-key", key.trim());
    }
    let response = request.send().map_err(|e| {
        CoreError::Io(std::io::Error::other(format!("目录拉取失败（{url}）: {e}")))
    })?;
    let status = response.status();
    if !status.is_success() {
        return Err(CoreError::Other(format!(
            "目录拉取返回 HTTP {}（{url}）",
            status.as_u16()
        )));
    }
    // 防 OOM 第一道：Content-Length 已知且超限直接拒绝。
    if let Some(len) = response.content_length()
        && len > max_bytes
    {
        return Err(CoreError::Other(format!("目录数据异常过大（{len} 字节）")));
    }
    // 防 OOM 第二道（P1-8）：take(max + 1) 后读尽——chunked 无 Content-Length
    // 的响应同样封顶；读到 max+1 字节即判定超限。
    let mut response = response.take(max_bytes + 1);
    let mut body = Vec::new();
    response
        .read_to_end(&mut body)
        .map_err(|e| CoreError::Io(std::io::Error::other(format!("目录响应读取失败: {e}"))))?;
    if body.len() as u64 > max_bytes {
        return Err(CoreError::Other(format!(
            "目录数据异常过大（已读 {} 字节仍未结束）",
            body.len()
        )));
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// 拉取并缓存 2fa.directory 域名索引（v4 失败自动回退 v3 端点）。
pub fn update_tfa_index(dir: &Path) -> Result<DomainIndex, CoreError> {
    let text = match fetch_json(TFA_DIRECTORY_URL, None) {
        Ok(text) => text,
        Err(_) => fetch_json(TFA_DIRECTORY_URL_V3, None)?,
    };
    let index = parse_2fa_directory(&text)?;
    let stamp = IndexStamp {
        fetched_at: index.fetched_at,
        count: index.domains.len(),
    };
    save_domain_index(dir, &index, TFA_INDEX_FILE, stamp)?;
    Ok(index)
}

/// 拉取并缓存 passkeys.directory 域名索引。
pub fn update_passkeys_index(dir: &Path) -> Result<DomainIndex, CoreError> {
    let text = fetch_json(PASSKEYS_DIRECTORY_URL, None)?;
    let index = parse_passkeys_directory(&text)?;
    let stamp = IndexStamp {
        fetched_at: index.fetched_at,
        count: index.domains.len(),
    };
    save_domain_index(dir, &index, PASSKEYS_INDEX_FILE, stamp)?;
    Ok(index)
}

/// 拉取并缓存 HIBP 网站级泄露索引（`api_key` 可选，绝不硬编码）。
pub fn update_breach_index(dir: &Path, api_key: Option<&str>) -> Result<BreachIndex, CoreError> {
    let text = fetch_json(HIBP_BREACHES_URL, api_key)?;
    let index = parse_hibp_breaches(&text)?;
    save_breach_index(dir, &index)?;
    Ok(index)
}

/// 三源一起更新（逐源独立成败，成功者落盘；至少一源成功 → 汇总 OK 语义由
/// 调用方按 `DirectoryUpdate` 判断）。
pub fn update_all(dir: &Path, hibp_api_key: Option<&str>) -> DirectoryUpdate {
    DirectoryUpdate {
        tfa: update_tfa_index(dir)
            .map(|i| i.domains.len())
            .map_err(|e| e.to_string()),
        passkeys: update_passkeys_index(dir)
            .map(|i| i.domains.len())
            .map_err(|e| e.to_string()),
        breaches: update_breach_index(dir, hibp_api_key)
            .map(|i| i.by_domain.len())
            .map_err(|e| e.to_string()),
    }
}

// ============================ 解析（纯函数，可测） ============================

/// 解析 2fa.directory JSON（v4 `域名 → {methods}` 映射 或 v3
/// `[名称, {domain, tfa}]` 数组），仅收录 methods/tfa 含 `"totp"` 的域名。
///
/// 非法 JSON / 既非对象也非数组 → `Err(Format)`；个别条目形状异常逐条跳过。
pub fn parse_2fa_directory(text: &str) -> Result<DomainIndex, CoreError> {
    let root: serde_json::Value =
        serde_json::from_str(text).map_err(CoreError::Json)?;
    let mut domains = BTreeSet::new();
    match &root {
        // v4 形态：{ "zoom.us": { "methods": ["sms", "totp"], ... }, ... }
        serde_json::Value::Object(map) => {
            for (domain, entry) in map {
                let has_totp = entry
                    .get("methods")
                    .and_then(|m| m.as_array())
                    .map(|list| list.iter().any(|v| v.as_str() == Some("totp")))
                    .unwrap_or(false);
                if has_totp {
                    domains.insert(normalize_domain(domain));
                }
            }
        }
        // v3 形态：[ "名称", { "domain": "...", "tfa": ["totp", ...] }, ... ]
        serde_json::Value::Array(items) => {
            for pair in items {
                let Some(entry) = pair.as_array().and_then(|p| p.get(1)) else {
                    continue;
                };
                let has_totp = entry
                    .get("tfa")
                    .and_then(|m| m.as_array())
                    .map(|list| list.iter().any(|v| v.as_str() == Some("totp")))
                    .unwrap_or(false);
                if let Some(domain) = entry.get("domain").and_then(|d| d.as_str())
                    && has_totp
                {
                    domains.insert(normalize_domain(domain));
                }
            }
        }
        _ => {
            return Err(CoreError::Format(
                "2fa.directory 数据既非对象也非数组".into(),
            ))
        }
    }
    Ok(DomainIndex {
        source: "2fa.directory".to_owned(),
        fetched_at: Utc::now(),
        domains,
    })
}

/// 解析 passkeys.directory JSON（`域名 → {passwordless?, mfa?, ...}` 映射），
/// 仅收录带 `passwordless`（`allowed`/`required`）键的域名——即可用 Passkey
/// 直接登录的站点。
pub fn parse_passkeys_directory(text: &str) -> Result<DomainIndex, CoreError> {
    let root: serde_json::Value =
        serde_json::from_str(text).map_err(CoreError::Json)?;
    let serde_json::Value::Object(map) = &root else {
        return Err(CoreError::Format(
            "passkeys.directory 数据应为对象映射".into(),
        ));
    };
    let mut domains = BTreeSet::new();
    for (domain, entry) in map {
        let passwordless = entry
            .get("passwordless")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if matches!(passwordless, "allowed" | "required") {
            domains.insert(normalize_domain(domain));
        }
    }
    Ok(DomainIndex {
        source: "passkeys.directory".to_owned(),
        fetched_at: Utc::now(),
        domains,
    })
}

/// 解析 HIBP breaches JSON（对象数组），按 `Domain`（非空、未退休、非捏造）
/// 建立域名 → 泄露列表映射（组内按 `BreachDate` 升序）。
pub fn parse_hibp_breaches(text: &str) -> Result<BreachIndex, CoreError> {
    let root: serde_json::Value =
        serde_json::from_str(text).map_err(CoreError::Json)?;
    let serde_json::Value::Array(items) = &root else {
        return Err(CoreError::Format("HIBP breaches 数据应为数组".into()));
    };
    let mut by_domain: BTreeMap<String, Vec<BreachInfo>> = BTreeMap::new();
    for item in items {
        let domain = item.get("Domain").and_then(|d| d.as_str()).unwrap_or("");
        if domain.is_empty() {
            continue;
        }
        // 已退休（HIBP 下架）与捏造（无法核实的泄露声明）的条目不参与告警。
        if item.get("IsRetired").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        if item.get("IsFabricated").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let info = BreachInfo {
            name: item
                .get("Name")
                .and_then(|v| v.as_str())
                .unwrap_or("Unknown")
                .to_owned(),
            date: item
                .get("BreachDate")
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            pwn_count: item
                .get("PwnCount")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        };
        by_domain
            .entry(normalize_domain(domain))
            .or_default()
            .push(info);
    }
    for list in by_domain.values_mut() {
        list.sort_by(|a, b| a.date.cmp(&b.date));
    }
    Ok(BreachIndex {
        fetched_at: Utc::now(),
        by_domain,
    })
}

/// 域名归一：去首尾空白、去 `www.` 前缀、统一小写。
fn normalize_domain(domain: &str) -> String {
    let trimmed = domain.trim().trim_start_matches('.').to_ascii_lowercase();
    trimmed.strip_prefix("www.").unwrap_or(&trimmed).to_owned()
}

/// URL → 小写 host（无法解析 / 无 host → `None`）。
pub fn url_host(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    parsed.host_str().map(|h| h.to_ascii_lowercase())
}

/// host 是否命中索引域名（全等或为索引域名的子域——经 Mozilla PSL
/// `psl::domain()` 约束上溯下界，确保 `example.co.uk` / `foo.com.cn` /
/// `bar.co.jp` 等多标签公共后缀绝不误上溯到 `co.uk` / `com.cn` / `co.jp`；
/// 保留域如 `.test` 不在 PSL 中时回退至少两标签逐级上溯）。
pub fn host_in_index(index: &BTreeSet<String>, host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    if host.is_empty() {
        return false;
    }
    let floor: Option<&str> = psl::domain(host.as_bytes())
        .filter(|d| d.suffix().is_known())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok());
    // host 自身即为已知公共后缀（如 `co.uk` / `com.cn` / `co.jp`）时拒绝命中。
    if floor.is_none()
        && psl::suffix(host.as_bytes())
            .is_some_and(|s| s.is_known() && s.as_bytes() == host.as_bytes())
    {
        return false;
    }
    let mut candidate: &str = host;
    loop {
        if index.contains(candidate) {
            return true;
        }
        if floor == Some(candidate) {
            return false;
        }
        match candidate.split_once('.') {
            Some((_, rest)) if rest.contains('.') => candidate = rest,
            _ => return false,
        }
    }
}

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `watchtower::extra::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "watchtower_extra_tests.rs"]
mod tests;

#[cfg(test)]
mod psl_snapshot_tests {
    use super::*;

    #[test]
    fn embedded_snapshots_parse_and_contain_major_domains() {
        let tfa = embedded_tfa_domains();
        assert!(tfa.len() >= 120, "2FA 快照应覆盖主流站点，实际 {}", tfa.len());
        assert!(tfa.contains("github.com"));
        assert!(tfa.contains("google.com"));
        assert!(tfa.contains("aliyun.com"));
        assert!(tfa.contains("feishu.cn"));

        let pk = embedded_passkey_domains();
        assert!(pk.len() >= 60, "Passkey 快照应覆盖主流站点，实际 {}", pk.len());
        assert!(pk.contains("google.com"));
        assert!(pk.contains("apple.com"));
        assert!(pk.contains("github.com"));
        assert!(pk.contains("microsoft.com"));
    }

    #[test]
    fn host_in_index_respects_multilabel_public_suffixes() {
        let index: BTreeSet<String> = [
            "co.uk",
            "com.cn",
            "co.jp",
            "github.io",
            "example.co.uk",
            "foo.com.cn",
            "bar.co.jp",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        // 自身与子域精确命中 eTLD+1。
        assert!(host_in_index(&index, "example.co.uk"));
        assert!(host_in_index(&index, "login.example.co.uk"));
        assert!(host_in_index(&index, "WWW.Login.Foo.Com.Cn."));
        assert!(host_in_index(&index, "sub.bar.co.jp"));

        // 绝不越过 eTLD+1 上溯到多标签公共后缀。
        assert!(!host_in_index(&index, "other.co.uk"));
        assert!(!host_in_index(&index, "other.com.cn"));
        assert!(!host_in_index(&index, "other.co.jp"));
        assert!(!host_in_index(&index, "evil.github.io"));

        // 裸公共后缀自身也不得命中。
        assert!(!host_in_index(&index, "co.uk"));
        assert!(!host_in_index(&index, "com.cn"));
        assert!(!host_in_index(&index, "co.jp"));
        assert!(!host_in_index(&index, "www.co.uk"));
    }
}

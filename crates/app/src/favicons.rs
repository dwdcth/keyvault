//! 隐私可选的网站图标（Favicon）拉取与有界磁盘/内存缓存（Wave 10.5 Track 2B + Fake-IP 修复）。
//!
//! 红线：`enabled == false` 零 IO 立即返回 `None`，关闭时立即停止在途任务；SSRF 校验
//! 域名与 IP（强制 HTTPS、443 端口、禁用凭据、手动最多 3 跳逐跳重验；拒绝本机/私网/
//! 链路本地/云元数据地址；同时兼容 Clash/Surge/Mihomo TUN Fake-IP `198.18.0.0/15` 与
//! 显式 `HTTPS_PROXY`/`ALL_PROXY` 代理，避免真实国内/海外代理环境下全部图标抓空）。

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use cpui::{Bitmap, Waker};
use sha2::{Digest, Sha256};
use url::{Host, Url};

#[path = "favicons_batch.rs"]
mod batch;
#[path = "favicons_decode.rs"]
mod decode;

pub use batch::{batch_progress, cancel_batch, collect_vault_hosts, start_batch, take_batch_finished};
use decode::{MAX_BODY_BYTES, decode_favicon_bytes, validate_png_ihdr};

const MAX_RAM_ENTRIES: usize = 2048;
const MAX_QUEUE_LEN: usize = 512;
const MAX_WORKERS: usize = 4;
const MAX_REDIRECTS: usize = 3;
const FETCH_TIMEOUT: Duration = Duration::from_secs(8);
const DISK_TTL: Duration = Duration::from_secs(14 * 24 * 60 * 60);
const MISSING_BACKOFF: Duration = Duration::from_secs(24 * 60 * 60);
const PENDING_TTL: Duration = Duration::from_secs(30);
const USER_AGENT: &str = concat!("KeyVault/", env!("CARGO_PKG_VERSION"));
const ACCEPT_ICON: &str = "image/png,image/x-icon,image/*,*/*;q=0.8";

static ENABLED: AtomicBool = AtomicBool::new(false);
static EPOCH: AtomicU64 = AtomicU64::new(0);
static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(0);
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
static CACHE: LazyLock<Mutex<CacheState>> = LazyLock::new(|| Mutex::new(CacheState::new()));

enum CacheSlot {
    Ready(Arc<Bitmap>),
    Missing(Instant),
    Pending(Instant),
}

struct CacheState {
    entries: HashMap<String, CacheSlot>,
    order: VecDeque<String>,
    queue: VecDeque<String>,
    queued_set: HashSet<String>,
    clear_gen: u64,
}

impl CacheState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            queue: VecDeque::new(),
            queued_set: HashSet::new(),
            clear_gen: 0,
        }
    }
}

struct WorkerGuard {
    released: bool,
}

impl WorkerGuard {
    fn new() -> Self { Self { released: false } }
    fn release(&mut self) {
        if !self.released {
            ACTIVE_WORKERS.fetch_sub(1, Ordering::AcqRel);
            self.released = true;
        }
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) { self.release(); }
}

/// 图标缓存版本（供列表行缓存 `VaultRowsCache` 失效）。
pub fn epoch() -> u64 { EPOCH.load(Ordering::Acquire) }

/// 外部状态变更（如旧目录图标自动迁移至 `.kvres`）后递增缓存代次触发重绘。
pub fn bump_epoch() { EPOCH.fetch_add(1, Ordering::Release); }

/// 切换联网抓取总开关；关闭时立即清空待抓队列并递增代次中止在途任务。
pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Release);
    if !enabled {
        clear_on_lock();
    }
}

fn is_live(start_gen: u64) -> bool {
    ENABLED.load(Ordering::Acquire)
        && CACHE.lock().unwrap_or_else(|p| p.into_inner()).clear_gen == start_gen
}

/// 查询缓存图标；未命中内存时先直读磁盘缓存，再入队后台拉取。
pub fn get_or_queue(enabled: bool, raw_url: &str, waker: Waker) -> Option<Arc<Bitmap>> {
    if !enabled {
        ENABLED.store(false, Ordering::Release);
        return None;
    }
    ENABLED.store(true, Ordering::Release);
    let host = extract_safe_host(raw_url)?;
    let start_gen = {
        let state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        match state.entries.get(&host) {
            Some(CacheSlot::Ready(bmp)) => return Some(Arc::clone(bmp)),
            Some(CacheSlot::Pending(since)) if since.elapsed() < PENDING_TTL => return None,
            Some(CacheSlot::Missing(when)) if when.elapsed() < MISSING_BACKOFF => return None,
            Some(CacheSlot::Pending(_)) | Some(CacheSlot::Missing(_)) | None => state.clear_gen,
        }
    };
    if let Some(bmp) = read_cached_any(default_cache_dir().as_deref(), &host, DISK_TTL) {
        let arc = Arc::new(bmp);
        let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if state.clear_gen == start_gen {
            insert_slot(&mut state, host, CacheSlot::Ready(Arc::clone(&arc)));
        }
        return Some(arc);
    }
    let should_spawn = {
        let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        match state.entries.get(&host) {
            Some(CacheSlot::Ready(bmp)) => return Some(Arc::clone(bmp)),
            Some(CacheSlot::Pending(since)) if since.elapsed() < PENDING_TTL => return None,
            Some(CacheSlot::Missing(when)) if when.elapsed() < MISSING_BACKOFF => return None,
            Some(CacheSlot::Pending(_)) | Some(CacheSlot::Missing(_)) | None => {}
        }
        if state.queue.len() >= MAX_QUEUE_LEN || !state.queued_set.insert(host.clone()) {
            return None;
        }
        insert_slot(&mut state, host.clone(), CacheSlot::Pending(Instant::now()));
        state.queue.push_back(host.clone());
        try_acquire_worker_slot()
    };
    if should_spawn
        && std::thread::Builder::new()
            .name("keyvault-favicon".to_owned())
            .spawn(move || worker_loop(waker))
            .is_err()
    {
        ACTIVE_WORKERS.fetch_sub(1, Ordering::AcqRel);
        let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        state.queue.retain(|h| h != &host);
        state.queued_set.remove(&host);
        insert_slot(&mut state, host, CacheSlot::Missing(Instant::now()));
    }
    None
}

/// 清空内存缓存、待抓队列与磁盘缓存目录，并递增 [`epoch`]。
pub fn clear_cache() {
    batch::cancel_batch();
    {
        let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        state.clear_gen = state.clear_gen.wrapping_add(1);
        state.entries.clear();
        state.order.clear();
        state.queue.clear();
        state.queued_set.clear();
    }
    if !crate::respack_store::clear_favicons()
        && let Some(dir) = default_cache_dir()
    {
        clear_dir(&dir);
    }
    EPOCH.fetch_add(1, Ordering::Release);
}

/// 锁定时释放内存 `Ready` 位图并中止待抓队列（保留磁盘缓存与 `Missing` 退避）。
pub fn clear_on_lock() {
    batch::cancel_batch();
    let dropped_any = {
        let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        state.clear_gen = state.clear_gen.wrapping_add(1);
        let before = state.entries.len();
        state.entries.retain(|_, s| matches!(s, CacheSlot::Missing(_)));
        let dropped = state.entries.len() != before || !state.queue.is_empty();
        let state_ref = &mut *state;
        let entries = &state_ref.entries;
        state_ref.order.retain(|k| entries.contains_key(k));
        state.queue.clear();
        state.queued_set.clear();
        dropped
    };
    if dropped_any {
        EPOCH.fetch_add(1, Ordering::Release);
    }
}

/// 提取经 SSRF 基础校验的小写域名（仅 `http`/`https`，拒 IP/本地域/单标签/超长）。
pub fn extract_safe_host(raw_url: &str) -> Option<String> {
    let parsed = Url::parse(raw_url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let domain = match parsed.host()? {
        Host::Domain(d) => d,
        Host::Ipv4(_) | Host::Ipv6(_) => return None,
    };
    let lower = domain.to_ascii_lowercase();
    let host = lower.strip_suffix('.').unwrap_or(&lower);
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        || host.split('.').any(str::is_empty)
        || host.parse::<IpAddr>().is_ok()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".home.arpa")
    {
        return None;
    }
    Some(host.to_owned())
}

/// 判断 IP 是否为严格 RFC 公网单播地址（拒回环、私网、链路本地、CGNAT、基准测试网等）。
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(a == 0
                || a == 10
                || (a == 100 && (64..=127).contains(&b))
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && ((b == 0 && (c == 0 || c == 2)) || b == 168))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
                || a >= 224)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return false;
            }
            let s = v6.segments();
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0000))
                && s[0] != 0x2002
        }
    }
}

/// 判断是否为常见 TUN 透明代理（Clash / Mihomo / Surge / Shadowrocket）Fake-IP `198.18.0.0/15`。
pub fn is_tun_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 198 && (b == 18 || b == 19)
        }
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(|m| is_tun_fake_ip(IpAddr::V4(m))),
    }
}

/// Favicon 抓取允许的目标 IP（公网单播 + 透明代理 Fake-IP）。
pub fn is_allowed_favicon_ip(ip: IpAddr) -> bool {
    is_public_ip(ip) || is_tun_fake_ip(ip)
}

/// 危险本地 / 内网 / 云元数据地址：任一记录命中即整域名拒绝（严格防 SSRF）。
fn is_dangerous_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || a >= 224
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_dangerous_local_ip(IpAddr::V4(mapped));
            }
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return true;
            }
            let s = v6.segments();
            (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80
        }
    }
}

fn has_explicit_https_proxy() -> bool {
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        .iter()
        .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
}

fn validate_https_url(url: &Url) -> Option<String> {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !url.port().is_none_or(|p| p == 443)
    {
        return None;
    }
    extract_safe_host(url.as_str())
}

/// 校验 HTTPS/443/无凭据/安全域名并解析允许的 IP 供建连钉死防 DNS rebinding。
fn resolve_public_addrs(url: &Url) -> Option<(String, Vec<SocketAddr>)> {
    let host = validate_https_url(url)?;
    let addrs: Vec<SocketAddr> = (host.as_str(), 443u16).to_socket_addrs().ok()?.collect();
    if addrs.is_empty() || addrs.iter().any(|a| is_dangerous_local_ip(a.ip())) {
        return None;
    }
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| is_allowed_favicon_ip(a.ip()))
        .collect();
    (!allowed.is_empty()).then_some((host, allowed))
}

/// 构建 HTTPS 客户端：显式代理环境变量存在时交给代理做远端 DNS；否则钉死安全 IP。
pub(super) fn build_client_for_url(url: &Url) -> Option<reqwest::blocking::Client> {
    validate_https_url(url)?;
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none());
    if !has_explicit_https_proxy() {
        let (host, addrs) = resolve_public_addrs(url)?;
        builder = builder.resolve_to_addrs(&host, &addrs);
    }
    builder.build().ok()
}

fn try_acquire_worker_slot() -> bool {
    loop {
        let cur = ACTIVE_WORKERS.load(Ordering::Acquire);
        if cur >= MAX_WORKERS {
            return false;
        }
        if ACTIVE_WORKERS
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return true;
        }
    }
}

fn insert_slot(state: &mut CacheState, key: String, slot: CacheSlot) {
    if let Some(existing) = state.entries.get_mut(&key) {
        *existing = slot;
        return;
    }
    if state.entries.len() >= MAX_RAM_ENTRIES {
        for _ in 0..state.order.len() {
            let Some(oldest) = state.order.pop_front() else { break };
            if matches!(state.entries.get(&oldest), Some(CacheSlot::Pending(since)) if since.elapsed() < PENDING_TTL) {
                state.order.push_back(oldest);
                continue;
            }
            state.entries.remove(&oldest);
            break;
        }
    }
    state.order.push_back(key.clone());
    state.entries.insert(key, slot);
}

fn worker_loop(waker: Waker) {
    let mut guard = WorkerGuard::new();
    loop {
        let (host, start_gen) = {
            let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
            if !ENABLED.load(Ordering::Acquire) {
                state.queue.clear();
                state.queued_set.clear();
                guard.release();
                return;
            }
            match state.queue.pop_front() {
                Some(host) => {
                    state.queued_set.remove(&host);
                    (host, state.clear_gen)
                }
                None => {
                    guard.release();
                    return;
                }
            }
        };
        if !is_live(start_gen) {
            continue;
        }
        let dir = default_cache_dir();
        let outcome = match read_cached_any(dir.as_deref(), &host, DISK_TTL) {
            Some(bmp) => Some(bmp),
            None => match fetch_host_favicon(start_gen, &host) {
                Some((png_bytes, bmp)) => {
                    if is_live(start_gen) {
                        write_cached_any(dir.as_deref(), &host, &png_bytes);
                    }
                    Some(bmp)
                }
                None => {
                    crate::log_buf::record(crate::log_buf::LogLevel::Warn, "favicon", format!("未找到图标: {host}"));
                    None
                }
            },
        };
        let woke = {
            let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
            if ENABLED.load(Ordering::Acquire) && state.clear_gen == start_gen {
                match outcome {
                    Some(bmp) => {
                        insert_slot(&mut state, host, CacheSlot::Ready(Arc::new(bmp)));
                        EPOCH.fetch_add(1, Ordering::Release);
                    }
                    None => insert_slot(&mut state, host, CacheSlot::Missing(Instant::now())),
                }
                true
            } else {
                false
            }
        };
        if woke {
            waker.wake();
        }
    }
}

/// 生成去重后的域名回退链：`host` → `www.{host}` → `apex` → `www.{apex}`。
fn domain_fallback_chain(host: &str) -> Vec<String> {
    let mut out = vec![host.to_owned()];
    let mut push = |d: String| {
        if !out.contains(&d) {
            out.push(d);
        }
    };
    if !host.starts_with("www.") {
        push(format!("www.{host}"));
    }
    if let Some(apex) = batch::parent_domain_of(host) {
        if !apex.starts_with("www.") {
            let www_apex = format!("www.{apex}");
            push(apex);
            push(www_apex);
        } else {
            push(apex);
        }
    }
    out
}

fn fetch_host_favicon(start_gen: u64, host: &str) -> Option<(Vec<u8>, Bitmap)> {
    for domain in domain_fallback_chain(host) {
        if !is_live(start_gen) {
            return None;
        }
        if let Some(hit) = fetch_domain_candidates(start_gen, &domain) {
            return Some(hit);
        }
    }
    None
}

fn fetch_domain_candidates(start_gen: u64, domain: &str) -> Option<(Vec<u8>, Bitmap)> {
    let candidates = [
        format!("https://{domain}/favicon.ico"),
        format!("https://{domain}/apple-touch-icon.png"),
        format!("https://{domain}/favicon.png"),
    ];
    for candidate in &candidates {
        if !is_live(start_gen) {
            return None;
        }
        if let Some(decoded) = fetch_and_decode_from_url(start_gen, candidate) {
            return Some(decoded);
        }
    }
    for link_url in batch::discover_html_icon_urls(start_gen, domain) {
        if !is_live(start_gen) {
            return None;
        }
        if let Some(decoded) = fetch_and_decode_from_url(start_gen, &link_url) {
            return Some(decoded);
        }
    }
    None
}

fn fetch_and_decode_from_url(start_gen: u64, url: &str) -> Option<(Vec<u8>, Bitmap)> {
    let mut current = Url::parse(url).ok()?;
    for hop in 0..=MAX_REDIRECTS {
        if !is_live(start_gen) {
            return None;
        }
        let client = build_client_for_url(&current)?;
        let response = client
            .get(current.as_str())
            .header(reqwest::header::ACCEPT, ACCEPT_ICON)
            .send()
            .ok()?;
        if response.status().is_redirection() {
            if hop >= MAX_REDIRECTS {
                return None;
            }
            let loc = response.headers().get(reqwest::header::LOCATION)?.to_str().ok()?;
            current = current.join(loc).ok()?;
            continue;
        }
        if !response.status().is_success() {
            return None;
        }
        if let Some(len) = response.content_length() && len > MAX_BODY_BYTES {
            return None;
        }
        let body = read_capped_body(response, MAX_BODY_BYTES)?;
        return decode_favicon_bytes(&body);
    }
    None
}

fn read_capped_body(reader: impl Read, max_bytes: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    reader.take(max_bytes.saturating_add(1)).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max_bytes).then_some(buf)
}

/// 仅读取响应前 `max_bytes` 字节（即使整页 HTML 超过上限也返回 `Some` 供解析 `<head>`）。
pub(super) fn read_prefix_body(reader: impl Read, max_bytes: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    reader.take(max_bytes).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn default_cache_dir() -> Option<PathBuf> {
    keyvault_core::store::vault_default_path().parent().map(|d| d.join("favicons"))
}

fn cache_path(dir: &Path, host: &str) -> PathBuf {
    dir.join(format!("{}.png", hex::encode(Sha256::digest(host.as_bytes()))))
}

pub(super) fn read_cached_any(dir: Option<&Path>, host: &str, ttl: Duration) -> Option<Bitmap> {
    if let Some(opt_bytes) = crate::respack_store::read_favicon(host, ttl) {
        let bytes = opt_bytes?;
        if bytes.is_empty() || bytes.len() as u64 > MAX_BODY_BYTES || validate_png_ihdr(&bytes).is_none() {
            return None;
        }
        return Bitmap::from_png(&bytes).ok();
    }
    dir.and_then(|d| read_cached(d, host, ttl))
}

pub(super) fn write_cached_any(dir: Option<&Path>, host: &str, png_bytes: &[u8]) {
    if png_bytes.is_empty() || png_bytes.len() as u64 > MAX_BODY_BYTES || validate_png_ihdr(png_bytes).is_none() {
        return;
    }
    if crate::respack_store::write_favicon(host, png_bytes).is_some() {
        return;
    }
    if let Some(d) = dir {
        let _ = write_cached(d, host, png_bytes);
    }
}

fn read_cached(dir: &Path, host: &str, ttl: Duration) -> Option<Bitmap> {
    let path = cache_path(dir, host);
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_BODY_BYTES {
        return None;
    }
    if SystemTime::now().duration_since(meta.modified().ok()?).ok()? > ttl {
        let _ = fs::remove_file(&path);
        return None;
    }
    let bytes = read_capped_body(File::open(&path).ok()?, MAX_BODY_BYTES)?;
    if validate_png_ihdr(&bytes).is_none() {
        let _ = fs::remove_file(&path);
        return None;
    }
    Bitmap::from_png(&bytes).ok().or_else(|| {
        let _ = fs::remove_file(&path);
        None
    })
}

fn write_cached(dir: &Path, host: &str, png_bytes: &[u8]) -> std::io::Result<()> {
    if png_bytes.is_empty() || png_bytes.len() as u64 > MAX_BODY_BYTES || validate_png_ihdr(png_bytes).is_none() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "无效或超限的 PNG 图标数据"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{}.{}.tmp", std::process::id(), TMP_COUNTER.fetch_add(1, Ordering::Relaxed)));
    let target = cache_path(dir, host);
    let res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(png_bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, &target)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn clear_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if let Ok(ft) = entry.file_type() && (ft.is_file() || ft.is_symlink()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use decode::{PNG_SIG, ICO_SIG, extract_png_from_ico};

    const TEST_PNG_1X1: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
        0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
        0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78,
        0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0xc9, 0xfe, 0x92,
        0xef, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];

    fn synthetic_png(w: u32, h: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(33);
        out.extend_from_slice(PNG_SIG);
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(b"IHDR");
        out.extend_from_slice(&w.to_be_bytes());
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
        out
    }

    fn build_ico(frames: &[(u32, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ICO_SIG);
        out.extend_from_slice(&(frames.len() as u16).to_le_bytes());
        let mut offset = (6 + frames.len() * 16) as u32;
        for &(w, h, data) in frames {
            out.extend_from_slice(&[if w >= 256 { 0 } else { w as u8 }, if h >= 256 { 0 } else { h as u8 }, 0, 0]);
            out.extend_from_slice(&1u16.to_le_bytes());
            out.extend_from_slice(&32u16.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            offset += data.len() as u32;
        }
        for &(_, _, data) in frames {
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn extract_safe_host_filters_correctly() {
        assert_eq!(extract_safe_host("https://GitHub.com./login"), Some("github.com".to_owned()));
        assert_eq!(extract_safe_host("http://sub.example.co.uk:8080/p?q=1"), Some("sub.example.co.uk".to_owned()));
        for bad in [
            "file:///etc/passwd", "ftp://example.com/i.png", "javascript:alert(1)",
            "http://127.0.0.1", "http://[::1]", "https://localhost", "https://foo.local",
            "https://intranet", "https://router.internal", "https://nas.home.arpa", "not-a-url",
        ] {
            assert_eq!(extract_safe_host(bad), None, "应当拒绝：{bad}");
        }
    }

    #[test]
    fn is_public_ip_and_fake_ip_policy() {
        for private in [
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
            "172.16.0.1", "192.168.1.1", "198.18.0.67", "203.0.113.1", "224.0.0.1",
            "::1", "::ffff:127.0.0.1", "fc00::1", "fe80::1", "2001:db8::1",
        ] {
            assert!(!is_public_ip(private.parse().expect("IP")), "is_public_ip 应拒绝：{private}");
        }
        assert!(is_allowed_favicon_ip("198.18.0.67".parse().expect("IP")));
        assert!(is_allowed_favicon_ip("198.19.255.1".parse().expect("IP")));
        assert!(is_allowed_favicon_ip("::ffff:198.18.0.67".parse().expect("IP")));
        assert!(is_allowed_favicon_ip("8.8.8.8".parse().expect("IP")));
        for blocked in ["127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "::1", "fc00::1"] {
            assert!(!is_allowed_favicon_ip(blocked.parse().expect("IP")));
            assert!(is_dangerous_local_ip(blocked.parse().expect("IP")));
        }
    }

    #[test]
    fn read_prefix_body_keeps_head_of_large_html() {
        let mut big = b"<html><head><link rel=\"icon\" href=\"/fav.ico\"></head><body>".to_vec();
        big.resize(200 * 1024, b'x');
        let prefix = read_prefix_body(big.as_slice(), 128 * 1024).expect("prefix");
        assert_eq!(prefix.len(), 128 * 1024);
        assert!(String::from_utf8_lossy(&prefix).contains("/fav.ico"));
    }

    #[test]
    fn fallback_chain_includes_www_and_apex() {
        assert_eq!(domain_fallback_chain("baidu.com"), vec!["baidu.com", "www.baidu.com"]);
        assert_eq!(
            domain_fallback_chain("app.fireworks.ai"),
            vec!["app.fireworks.ai", "www.app.fireworks.ai", "fireworks.ai", "www.fireworks.ai"]
        );
    }

    #[test]
    fn extract_png_from_ico_prefers_largest_up_to_256_and_rejects_bad() {
        let small = synthetic_png(16, 16);
        let best_256 = synthetic_png(256, 256);
        let oversized = synthetic_png(1025, 1025);
        let ico = build_ico(&[(16, 16, &small), (256, 256, &best_256)]);
        assert_eq!(extract_png_from_ico(&ico), Some(best_256));
        assert_eq!(extract_png_from_ico(&build_ico(&[(1025, 1025, &oversized)])), None);
        let (png_out, bmp) = decode_favicon_bytes(&build_ico(&[(1, 1, TEST_PNG_1X1)])).expect("ok");
        assert_eq!(png_out, TEST_PNG_1X1);
        assert_eq!(bmp.size(), (1, 1));
    }

    #[test]
    fn disk_cache_roundtrip_and_clear() {
        let dir = tempfile::tempdir().expect("tempdir");
        write_cached(dir.path(), "github.com", TEST_PNG_1X1).expect("write");
        assert_eq!(read_cached(dir.path(), "github.com", DISK_TTL).expect("read").size(), (1, 1));
        assert!(write_cached(dir.path(), "bad.com", b"not-a-png").is_err());
        clear_dir(dir.path());
        assert!(read_cached(dir.path(), "github.com", DISK_TTL).is_none());
    }

    #[test]
    fn ram_cache_fifo_eviction_skips_fresh_pending() {
        let mut state = CacheState::new();
        insert_slot(&mut state, "pending.example".to_owned(), CacheSlot::Pending(Instant::now()));
        for i in 1..MAX_RAM_ENTRIES {
            insert_slot(&mut state, format!("host{i}.example"), CacheSlot::Missing(Instant::now()));
        }
        insert_slot(&mut state, "new.example".to_owned(), CacheSlot::Missing(Instant::now()));
        assert_eq!(state.entries.len(), MAX_RAM_ENTRIES);
        assert!(matches!(state.entries.get("pending.example"), Some(CacheSlot::Pending(_))));
        assert!(!state.entries.contains_key("host1.example"));
    }

    #[test]
    fn live_probe_baidu_and_github_favicons() {
        if std::env::var_os("KEYVAULT_LIVE_FAVICON_TEST").is_none() {
            return;
        }
        ENABLED.store(true, Ordering::Release);
        let start_gen = CACHE.lock().unwrap_or_else(|p| p.into_inner()).clear_gen;
        for host in ["baidu.com", "www.baidu.com", "github.com", "app.fireworks.ai"] {
            let (png, bmp) = fetch_host_favicon(start_gen, host)
                .unwrap_or_else(|| panic!("应能抓取 {host} 图标"));
            assert!(!png.is_empty() && bmp.size().0 > 0, "{host} 图标无效");
            eprintln!("LIVE OK: {host} -> {}x{} ({} bytes)", bmp.size().0, bmp.size().1, png.len());
        }
    }
}

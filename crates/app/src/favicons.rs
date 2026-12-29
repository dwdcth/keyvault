//! 隐私可选的网站图标（Favicon）拉取与有界磁盘/内存缓存（Wave 10.5 Track 2B）。
//!
//! 红线：`enabled == false` 零 IO 立即返回 `None`，关闭时立即停止在途任务；SSRF 校验
//! 域名与 DNS 公网 IP（强制 HTTPS、443 端口、禁用凭据、手动最多 3 跳逐跳重验，并通过
//! `resolve_to_addrs` 将校验过的 IP 钉死到连接，根除 DNS rebinding TOCTOU）。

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
pub use batch::{batch_progress, cancel_batch, collect_vault_hosts, start_batch, take_batch_finished};

const MAX_BODY_BYTES: u64 = 128 * 1024;
const MAX_IMAGE_DIM: u32 = 512;
const MAX_ICO_PREFERRED_DIM: u32 = 256;
const MAX_RAM_ENTRIES: usize = 256;
const MAX_QUEUE_LEN: usize = 128;
const MAX_WORKERS: usize = 2;
const MAX_REDIRECTS: usize = 3;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const DISK_TTL: Duration = Duration::from_secs(14 * 24 * 60 * 60);
const MISSING_BACKOFF: Duration = Duration::from_secs(24 * 60 * 60);
const PENDING_TTL: Duration = Duration::from_secs(30);
const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const ICO_SIG: &[u8; 4] = &[0x00, 0x00, 0x01, 0x00];
const PNG_IHDR_PREFIX_LEN: usize = 24;
const USER_AGENT: &str = concat!("KeyVault/", env!("CARGO_PKG_VERSION"));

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
    /// 清理/锁定代次：阻止在途旧任务回写过期图标。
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

/// 工作线程占位守卫：正常退出在锁内释放，panic 时兜底递减。
struct WorkerGuard {
    released: bool,
}

impl WorkerGuard {
    fn new() -> Self {
        Self { released: false }
    }

    fn release(&mut self) {
        if !self.released {
            ACTIVE_WORKERS.fetch_sub(1, Ordering::AcqRel);
            self.released = true;
        }
    }
}

impl Drop for WorkerGuard {
    fn drop(&mut self) {
        self.release();
    }
}

/// 图标缓存版本（供列表行缓存 `VaultRowsCache` 失效）。
pub fn epoch() -> u64 {
    EPOCH.load(Ordering::Acquire)
}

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

/// 查询缓存图标；未命中时入队后台拉取并在完成后调用 `waker.wake()`。
/// `enabled == false` 时立即返回 `None`（零锁、零盘、零网）。
pub fn get_or_queue(enabled: bool, raw_url: &str, waker: Waker) -> Option<Arc<Bitmap>> {
    if !enabled {
        ENABLED.store(false, Ordering::Release);
        return None;
    }
    ENABLED.store(true, Ordering::Release);
    let host = extract_safe_host(raw_url)?;
    let should_spawn = {
        let mut state = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        match state.entries.get(&host) {
            Some(CacheSlot::Ready(bmp)) => return Some(Arc::clone(bmp)),
            Some(CacheSlot::Pending(since)) if since.elapsed() < PENDING_TTL => return None,
            Some(CacheSlot::Missing(when)) if when.elapsed() < MISSING_BACKOFF => return None,
            Some(CacheSlot::Pending(_)) | Some(CacheSlot::Missing(_)) | None => {}
        }
        // 队列满时不置 Pending，避免条目永久卡死。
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
    if let Some(dir) = default_cache_dir() {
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

/// 判断 IP 是否为公网单播地址（拒回环、私网、链路本地、CGNAT、未指定、多播等）。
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
            // 仅放行 2000::/3 全球单播，排除文档/Teredo/6to4；::/96、fc00::/7、fe80::/10、64:ff9b::/96 均被拒。
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0x0000))
                && s[0] != 0x2002
        }
    }
}

/// 校验 HTTPS/443/无凭据/安全域名并解析公网 IP，返回 `(host, addrs)` 供建连钉死防 DNS rebinding。
fn resolve_public_addrs(url: &Url) -> Option<(String, Vec<SocketAddr>)> {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !url.port().is_none_or(|p| p == 443)
    {
        return None;
    }
    let host = extract_safe_host(url.as_str())?;
    let addrs: Vec<SocketAddr> = (host.as_str(), 443u16).to_socket_addrs().ok()?.collect();
    if addrs.is_empty() || addrs.iter().any(|a| !is_public_ip(a.ip())) {
        return None;
    }
    Some((host, addrs))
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

/// 写入或更新内存槽位；满 256 条时 FIFO 淘汰非 `Pending` 的最老条目。
fn insert_slot(state: &mut CacheState, key: String, slot: CacheSlot) {
    if let Some(existing) = state.entries.get_mut(&key) {
        *existing = slot;
        return;
    }
    if state.entries.len() >= MAX_RAM_ENTRIES {
        for _ in 0..state.order.len() {
            let Some(oldest) = state.order.pop_front() else {
                break;
            };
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
        let outcome = match dir.as_deref().and_then(|d| read_cached(d, &host, DISK_TTL)) {
            Some(bmp) => Some(bmp),
            None => match fetch_host_favicon(start_gen, &host) {
                Some((png_bytes, bmp)) => {
                    if is_live(start_gen) && let Some(d) = dir.as_deref() {
                        let _ = write_cached(d, &host, &png_bytes);
                    }
                    Some(bmp)
                }
                None => None,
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

fn build_pinned_client(host: &str, addrs: &[SocketAddr]) -> Result<reqwest::blocking::Client, reqwest::Error> {
    reqwest::blocking::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .user_agent(USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, addrs)
        .build()
}

fn fetch_host_favicon(start_gen: u64, host: &str) -> Option<(Vec<u8>, Bitmap)> {
    fetch_domain_candidates(start_gen, host)
        .or_else(|| batch::parent_domain_of(host).and_then(|apex| fetch_domain_candidates(start_gen, &apex)))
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
        let (host, addrs) = resolve_public_addrs(&current)?;
        let client = build_pinned_client(&host, &addrs).ok()?;
        let response = client.get(current.as_str()).send().ok()?;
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

/// 校验 PNG 魔数与 IHDR 宽高（`1..=512`），防解压炸弹。
fn validate_png_ihdr(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < PNG_IHDR_PREFIX_LEN
        || &bytes[0..8] != PNG_SIG
        || bytes[8..12] != [0, 0, 0, 13]
        || &bytes[12..16] != b"IHDR"
    {
        return None;
    }
    let w = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    (w > 0 && h > 0 && w <= MAX_IMAGE_DIM && h <= MAX_IMAGE_DIM).then_some((w, h))
}

/// 从 ICO 安全提取最佳内嵌 PNG 帧（优先最大 `<=256×256`，拒 `>512×512` 及非 PNG 帧）。
fn extract_png_from_ico(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 6 || !bytes.starts_with(ICO_SIG) {
        return None;
    }
    let count = u16::from_le_bytes(bytes[4..6].try_into().ok()?) as usize;
    let header_end = 6usize.checked_add(count.checked_mul(16)?)?;
    if count == 0 || header_end > bytes.len() {
        return None;
    }
    let mut best: Option<((bool, u64), &[u8])> = None;
    for idx in 0..count {
        let entry = &bytes[6 + idx * 16..6 + (idx + 1) * 16];
        let size = u32::from_le_bytes(entry[8..12].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
        if size < PNG_IHDR_PREFIX_LEN || offset < header_end {
            continue;
        }
        let Some(end) = offset.checked_add(size) else {
            continue;
        };
        let Some(slice) = bytes.get(offset..end) else {
            continue;
        };
        if !slice.starts_with(PNG_SIG) {
            continue;
        }
        let Some((w, h)) = validate_png_ihdr(slice) else {
            continue;
        };
        let score = (w <= MAX_ICO_PREFERRED_DIM && h <= MAX_ICO_PREFERRED_DIM, u64::from(w) * u64::from(h));
        if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
            best = Some((score, slice));
        }
    }
    best.map(|(_, s)| s.to_vec())
}

fn decode_favicon_bytes(bytes: &[u8]) -> Option<(Vec<u8>, Bitmap)> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_BODY_BYTES {
        return None;
    }
    let png = if bytes.starts_with(PNG_SIG) {
        bytes.to_vec()
    } else if bytes.starts_with(ICO_SIG) {
        extract_png_from_ico(bytes).or_else(|| batch::extract_bmp_ico_as_png(bytes))?
    } else {
        return None;
    };
    validate_png_ihdr(&png)?;
    let bmp = Bitmap::from_png(&png).ok()?;
    Some((png, bmp))
}

fn default_cache_dir() -> Option<PathBuf> {
    keyvault_core::store::vault_default_path().parent().map(|d| d.join("favicons"))
}

fn cache_path(dir: &Path, host: &str) -> PathBuf {
    dir.join(format!("{}.png", hex::encode(Sha256::digest(host.as_bytes()))))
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
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Ok(ft) = entry.file_type() && (ft.is_file() || ft.is_symlink()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1×1 不透明红色合法 PNG（与 `cpui::Bitmap::from_png` 文档测试一致）。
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
            "http://127.0.0.1", "http://127.0.0.1:8080/a", "http://[::1]", "https://[::1]/a",
            "https://localhost", "https://localhost.", "https://api.localhost",
            "https://foo.local", "https://foo.local.", "https://intranet",
            "https://router.internal", "https://nas.home.arpa", "https://example.com../x", "not-a-url",
        ] {
            assert_eq!(extract_safe_host(bad), None, "应当拒绝：{bad}");
        }
        assert_eq!(extract_safe_host(&format!("https://{}.com/", "a".repeat(251))), None);
    }

    #[test]
    fn is_public_ip_rejects_reserved_ranges() {
        for private in [
            "0.0.0.0", "0.10.20.30", "10.0.0.1", "100.64.0.1", "100.127.255.254",
            "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.254",
            "192.0.0.1", "192.0.2.1", "192.168.1.1", "198.18.0.1", "198.51.100.1",
            "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
            "::", "::1", "::127.0.0.1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
            "::ffff:169.254.169.254", "64:ff9b::127.0.0.1", "fc00::1",
            "fd12:3456::1", "fe80::1", "ff02::1", "2001:db8::1",
        ] {
            assert!(!is_public_ip(private.parse().expect("IP")), "应拒绝：{private}");
        }
        for public in [
            "1.1.1.1", "8.8.8.8", "93.184.216.34", "100.63.255.254", "100.128.0.1",
            "172.15.255.254", "172.32.0.1", "2606:2800:220:1:248:1893:25c8:1946", "2001:4860:4860::8888",
        ] {
            assert!(is_public_ip(public.parse().expect("IP")), "应放行：{public}");
        }
    }

    #[test]
    fn extract_png_from_ico_prefers_largest_up_to_256_and_rejects_bad() {
        let small = synthetic_png(16, 16);
        let best_256 = synthetic_png(256, 256);
        let bigger_512 = synthetic_png(512, 512);
        let oversized = synthetic_png(513, 513);
        let bmp_frame = [0x28u8; 24];

        let ico = build_ico(&[(16, 16, &bmp_frame), (16, 16, &small), (256, 256, &best_256), (512, 512, &bigger_512)]);
        assert_eq!(extract_png_from_ico(&ico), Some(best_256));

        let (png_out, bmp) = decode_favicon_bytes(&build_ico(&[(1, 1, TEST_PNG_1X1)])).expect("应成功解码");
        assert_eq!(png_out, TEST_PNG_1X1);
        assert_eq!(bmp.size(), (1, 1));

        assert_eq!(extract_png_from_ico(&build_ico(&[(513, 513, &oversized)])), None);
        assert_eq!(extract_png_from_ico(&build_ico(&[(16, 16, &bmp_frame)])), None);
        assert_eq!(extract_png_from_ico(&[]), None);
        assert_eq!(extract_png_from_ico(ICO_SIG), None);
        assert_eq!(extract_png_from_ico(&[0x00, 0x00, 0x01, 0x00, 0xff, 0xff, 0x00, 0x00]), None);
        assert_eq!(extract_png_from_ico(&[0x00, 0x00, 0x01, 0x00, 0x00, 0x00]), None);

        let mut evil_offset = build_ico(&[(16, 16, &small)]);
        evil_offset[18..22].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(extract_png_from_ico(&evil_offset), None);
        let mut overflow_end = build_ico(&[(16, 16, &small)]);
        overflow_end[18..22].copy_from_slice(&(u32::MAX - 2).to_le_bytes());
        assert_eq!(extract_png_from_ico(&overflow_end), None);
    }

    #[test]
    fn read_capped_body_enforces_limit() {
        let ok = vec![b'a'; MAX_BODY_BYTES as usize];
        assert_eq!(read_capped_body(ok.as_slice(), MAX_BODY_BYTES), Some(ok));
        let too_big = vec![b'b'; MAX_BODY_BYTES as usize + 1];
        assert_eq!(read_capped_body(too_big.as_slice(), MAX_BODY_BYTES), None);
    }

    #[test]
    fn disk_cache_roundtrip_and_clear() {
        let dir = tempfile::tempdir().expect("创建临时目录");
        write_cached(dir.path(), "github.com", TEST_PNG_1X1).expect("写入缓存");
        let cached_file = cache_path(dir.path(), "github.com");
        assert!(cached_file.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&cached_file).expect("stat").permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 1);
        assert_eq!(read_cached(dir.path(), "github.com", DISK_TTL).expect("读取").size(), (1, 1));
        assert!(write_cached(dir.path(), "bad.com", b"not-a-png").is_err());
        assert!(write_cached(dir.path(), "huge.com", &synthetic_png(513, 513)).is_err());
        clear_dir(dir.path());
        assert!(read_cached(dir.path(), "github.com", DISK_TTL).is_none());
        assert_eq!(fs::read_dir(dir.path()).expect("read_dir").count(), 0);
    }

    #[test]
    fn ram_cache_fifo_eviction_skips_fresh_pending_and_evicts_expired() {
        let mut state = CacheState::new();
        insert_slot(&mut state, "pending.example".to_owned(), CacheSlot::Pending(Instant::now()));
        for i in 1..MAX_RAM_ENTRIES {
            insert_slot(&mut state, format!("host{i}.example"), CacheSlot::Missing(Instant::now()));
        }
        insert_slot(&mut state, "new.example".to_owned(), CacheSlot::Missing(Instant::now()));
        assert_eq!(state.entries.len(), MAX_RAM_ENTRIES);
        assert!(matches!(state.entries.get("pending.example"), Some(CacheSlot::Pending(_))));
        assert!(!state.entries.contains_key("host1.example"));
        assert!(state.entries.contains_key("new.example"));

        let mut expired = CacheState::new();
        let old = Instant::now() - PENDING_TTL - Duration::from_secs(1);
        insert_slot(&mut expired, "stale.example".to_owned(), CacheSlot::Pending(old));
        for i in 1..MAX_RAM_ENTRIES {
            insert_slot(&mut expired, format!("h{i}.example"), CacheSlot::Missing(Instant::now()));
        }
        insert_slot(&mut expired, "fresh.example".to_owned(), CacheSlot::Missing(Instant::now()));
        assert!(!expired.entries.contains_key("stale.example"));
    }

    #[test]
    fn resolve_public_addrs_rejects_bad_scheme_port_or_userinfo() {
        for bad in [
            "http://example.com/favicon.ico",
            "https://example.com:8443/favicon.ico",
            "https://user:pass@example.com/favicon.ico",
            "https://127.0.0.1/favicon.ico",
        ] {
            let parsed = Url::parse(bad).expect("url");
            assert!(resolve_public_addrs(&parsed).is_none(), "应拒绝：{bad}");
        }
    }

    #[test]
    fn set_enabled_false_clears_queue_and_bumps_gen() {
        ENABLED.store(true, Ordering::Release);
        let gen0 = {
            let mut s = CACHE.lock().unwrap_or_else(|p| p.into_inner());
            s.queue.push_back("example.com".to_owned());
            s.queued_set.insert("example.com".to_owned());
            s.clear_gen
        };
        set_enabled(false);
        assert!(!ENABLED.load(Ordering::Acquire));
        let s = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        assert!(s.clear_gen > gen0);
        assert!(s.queue.is_empty() && s.queued_set.is_empty());
    }

    #[test]
    fn get_or_queue_disabled_is_noop() {
        let before_epoch = epoch();
        let before_workers = ACTIVE_WORKERS.load(Ordering::Acquire);
        let (be, bq) = {
            let s = CACHE.lock().unwrap_or_else(|p| p.into_inner());
            (s.entries.len(), s.queue.len())
        };
        assert!(get_or_queue(false, "https://github.com/login", Waker::new(|| {})).is_none());
        assert_eq!(epoch(), before_epoch);
        assert_eq!(ACTIVE_WORKERS.load(Ordering::Acquire), before_workers);
        let (ae, aq) = {
            let s = CACHE.lock().unwrap_or_else(|p| p.into_inner());
            (s.entries.len(), s.queue.len())
        };
        assert_eq!((ae, aq), (be, bq));
    }
}

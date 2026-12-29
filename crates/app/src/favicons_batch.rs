//! 网站图标增强能力（`favicons.rs` 伴生子模块，控行数红线）：
//! - BMP-in-ICO（32bpp BGRA / 24bpp BGR + 1bpp AND mask）安全解码转 PNG；
//! - HTML `<link rel="...icon...">` 图标发现（复用 SSRF 钉死 HTTPS/443 客户端）；
//! - 公共后缀库（PSL）主域名回退（如 `app.fireworks.ai` → `fireworks.ai`）；
//! - 批量下载全部条目站点图标（有界 4 线程、进度查询、取消、完成汇总）。

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use cpui::Waker;
use keyvault_core::model::Vault;
use url::Url;

const MAX_HTML_BYTES: u64 = 128 * 1024;
const MAX_HTML_ICON_URLS: usize = 4;
const MAX_BATCH_WORKERS: usize = 4;

/// 批量下载实时进度快照。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchProgress {
    pub done: usize,
    pub total: usize,
}

/// 批量下载完成汇总。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSummary {
    pub downloaded: usize,
    pub cached: usize,
    pub failed: usize,
    pub cancelled: bool,
}

struct BatchState {
    running: bool,
    cancel: bool,
    start_gen: u64,
    queue: VecDeque<String>,
    total: usize,
    done: usize,
    downloaded: usize,
    cached: usize,
    failed: usize,
    active_workers: usize,
    finished: Option<BatchSummary>,
}

impl BatchState {
    fn new() -> Self {
        Self {
            running: false,
            cancel: false,
            start_gen: 0,
            queue: VecDeque::new(),
            total: 0,
            done: 0,
            downloaded: 0,
            cached: 0,
            failed: 0,
            active_workers: 0,
            finished: None,
        }
    }
}

static BATCH: LazyLock<Mutex<BatchState>> = LazyLock::new(|| Mutex::new(BatchState::new()));

/// 从未删除条目中收集去重、排序且通过 SSRF 域名校验的站点主机名。
pub fn collect_vault_hosts(vault: &Vault) -> Vec<String> {
    let mut set = BTreeSet::new();
    for item in vault.items.iter().filter(|i| !i.deleted) {
        for url in &item.urls {
            if let Some(host) = super::extract_safe_host(url) {
                set.insert(host);
            }
        }
    }
    set.into_iter().collect()
}

/// 查询当前批量下载进度（未运行返回 `None`）。
pub fn batch_progress() -> Option<BatchProgress> {
    let st = BATCH.lock().unwrap_or_else(|p| p.into_inner());
    st.running.then_some(BatchProgress {
        done: st.done,
        total: st.total,
    })
}

/// 请求取消正在进行的批量下载（工作线程在当前请求完成后立即退出）。
pub fn cancel_batch() {
    let mut st = BATCH.lock().unwrap_or_else(|p| p.into_inner());
    if st.running {
        st.cancel = true;
        st.queue.clear();
    }
}

/// 一次性消费批量下载完成汇总（供工具栏弹出 Toast）。
pub fn take_batch_finished() -> Option<BatchSummary> {
    BATCH.lock().unwrap_or_else(|p| p.into_inner()).finished.take()
}

/// 启动批量下载（返回实际入队站点数；若已在运行或列表为空则返回 `0`）。
pub fn start_batch(hosts: Vec<String>, waker: Waker) -> usize {
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for raw in hosts {
        let h = raw.trim().to_ascii_lowercase();
        if !h.is_empty() && seen.insert(h.clone()) {
            unique.push(h);
        }
    }
    if unique.is_empty() {
        return 0;
    }

    let start_gen = {
        super::ENABLED.store(true, std::sync::atomic::Ordering::Release);
        let mut cache = super::CACHE.lock().unwrap_or_else(|p| p.into_inner());
        for host in &unique {
            if matches!(cache.entries.get(host), Some(super::CacheSlot::Missing(_))) {
                cache.entries.remove(host);
                cache.order.retain(|k| k != host);
            }
        }
        cache.clear_gen
    };

    let worker_count = {
        let mut st = BATCH.lock().unwrap_or_else(|p| p.into_inner());
        if st.running {
            return 0;
        }
        let total = unique.len();
        st.running = true;
        st.cancel = false;
        st.start_gen = start_gen;
        st.queue = unique.into_iter().collect();
        st.total = total;
        st.done = 0;
        st.downloaded = 0;
        st.cached = 0;
        st.failed = 0;
        st.finished = None;
        let n = total.min(MAX_BATCH_WORKERS);
        st.active_workers = n;
        n
    };

    let mut spawned = 0usize;
    for idx in 0..worker_count {
        let wk = waker.clone();
        if std::thread::Builder::new()
            .name(format!("keyvault-favbatch-{idx}"))
            .spawn(move || batch_worker(start_gen, wk))
            .is_ok()
        {
            spawned += 1;
        }
    }
    if spawned < worker_count {
        let unspawned = worker_count - spawned;
        let mut st = BATCH.lock().unwrap_or_else(|p| p.into_inner());
        st.active_workers = st.active_workers.saturating_sub(unspawned);
        if st.active_workers == 0 && st.running {
            st.running = false;
            st.queue.clear();
            st.finished = Some(BatchSummary {
                downloaded: st.downloaded,
                cached: st.cached,
                failed: st.failed,
                cancelled: true,
            });
            drop(st);
            waker.wake();
            return 0;
        }
    }
    waker.wake();
    worker_count
}

struct BatchWorkerGuard {
    waker: Waker,
}

impl Drop for BatchWorkerGuard {
    fn drop(&mut self) {
        let done = {
            let mut st = BATCH.lock().unwrap_or_else(|p| p.into_inner());
            st.active_workers = st.active_workers.saturating_sub(1);
            if st.active_workers == 0 && st.running {
                st.running = false;
                st.queue.clear();
                st.finished = Some(BatchSummary {
                    downloaded: st.downloaded,
                    cached: st.cached,
                    failed: st.failed,
                    cancelled: st.cancel,
                });
                true
            } else {
                false
            }
        };
        if done {
            self.waker.wake();
        }
    }
}

fn batch_worker(start_gen: u64, waker: Waker) {
    let _guard = BatchWorkerGuard { waker: waker.clone() };
    let dir = super::default_cache_dir();
    loop {
        let host = {
            let mut st = BATCH.lock().unwrap_or_else(|p| p.into_inner());
            if st.cancel || !super::is_live(start_gen) {
                st.cancel = true;
                st.queue.clear();
                return;
            }
            match st.queue.pop_front() {
                Some(h) => h,
                None => return,
            }
        };

        let cached_bmp = dir
            .as_deref()
            .and_then(|d| super::read_cached(d, &host, super::DISK_TTL));
        let (was_cached, fetched_ok) = if let Some(bmp) = cached_bmp {
            let mut cache = super::CACHE.lock().unwrap_or_else(|p| p.into_inner());
            if cache.clear_gen == start_gen {
                super::insert_slot(&mut cache, host.clone(), super::CacheSlot::Ready(std::sync::Arc::new(bmp)));
                super::EPOCH.fetch_add(1, std::sync::atomic::Ordering::Release);
            }
            (true, true)
        } else {
            match super::fetch_host_favicon(start_gen, &host) {
                Some((png_bytes, bmp)) => {
                    if super::is_live(start_gen)
                        && let Some(d) = dir.as_deref()
                    {
                        let _ = super::write_cached(d, &host, &png_bytes);
                    }
                    let mut cache = super::CACHE.lock().unwrap_or_else(|p| p.into_inner());
                    if cache.clear_gen == start_gen {
                        super::insert_slot(&mut cache, host.clone(), super::CacheSlot::Ready(std::sync::Arc::new(bmp)));
                        super::EPOCH.fetch_add(1, std::sync::atomic::Ordering::Release);
                    }
                    (false, true)
                }
                None => {
                    let mut cache = super::CACHE.lock().unwrap_or_else(|p| p.into_inner());
                    if cache.clear_gen == start_gen {
                        super::insert_slot(&mut cache, host.clone(), super::CacheSlot::Missing(std::time::Instant::now()));
                    }
                    crate::log_buf::record(crate::log_buf::LogLevel::Warn, "favicon", format!("批量抓取未找到图标: {host}"));
                    (false, false)
                }
            }
        };

        {
            let mut st = BATCH.lock().unwrap_or_else(|p| p.into_inner());
            st.done += 1;
            if was_cached {
                st.cached += 1;
            } else if fetched_ok {
                st.downloaded += 1;
            } else {
                st.failed += 1;
            }
        }
        waker.wake();
        // 轻微让步避免阻塞同机 DNS/TLS 瞬时并发上限。
        if !fetched_ok {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// 若 `host` 为子域名，则提取其可注册主域名作为回退目标（如 `app.fireworks.ai` → `fireworks.ai`）。
pub(super) fn parent_domain_of(host: &str) -> Option<String> {
    let apex = keyvault_core::url_match::registrable_domain(host)?;
    (apex != host).then_some(apex)
}

/// 经 SSRF 钉死客户端拉取首页 `<head>` 并解析 `<link rel="...icon...">` 候选地址。
pub(super) fn discover_html_icon_urls(start_gen: u64, host: &str) -> Vec<String> {
    let start_url = format!("https://{host}/");
    let Ok(mut current) = Url::parse(&start_url) else {
        return Vec::new();
    };
    for hop in 0..=super::MAX_REDIRECTS {
        if !super::is_live(start_gen) {
            return Vec::new();
        }
        let Some(client) = super::build_client_for_url(&current) else {
            return Vec::new();
        };
        let Ok(response) = client.get(current.as_str()).send() else {
            return Vec::new();
        };
        if response.status().is_redirection() {
            if hop >= super::MAX_REDIRECTS {
                return Vec::new();
            }
            let Some(loc) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Vec::new();
            };
            let Ok(next) = current.join(loc) else {
                return Vec::new();
            };
            current = next;
            continue;
        }
        if !response.status().is_success() {
            return Vec::new();
        }
        let Some(body) = super::read_prefix_body(response, MAX_HTML_BYTES) else {
            return Vec::new();
        };
        let html = String::from_utf8_lossy(&body);
        return parse_html_icon_links(&html, &current);
    }
    Vec::new()
}

/// 从 HTML 文本（截断至 `</head>`）提取最多 4 条非 SVG/data 的 HTTPS icon 候选链接。
fn parse_html_icon_links(html: &str, base: &Url) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let head_end = lower.find("</head>").unwrap_or(html.len());
    let head = &html[..head_end];
    let head_lower = &lower[..head_end];
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < head_lower.len() && out.len() < MAX_HTML_ICON_URLS {
        let Some(rel_pos) = head_lower[cursor..].find("<link") else {
            break;
        };
        let tag_start = cursor + rel_pos;
        let after_name = tag_start + 5;
        if head_lower
            .as_bytes()
            .get(after_name)
            .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>' && *b != b'/')
        {
            cursor = after_name;
            continue;
        }
        let Some(close_rel) = head[after_name..].find('>') else {
            break;
        };
        let tag = &head[after_name..after_name + close_rel];
        cursor = after_name + close_rel + 1;

        let Some(rel) = extract_attr(tag, "rel") else {
            continue;
        };
        let rel_lc = rel.to_ascii_lowercase();
        let is_icon = rel_lc
            .split_whitespace()
            .any(|tok| tok == "icon" || tok == "apple-touch-icon" || tok == "apple-touch-icon-precomposed");
        if !is_icon {
            continue;
        }
        let Some(href) = extract_attr(tag, "href") else {
            continue;
        };
        let href = href.trim();
        if href.is_empty() || href.to_ascii_lowercase().starts_with("data:") {
            continue;
        }
        let Ok(resolved) = base.join(href) else {
            continue;
        };
        if resolved.scheme() != "https" {
            continue;
        }
        if resolved.path().to_ascii_lowercase().ends_with(".svg") {
            continue;
        }
        let s = resolved.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

fn extract_attr(tag: &str, name: &str) -> Option<String> {
    let lc = tag.to_ascii_lowercase();
    let mut i = 0usize;
    let bytes = lc.as_bytes();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let key = &lc[key_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let val = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != quote {
                i += 1;
            }
            let v = &tag[val_start..i];
            if i < bytes.len() {
                i += 1;
            }
            v
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            &tag[val_start..i]
        };
        if key == name {
            return Some(val.replace("&amp;", "&"));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{ItemKind, LoginData, SecretString, VaultItem};

    #[test]
    fn html_link_icon_parser_resolves_relative_and_skips_svg_mask() {
        let html = r##"
            <html><head>
              <link rel="mask-icon" href="/safari.svg" color="#000">
              <link rel="icon" type="image/svg+xml" href="/logo.svg">
              <link rel="shortcut icon" href="/static/fav.ico?v=1">
              <link rel='apple-touch-icon' href='https://cdn.example.com/touch.png'>
              <link rel="icon" href="data:image/png;base64,AAAA">
              <link rel="icon" href="http://insecure.example.com/bad.png">
            </head><body>
              <link rel="icon" href="/outside-head.png">
            </body></html>
        "##;
        let base = Url::parse("https://app.fireworks.ai/dashboard").expect("base");
        let urls = parse_html_icon_links(html, &base);
        assert_eq!(
            urls,
            vec![
                "https://app.fireworks.ai/static/fav.ico?v=1".to_owned(),
                "https://cdn.example.com/touch.png".to_owned(),
            ]
        );
    }

    #[test]
    fn parent_domain_fallback_extracts_apex() {
        assert_eq!(parent_domain_of("app.fireworks.ai"), Some("fireworks.ai".to_owned()));
        assert_eq!(parent_domain_of("app.koofr.net"), Some("koofr.net".to_owned()));
        assert_eq!(parent_domain_of("fireworks.ai"), None);
    }

    #[test]
    fn collect_vault_hosts_deduplicates_and_skips_deleted_and_unsafe() {
        let mut vault = Vault::default();
        let now = chrono::Utc::now();
        let mk = |id: &str, url: &str, deleted: bool| VaultItem {
            id: id.to_owned(),
            account_id: "a".to_owned(),
            name: id.to_owned(),
            username: String::new(),
            password: SecretString::new(""),
            urls: vec![url.to_owned()],
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: ItemKind::Login(LoginData { app_hint: String::new() }),
            folder_id: None,
            favorite: false,
            deleted,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: now,
            updated_at: now,
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        };
        vault.items.push(mk("1", "https://app.fireworks.ai/login", false));
        vault.items.push(mk("2", "https://APP.FIREWORKS.AI/home", false));
        vault.items.push(mk("3", "https://app.koofr.net/signup", false));
        vault.items.push(mk("4", "https://deleted.example.com/", true));
        vault.items.push(mk("5", "http://127.0.0.1:8080/", false));
        assert_eq!(
            collect_vault_hosts(&vault),
            vec!["app.fireworks.ai".to_owned(), "app.koofr.net".to_owned()]
        );
    }
}

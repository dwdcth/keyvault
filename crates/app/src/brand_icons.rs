//! 内置品牌图标、预设徽章与条目级自定义图标存储（Wave C Track C4 / P2-20）。
//!
//! 解析优先级：`item.custom_icon` → 联网缓存 Favicon（仅开关启用）→ 内置品牌徽章。
//! 自定义图标保存在 `<vault_dir>/custom_icons/<sha256>.png`（Unix `0o600`），
//! 同时兼容 KDBX 导入的 `<vault_dir>/custom_icons/<uuid>.png`。

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use cpui::{Bitmap, Waker};
use keyvault_core::model::VaultItem;
use sha2::{Digest, Sha256};

use crate::app::KeyVaultApp;

/// 自定义图标上传上限（2 MiB）。
pub const MAX_CUSTOM_ICON_BYTES: usize = 2 * 1024 * 1024;
/// 源图宽高上限（防解压炸弹）。
const MAX_SOURCE_DIM: u32 = 4096;
/// 保存到磁盘的规范 PNG 边长（64×64）。
const SAVED_ICON_SIZE: u32 = 64;
/// 内存自定义图标缓存上限。
const MAX_CUSTOM_CACHE: usize = 128;

/// 预设徽章定义。
#[derive(Debug, Clone, Copy)]
pub struct PresetIcon {
    /// 持久化 ID（如 `"preset:key"`）。
    pub id: &'static str,
    /// 中文名。
    pub label: &'static str,
    /// 背景主色。
    pub color: u32,
}

/// 10 套内置预设图标。
pub const PRESET_ICONS: &[PresetIcon] = &[
    PresetIcon { id: "preset:key", label: "钥匙", color: 0xD97706 },
    PresetIcon { id: "preset:bank", label: "银行", color: 0x0F766E },
    PresetIcon { id: "preset:card", label: "卡片", color: 0x2563EB },
    PresetIcon { id: "preset:server", label: "服务器", color: 0x475569 },
    PresetIcon { id: "preset:cloud", label: "云端", color: 0x0284C7 },
    PresetIcon { id: "preset:mail", label: "邮箱", color: 0x4F46E5 },
    PresetIcon { id: "preset:shield", label: "盾牌", color: 0x16A34A },
    PresetIcon { id: "preset:code", label: "代码", color: 0x7C3AED },
    PresetIcon { id: "preset:wifi", label: "网络", color: 0x0891B2 },
    PresetIcon { id: "preset:globe", label: "站点", color: 0xE11D48 },
];

/// 内置主流服务品牌徽章（子域优先匹配，随后回退至 PSL 注册域）。
struct BrandSpec {
    domains: &'static [&'static str],
    label: &'static str,
    color: u32,
}

const BRAND_SPECS: &[BrandSpec] = &[
    BrandSpec { domains: &["weixin.qq.com", "wechat.com"], label: "WX", color: 0x07C160 },
    BrandSpec { domains: &["aws.amazon.com", "amazonaws.com", "amazon.com"], label: "AW", color: 0xFF9900 },
    BrandSpec { domains: &["github.com"], label: "GH", color: 0x24292F },
    BrandSpec { domains: &["google.com", "gmail.com", "youtube.com"], label: "G", color: 0x4285F4 },
    BrandSpec { domains: &["apple.com", "icloud.com"], label: "A", color: 0x1D1D1F },
    BrandSpec { domains: &["microsoft.com", "live.com", "outlook.com", "office.com"], label: "MS", color: 0x0078D4 },
    BrandSpec { domains: &["cloudflare.com"], label: "CF", color: 0xF38020 },
    BrandSpec { domains: &["gitlab.com"], label: "GL", color: 0xFC6D26 },
    BrandSpec { domains: &["discord.com", "discordapp.com"], label: "DC", color: 0x5865F2 },
    BrandSpec { domains: &["x.com", "twitter.com"], label: "X", color: 0x14171A },
    BrandSpec { domains: &["steampowered.com", "steamcommunity.com"], label: "ST", color: 0x1B2838 },
    BrandSpec { domains: &["stripe.com"], label: "S", color: 0x635BFF },
    BrandSpec { domains: &["openai.com", "chatgpt.com"], label: "OA", color: 0x10A37F },
    BrandSpec { domains: &["anthropic.com", "claude.ai"], label: "AN", color: 0xD97757 },
    BrandSpec { domains: &["bitwarden.com"], label: "BW", color: 0x175DDC },
    BrandSpec { domains: &["proton.me", "protonmail.com"], label: "PM", color: 0x6D4AFF },
    BrandSpec { domains: &["fastmail.com"], label: "FM", color: 0x2364AA },
    BrandSpec { domains: &["notion.so", "notion.site"], label: "N", color: 0x2F3437 },
    BrandSpec { domains: &["slack.com"], label: "SL", color: 0x4A154B },
    BrandSpec { domains: &["tailscale.com"], label: "TS", color: 0x2563EB },
    BrandSpec { domains: &["docker.com", "docker.io"], label: "DK", color: 0x2496ED },
    BrandSpec { domains: &["aliyun.com", "alibabacloud.com"], label: "AL", color: 0xFF6A00 },
    BrandSpec { domains: &["tencent.com", "qq.com", "qcloud.com"], label: "TC", color: 0x006EFF },
    BrandSpec { domains: &["baidu.com"], label: "BD", color: 0x2932E1 },
    BrandSpec { domains: &["bilibili.com"], label: "BL", color: 0xFB7299 },
    BrandSpec { domains: &["zhihu.com"], label: "ZH", color: 0x0084FF },
    BrandSpec { domains: &["taobao.com", "tmall.com"], label: "TB", color: 0xFF5000 },
    BrandSpec { domains: &["jd.com"], label: "JD", color: 0xE1251B },
    BrandSpec { domains: &["163.com", "126.com", "netease.com"], label: "163", color: 0xD43C33 },
    BrandSpec { domains: &["paypal.com"], label: "PP", color: 0x003087 },
    BrandSpec { domains: &["dropbox.com"], label: "DB", color: 0x0061FF },
    BrandSpec { domains: &["reddit.com"], label: "R", color: 0xFF4500 },
];

static BUILTIN_CACHE: LazyLock<Mutex<HashMap<String, Arc<Bitmap>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct CustomCache {
    map: HashMap<(PathBuf, String), Option<Arc<Bitmap>>>,
    order: VecDeque<(PathBuf, String)>,
}

static CUSTOM_CACHE: LazyLock<Mutex<CustomCache>> = LazyLock::new(|| {
    Mutex::new(CustomCache {
        map: HashMap::new(),
        order: VecDeque::new(),
    })
});

/// 锁定时释放自定义图标内存缓存（供 `app_security::lock_now` 可选调用）。
#[allow(dead_code)]
pub fn clear_on_lock() {
    let mut cache = CUSTOM_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.map.clear();
    cache.order.clear();
}

/// 保险库自定义图标目录（`<vault_dir>/custom_icons`）。
pub fn custom_icons_dir(vault_path: &Path) -> PathBuf {
    keyvault_core::kdbx::custom_icons_dir(vault_path)
}

/// 校验是否为合法 64 位小写十六进制 SHA-256 文件名（严防路径穿越）。
fn is_safe_sha256(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 解析条目的最终展示图标：自定义图标 → 联网缓存 Favicon → 内置品牌图标。
pub fn resolve_icon(app: &KeyVaultApp, item: &VaultItem, waker: Waker) -> Option<Arc<Bitmap>> {
    let vault_path = app
        .vault_file
        .as_ref()
        .map(|f| f.path.as_path())
        .unwrap_or(app.vault_path.as_path());
    if let Some(icon_id) = item.custom_icon.as_deref()
        && let Some(bmp) = resolve_custom_icon(vault_path, icon_id)
    {
        return Some(bmp);
    }
    if !item.deleted
        && let Some(url) = item.primary_url()
    {
        if let Some(bmp) = crate::favicons::get_or_queue(app.cfg.display.favicon_enabled, url, waker)
        {
            return Some(bmp);
        }
        return brand_icon_for_url(url);
    }
    None
}

/// 解析 `custom_icon` 字符串（支持 `preset:*` / `<sha256>` / `<uuid>`）。
pub fn resolve_custom_icon(vault_path: &Path, icon_id: &str) -> Option<Arc<Bitmap>> {
    let trimmed = icon_id.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(bmp) = preset_icon(trimmed) {
        return Some(bmp);
    }
    let dir = custom_icons_dir(vault_path);
    let key = (dir.clone(), trimmed.to_owned());
    {
        let cache = CUSTOM_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = cache.map.get(&key) {
            return entry.clone();
        }
    }
    let bytes = read_custom_icon_bytes(vault_path, trimmed);
    let bmp = bytes
        .and_then(|b| Bitmap::from_png(&b).ok())
        .map(Arc::new);
    let mut cache = CUSTOM_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if cache.map.len() >= MAX_CUSTOM_CACHE
        && let Some(oldest) = cache.order.pop_front()
    {
        cache.map.remove(&oldest);
    }
    cache.order.push_back(key.clone());
    cache.map.insert(key, bmp.clone());
    bmp
}

/// 返回预设徽章位图（32×32 RGBA，缓存复用）。
pub fn preset_icon(id: &str) -> Option<Arc<Bitmap>> {
    let spec = PRESET_ICONS.iter().find(|p| p.id == id)?;
    let mut cache = BUILTIN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(bmp) = cache.get(spec.id) {
        return Some(Arc::clone(bmp));
    }
    let rgba = render_preset_badge(spec.id, spec.color, 32);
    let bmp = Arc::new(Bitmap::from_rgba(32, 32, rgba)?);
    cache.insert(spec.id.to_owned(), Arc::clone(&bmp));
    Some(bmp)
}

/// 按 URL 匹配内置品牌徽章（先精确/子域，再 PSL 可注册域名）。
pub fn brand_icon_for_url(raw_url: &str) -> Option<Arc<Bitmap>> {
    let spec = match_brand_spec(raw_url)?;
    let key = format!("brand:{}", spec.domains[0]);
    let mut cache = BUILTIN_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(bmp) = cache.get(&key) {
        return Some(Arc::clone(bmp));
    }
    let rgba = render_monogram_badge(spec.label, spec.color, 32);
    let bmp = Arc::new(Bitmap::from_rgba(32, 32, rgba)?);
    cache.insert(key, Arc::clone(&bmp));
    Some(bmp)
}

fn match_brand_spec(raw_url: &str) -> Option<&'static BrandSpec> {
    let host = extract_host(raw_url)?;
    // 1) 精确或子域匹配（保证 weixin.qq.com 优先于 qq.com、aws.amazon.com 优先于 amazon.com）。
    for spec in BRAND_SPECS {
        for &d in spec.domains {
            if host == d || host.ends_with(&format!(".{d}")) {
                return Some(spec);
            }
        }
    }
    // 2) PSL 主域回退匹配。
    let apex = keyvault_core::url_match::registrable_domain(&host)?;
    BRAND_SPECS
        .iter()
        .find(|spec| spec.domains.contains(&apex.as_str()))
}

fn extract_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed)
        .or_else(|_| url::Url::parse(&format!("https://{trimmed}")))
        .ok()?;
    let host = parsed.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// 读取自定义图标原始 PNG 字节（供 UI 与 KDBX 导出复用）。
pub fn read_custom_icon_bytes(vault_path: &Path, icon_id: &str) -> Option<Vec<u8>> {
    let id = icon_id.trim();
    if let Some(spec) = PRESET_ICONS.iter().find(|p| p.id == id) {
        let rgba = render_preset_badge(spec.id, spec.color, SAVED_ICON_SIZE);
        return encode_rgba_png(SAVED_ICON_SIZE, SAVED_ICON_SIZE, &rgba);
    }
    let normalized = id.strip_prefix("sha256:").unwrap_or(id);
    if is_safe_sha256(normalized) {
        if let Some(bytes) = crate::respack_store::read_custom_icon(vault_path, normalized)
            && bytes.len() <= MAX_CUSTOM_ICON_BYTES
        {
            return Some(bytes);
        }
        let path = custom_icons_dir(vault_path).join(format!("{normalized}.png"));
        let meta = fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() as usize > MAX_CUSTOM_ICON_BYTES {
            return None;
        }
        return fs::read(&path).ok();
    }
    if uuid::Uuid::parse_str(id).is_ok() {
        if let Some(bytes) = crate::respack_store::read_custom_icon(vault_path, id)
            && bytes.len() <= MAX_CUSTOM_ICON_BYTES
        {
            return Some(bytes);
        }
        return keyvault_core::kdbx::IconSource::for_vault(vault_path).read(id);
    }
    None
}

/// 导入本地图片（PNG / BMP / ICO），等比缩放居中到 64×64 PNG 并按 SHA-256 原子落盘（`0o600`）。
pub fn import_custom_icon(vault_path: &Path, src_path: &Path) -> Result<String, String> {
    let meta = fs::metadata(src_path).map_err(|e| format!("读取图片信息失败：{e}"))?;
    if !meta.is_file() {
        return Err("请选择普通图片文件".to_owned());
    }
    if meta.len() == 0 || meta.len() as usize > MAX_CUSTOM_ICON_BYTES {
        return Err("图标文件大小须在 1 B ～ 2 MiB 之间".to_owned());
    }
    let bytes = fs::read(src_path).map_err(|e| format!("读取图片失败：{e}"))?;
    let (w, h, rgba) = decode_icon_image(&bytes)?;
    let canvas = fit_into_square_rgba(w, h, &rgba, SAVED_ICON_SIZE);
    let png_bytes = encode_rgba_png(SAVED_ICON_SIZE, SAVED_ICON_SIZE, &canvas)
        .ok_or_else(|| "PNG 编码失败".to_owned())?;
    let sha = hex::encode(Sha256::digest(&png_bytes));
    let dir = custom_icons_dir(vault_path);
    match crate::respack_store::write_custom_icon(vault_path, &sha, &png_bytes) {
        Some(Ok(())) => {}
        Some(Err(e)) => return Err(format!("保存图标失败：{e}")),
        None => write_private_icon(&dir, &sha, &png_bytes).map_err(|e| format!("保存图标失败：{e}"))?,
    }
    // 失效可能存在的同键缓存负结果。
    let mut cache = CUSTOM_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    cache.map.remove(&(dir, sha.clone()));
    Ok(sha)
}

fn decode_icon_image(bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    use crate::views::vault::attachments_preview as pv;
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return pv::decode_png_rgba(bytes, MAX_SOURCE_DIM)
            .ok_or_else(|| "PNG 无效或尺寸超出 4096×4096 上限".to_owned());
    }
    if bytes.starts_with(b"BM") {
        return pv::decode_bmp_file_rgba(bytes, MAX_SOURCE_DIM)
            .ok_or_else(|| "仅支持未压缩 24/32 位 BMP 且尺寸 ≤ 4096×4096".to_owned());
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return pv::decode_ico_rgba(bytes, MAX_SOURCE_DIM)
            .ok_or_else(|| "ICO 解码失败或尺寸超出上限".to_owned());
    }
    Err("当前仅支持 PNG / BMP / ICO 格式图标".to_owned())
}

fn write_private_icon(dir: &Path, sha: &str, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    let target = dir.join(format!("{sha}.png"));
    if target.is_file() {
        return Ok(());
    }
    let tmp = dir.join(format!("{}.{}.tmp", sha, std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &target)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn encode_rgba_png(w: u32, h: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(out)
}

/// 等比居中缩放到 `size × size` 透明 RGBA 画布。
fn fit_into_square_rgba(w: u32, h: u32, rgba: &[u8], size: u32) -> Vec<u8> {
    let mut canvas = vec![0u8; (size * size * 4) as usize];
    if w == 0 || h == 0 {
        return canvas;
    }
    let scale = (size as f32 / w as f32).min(size as f32 / h as f32);
    let tw = ((w as f32 * scale).round() as u32).clamp(1, size);
    let th = ((h as f32 * scale).round() as u32).clamp(1, size);
    let ox = (size - tw) / 2;
    let oy = (size - th) / 2;
    for dy in 0..th as usize {
        let y0 = (dy * h as usize) / th as usize;
        let y1 = (((dy + 1) * h as usize).div_ceil(th as usize)).max(y0 + 1).min(h as usize);
        for dx in 0..tw as usize {
            let x0 = (dx * w as usize) / tw as usize;
            let x1 = (((dx + 1) * w as usize).div_ceil(tw as usize)).max(x0 + 1).min(w as usize);
            let (mut r, mut g, mut b, mut a, mut n) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let s = (sy * w as usize + sx) * 4;
                    let pa = u64::from(rgba[s + 3]);
                    r += u64::from(rgba[s]) * pa;
                    g += u64::from(rgba[s + 1]) * pa;
                    b += u64::from(rgba[s + 2]) * pa;
                    a += pa;
                    n += 1;
                }
            }
            let d = ((oy as usize + dy) * size as usize + ox as usize + dx) * 4;
            if let (Some(rc), Some(gc), Some(bc)) = (r.checked_div(a), g.checked_div(a), b.checked_div(a)) {
                canvas[d] = rc as u8;
                canvas[d + 1] = gc as u8;
                canvas[d + 2] = bc as u8;
            }
            canvas[d + 3] = (a / n.max(1)) as u8;
        }
    }
    canvas
}

// ===== 纯 CPU 圆角徽章绘制（品牌字母 + 预设几何符号）=====

fn rounded_badge_base(color: u32, size: u32) -> Vec<u8> {
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let rad = s * 0.22;
    let half = s * 0.5;
    let br = ((color >> 16) & 0xff) as f32;
    let bg = ((color >> 8) & 0xff) as f32;
    let bb = (color & 0xff) as f32;
    for y in 0..size {
        let t = y as f32 / (s - 1.0).max(1.0);
        let shade = 1.08 - t * 0.20;
        for x in 0..size {
            let px = x as f32 + 0.5 - half;
            let py = y as f32 + 0.5 - half;
            let qx = px.abs() - (half - rad);
            let qy = py.abs() - (half - rad);
            let dist = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - rad;
            let alpha = (0.5 - dist).clamp(0.0, 1.0);
            if alpha <= 0.0 {
                continue;
            }
            let rim = if dist > -1.2 && y < size / 2 { 18.0 } else { 0.0 };
            let i = ((y * size + x) * 4) as usize;
            rgba[i] = (br * shade + rim).clamp(0.0, 255.0) as u8;
            rgba[i + 1] = (bg * shade + rim).clamp(0.0, 255.0) as u8;
            rgba[i + 2] = (bb * shade + rim).clamp(0.0, 255.0) as u8;
            rgba[i + 3] = (alpha * 255.0) as u8;
        }
    }
    rgba
}

fn blend_white(rgba: &mut [u8], size: u32, x: i32, y: i32, alpha: f32) {
    if x < 0 || y < 0 || x >= size as i32 || y >= size as i32 {
        return;
    }
    let i = ((y as u32 * size + x as u32) * 4) as usize;
    let a = alpha.clamp(0.0, 1.0);
    for ch in 0..3 {
        let cur = rgba[i + ch] as f32;
        rgba[i + ch] = (cur * (1.0 - a) + 255.0 * a).clamp(0.0, 255.0) as u8;
    }
}

fn fill_rect_norm(rgba: &mut [u8], size: u32, x0: f32, y0: f32, x1: f32, y1: f32) {
    let s = size as f32;
    let ix0 = (x0 * s).floor() as i32;
    let iy0 = (y0 * s).floor() as i32;
    let ix1 = (x1 * s).ceil() as i32;
    let iy1 = (y1 * s).ceil() as i32;
    for y in iy0..iy1 {
        for x in ix0..ix1 {
            blend_white(rgba, size, x, y, 0.96);
        }
    }
}

fn render_monogram_badge(label: &str, color: u32, size: u32) -> Vec<u8> {
    let mut rgba = rounded_badge_base(color, size);
    let chars: Vec<char> = label.chars().collect();
    if chars.is_empty() {
        return rgba;
    }
    let cell = if chars.len() >= 3 {
        ((size as f32 * 0.048).round() as i32).max(1)
    } else if chars.len() == 2 {
        ((size as f32 * 0.068).round() as i32).max(1)
    } else {
        ((size as f32 * 0.092).round() as i32).max(1)
    };
    let gap = (cell / 2).max(1);
    let total_w = chars.len() as i32 * 5 * cell + (chars.len() as i32 - 1) * gap;
    let total_h = 7 * cell;
    let start_x = (size as i32 - total_w) / 2;
    let start_y = (size as i32 - total_h) / 2;
    for (ci, ch) in chars.iter().enumerate() {
        let rows = glyph_5x7(*ch);
        let ox = start_x + ci as i32 * (5 * cell + gap);
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits & (1 << (4 - rx))) != 0 {
                    for py in 0..cell {
                        for px in 0..cell {
                            blend_white(&mut rgba, size, ox + rx * cell + px, start_y + ry as i32 * cell + py, 0.97);
                        }
                    }
                }
            }
        }
    }
    rgba
}

fn render_preset_badge(id: &str, color: u32, size: u32) -> Vec<u8> {
    let mut rgba = rounded_badge_base(color, size);
    match id {
        "preset:key" => {
            fill_rect_norm(&mut rgba, size, 0.22, 0.42, 0.46, 0.62);
            fill_rect_norm(&mut rgba, size, 0.44, 0.49, 0.78, 0.55);
            fill_rect_norm(&mut rgba, size, 0.66, 0.55, 0.72, 0.66);
        }
        "preset:bank" => {
            fill_rect_norm(&mut rgba, size, 0.20, 0.28, 0.80, 0.36);
            for cx in [0.26, 0.46, 0.66] {
                fill_rect_norm(&mut rgba, size, cx, 0.40, cx + 0.08, 0.68);
            }
            fill_rect_norm(&mut rgba, size, 0.20, 0.71, 0.80, 0.78);
        }
        "preset:card" => {
            fill_rect_norm(&mut rgba, size, 0.18, 0.28, 0.82, 0.40);
            fill_rect_norm(&mut rgba, size, 0.18, 0.48, 0.82, 0.72);
        }
        "preset:server" => {
            fill_rect_norm(&mut rgba, size, 0.22, 0.24, 0.78, 0.38);
            fill_rect_norm(&mut rgba, size, 0.22, 0.44, 0.78, 0.58);
            fill_rect_norm(&mut rgba, size, 0.22, 0.64, 0.78, 0.78);
        }
        "preset:cloud" => {
            fill_rect_norm(&mut rgba, size, 0.26, 0.44, 0.74, 0.66);
            fill_rect_norm(&mut rgba, size, 0.34, 0.32, 0.62, 0.46);
        }
        "preset:mail" => {
            fill_rect_norm(&mut rgba, size, 0.18, 0.30, 0.82, 0.70);
            let s = size as f32;
            for step in 0..16 {
                let u = step as f32 / 15.0;
                let lx = ((0.20 + u * 0.30) * s) as i32;
                let rx = ((0.80 - u * 0.30) * s) as i32;
                let y = ((0.34 + u * 0.20) * s) as i32;
                let i1 = ((y.max(0) as u32 * size + lx.max(0) as u32) * 4) as usize;
                let i2 = ((y.max(0) as u32 * size + rx.max(0) as u32) * 4) as usize;
                for idx in [i1, i2] {
                    if idx + 2 < rgba.len() {
                        rgba[idx] = ((color >> 16) & 0xff) as u8;
                        rgba[idx + 1] = ((color >> 8) & 0xff) as u8;
                        rgba[idx + 2] = (color & 0xff) as u8;
                    }
                }
            }
        }
        "preset:shield" => {
            fill_rect_norm(&mut rgba, size, 0.26, 0.22, 0.74, 0.50);
            fill_rect_norm(&mut rgba, size, 0.32, 0.50, 0.68, 0.64);
            fill_rect_norm(&mut rgba, size, 0.40, 0.64, 0.60, 0.78);
        }
        "preset:code" => {
            fill_rect_norm(&mut rgba, size, 0.22, 0.46, 0.34, 0.54);
            fill_rect_norm(&mut rgba, size, 0.66, 0.46, 0.78, 0.54);
            fill_rect_norm(&mut rgba, size, 0.46, 0.28, 0.54, 0.72);
        }
        "preset:wifi" => {
            fill_rect_norm(&mut rgba, size, 0.22, 0.32, 0.78, 0.40);
            fill_rect_norm(&mut rgba, size, 0.32, 0.48, 0.68, 0.56);
            fill_rect_norm(&mut rgba, size, 0.44, 0.64, 0.56, 0.74);
        }
        _ => {
            fill_rect_norm(&mut rgba, size, 0.32, 0.22, 0.68, 0.78);
            fill_rect_norm(&mut rgba, size, 0.22, 0.32, 0.78, 0.68);
        }
    }
    rgba
}

/// 精简 5×7 大写字母/数字位图字体（仅覆盖品牌徽章字符集）。
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '6' => [0x0E, 0x10, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        _ => [0x1F, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1F],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_matching_prefers_subdomain_and_falls_back_to_psl() {
        assert_eq!(match_brand_spec("https://github.com/login").unwrap().label, "GH");
        assert_eq!(match_brand_spec("https://gist.github.com").unwrap().label, "GH");
        assert_eq!(match_brand_spec("https://aws.amazon.com/console").unwrap().label, "AW");
        assert_eq!(match_brand_spec("https://weixin.qq.com/").unwrap().label, "WX");
        assert_eq!(match_brand_spec("https://app.cloudflare.com").unwrap().label, "CF");
        assert!(match_brand_spec("https://unknown-local.example").is_none());
        let bmp = brand_icon_for_url("https://github.com").unwrap();
        assert_eq!(bmp.size(), (32, 32));
    }

    #[test]
    fn presets_render_and_export_png() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.kvlt");
        assert_eq!(PRESET_ICONS.len(), 10);
        for p in PRESET_ICONS {
            assert_eq!(preset_icon(p.id).unwrap().size(), (32, 32));
            let bytes = read_custom_icon_bytes(&vault_path, p.id).unwrap();
            assert!(bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
    }

    #[test]
    fn import_custom_icon_resizes_saves_0600_and_blocks_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("vault.kvlt");
        let src = dir.path().join("wide.png");
        let rgba = vec![0xCCu8; 120 * 60 * 4];
        let png = encode_rgba_png(120, 60, &rgba).unwrap();
        fs::write(&src, png).unwrap();

        let sha = import_custom_icon(&vault_path, &src).expect("import ok");
        assert!(is_safe_sha256(&sha));
        let saved_path = custom_icons_dir(&vault_path).join(format!("{sha}.png"));
        assert!(saved_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&saved_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let bmp = resolve_custom_icon(&vault_path, &sha).unwrap();
        assert_eq!(bmp.size(), (64, 64));
        assert!(read_custom_icon_bytes(&vault_path, "../evil").is_none());
        assert!(read_custom_icon_bytes(&vault_path, "not-a-hash").is_none());
    }

    #[test]
    fn resolve_icon_prioritizes_custom_over_brand() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        app.cfg.display.favicon_enabled = false;
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        {
            let it = app.item_mut(&id).unwrap();
            it.urls = vec!["https://github.com".to_owned()];
            it.custom_icon = None;
        }
        let it = app.item(Some(&id)).unwrap().clone();
        let brand = resolve_icon(&app, &it, Waker::new(|| {})).unwrap();
        let mut with_custom = it;
        with_custom.custom_icon = Some("preset:shield".to_owned());
        let custom = resolve_icon(&app, &with_custom, Waker::new(|| {})).unwrap();
        assert_ne!(brand.rgba(), custom.rgba());
    }
}

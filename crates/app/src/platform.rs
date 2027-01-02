//! 桌面平台集成：`APP_ID` 对齐、托盘图标与菜单、全局热键归一化、剪贴板写入、
//! 系统通知与外部工具探测。
//!
//! Wayland 铁律：`Tray::new(APP_ID)` / `GlobalShortcuts::new(APP_ID)` /
//! `Options::app_id(APP_ID)` / `SingleInstance::acquire(APP_ID)` 必须与
//! `~/.local/share/applications/keyvault.desktop` 完全一致，否则 Portal 热键注册
//! 返回 `Rejected`。

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cpui::Bitmap;
use cpui_desktop::{TrayItem, TrayMenu};

/// 应用标识（与 `.desktop` 文件名、Portal 注册、单实例锁全部对齐）。
pub const APP_ID: &str = "keyvault";

/// 应用英文内部名（保持与包名 / 协议 / Windows 注册表值一致）。
pub const APP_NAME: &str = "KeyVault";

/// 当前语言下的应用显示名（中文「玄钥」，英文「KeyVault」）。
#[inline]
pub fn app_display_name() -> &'static str {
    crate::i18n::tr("玄钥")
}

/// 应用版本号。
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// `.desktop` 文件是否已安装（热键 Portal 依赖）。
pub fn desktop_file_installed() -> bool {
    let home = std::env::var("HOME").unwrap_or_default();
    let path = std::path::Path::new(&home)
        .join(".local/share/applications")
        .join("keyvault.desktop");
    path.is_file()
}

/// 把用户输入的热键串归一化为 CPUI `Shortcut::parse` 可接受的连字符串格式。
///
/// 规则：`+` 与 `-` 均可作为分隔符；`control/command/cmd/meta → ctrl/super`、
/// `option → alt`；末段为键名小写。返回归一化串（如 `ctrl-alt-k`）。
pub fn normalize_hotkey(raw: &str) -> Option<String> {
    parse_shortcut(raw).map(|shortcut| {
        // 用 Shortcut 的 Display 输出权威格式。
        shortcut.to_string().to_ascii_lowercase()
    })
}

/// 解析热键字符串为 `Shortcut`（CPUI 用 `-` 连接）。
pub fn parse_shortcut(raw: &str) -> Option<cpui::Shortcut> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = if trimmed.contains('+') {
        trimmed.split('+').map(str::trim).collect()
    } else {
        trimmed.split('-').map(str::trim).collect()
    };
    if parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    let last = parts.len() - 1;
    let mut norm = Vec::with_capacity(parts.len());
    for (i, seg) in parts.iter().enumerate() {
        let lower = seg.to_ascii_lowercase();
        if i < last {
            let mapped = match lower.as_str() {
                "control" | "ctrl" => "ctrl",
                "command" | "cmd" | "meta" => "super",
                "super" | "win" | "windows" => "super",
                "option" | "alt" | "altgr" => "alt",
                "shift" => "shift",
                "mod" => "mod",
                _ => return None,
            };
            norm.push(mapped.to_string());
        } else {
            norm.push(lower);
        }
    }
    cpui::Shortcut::parse(&norm.join("-"))
}

/// 热键的人类可读显示（`ctrl-alt-k` → `Ctrl+Alt+K`）。
pub fn shortcut_display(raw: &str) -> String {
    raw.split(['-', '+'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|part| {
            let lower = part.to_ascii_lowercase();
            match lower.as_str() {
                "ctrl" | "control" => "Ctrl".to_owned(),
                "alt" | "option" => "Alt".to_owned(),
                "shift" => "Shift".to_owned(),
                "super" | "cmd" | "command" | "meta" => "Super".to_owned(),
                // 键名（字母 / F1-F12 / 方向键等）统一大写展示。
                other => other.to_uppercase(),
            }
        })
        .collect::<Vec<_>>()
        .join("+")
}

/// 构建托盘图标：64×64 中式横梁铜锁（青瓷天青底 + 古金拱梁 + 横锁身 + 丁字竖孔），
/// 纯 Rust 像素 SDF 光栅化（带抗锯齿，零外部依赖）。
pub fn tray_icon() -> Option<Bitmap> {
    const SIZE: u32 = 64;
    let mut rgba = vec![0_u8; (SIZE * SIZE * 4) as usize];
    let scale = SIZE as f32;
    let aa = 2.6 / scale;

    let cov = |d: f32| -> f32 { (0.5 - d / aa).clamp(0.0, 1.0) };
    let lerp = |a: f32, b: f32, t: f32| a + (b - a) * t;
    let blend = |dst: &mut [f32; 4], r: f32, g: f32, b: f32, a: f32| {
        let sa = a.clamp(0.0, 1.0);
        let out_a = sa + dst[3] * (1.0 - sa);
        if out_a > 1e-6 {
            dst[0] = (r * sa + dst[0] * dst[3] * (1.0 - sa)) / out_a;
            dst[1] = (g * sa + dst[1] * dst[3] * (1.0 - sa)) / out_a;
            dst[2] = (b * sa + dst[2] * dst[3] * (1.0 - sa)) / out_a;
            dst[3] = out_a;
        }
    };

    for y in 0..SIZE {
        for x in 0..SIZE {
            // 归一化坐标 [-1, 1]。
            let nx = (x as f32 + 0.5) / scale * 2.0 - 1.0;
            let ny = (y as f32 + 0.5) / scale * 2.0 - 1.0;
            let mut px = [0.0_f32; 4];

            // 1. 青瓷天青圆角方底 + 浅青瓷细边（亮/暗菜单栏均清晰）。
            let outer = sd_round_box(nx, ny, 0.94, 0.94, 0.42);
            let outer_a = cov(outer);
            if outer_a > 0.0 {
                let diag = ((nx + ny + 2.0) * 0.25).clamp(0.0, 1.0);
                // 外缘温润青瓷描边。
                blend(
                    &mut px,
                    lerp(0.82, 0.44, diag),
                    lerp(0.93, 0.74, diag),
                    lerp(0.90, 0.69, diag),
                    outer_a * 0.92,
                );
                // 内层宋代青瓷天青渐变底（#ECFCF9 → #87DBD0）。
                let inner = sd_round_box(nx, ny, 0.88, 0.88, 0.37);
                let inner_a = cov(inner);
                if inner_a > 0.0 {
                    blend(
                        &mut px,
                        lerp(0.925, 0.529, diag),
                        lerp(0.988, 0.859, diag),
                        lerp(0.976, 0.816, diag),
                        inner_a,
                    );
                }
            }

            // 2. 顶部宽拱锁梁（半圆弧 + 双肩竖柱，SDF 精确描边）。
            let shackle_d = chinese_shackle_distance(nx, ny);
            let sh_outline = cov(shackle_d - 0.112);
            if sh_outline > 0.0 {
                blend(&mut px, 0.32, 0.19, 0.05, sh_outline);
            }
            let sh_fill = cov(shackle_d - 0.082);
            if sh_fill > 0.0 {
                let hi = ((-ny - 0.36) * 2.4).clamp(0.0, 1.0);
                blend(
                    &mut px,
                    lerp(0.82, 0.98, hi),
                    lerp(0.62, 0.88, hi),
                    lerp(0.26, 0.56, hi),
                    sh_fill,
                );
            }

            // 3. 锁梁肩座铜箍。
            for sx in [-0.49_f32, 0.49_f32] {
                let collar = sd_round_box(nx - sx, ny + 0.10, 0.115, 0.075, 0.03);
                let ca = cov(collar);
                if ca > 0.0 {
                    blend(&mut px, 0.86, 0.67, 0.32, ca);
                }
            }

            // 4. 横梁铜锁主体（含投影 + 暗铜包边 + 中央亮金匾面）。
            let shadow = sd_round_box(nx - 0.02, ny - 0.33, 0.72, 0.335, 0.12);
            let sha = cov(shadow);
            if sha > 0.0 {
                blend(&mut px, 0.08, 0.33, 0.31, sha * 0.32);
            }
            let body_out = sd_round_box(nx, ny - 0.27, 0.745, 0.36, 0.13);
            let boa = cov(body_out);
            if boa > 0.0 {
                blend(&mut px, 0.31, 0.18, 0.04, boa);
            }
            let body = sd_round_box(nx, ny - 0.27, 0.71, 0.325, 0.11);
            let ba = cov(body);
            if ba > 0.0 {
                let vt = ((ny - (0.27 - 0.325)) / 0.65).clamp(0.0, 1.0);
                // 两侧暗铜包边。
                if nx.abs() > 0.54 {
                    blend(
                        &mut px,
                        lerp(0.73, 0.48, vt),
                        lerp(0.51, 0.30, vt),
                        lerp(0.18, 0.08, vt),
                        ba,
                    );
                } else if nx.abs() < 0.41 && (ny - 0.27).abs() < 0.235 {
                    // 中央如意亮金匾面。
                    blend(
                        &mut px,
                        lerp(0.98, 0.76, vt),
                        lerp(0.89, 0.54, vt),
                        lerp(0.62, 0.18, vt),
                        ba,
                    );
                } else {
                    blend(
                        &mut px,
                        lerp(0.96, 0.60, vt),
                        lerp(0.85, 0.39, vt),
                        lerp(0.53, 0.12, vt),
                        ba,
                    );
                }
            }

            // 5. 中式丁字竖锁孔（高对比深漆褐）。
            let bar = sd_round_box(nx, ny - 0.18, 0.155, 0.045, 0.032);
            let stem = sd_round_box(nx, ny - 0.31, 0.058, 0.125, 0.036);
            let hole_a = cov(bar.min(stem));
            if hole_a > 0.0 {
                blend(&mut px, 0.13, 0.07, 0.03, hole_a);
            }

            let idx = ((y * SIZE + x) * 4) as usize;
            rgba[idx] = (px[0].clamp(0.0, 1.0) * 255.0) as u8;
            rgba[idx + 1] = (px[1].clamp(0.0, 1.0) * 255.0) as u8;
            rgba[idx + 2] = (px[2].clamp(0.0, 1.0) * 255.0) as u8;
            rgba[idx + 3] = (px[3].clamp(0.0, 1.0) * 255.0) as u8;
        }
    }
    Bitmap::from_rgba(SIZE, SIZE, rgba)
}

/// 圆角矩形 SDF（中心在原点，半宽 `bx` / 半高 `by` / 圆角 `r`）。
fn sd_round_box(x: f32, y: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = x.abs() - bx + r;
    let qy = y.abs() - by + r;
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

/// 中式宽拱锁梁中心线距离（椭圆顶部弧 + 左右竖柱）。
fn chinese_shackle_distance(nx: f32, ny: f32) -> f32 {
    let sx = 0.49_f32;
    let shoulder_y = -0.27_f32;
    let base_y = -0.02_f32;
    if ny >= shoulder_y {
        // 左右竖直柱段。
        let dx = nx.abs() - sx;
        let dy = (ny - base_y).max(0.0);
        dx.hypot(dy)
    } else {
        // 顶部宽拱（横向半轴 0.49、纵向半轴 0.30，用分段折线采样保持零三角函数误差）。
        let mut best = f32::MAX;
        let steps = 16;
        for i in 0..steps {
            let t0 = std::f32::consts::PI * (i as f32 / steps as f32);
            let t1 = std::f32::consts::PI * ((i + 1) as f32 / steps as f32);
            let p0 = (sx * t0.cos(), shoulder_y - 0.30 * t0.sin());
            let p1 = (sx * t1.cos(), shoulder_y - 0.30 * t1.sin());
            let vx = p1.0 - p0.0;
            let vy = p1.1 - p0.1;
            let t = (((nx - p0.0) * vx + (ny - p0.1) * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
            let d = (nx - (p0.0 + vx * t)).hypot(ny - (p0.1 + vy * t));
            if d < best {
                best = d;
            }
        }
        best
    }
}

/// 构建托盘菜单（锁定态与勾选态由运行时状态传入）。
pub fn build_tray_menu(locked: bool, close_to_tray: bool) -> TrayMenu {
    let open_label = if locked {
        crate::i18n::tr("解锁主窗")
    } else {
        crate::i18n::tr("打开玄钥")
    };
    TrayMenu::new()
        .item(TrayItem::new("open", open_label))
        .item(
            TrayItem::new(
                "lock",
                if locked {
                    crate::i18n::tr("已锁定")
                } else {
                    crate::i18n::tr("立即锁定")
                },
            )
            .disabled(locked),
        )
        .item(TrayItem::new("close_to_tray", crate::i18n::tr("关闭时驻留托盘")).checked(close_to_tray))
        .separator()
        .item(TrayItem::new("quit", crate::i18n::tr("完全退出玄钥")))
}

/// 剪贴板持久单例（Wave 8）：Wayland data-control 连接只建立一次复用——
/// 此前每次复制 / 清空都 `Clipboard::new()`，在连接异常的环境里每帧
/// 构造失败还会反复重建。失败时丢弃实例，下次调用再试。
static CLIPBOARD: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);

/// 取剪贴板单例锁（中毒恢复：剪贴板不值得拖垮调用方）。
fn lock_clipboard() -> std::sync::MutexGuard<'static, Option<arboard::Clipboard>> {
    CLIPBOARD.lock().unwrap_or_else(|e| e.into_inner())
}

/// 同步写剪贴板文本（Wayland data-control，arboard）。
pub fn copy_text(text: &str) -> bool {
    let mut guard = lock_clipboard();
    if guard.is_none() {
        *guard = arboard::Clipboard::new().ok();
    }
    match guard.as_mut() {
        Some(clipboard) => {
            let ok = clipboard.set_text(text.to_owned()).is_ok();
            if !ok {
                *guard = None; // 会话失效：下次调用重建连接。
            }
            ok
        }
        None => false,
    }
}

/// 清空剪贴板（Wayland data-control 下写入空串即清空）。
pub fn clear_clipboard() {
    let mut guard = lock_clipboard();
    if guard.is_none() {
        *guard = arboard::Clipboard::new().ok();
    }
    if let Some(clipboard) = guard.as_mut()
        && clipboard.set_text(String::new()).is_err() {
            *guard = None;
        }
}

/// 探测外部工具：`PATH`（经 `std::env::split_paths`，平台分隔符正确）+
/// 常见安装目录中的**可执行文件**，返回首个命中路径。
///
/// Wave 8 跨平台修正：家目录优先 `USERPROFILE`（Windows）回退 `HOME`；
/// Unix 候选必须带任一可执行位（`0o111`），普通文件不再误判为可执行。
pub fn probe_tool(names: &[&str]) -> Option<String> {
    probe_in_dirs(&probe_search_dirs(), names)
}

/// 组装搜索目录：`PATH` 各项 + 家目录下的常见安装位 + 系统目录。
fn probe_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    if let Some(home) = home {
        for sub in [".cargo/bin", ".local/bin", ".nvm/versions/node/current/bin"] {
            dirs.push(home.join(sub));
        }
    }
    for system in ["/usr/local/bin", "/usr/bin", "/bin"] {
        dirs.push(PathBuf::from(system));
    }
    dirs
}

/// 在给定目录列表中探测可执行文件（纯函数：目录列表显式传入，可单测）。
fn probe_in_dirs(dirs: &[PathBuf], names: &[&str]) -> Option<String> {
    for dir in dirs {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Unix：存在且带任一可执行位（owner / group / other 任一 `x`）。
#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

/// 非 Unix：可执行性由文件存在性近似（Windows 无 Unix 权限位）。
#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// 校验工具路径：存在且为可执行文件。
pub fn tool_status(path: &str) -> bool {
    if path.trim().is_empty() {
        return false;
    }
    std::path::Path::new(path.trim()).is_file()
}

/// 发送系统通知（`cpui-notify`）。同名通知互相替换，不堆积。
pub fn notify(notifications: &cpui_notify::Notifications, title: &str, body: &str) {
    use cpui_notify::Notification;
    let _ = notifications.send(
        format!("keyvault-{title}"),
        Notification::new(title).body(body),
    );
}

/// 若可执行文件位于 `<Name>.app/Contents/MacOS/<bin>` 内，返回外层 `.app` 路径。
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn macos_app_bundle_for(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name() != Some(std::ffi::OsStr::new("MacOS")) {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name() != Some(std::ffi::OsStr::new("Contents")) {
        return None;
    }
    let bundle_dir = contents_dir.parent()?;
    (bundle_dir.extension() == Some(std::ffi::OsStr::new("app")))
        .then(|| bundle_dir.to_path_buf())
}

/// 在 macOS 上动态切换 Dock 图标显示状态（`Regular = 0` / `Accessory = 1`）。
///
/// 仅在策略变化时调用 `setActivationPolicy:`，避免无意义 AppKit 调用；
/// 其他平台为空操作。
pub fn set_dock_visible(visible: bool) {
    #[cfg(target_os = "macos")]
    {
        use objc2::runtime::{AnyObject, Bool};
        use objc2::{class, msg_send};

        let target: isize = if visible { 0 } else { 1 };
        // SAFETY: 仅在主事件循环调用公开 AppKit 接口。
        unsafe {
            let ns_app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
            if ns_app.is_null() {
                return;
            }
            let current: isize = msg_send![ns_app, activationPolicy];
            if current != target {
                let _: Bool = msg_send![ns_app, setActivationPolicy: target];
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = visible;
    }
}

/// 强制将应用前置激活（macOS 14+/15+ 协作式激活策略下绕过 `NSApp.activate`
/// 被后台策略忽略的问题；其余平台为 no-op，已由 `focus_window_with_token` 处理）。
pub fn activate_app_foreground() {
    #[cfg(target_os = "macos")]
    {
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{SystemTime, UNIX_EPOCH};

        use objc2::runtime::{AnyObject, Bool};
        use objc2::{class, msg_send};

        static LAST_OPEN_SECS: AtomicU64 = AtomicU64::new(0);

        // SAFETY: 在主线程调用公开 AppKit 方法（`App::update` 恒在主事件循环执行）。
        let already_active = unsafe {
            let ns_app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
            if ns_app.is_null() {
                return;
            }
            let prev_policy: isize = msg_send![ns_app, activationPolicy];
            if prev_policy != 0 {
                // 从托盘 Accessory 态切回常规激活策略，确保 Dock 图标与菜单栏恢复。
                let _: Bool = msg_send![ns_app, setActivationPolicy: 0_isize];
            }
            let active: Bool = msg_send![ns_app, isActive];
            if prev_policy == 0 && active.as_bool() {
                true
            } else {
                // 解除 Cmd+H 隐藏态，并与 KeePassXC `AppKitImpl.mm:114` 一致传入 AllWindows | IgnoringOtherApps。
                let _: () = msg_send![ns_app, unhide: std::ptr::null::<AnyObject>()];
                let running: *mut AnyObject =
                    msg_send![class!(NSRunningApplication), currentApplication];
                if !running.is_null() {
                    let _: Bool = msg_send![running, activateWithOptions: 3_usize];
                }
                let _: () = msg_send![ns_app, activateIgnoringOtherApps: Bool::YES];
                false
            }
        };
        if already_active {
            return;
        }
        // macOS 14+ 对后台进程 `activateIgnoringOtherApps:` 可能静默忽略；
        // 经 LaunchServices (`/usr/bin/open -a <bundle>`) 节流兜底前置。
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev = LAST_OPEN_SECS.load(Ordering::Relaxed);
        if now.saturating_sub(prev) < 2 {
            return;
        }
        let bundle = std::env::current_exe().ok().and_then(|exe| {
            macos_app_bundle_for(&exe)
                .filter(|p| p.exists())
                .or_else(|| {
                    std::fs::canonicalize(&exe)
                        .ok()
                        .and_then(|canon| macos_app_bundle_for(&canon))
                        .filter(|p| p.exists())
                })
        });
        if let Some(bundle_path) = bundle {
            LAST_OPEN_SECS.store(now, Ordering::Relaxed);
            let _ = Command::new("/usr/bin/open")
                .arg("-a")
                .arg(bundle_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// probe_in_dirs 纯逻辑：可执行文件命中 / 非可执行跳过 / 顺序优先。
    #[test]
    fn probe_in_dirs_executable_detection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tool = dir.path().join("mytool");
        std::fs::write(&tool, b"#!/bin/sh\n").expect("写工具文件");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755");
        }
        // 目录列表显式传入（不碰 PATH，测试可重复）。
        let dirs = vec![dir.path().to_path_buf()];
        assert_eq!(
            probe_in_dirs(&dirs, &["mytool"]),
            Some(tool.to_string_lossy().into_owned())
        );
        // 未列出的名字 → None。
        assert_eq!(probe_in_dirs(&dirs, &["other-tool"]), None);
        // 空目录列表 → None。
        assert_eq!(probe_in_dirs(&[], &["mytool"]), None);

        // Unix：去掉全部可执行位 → 不再命中（普通文件不算可执行）。
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o644))
                .expect("chmod 644");
            assert_eq!(probe_in_dirs(&dirs, &["mytool"]), None, "无 exec 位不得命中");
            // 部分可执行位（仅 owner）也命中。
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700))
                .expect("chmod 700");
            assert!(probe_in_dirs(&dirs, &["mytool"]).is_some());
        }

        // 多目录顺序：首目录优先。
        let dir2 = tempfile::tempdir().expect("tempdir 2");
        let tool2 = dir2.path().join("mytool");
        std::fs::write(&tool2, b"#!/bin/sh\n").expect("写工具文件 2");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool2, std::fs::Permissions::from_mode(0o755))
                .expect("chmod 755 (2)");
        }
        assert_eq!(
            probe_in_dirs(&[dir2.path().to_path_buf(), dir.path().to_path_buf()], &["mytool"])
                .as_deref(),
            Some(tool2.to_string_lossy().into_owned().as_str())
        );
    }

    /// 搜索目录组装：系统目录必在，家目录附加位在（HOME 存在的平台上）。
    #[test]
    fn probe_search_dirs_contains_system_bins() {
        let dirs = probe_search_dirs();
        #[cfg(unix)]
        assert!(dirs.contains(&PathBuf::from("/usr/bin")));
        #[cfg(unix)]
        if let Some(home) = std::env::var_os("HOME") {
            assert!(
                dirs.contains(&PathBuf::from(&home).join(".cargo/bin")),
                "家目录 .cargo/bin 应在搜索列表"
            );
        }
    }

    #[test]
    fn macos_app_bundle_for_detects_bundle_layout() {
        assert_eq!(
            macos_app_bundle_for(Path::new(
                "/Applications/KeyVault.app/Contents/MacOS/keyvault-app"
            )),
            Some(PathBuf::from("/Applications/KeyVault.app"))
        );
        assert_eq!(
            macos_app_bundle_for(Path::new("/usr/local/bin/keyvault-app")),
            None
        );
        assert_eq!(
            macos_app_bundle_for(Path::new("/tmp/Contents/MacOS/keyvault-app")),
            None
        );
    }

    #[test]
    fn set_dock_visible_is_safe_to_call() {
        set_dock_visible(false);
        set_dock_visible(true);
    }
}

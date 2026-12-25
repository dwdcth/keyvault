//! 桌面平台集成：`APP_ID` 对齐、托盘图标与菜单、全局热键归一化、剪贴板写入、
//! 系统通知与外部工具探测。
//!
//! Wayland 铁律：`Tray::new(APP_ID)` / `GlobalShortcuts::new(APP_ID)` /
//! `Options::app_id(APP_ID)` / `SingleInstance::acquire(APP_ID)` 必须与
//! `~/.local/share/applications/keyvault.desktop` 完全一致，否则 Portal 热键注册
//! 返回 `Rejected`。

use cpui::Bitmap;
use cpui_desktop::{TrayItem, TrayMenu};

/// 应用标识（与 `.desktop` 文件名、Portal 注册、单实例锁全部对齐）。
pub const APP_ID: &str = "keyvault";

/// 应用显示名。
pub const APP_NAME: &str = "KeyVault";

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

/// 构建托盘图标：64×64 中式横梁铜锁（墨玉底 + 古金拱梁 + 横锁身 + 丁字竖孔），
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

            // 1. 墨玉圆角方底 + 古金细边。
            let outer = sd_round_box(nx, ny, 0.94, 0.94, 0.42);
            let outer_a = cov(outer);
            if outer_a > 0.0 {
                let diag = ((nx + ny + 2.0) * 0.25).clamp(0.0, 1.0);
                // 外缘古金镶边。
                blend(
                    &mut px,
                    lerp(0.91, 0.49, diag),
                    lerp(0.78, 0.34, diag),
                    lerp(0.48, 0.13, diag),
                    outer_a * 0.85,
                );
                // 内层深墨玉底。
                let inner = sd_round_box(nx, ny, 0.88, 0.88, 0.37);
                let inner_a = cov(inner);
                if inner_a > 0.0 {
                    blend(
                        &mut px,
                        lerp(0.11, 0.04, diag),
                        lerp(0.23, 0.09, diag),
                        lerp(0.22, 0.10, diag),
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
                blend(&mut px, 0.01, 0.03, 0.04, sha * 0.52);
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
    let open_label = if locked { "解锁主窗" } else { "打开 KeyVault" };
    TrayMenu::new()
        .item(TrayItem::new("open", open_label))
        .item(
            TrayItem::new(
                "lock",
                if locked { "已锁定" } else { "立即锁定" },
            )
            .disabled(locked),
        )
        .item(TrayItem::new("close_to_tray", "关闭时驻留托盘").checked(close_to_tray))
        .separator()
        .item(TrayItem::new("quit", "退出 KeyVault"))
}

/// 同步写剪贴板文本（Wayland data-control，arboard）。
pub fn copy_text(text: &str) -> bool {
    arboard::Clipboard::new()
        .and_then(|mut clipboard| clipboard.set_text(text.to_owned()))
        .is_ok()
}

/// 清空剪贴板（Wayland data-control 下写入空串即清空）。
pub fn clear_clipboard() {
    let _ = arboard::Clipboard::new().and_then(|mut c| c.set_text(String::new()));
}

/// 探测外部工具：`PATH` + 常见安装目录中可执行文件的存在性，返回首个命中路径。
pub fn probe_tool(names: &[&str]) -> Option<String> {
    let home = std::env::var("HOME").ok()?;
    let search_dirs = [
        format!("{home}/.cargo/bin"),
        format!("{home}/.local/bin"),
        "/usr/local/bin".to_owned(),
        "/usr/bin".to_owned(),
        "/bin".to_owned(),
        format!("{home}/.nvm/versions/node/current/bin"),
    ];
    let path_var = std::env::var("PATH").unwrap_or_default();
    let mut dirs: Vec<String> = path_var.split(':').map(str::to_owned).collect();
    dirs.extend(search_dirs);
    for dir in dirs {
        if dir.is_empty() {
            continue;
        }
        for name in names {
            let candidate = std::path::Path::new(&dir).join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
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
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

/// 构建托盘图标：64×64 盾牌 + 钥匙孔，纯 Rust 像素光栅化（带软边缘抗锯齿）。
pub fn tray_icon() -> Option<Bitmap> {
    const SIZE: u32 = 64;
    let mut rgba = vec![0_u8; (SIZE * SIZE * 4) as usize];
    let scale = SIZE as f32;
    for y in 0..SIZE {
        for x in 0..SIZE {
            // 归一化坐标 [-1, 1]。
            let nx = (x as f32 + 0.5) / scale * 2.0 - 1.0;
            let ny = (y as f32 + 0.5) / scale * 2.0 - 1.0;
            // 盾牌 SDF：圆角矩形近似 + 底部收尖。
            let shield = shield_distance(nx, ny);
            // 钥匙孔：上方圆孔 + 下方竖柄。
            let hole_c = ((nx - 0.0).powi(2) + (ny + 0.18).powi(2)).sqrt() - 0.16;
            let stem = ((nx.abs() - 0.09).max(0.0).powi(2)
                + (ny - (0.02 + 0.16)).max(0.0).powi(2))
            .sqrt();
            let keyhole = (hole_c.min(stem)).min(1.0);
            let idx = ((y * SIZE + x) * 4) as usize;
            let aa = |d: f32| -> u8 { ((1.0 - d.clamp(-1.0, 0.0)) * 255.0) as u8 };
            let sh_alpha = aa(shield);
            if sh_alpha > 0 {
                // 盾底：深蓝 #1F3A8F；洞：白色。
                let hole_alpha = aa(keyhole);
                let (r, g, b) = if hole_alpha > 200 {
                    (0xF2, 0xF5, 0xFA)
                } else {
                    (0x1F, 0x3A, 0x8F)
                };
                let a = sh_alpha.max(hole_alpha);
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = a;
            }
        }
    }
    Bitmap::from_rgba(SIZE, SIZE, rgba)
}

/// 盾牌带符号距离（`nx` / `ny` ∈ [-1,1]，负值 = 内部）。
fn shield_distance(nx: f32, ny: f32) -> f32 {
    // 盾形：上半为圆角方，下半收成尖底。
    let half_w = 0.72;
    let top = -0.62;
    let bottom_tip = 0.86;
    let bottom_flat = 0.42;
    let corner = 0.28;
    if ny < bottom_flat {
        // 圆角矩形上半。
        let qx = nx.abs() - (half_w - corner);
        let qy = ny - (top + corner);
        let outside = qx.max(0.0).hypot(qy.max(0.0));
        let inside = qx.max(qy).min(0.0);
        
        outside + inside - corner
    } else {
        // 下半收尖：到底部尖端宽度线性收缩到 0.34。
        let t = ((ny - bottom_flat) / (bottom_tip - bottom_flat)).clamp(0.0, 1.0);
        let w_at_y = half_w - t * (0.72 - 0.17);
        let dx = nx.abs() - w_at_y;
        let dy = ny - bottom_tip;
        let outside = dx.max(0.0).hypot(dy.max(0.0));
        let inside = dx.max(dy).min(0.0);
        outside + inside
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
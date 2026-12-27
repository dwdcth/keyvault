//! 自动拉起 KeyVault 桌面端（纯 `std` 实现，保持 `keyvault-browser-host` 轻量化）。
//!
//! 责任边界：
//! - 从与 `keyvault_core::config::config_default_path()` 对齐的位置轻量解析
//!   `[browser]` 段（`enabled` / `auto_launch` / `socket_path`），不引入
//!   `keyvault-core` 或 TOML crate；
//! - 定位同目录桌面端（macOS `.app` bundle 优先走 `/usr/bin/open -a`，
//!   其余平台/布局直启同目录 `keyvault-app[.exe]`）；
//! - 冷却戳防并发风暴（15s 内只触发一次启动，所有等待方仍继续轮询连接）；
//! - 启动子进程时**必须**将 stdin/stdout/stderr 全部置空，绝不继承浏览器
//!   Native Messaging 管道。

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keyvault_browser_bridge::server::default_socket_path;

/// 自动拉起冷却窗口（秒）：避免多个标签页或轮询并发拉起多个桌面端实例。
const LAUNCH_COOLDOWN_SECS: u64 = 15;
/// 启动后轮询连接间隔。
const POLL_INTERVAL: Duration = Duration::from_millis(150);
/// 启动后最大轮询次数（40 × 150ms ≈ 6s）。
const POLL_ATTEMPTS: usize = 40;
/// 冷却戳文件名。
const COOLDOWN_STAMP_NAME: &str = "keyvault-browser-autolaunch.ts";

/// `[browser]` 段轻量配置视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserPrefs {
    /// 配置文件是否存在。
    pub config_exists: bool,
    /// `[browser].enabled`（`None` = 文件不存在或未配置该键）。
    pub enabled: Option<bool>,
    /// `[browser].auto_launch`（缺省 `true`）。
    pub auto_launch: bool,
    /// `[browser].socket_path`（非空时覆盖默认路径）。
    pub socket_path: Option<PathBuf>,
}

impl Default for BrowserPrefs {
    fn default() -> Self {
        Self {
            config_exists: false,
            enabled: None,
            auto_launch: true,
            socket_path: None,
        }
    }
}

impl BrowserPrefs {
    /// 是否允许自动拉起：仅在显式启用浏览器桥接（`enabled = true`，对齐
    /// `keyvault_core::config::BrowserConfig::default().enabled == false`）且
    /// 未关闭 `auto_launch` 时允许，避免默认未启用时「弹窗却未监听」。
    pub fn auto_launch_allowed(&self) -> bool {
        self.auto_launch && self.enabled == Some(true)
    }
}

/// 待拉起的桌面端目标。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchTarget {
    /// macOS `.app` 应用包（通过 `/usr/bin/open -a <bundle>` 启动以保留系统权限）。
    MacAppBundle(PathBuf),
    /// 裸可执行文件（同目录 `keyvault-app` / `keyvault-app.exe`）。
    Binary(PathBuf),
}

/// 读取当前用户的浏览器配置（文件缺失或不可读一律回退默认）。
pub fn load_browser_prefs() -> BrowserPrefs {
    default_config_path()
        .map(|path| read_browser_prefs(&path))
        .unwrap_or_default()
}

/// 解析有效 IPC 路径（优先 `[browser].socket_path`，否则默认路径）。
pub fn effective_socket_path(prefs: &BrowserPrefs) -> PathBuf {
    prefs
        .socket_path
        .clone()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(default_socket_path)
}

/// 默认配置文件路径（与 `keyvault_core::config::config_default_path()` 对齐）。
pub fn default_config_path() -> Option<PathBuf> {
    #[cfg(not(windows))]
    {
        if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(dir).join("keyvault").join("config.toml"));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|home| PathBuf::from(home).join(".config").join("keyvault").join("config.toml"))
    }
    #[cfg(windows)]
    {
        [
            std::env::var_os("APPDATA"),
            std::env::var_os("LOCALAPPDATA"),
            std::env::var_os("USERPROFILE"),
        ]
        .into_iter()
        .flatten()
        .find(|v| !v.is_empty())
        .map(|dir| PathBuf::from(dir).join("keyvault").join("config.toml"))
    }
}

/// 从指定 `config.toml` 解析 `[browser]` 段（纯函数，便于单测）。
pub fn read_browser_prefs(path: &Path) -> BrowserPrefs {
    let Ok(text) = fs::read_to_string(path) else {
        return BrowserPrefs::default();
    };
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut prefs = BrowserPrefs {
        config_exists: true,
        ..BrowserPrefs::default()
    };
    let mut in_browser = false;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = &line[1..line.len() - 1];
            in_browser = !header.starts_with('[') && header.trim() == "browser";
            continue;
        }
        if !in_browser {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "enabled" => {
                if let Some(b) = parse_toml_bool(val) {
                    prefs.enabled = Some(b);
                }
            }
            "auto_launch" => {
                if let Some(b) = parse_toml_bool(val) {
                    prefs.auto_launch = b;
                }
            }
            "socket_path" => {
                if let Some(s) = parse_toml_string(val) {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        prefs.socket_path = Some(PathBuf::from(trimmed));
                    }
                }
            }
            _ => {}
        }
    }
    prefs
}

/// 剥离引号外的 `#` 行尾注释（保留引号内的 `#` 字符）。
fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_bool(val: &str) -> Option<bool> {
    match val {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_toml_string(val: &str) -> Option<String> {
    if let Some(inner) = val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.to_owned());
    }
    let inner = val.strip_prefix('"').and_then(|s| s.strip_suffix('"'))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// 定位待拉起的 KeyVault 桌面端（先查 `current_exe`，失败再试 `canonicalize`）。
pub fn resolve_app_target() -> Option<LaunchTarget> {
    let exe = std::env::current_exe().ok()?;
    let is_macos = cfg!(target_os = "macos");
    let is_windows = cfg!(windows);
    if let Some(found) = resolve_app_target_with(&exe, is_macos, is_windows, |p| p.exists()) {
        return Some(found);
    }
    let canonical = fs::canonicalize(&exe).ok()?;
    resolve_app_target_with(&canonical, is_macos, is_windows, |p| p.exists())
}

/// 纯函数：依据宿主可执行文件路径推导桌面端启动目标。
pub fn resolve_app_target_with(
    host_exe: &Path,
    is_macos: bool,
    is_windows: bool,
    exists: impl Fn(&Path) -> bool,
) -> Option<LaunchTarget> {
    if is_macos
        && let Some(macos_dir) = host_exe.parent()
        && macos_dir.file_name() == Some(OsStr::new("MacOS"))
        && let Some(contents_dir) = macos_dir.parent()
        && contents_dir.file_name() == Some(OsStr::new("Contents"))
        && let Some(bundle_dir) = contents_dir.parent()
        && bundle_dir.extension() == Some(OsStr::new("app"))
        && exists(bundle_dir)
    {
        return Some(LaunchTarget::MacAppBundle(bundle_dir.to_path_buf()));
    }
    let app_name = if is_windows {
        "keyvault-app.exe"
    } else {
        "keyvault-app"
    };
    let sibling = host_exe.parent()?.join(app_name);
    exists(&sibling).then_some(LaunchTarget::Binary(sibling))
}

/// 计算冷却戳文件路径。
pub fn cooldown_stamp_path(socket_path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        let dir = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && *p != Path::new("/"))
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        dir.join(COOLDOWN_STAMP_NAME)
    }
    #[cfg(windows)]
    {
        let _ = socket_path;
        std::env::temp_dir().join(COOLDOWN_STAMP_NAME)
    }
}

/// 检查并原子更新冷却戳；返回 `true` 表示允许发起一次新拉起。
pub fn check_and_update_cooldown(stamp_path: &Path, now_secs: u64, cooldown_secs: u64) -> bool {
    if let Ok(text) = fs::read_to_string(stamp_path)
        && let Ok(prev) = text.trim().parse::<u64>()
        && prev <= now_secs.saturating_add(cooldown_secs)
        && now_secs.saturating_sub(prev) < cooldown_secs
    {
        return false;
    }
    if let Err(err) = write_stamp_atomic(stamp_path, now_secs) {
        let _ = writeln!(
            io::stderr(),
            "keyvault-browser-host: 写入自动拉起冷却戳失败 ({}) : {err}",
            stamp_path.display()
        );
    }
    true
}

fn write_stamp_atomic(stamp_path: &Path, now_secs: u64) -> io::Result<()> {
    let parent = stamp_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let mut tmp_name = stamp_path
        .file_name()
        .unwrap_or_else(|| OsStr::new(COOLDOWN_STAMP_NAME))
        .to_os_string();
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let res = (|| -> io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        write!(f, "{now_secs}")?;
        drop(f);
        fs::rename(&tmp_path, stamp_path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn unix_secs_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 脱离父进程 stdio 与进程组启动桌面端（严禁继承浏览器 Native Messaging 管道）。
pub fn spawn_target(target: &LaunchTarget) -> io::Result<()> {
    let mut cmd = match target {
        LaunchTarget::MacAppBundle(bundle) => {
            let mut c = Command::new("/usr/bin/open");
            c.arg("-a").arg(bundle);
            c
        }
        LaunchTarget::Binary(bin) => {
            let mut c = Command::new(bin);
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                c.process_group(0);
            }
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const DETACHED_PROCESS: u32 = 0x0000_0008;
                const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
                c.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
            }
            c
        }
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn().map(|_| ())
}

/// 连接桌面端；若因未运行（`NotFound` / `ConnectionRefused`）失败且允许自动拉起，
/// 则按冷却节流启动桌面端并轮询等待其监听就绪。
pub fn connect_or_launch<T, F>(
    socket_path: &Path,
    prefs: &BrowserPrefs,
    mut connect: F,
    log: impl Fn(&str),
) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let initial_err = match connect() {
        Ok(stream) => return Ok(stream),
        Err(e) => e,
    };
    if !matches!(
        initial_err.kind(),
        ErrorKind::NotFound | ErrorKind::ConnectionRefused
    ) {
        return Err(initial_err);
    }
    if !prefs.auto_launch_allowed() {
        return Err(initial_err);
    }
    let Some(target) = resolve_app_target() else {
        log("keyvault-browser-host: 未找到同目录 KeyVault 桌面端，跳过自动拉起");
        return Err(initial_err);
    };
    let stamp = cooldown_stamp_path(socket_path);
    if check_and_update_cooldown(&stamp, unix_secs_now(), LAUNCH_COOLDOWN_SECS)
        && let Err(spawn_err) = spawn_target(&target)
    {
        log(&format!(
            "keyvault-browser-host: 自动拉起 KeyVault 失败: {spawn_err}"
        ));
        return Err(initial_err);
    }
    let mut last_err = initial_err;
    for _ in 0..POLL_ATTEMPTS {
        thread::sleep(POLL_INTERVAL);
        match connect() {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_browser_prefs_handles_defaults_sections_and_escapes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.toml");
        let prefs = read_browser_prefs(&missing);
        assert!(!prefs.config_exists);
        assert!(prefs.auto_launch);
        assert!(!prefs.auto_launch_allowed(), "缺配置时 enabled 缺省 false，不应拉起");

        // [browser] 仅设 enabled = true，缺 auto_launch → 允许拉起；[daemon] 不干扰。
        let cfg = dir.path().join("config.toml");
        fs::write(
            &cfg,
            "\u{feff}[daemon]\nenabled = false\n\n[browser] # 浏览器桥接\nenabled = true # 开\nsocket_path = \"C:\\\\pipes\\\\kv#1.sock\"\n",
        )
        .expect("write");
        let p = read_browser_prefs(&cfg);
        assert!(p.config_exists);
        assert_eq!(p.enabled, Some(true));
        assert!(p.auto_launch);
        assert!(p.auto_launch_allowed());
        assert_eq!(p.socket_path, Some(PathBuf::from(r"C:\pipes\kv#1.sock")));

        // 显式 auto_launch = false → 拒绝拉起。
        fs::write(&cfg, "[browser]\nenabled = true\nauto_launch = false\n").expect("write");
        let p = read_browser_prefs(&cfg);
        assert!(!p.auto_launch);
        assert!(!p.auto_launch_allowed());

        // 显式 enabled = false → 拒绝拉起（避免弹窗却未监听）。
        fs::write(&cfg, "[browser]\nenabled = false\nauto_launch = true\n").expect("write");
        let p = read_browser_prefs(&cfg);
        assert!(!p.auto_launch_allowed());

        // 单引号字符串字面量保留反斜杠。
        fs::write(&cfg, "[browser]\nsocket_path = '\\\\.\\pipe\\kv'\n").expect("write");
        let p = read_browser_prefs(&cfg);
        assert_eq!(p.socket_path, Some(PathBuf::from(r"\\.\pipe\kv")));
    }

    #[test]
    fn resolve_app_target_variants() {
        let mac_bundle_exe = Path::new("/Applications/KeyVault.app/Contents/MacOS/keyvault-browser-host");
        assert_eq!(
            resolve_app_target_with(mac_bundle_exe, true, false, |p| {
                p == Path::new("/Applications/KeyVault.app")
            }),
            Some(LaunchTarget::MacAppBundle(PathBuf::from(
                "/Applications/KeyVault.app"
            )))
        );

        let mac_plain_exe = Path::new("/usr/local/bin/keyvault-browser-host");
        assert_eq!(
            resolve_app_target_with(mac_plain_exe, true, false, |p| {
                p == Path::new("/usr/local/bin/keyvault-app")
            }),
            Some(LaunchTarget::Binary(PathBuf::from(
                "/usr/local/bin/keyvault-app"
            )))
        );

        let linux_exe = Path::new("/opt/keyvault/keyvault-browser-host");
        assert_eq!(
            resolve_app_target_with(linux_exe, false, false, |p| {
                p == Path::new("/opt/keyvault/keyvault-app")
            }),
            Some(LaunchTarget::Binary(PathBuf::from(
                "/opt/keyvault/keyvault-app"
            )))
        );

        let win_exe = if cfg!(windows) {
            Path::new(r"C:\KeyVault\keyvault-browser-host.exe")
        } else {
            Path::new("C:/KeyVault/keyvault-browser-host.exe")
        };
        let win_expected = if cfg!(windows) {
            PathBuf::from(r"C:\KeyVault\keyvault-app.exe")
        } else {
            PathBuf::from("C:/KeyVault/keyvault-app.exe")
        };
        assert_eq!(
            resolve_app_target_with(win_exe, false, true, |p| p == win_expected),
            Some(LaunchTarget::Binary(win_expected))
        );

        assert_eq!(resolve_app_target_with(linux_exe, false, false, |_| false), None);
    }

    #[test]
    fn cooldown_stamp_throttles_within_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stamp = dir.path().join(COOLDOWN_STAMP_NAME);
        assert!(check_and_update_cooldown(&stamp, 1_000, 15));
        assert!(!check_and_update_cooldown(&stamp, 1_000, 15));
        assert!(!check_and_update_cooldown(&stamp, 1_014, 15));
        assert!(check_and_update_cooldown(&stamp, 1_015, 15));
        // 时钟回拨（戳远在未来）→ 视为异常戳放行并覆盖。
        assert!(check_and_update_cooldown(&stamp, 500, 15));
    }
}

//! TOML 应用配置：主题、强调色、紧凑模式、自动锁定、剪贴板清空、托盘驻留、
//! 全局热键与外部工具路径。
//!
//! 契约（见 `lib.rs`）：[`load`] **永不失败**——文件不存在 / 不可读 / TOML
//! 解析失败一律回退 [`AppConfig::default`]，保证应用总能启动（调用方拿到
//! 的一定是可用配置）；[`save`] 先建父目录再直接 `fs::write`（配置文件小，
//! 无原子写必要）。
//!
//! 旧配置兼容：[`AppConfig`] / [`Hotkeys`] / [`ExternalTools`] 均为手写
//! `Default` + 容器级 `#[serde(default)]`——旧版本配置缺字段时**逐字段从
//! 默认值补齐**（而非字段类型默认值），不会反序列化失败；未知多余字段被
//! serde 默认忽略，向前兼容。

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// 主题模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    /// 跟随系统。
    #[default]
    System,
    /// 浅色。
    Light,
    /// 深色。
    Dark,
}

/// 全局热键（始终存归一化形态：小写、`-` 连接，如 `ctrl-alt-k`；
/// 归一化规则见 [`normalize_hotkey`]）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hotkeys {
    /// 唤起 / 隐藏主窗口。
    pub show_app: String,
    /// 快速搜索（全局快捷呼出搜索）。
    pub quick_search: String,
}

impl Hotkeys {
    /// 默认「唤起主窗口」热键。
    pub const SHOW_APP: &'static str = "ctrl-alt-k";
    /// 默认「快速搜索」热键。
    pub const QUICK_SEARCH: &'static str = "ctrl-alt-f";
}

impl Default for Hotkeys {
    fn default() -> Self {
        Self {
            show_app: Self::SHOW_APP.to_owned(),
            quick_search: Self::QUICK_SEARCH.to_owned(),
        }
    }
}

/// 外部工具路径（空串 = 未配置，运行时由 UI 侧探测）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExternalTools {
    /// Git 使用的 SSH 可执行文件路径。
    pub git_ssh_path: String,
    /// 浏览器可执行文件路径。
    pub browser_path: String,
}

/// 单条 URL 覆盖规则（Wave 4）：命中 `pattern` 的 URL 在外部打开前按
/// `template` 改写（占位 `{url}` / `{scheme}` / `{host}` / `{port}` /
/// `{path}` / `{query}`，见 `url_match::apply_override`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UrlOverride {
    /// 匹配模式（BaseDomain 语义）。
    #[serde(default)]
    pub pattern: String,
    /// 改写模板。
    #[serde(default)]
    pub template: String,
}

/// URL 规则配置（`[url_rules]` 段，Wave 4；`#[serde(default)]` 保证旧配置兼容）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UrlRulesConfig {
    /// Blocked URIs 黑名单：命中的页面浏览器桥接永不自动填充。
    #[serde(default)]
    pub blocked_uris: Vec<String>,
    /// URL Overrides 覆盖规则列表。
    #[serde(default)]
    pub url_overrides: Vec<UrlOverride>,
}

/// 自动备份策略配置（`[backup]` 段，Wave 4）。
/// Default：`auto_enabled: false` / `keep: 5` / `interval_hours: 24` / `dir: ""`
/// （空串 = 保险库同目录下的 `backups/`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupConfig {
    /// 是否启用定期自动快照。
    pub auto_enabled: bool,
    /// 保留份数（轮换上限）。
    pub keep: u32,
    /// 快照间隔（小时；0 = 关闭）。
    pub interval_hours: u32,
    /// 自定义备份目录（空串 = 默认位置）。
    pub dir: String,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            auto_enabled: false,
            keep: 5,
            interval_hours: 24,
            dir: String::new(),
        }
    }
}

/// 邮箱别名转发配置（`[email_relay]` 段，Wave 4）。**只存非敏感项**：
/// API Key 仅在会话内存（`SecretString`，Drop 擦除）中驻留，绝不写盘。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailRelayConfig {
    /// 服务商持久化名（`email_relay::RelayProvider::parse` 输入形态）。
    pub provider: String,
    /// 自定义 API 基地址（空串 = 服务商默认端点）。
    pub base_url: String,
}

/// 后台服务配置（`[daemon]` 段，Wave 5）。app 侧「服务模式」提示与 keyvaultd
/// 托管开关；keyvaultd 独立运行时不依赖本段存在（缺省全关，向后兼容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonSettings {
    /// 是否偏好「keyvaultd 服务模式」（app 启动时探测 socket 并提示）。
    pub enabled: bool,
    /// keyvaultd 是否托管浏览器桥接（UDS）。
    pub browser_bridge: bool,
    /// keyvaultd 是否托管 SSH Agent（UDS）。
    pub ssh_agent: bool,
}

impl Default for DaemonSettings {
    fn default() -> Self {
        Self { enabled: false, browser_bridge: true, ssh_agent: true }
    }
}

/// 局域网共享配置（`[lan]` 段，Wave 5）。**默认关闭**——仅在用户显式启用并
/// 选定监听地址后 keyvaultd 才会启动 lan-server（避免误暴露）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LanSettings {
    /// 是否启用局域网 HTTPS 共享。
    pub enabled: bool,
    /// 监听地址（`ip:port`；空串 = 未配置，不启动）。
    pub bind: String,
    /// 新配对设备默认只读模式。
    pub read_only: bool,
    /// 新配对设备默认隐藏导出。
    pub hide_export: bool,
    /// mDNS 局域网发现广播（需 lan-server `mdns` feature；默认关）。
    pub mdns: bool,
}

impl Default for LanSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: String::new(),
            read_only: true,
            hide_export: false,
            mdns: false,
        }
    }
}

/// 应用配置（`config.toml` 的完整形状）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    /// 主题模式。
    pub theme: ThemeMode,
    /// 强调色（`0xRRGGBB`）。
    pub accent: u32,
    /// 紧凑模式。
    pub compact: bool,
    /// 无操作自动锁定（分钟）。
    pub auto_lock_minutes: u32,
    /// 剪贴板自动清空（秒）。
    pub clipboard_clear_secs: u32,
    /// 关闭窗口时驻留托盘。
    pub close_to_tray: bool,
    /// 关闭窗口时立即锁定保险库（驻留托盘时清空内存明文）。
    #[serde(default)]
    pub lock_on_close: bool,
    /// 是否启用系统指纹 / 生物识别解锁（启用后启动时跳过静默密钥环自动解锁）。
    #[serde(default)]
    pub biometric_unlock: bool,
    /// 上次成功打开 / 创建的保险库路径（启动时优先定位）。
    #[serde(default)]
    pub last_vault_path: String,
    /// 历史成功打开过的保险库路径（MRU 去重，上限 10 条）。
    #[serde(default)]
    pub recent_vaults: Vec<String>,
    /// 全局热键。
    pub hotkeys: Hotkeys,
    /// 外部工具路径。
    pub tools: ExternalTools,
    /// 浏览器集成（KeePassXC-Browser 协议桥接）。
    #[serde(default)]
    pub browser: BrowserConfig,
    /// SSH Agent 守护进程（Wave 2）。
    #[serde(default)]
    pub ssh_agent: SshAgentConfig,
    /// URL 规则（黑名单 / 覆盖改写，Wave 4）。
    #[serde(default)]
    pub url_rules: UrlRulesConfig,
    /// 自动备份策略（Wave 4）。
    #[serde(default)]
    pub backup: BackupConfig,
    /// 邮箱别名转发（Wave 4；API Key 不落盘）。
    #[serde(default)]
    pub email_relay: EmailRelayConfig,
    /// 后台常驻服务（`[daemon]` 段，Wave 5）。
    #[serde(default)]
    pub daemon: DaemonSettings,
    /// 局域网共享（`[lan]` 段，Wave 5）。
    #[serde(default)]
    pub lan: LanSettings,
}

/// 浏览器集成配置（`[browser]` 段；`#[serde(default)]` 保证旧配置兼容）。
/// Default：`enabled: false` / `socket_path: ""`（字段类型默认值即语义缺省）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserConfig {
    /// 是否启用 KeePassXC-Browser 桥接（UDS 监听）。
    #[serde(default)]
    pub enabled: bool,
    /// 自定义 socket 路径（空串 = `$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer`）。
    #[serde(default)]
    pub socket_path: String,
}

/// SSH Agent 工作模式（Wave 7.5）。
/// `#[serde(rename_all = "lowercase")]`：TOML 中写 `listen` / `push`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SshAgentMode {
    /// 独立监听本机 socket/pipe（支持每次签名弹窗确认；默认）。
    #[default]
    Listen,
    /// 推送密钥到已有系统 SSH Agent（如 Windows `\\.\pipe\openssh-ssh-agent`；免设 SSH_AUTH_SOCK）。
    Push,
}

/// SSH Agent 集成配置（`[ssh_agent]` 段，Wave 2；`#[serde(default)]` 保证旧配置兼容）。
/// Default：`enabled: false` / `socket_path: ""` / `require_confirm: false`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshAgentConfig {
    /// 是否启用 SSH Agent 守护进程（UDS 监听，向 ssh/git 暴露保险库内 Ed25519 密钥）。
    #[serde(default)]
    pub enabled: bool,
    /// 自定义 socket 路径（空串 = `$XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`）。
    #[serde(default)]
    pub socket_path: String,
    /// 每次签名请求需桌面弹窗确认。
    #[serde(default)]
    pub require_confirm: bool,
    /// 工作模式：独立监听 / 推送到系统 Agent（Wave 7.5）。
    #[serde(default)]
    pub mode: SshAgentMode,
    /// Push 模式目标系统 Agent 管道/Socket（空串 = `default_push_socket()`）。
    #[serde(default)]
    pub push_socket: String,
}

impl AppConfig {
    /// 默认强调色（品牌蓝 #3B63D6）。
    pub const DEFAULT_ACCENT: u32 = 0x3B63D6;
    /// 默认无操作自动锁定分钟数。
    pub const DEFAULT_AUTO_LOCK_MINUTES: u32 = 15;
    /// 默认剪贴板清空秒数。
    pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u32 = 30;
    /// 历史保险库记录上限。
    pub const MAX_RECENT_VAULTS: usize = 10;

    /// 记录一次成功打开 / 创建的保险库路径（置顶去重、上限 10 条）。
    pub fn record_recent_vault(&mut self, path: &Path) {
        let s = path.to_string_lossy().trim().to_owned();
        if s.is_empty() {
            return;
        }
        self.last_vault_path = s.clone();
        self.recent_vaults.retain(|p| p != &s);
        self.recent_vaults.insert(0, s);
        self.recent_vaults.truncate(Self::MAX_RECENT_VAULTS);
    }

    /// 启动时优先使用的保险库路径：上次路径存在则复用，否则回退 `fallback`。
    pub fn startup_vault_path(&self, fallback: PathBuf) -> PathBuf {
        let last = self.last_vault_path.trim();
        if !last.is_empty() {
            let candidate = PathBuf::from(last);
            if candidate.is_file() {
                return candidate;
            }
        }
        fallback
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::System,
            accent: Self::DEFAULT_ACCENT,
            compact: false,
            auto_lock_minutes: Self::DEFAULT_AUTO_LOCK_MINUTES,
            clipboard_clear_secs: Self::DEFAULT_CLIPBOARD_CLEAR_SECS,
            close_to_tray: true,
            lock_on_close: false,
            biometric_unlock: false,
            last_vault_path: String::new(),
            recent_vaults: Vec::new(),
            hotkeys: Hotkeys::default(),
            tools: ExternalTools::default(),
            browser: BrowserConfig::default(),
            ssh_agent: SshAgentConfig::default(),
            url_rules: UrlRulesConfig::default(),
            backup: BackupConfig::default(),
            email_relay: EmailRelayConfig::default(),
            daemon: DaemonSettings::default(),
            lan: LanSettings::default(),
        }
    }
}

/// 默认配置文件路径（Unix：`$XDG_CONFIG_HOME/keyvault/config.toml`；
/// Windows：`%APPDATA%\keyvault\config.toml`）。
///
/// `XDG_CONFIG_HOME` 未设置时回退 `$HOME/.config`；`HOME` 也缺失时以当前
/// 目录 `.` 为基（相对路径），保证路径永远可计算（与 `store::vault_default_path`
/// 的 XDG 语义一致）。
pub fn config_default_path() -> PathBuf {
    config_path_for(&config_home())
}

/// 配置默认路径的纯函数形式（给定配置目录基，便于单测）。
pub fn config_path_for(config_home: &Path) -> PathBuf {
    config_home.join("keyvault").join("config.toml")
}

/// 纯函数：按候选环境变量值的优先序解析目录基（跳过缺失 / 空串），
/// 全缺失时回退 `fallback`（默认 `.`，保证路径永远可计算）。
pub fn default_dir_from_env(
    candidates: impl IntoIterator<Item = Option<std::ffi::OsString>>,
    fallback: &Path,
) -> PathBuf {
    candidates
        .into_iter()
        .flatten()
        .find(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| fallback.to_path_buf())
}

/// 配置目录基：Unix 读 `$XDG_CONFIG_HOME`，回退 `$HOME/.config`；
/// Windows 依次读 `%APPDATA%` → `%LOCALAPPDATA%` → `%USERPROFILE%`。
#[cfg(not(windows))]
fn config_home() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    default_dir_from_env([std::env::var_os("HOME")], Path::new(".")).join(".config")
}

/// Windows 配置目录基（见 [`default_dir_from_env`]）。
#[cfg(windows)]
fn config_home() -> PathBuf {
    default_dir_from_env(
        [
            std::env::var_os("APPDATA"),
            std::env::var_os("LOCALAPPDATA"),
            std::env::var_os("USERPROFILE"),
        ],
        Path::new("."),
    )
}

/// 加载配置：文件不存在 / 不可读 / TOML 解析失败一律回退默认值
/// （契约：不返回 Result，坏配置不能阻止应用启动）。
///
/// 缺字段由 serde 容器级 `#[serde(default)]` 从 [`AppConfig::default`]
/// 逐字段补齐，不会失败。
pub fn load(path: &Path) -> AppConfig {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        // 不存在 / 无权限 → 默认值（首启动的正常路径）。
        Err(_) => return AppConfig::default(),
    };
    // 解析失败静默回退（本 crate 不引日志依赖；损坏的配置等价于没有配置）。
    toml::from_str::<AppConfig>(&text).unwrap_or_default()
}

/// 保存配置：`toml::to_string_pretty` → 建父目录 → 直接写盘。
///
/// 配置文件极小且非敏感数据，不做 `.tmp` 原子写（保险库文件才需要）。
pub fn save(cfg: &AppConfig, path: &Path) -> Result<(), CoreError> {
    let text = toml::to_string_pretty(cfg)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, text)?;
    Ok(())
}

/// 归一化热键串：`Ctrl+Alt+K` / `ctrl-alt-k` / `Ctrl Alt` → `ctrl-alt-k`
/// 形态（小写、`-` 连接）。
///
/// 规则：
/// - 分隔符：`+` / `-`（主分隔），段内空白再切分（`Ctrl Alt` 两个词算两段），
///   段首尾空白忽略；
/// - 修饰键段映射：`control/ctrl → ctrl`；
///   `command/cmd/meta/win/windows/super → super`；
///   `option/altgr → alt`；`shift` 保留；`mod` 保留；
/// - 末段键名小写，且须全为 ASCII 字母数字（`k` / `F1` / `esc` 均合法）；
/// - 空串、空段（`++` / `ctrl+` / `+k`）、非法修饰词、非字母数字键名 → `None`。
pub fn normalize_hotkey(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 切段：`+`/`-` 为主分隔符；空段（`++` / `ctrl+` / `+k`）非法。
    let mut parts: Vec<String> = Vec::new();
    for segment in trimmed.split(['+', '-']) {
        let segment = segment.trim();
        if segment.is_empty() {
            return None;
        }
        parts.extend(segment.split_whitespace().map(str::to_owned));
    }
    if parts.is_empty() {
        return None;
    }
    let last = parts.len() - 1;
    let mut normalized: Vec<String> = Vec::with_capacity(parts.len());
    for (index, part) in parts.iter().enumerate() {
        let part = part.to_ascii_lowercase();
        if index < last {
            // 修饰键段：白名单映射，非法词整体失败。
            let modifier = match part.as_str() {
                "control" | "ctrl" => "ctrl",
                "command" | "cmd" | "meta" | "win" | "windows" | "super" => "super",
                "option" | "alt" | "altgr" => "alt",
                "shift" => "shift",
                "mod" => "mod",
                _ => return None,
            };
            normalized.push(modifier.to_owned());
        } else if part.chars().all(|c| c.is_ascii_alphanumeric()) {
            // 末段键名：小写，仅 ASCII 字母数字。
            normalized.push(part);
        } else {
            return None;
        }
    }
    Some(normalized.join("-"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与默认值不同的全字段自定义配置（往返测试用）。
    fn example_config() -> AppConfig {
        AppConfig {
            theme: ThemeMode::Dark,
            accent: 0x1F3A8F,
            compact: true,
            auto_lock_minutes: 45,
            clipboard_clear_secs: 10,
            close_to_tray: false,
            lock_on_close: true,
            biometric_unlock: true,
            last_vault_path: "/tmp/work.kvlt".to_owned(),
            recent_vaults: vec!["/tmp/work.kvlt".to_owned(), "/tmp/personal.kvlt".to_owned()],
            hotkeys: Hotkeys {
                show_app: "super-p".to_owned(),
                quick_search: "ctrl-shift-f".to_owned(),
            },
            tools: ExternalTools {
                git_ssh_path: "/usr/bin/ssh".to_owned(),
                browser_path: "/usr/bin/firefox".to_owned(),
            },
            browser: BrowserConfig {
                enabled: true,
                socket_path: "/tmp/bridge.sock".to_owned(),
            },
            ssh_agent: SshAgentConfig {
                enabled: true,
                socket_path: "/tmp/kv-agent.sock".to_owned(),
                require_confirm: true,
                mode: SshAgentMode::Push,
                push_socket: "/run/user/1000/agent.sock".to_owned(),
            },
            url_rules: UrlRulesConfig {
                blocked_uris: vec!["https://evil.example.com".to_owned()],
                url_overrides: vec![UrlOverride {
                    pattern: "https://internal.example.com".to_owned(),
                    template: "https://internal.example.com:8443{path}".to_owned(),
                }],
            },
            backup: BackupConfig {
                auto_enabled: true,
                keep: 9,
                interval_hours: 12,
                dir: "/tmp/kv-backups".to_owned(),
            },
            email_relay: EmailRelayConfig {
                provider: "addy".to_owned(),
                base_url: String::new(),
            },
            daemon: DaemonSettings {
                enabled: true,
                browser_bridge: true,
                ssh_agent: false,
            },
            lan: LanSettings {
                enabled: true,
                bind: "192.168.1.5:8443".to_owned(),
                read_only: false,
                hide_export: true,
                mdns: true,
            },
        }
    }

    #[test]
    fn save_load_roundtrip_all_fields() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("config.toml");
        let cfg = example_config();
        save(&cfg, &path).expect("保存失败");
        assert!(path.is_file());
        assert_eq!(load(&path), cfg);
    }

    #[test]
    fn save_creates_missing_parent_dirs() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("nested/deeper/config.toml");
        save(&example_config(), &path).expect("保存失败");
        assert!(path.is_file());
        assert_eq!(load(&path), example_config());
    }

    #[test]
    fn missing_path_loads_default() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        assert_eq!(load(&dir.path().join("nope.toml")), AppConfig::default());
    }

    #[test]
    fn partial_toml_fills_defaults_per_field() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("config.toml");
        // 只有 theme 一个字段的旧配置。
        fs::write(&path, "theme = \"dark\"\n").expect("写入失败");
        let cfg = load(&path);
        assert_eq!(cfg.theme, ThemeMode::Dark);
        assert_eq!(cfg.accent, AppConfig::DEFAULT_ACCENT);
        assert!(!cfg.compact);
        assert_eq!(cfg.auto_lock_minutes, AppConfig::DEFAULT_AUTO_LOCK_MINUTES);
        assert_eq!(cfg.clipboard_clear_secs, AppConfig::DEFAULT_CLIPBOARD_CLEAR_SECS);
        assert!(cfg.close_to_tray);
        assert!(!cfg.lock_on_close);
        assert!(!cfg.biometric_unlock);
        assert_eq!(cfg.hotkeys, Hotkeys::default());
        assert_eq!(cfg.tools, ExternalTools::default());
    }

    #[test]
    fn ssh_agent_old_toml_falls_back_to_listen_defaults() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("config.toml");
        // Wave 7.5 之前的旧配置：无 mode / push_socket 字段。
        fs::write(
            &path,
            "[ssh_agent]\nenabled = true\nsocket_path = \"/tmp/kv.sock\"\nrequire_confirm = true\n",
        )
        .expect("写入失败");
        let cfg = load(&path);
        assert!(cfg.ssh_agent.enabled);
        assert_eq!(cfg.ssh_agent.socket_path, "/tmp/kv.sock");
        assert!(cfg.ssh_agent.require_confirm);
        // 缺省回退：Listen 模式 + 空 push_socket。
        assert_eq!(cfg.ssh_agent.mode, SshAgentMode::Listen);
        assert_eq!(cfg.ssh_agent.push_socket, "");
    }

    #[test]
    fn ssh_agent_mode_serde_lowercase_roundtrip() {
        // TOML 里 mode = "push"（小写）往返。
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "[ssh_agent]\nmode = \"push\"\npush_socket = \"\\\\\\\\.\\\\pipe\\\\openssh-ssh-agent\"\n",
        )
        .expect("写入失败");
        let cfg = load(&path);
        assert_eq!(cfg.ssh_agent.mode, SshAgentMode::Push);
        assert_eq!(cfg.ssh_agent.push_socket, "\\\\.\\pipe\\openssh-ssh-agent");
        save(&cfg, &path).expect("保存失败");
        assert_eq!(load(&path), cfg);
    }

    #[test]
    fn partial_hotkeys_table_merges_with_defaults() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("config.toml");
        // 只改了 show_app 的热键表。
        fs::write(&path, "[hotkeys]\nshow_app = \"super-p\"\n").expect("写入失败");
        let cfg = load(&path);
        assert_eq!(cfg.hotkeys.show_app, "super-p");
        assert_eq!(cfg.hotkeys.quick_search, Hotkeys::QUICK_SEARCH);
        // 其余顶层字段同时补默认。
        assert_eq!(cfg.accent, AppConfig::DEFAULT_ACCENT);
        assert!(cfg.close_to_tray);
    }

    #[test]
    fn recent_vaults_dedup_mru_cap_and_startup_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let v1 = dir.path().join("a.kvlt");
        let v2 = dir.path().join("b.kvlt");
        std::fs::write(&v1, b"stub").expect("write");
        let mut cfg = AppConfig::default();
        assert_eq!(cfg.startup_vault_path(v2.clone()), v2);
        cfg.record_recent_vault(&v1);
        cfg.record_recent_vault(&v2);
        cfg.record_recent_vault(&v1);
        assert_eq!(cfg.last_vault_path, v1.to_string_lossy());
        assert_eq!(
            cfg.recent_vaults,
            vec![v1.to_string_lossy().into_owned(), v2.to_string_lossy().into_owned()]
        );
        // v1 实际存在 → 启动优先选用 v1；不存在路径回退 fallback。
        assert_eq!(cfg.startup_vault_path(dir.path().join("default.kvlt")), v1);
        cfg.last_vault_path = dir.path().join("missing.kvlt").to_string_lossy().into_owned();
        let fb = dir.path().join("default.kvlt");
        assert_eq!(cfg.startup_vault_path(fb.clone()), fb);
        // 上限 10 条。
        for i in 0..15 {
            cfg.record_recent_vault(&dir.path().join(format!("v{i}.kvlt")));
        }
        assert_eq!(cfg.recent_vaults.len(), AppConfig::MAX_RECENT_VAULTS);
    }

    #[test]
    fn malformed_toml_falls_back_to_default() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let path = dir.path().join("config.toml");
        fs::write(&path, "not = = toml {{{\n").expect("写入失败");
        assert_eq!(load(&path), AppConfig::default());
        // 大小写不符的枚举值同样解析失败 → 整体回退默认。
        fs::write(&path, "theme = \"DARK\"\n").expect("写入失败");
        assert_eq!(load(&path), AppConfig::default());
    }

    #[test]
    fn theme_roundtrips_lowercase() {
        // 序列化 → 反序列化全等；小写键值可用。
        let text = toml::to_string_pretty(&AppConfig::default()).expect("序列化失败");
        assert_eq!(
            toml::from_str::<AppConfig>(&text).expect("回读失败"),
            AppConfig::default()
        );
        assert_eq!(
            toml::from_str::<AppConfig>("theme = \"light\"")
                .expect("解析失败")
                .theme,
            ThemeMode::Light
        );
        assert_eq!(
            toml::from_str::<AppConfig>("theme = \"dark\"")
                .expect("解析失败")
                .theme,
            ThemeMode::Dark
        );
    }

    #[test]
    fn default_path_structure() {
        let path = config_default_path();
        assert!(
            path.ends_with(Path::new("keyvault/config.toml")),
            "实际路径: {path:?}"
        );
    }

    #[test]
    fn hotkey_normalization_variants() {
        // 大小写 / 分隔符 / 空白混合。
        assert_eq!(normalize_hotkey("Ctrl+Alt+K").as_deref(), Some("ctrl-alt-k"));
        assert_eq!(normalize_hotkey("ctrl-alt-k").as_deref(), Some("ctrl-alt-k"));
        assert_eq!(normalize_hotkey("Ctrl Alt").as_deref(), Some("ctrl-alt"));
        assert_eq!(normalize_hotkey(" ctrl + ALT + k ").as_deref(), Some("ctrl-alt-k"));
        assert_eq!(normalize_hotkey("Ctrl\tAlt\tK").as_deref(), Some("ctrl-alt-k"));
        // 修饰词映射。
        assert_eq!(normalize_hotkey("Command+Q").as_deref(), Some("super-q"));
        assert_eq!(normalize_hotkey("Meta+x").as_deref(), Some("super-x"));
        assert_eq!(normalize_hotkey("Win+Space").as_deref(), Some("super-space"));
        assert_eq!(normalize_hotkey("Option+F").as_deref(), Some("alt-f"));
        assert_eq!(normalize_hotkey("AltGr+Tab").as_deref(), Some("alt-tab"));
        assert_eq!(normalize_hotkey("Control+Shift+Esc").as_deref(), Some("ctrl-shift-esc"));
        assert_eq!(normalize_hotkey("mod+p").as_deref(), Some("mod-p"));
        assert_eq!(normalize_hotkey("F1").as_deref(), Some("f1"));
        // 非法输入。
        assert_eq!(normalize_hotkey("").as_deref(), None);
        assert_eq!(normalize_hotkey("   ").as_deref(), None);
        assert_eq!(normalize_hotkey("++").as_deref(), None);
        assert_eq!(normalize_hotkey("ctrl+").as_deref(), None);
        assert_eq!(normalize_hotkey("+k").as_deref(), None);
        // 非法修饰词（非末段）：整体失败。
        assert_eq!(normalize_hotkey("ctrl+nonsense+k").as_deref(), None);
        assert_eq!(normalize_hotkey("Ctrl+Meta+!").as_deref(), None);
        assert_eq!(normalize_hotkey("中").as_deref(), None);
    }

    #[test]
    fn config_path_for_is_pure() {
        assert_eq!(
            config_path_for(Path::new("/cfg")),
            Path::new("/cfg").join("keyvault").join("config.toml")
        );
        assert_eq!(
            config_path_for(Path::new(r"C:\Users\a\AppData\Roaming")),
            Path::new(r"C:\Users\a\AppData\Roaming").join("keyvault").join("config.toml")
        );
    }

    #[test]
    fn default_dir_from_env_priority_and_fallback() {
        use std::ffi::OsString;
        // 跳过缺失与空串，取第一个非空候选。
        assert_eq!(
            default_dir_from_env(
                [
                    None,
                    Some(OsString::from("")),
                    Some(OsString::from(r"C:\Roaming")),
                    Some(OsString::from(r"C:\Local")),
                ],
                Path::new("."),
            ),
            PathBuf::from(r"C:\Roaming")
        );
        // 全缺失 → 回退 fallback。
        assert_eq!(
            default_dir_from_env([None, Some(OsString::from(""))], Path::new(".")),
            PathBuf::from(".")
        );
    }
}
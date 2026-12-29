//! TOML 应用配置：主题、强调色、紧凑模式、自动锁定、剪贴板清空、托盘驻留、
//! 全局热键与外部工具路径。
//!
//! 契约（见 `lib.rs`）：[`load`] **永不失败**——文件不存在 / 不可读 / TOML
//! 解析失败一律回退 [`AppConfig::default`]，保证应用总能启动（调用方拿到
//! 的一定是可用配置）；非 `NotFound` 错误会尽力备份损坏文件为 `.bak` 并置位
//! [`last_load_corrupt`]。[`save`] 经同目录临时文件 + `sync_all` + `rename` 原子写盘。
//!
//! 旧配置兼容：[`AppConfig`] / [`Hotkeys`] / [`ExternalTools`] 均为手写
//! `Default` + 容器级 `#[serde(default)]`——旧版本配置缺字段时**逐字段从
//! 默认值补齐**（而非字段类型默认值），不会反序列化失败；未知多余字段被
//! serde 默认忽略，向前兼容。

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

#[path = "config_display.rs"]
mod config_display;
pub use config_display::{DisplayConfig, ZOOM_MAX_PCT, ZOOM_MIN_PCT, clamp_zoom_pct};

/// 最近一次 [`load`] 是否遭遇读取错误或 TOML 解析失败（`NotFound` 不置位）。
static LAST_LOAD_CORRUPT: AtomicBool = AtomicBool::new(false);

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
    /// 是否启用 Linux Secret Service D-Bus Provider（默认关闭）。
    pub secret_service: bool,
}

impl Default for DaemonSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            browser_bridge: true,
            ssh_agent: true,
            secret_service: false,
        }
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
    /// 是否启用抗量子混合 TLS 密钥交换（X25519MLKEM768；默认关）。
    pub pqc_tls: bool,
}

impl Default for LanSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: String::new(),
            read_only: true,
            hide_export: false,
            mdns: false,
            pqc_tls: false,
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
    /// 安全体检设置（Wave 10：逐项开关 / 忽略名单 / PIN 豁免 / HIBP key）。
    #[serde(default)]
    pub watchtower_opts: WatchtowerOpts,
    /// 生成器参数持久化（Wave 10：上次生成配置）。
    #[serde(default)]
    pub generator_opts: GeneratorOpts,
    /// 是否允许窗口被截图 / 录屏（默认 `false` 禁止；macOS/Windows 生效）。
    #[serde(default)]
    pub allow_screenshots: bool,
    /// 重启后保持锁定（开启时启动跳过静默密钥环自动解锁）。
    #[serde(default)]
    pub lock_after_reboot: bool,
    /// 开机自启（Wave 10）。
    #[serde(default)]
    pub launch_at_login: bool,
    /// 开机自启后静默驻留托盘（`--background`，不弹主窗释放渲染内存）。
    #[serde(default = "default_true")]
    pub launch_minimized: bool,
    /// 附件上传大小上限（MiB；Wave 10 防 OOM）。
    #[serde(default = "default_attachment_max_mb")]
    pub attachment_max_mb: u32,
    /// UI 语言（Wave 10 i18n 底座；`"zh-CN"` / `"en-US"`）。
    #[serde(default = "default_language")]
    pub language: String,
    /// Auto-Type 全局热键（Wave 10，默认 `ctrl-alt-t`）。
    #[serde(default = "default_auto_type_hotkey")]
    pub auto_type_hotkey: String,
    /// 显示与图标隐私配置（Wave 10.5：AMOLED / 缩放 / Favicon 开关）。
    #[serde(default)]
    pub display: DisplayConfig,
}

/// 附件上限默认值（16 MiB）。
const fn default_attachment_max_mb() -> u32 {
    16
}

/// 默认语言。
fn default_language() -> String {
    "zh-CN".to_owned()
}

/// Auto-Type 默认热键。
fn default_auto_type_hotkey() -> String {
    "ctrl-alt-t".to_owned()
}

/// 安全体检设置（`[watchtower_opts]` 段，Wave 10；全部缺省开启检查、
/// 无忽略名单——旧配置零迁移成本）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchtowerOpts {
    /// 弱密码检查。
    #[serde(default = "default_true")]
    pub check_weak_password: bool,
    /// 重复密码检查。
    #[serde(default = "default_true")]
    pub check_duplicate_password: bool,
    /// 未开 2FA 检查（需 2fa.directory 目录数据，无数据自动跳过）。
    #[serde(default = "default_true")]
    pub check_missing_tfa: bool,
    /// 不安全 URL 检查。
    #[serde(default = "default_true")]
    pub check_insecure_url: bool,
    /// 即将过期检查（条目 expires_at + 支付卡有效期）。
    #[serde(default = "default_true")]
    pub check_expiring: bool,
    /// 重复条目检查。
    #[serde(default = "default_true")]
    pub check_duplicate_item: bool,
    /// 信息不全检查。
    #[serde(default = "default_true")]
    pub check_incomplete: bool,
    /// HIBP 已泄露密码检查。
    #[serde(default = "default_true")]
    pub check_compromised: bool,
    /// 网站级泄露（HIBP Breaches，需 API Key）。
    #[serde(default = "default_true")]
    pub check_website_pwned: bool,
    /// 同条目重复 URI 检查。
    #[serde(default = "default_true")]
    pub check_duplicate_uris: bool,
    /// 过宽 URI 检查（裸域名影响自动填充精度）。
    #[serde(default = "default_true")]
    pub check_broad_uris: bool,
    /// TOTP 密钥不可用检查。
    #[serde(default = "default_true")]
    pub check_totp_unusable: bool,
    /// 弱 SSH 密钥检查。
    #[serde(default = "default_true")]
    pub check_weak_ssh_key: bool,
    /// 弱密码豁免：纯数字短码（PIN 型）不计弱。
    #[serde(default)]
    pub skip_pin_passwords: bool,
    /// 忽略名单（条目 ID 集合：命中即跳过全部检查与提醒）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub ignored_item_ids: std::collections::BTreeSet<String>,
    /// HIBP API Key（可选，空串 = 用免 Key 的密码 range API 路径）。
    #[serde(default)]
    pub hibp_api_key: String,
}

impl Default for WatchtowerOpts {
    fn default() -> Self {
        Self {
            check_weak_password: true,
            check_duplicate_password: true,
            check_missing_tfa: true,
            check_insecure_url: true,
            check_expiring: true,
            check_duplicate_item: true,
            check_incomplete: true,
            check_compromised: true,
            check_website_pwned: true,
            check_duplicate_uris: true,
            check_broad_uris: true,
            check_totp_unusable: true,
            check_weak_ssh_key: true,
            skip_pin_passwords: false,
            ignored_item_ids: std::collections::BTreeSet::new(),
            hibp_api_key: String::new(),
        }
    }
}

/// `#[serde(default)]` 用的 `true` 构造。
const fn default_true() -> bool {
    true
}

/// 生成器参数持久化（`[generator_opts]` 段，Wave 10；记录上次生成配置）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratorOpts {
    /// 密码长度。
    #[serde(default = "default_password_length")]
    pub password_length: usize,
    /// 密码含大写。
    #[serde(default = "default_true")]
    pub password_upper: bool,
    /// 密码含小写。
    #[serde(default = "default_true")]
    pub password_lower: bool,
    /// 密码含数字。
    #[serde(default = "default_true")]
    pub password_digits: bool,
    /// 密码含符号。
    #[serde(default = "default_true")]
    pub password_symbols: bool,
    /// 排除易混字符。
    #[serde(default = "default_true")]
    pub password_exclude_ambiguous: bool,
    /// 助记词条数。
    #[serde(default = "default_passphrase_words")]
    pub passphrase_words: usize,
    /// 助记词分隔符。
    #[serde(default = "default_passphrase_sep")]
    pub passphrase_sep: String,
    /// 助记词首字母大写。
    #[serde(default = "default_true")]
    pub passphrase_capitalize: bool,
    /// PIN 长度。
    #[serde(default = "default_pin_length")]
    pub pin_length: usize,
    /// PIN 无重复数字。
    #[serde(default)]
    pub pin_no_repeat: bool,
    /// SSH 密钥算法（`ed25519` / `ecdsa-p256` / `rsa-4096`…）。
    #[serde(default = "default_ssh_algorithm")]
    pub ssh_algorithm: String,
}

impl Default for GeneratorOpts {
    fn default() -> Self {
        Self {
            password_length: default_password_length(),
            password_upper: true,
            password_lower: true,
            password_digits: true,
            password_symbols: true,
            password_exclude_ambiguous: true,
            passphrase_words: default_passphrase_words(),
            passphrase_sep: default_passphrase_sep(),
            passphrase_capitalize: true,
            pin_length: default_pin_length(),
            pin_no_repeat: false,
            ssh_algorithm: default_ssh_algorithm(),
        }
    }
}

const fn default_password_length() -> usize {
    20
}

const fn default_passphrase_words() -> usize {
    6
}

fn default_passphrase_sep() -> String {
    "-".to_owned()
}

const fn default_pin_length() -> usize {
    6
}

fn default_ssh_algorithm() -> String {
    "ed25519".to_owned()
}

/// 浏览器集成配置（`[browser]` 段；`#[serde(default)]` 保证旧配置兼容）。
/// Default：`enabled: false` / `socket_path: ""` / `auto_launch: true`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BrowserConfig {
    /// 是否启用 KeePassXC-Browser 桥接（UDS 监听）。
    #[serde(default)]
    pub enabled: bool,
    /// 自定义 socket 路径（空串 = `$XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer`）。
    #[serde(default)]
    pub socket_path: String,
    /// 浏览器扩展连接时若桌面端未运行，是否由 `keyvault-browser-host` 自动拉起。
    #[serde(default = "default_true")]
    pub auto_launch: bool,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            socket_path: String::new(),
            auto_launch: true,
        }
    }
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
        let s = path.to_string_lossy().into_owned();
        if s.is_empty() {
            return;
        }
        let target_key = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.last_vault_path = s.clone();
        self.recent_vaults.retain(|p| {
            let existing_key = fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p));
            existing_key != target_key && p != &s
        });
        self.recent_vaults.insert(0, s);
        self.recent_vaults.truncate(Self::MAX_RECENT_VAULTS);
    }

    /// 启动时优先使用的保险库路径：上次路径存在则复用；若 `last_vault_path`
    /// 为空则依次尝试 `recent_vaults` 中首个存在的文件；其余回退 `fallback`。
    pub fn startup_vault_path(&self, fallback: PathBuf) -> PathBuf {
        let last = &self.last_vault_path;
        if !last.is_empty() {
            let candidate = PathBuf::from(last);
            if candidate.is_file() {
                return candidate;
            }
            return fallback;
        }
        for recent in &self.recent_vaults {
            if !recent.is_empty() {
                let candidate = PathBuf::from(recent);
                if candidate.is_file() {
                    return candidate;
                }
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
            watchtower_opts: WatchtowerOpts::default(),
            generator_opts: GeneratorOpts::default(),
            allow_screenshots: false,
            lock_after_reboot: false,
            launch_at_login: false,
            launch_minimized: true,
            attachment_max_mb: default_attachment_max_mb(),
            language: default_language(),
            auto_type_hotkey: default_auto_type_hotkey(),
            display: DisplayConfig::default(),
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

/// 最近一次 [`load`] 是否因读取错误或 TOML 损坏而回退默认值。
pub fn last_load_corrupt() -> bool {
    LAST_LOAD_CORRUPT.load(Ordering::Relaxed)
}

/// 尽力将损坏的配置文件备份为同目录 `.bak` 副本。
fn backup_corrupt_file(path: &Path) {
    let Some(file_name) = path.file_name() else {
        return;
    };
    let mut bak_name = file_name.to_os_string();
    bak_name.push(".bak");
    let bak_path = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(dir) => dir.join(bak_name),
        None => PathBuf::from(bak_name),
    };
    let _ = fs::copy(path, bak_path);
}

/// 加载配置：文件不存在 / 不可读 / TOML 解析失败一律回退默认值
/// （契约：不返回 Result，坏配置不能阻止应用启动）。
///
/// 区分 `NotFound`（正常首启，[`last_load_corrupt`] 为 `false`）与读取/解析错误
/// （尽力备份为 `.bak`，[`last_load_corrupt`] 置为 `true`）。
pub fn load(path: &Path) -> AppConfig {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            LAST_LOAD_CORRUPT.store(false, Ordering::Relaxed);
            return AppConfig::default();
        }
        Err(_) => {
            backup_corrupt_file(path);
            LAST_LOAD_CORRUPT.store(true, Ordering::Relaxed);
            return AppConfig::default();
        }
    };
    match toml::from_str::<AppConfig>(&text) {
        Ok(cfg) => {
            LAST_LOAD_CORRUPT.store(false, Ordering::Relaxed);
            cfg
        }
        Err(_) => {
            backup_corrupt_file(path);
            LAST_LOAD_CORRUPT.store(true, Ordering::Relaxed);
            AppConfig::default()
        }
    }
}

/// 原子保存配置：`toml::to_string_pretty` → 建父目录 → 写同目录 `.tmp.<pid>`
/// → `sync_all` → `rename` 覆盖目标文件（失败时尽力清理临时文件）。
pub fn save(cfg: &AppConfig, path: &Path) -> Result<(), CoreError> {
    let text = toml::to_string_pretty(cfg)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        fs::create_dir_all(dir)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| CoreError::Format("配置路径缺少文件名".into()))?;
    let mut tmp_name = file_name.to_os_string();
    tmp_name.push(format!(".tmp.{}", std::process::id()));
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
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

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `config::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
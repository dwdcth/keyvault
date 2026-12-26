//! `KeyVaultApp`：全局应用状态机、`Tab` / `GenTab` 枚举与生命周期方法
//! （解锁 / 锁定 / 保存 / 自动锁定 / 剪贴板倒计时 / 热键重绑 / 体检刷新）。
//!
//! 视图模块只通过本文件定义的字段与方法与状态交互；壳层布局见 `shell.rs`，
//! `App` trait 的实现见 `app_run.rs`，编辑草稿见 `edit.rs`。

use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Instant;

use cpui::{Appearance, Options};
use cpui_desktop::{GlobalShortcuts, SingleInstance, Tray};
use cpui_notify::Notifications;
use keyvault_core::bitwarden::BitwardenClient;
use keyvault_core::config::ThemeMode;
use keyvault_core::model::{AccountKind, ItemKindTag, SecretString, SendItem, VaultItem};
use keyvault_core::watchtower::{self, Check, WatchtowerOptions, WatchtowerReport};
use keyvault_core::{search::SearchFilter, store, CoreError};

use crate::bus::UiBus;
use crate::edit::{AddAccountDraft, EditDraft, SendDraft};
use crate::generator_state::{GenHistoryEntry, GenTab};
use crate::platform;
use crate::theme::build_theme;
use crate::views::modals_sync::SyncConflictUi;

pub use crate::toast_state::{ToastMsg, ToastTone};

/// 主导航页签。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// 密码库。
    Vault,
    /// 生成器。
    Generator,
    /// 安全体检。
    Watchtower,
    /// 安全发送。
    Sends,
    /// 账户管理。
    Accounts,
    /// 设置。
    Settings,
}

impl Tab {
    /// 导航项标签（侧边栏 & 页头用；Wave 10 i18n——经 `tr()` 按当前语言翻译）。
    pub fn label(self) -> &'static str {
        match self {
            Self::Vault => crate::i18n::tr("密码库"),
            Self::Generator => crate::i18n::tr("生成器"),
            Self::Watchtower => crate::i18n::tr("安全体检"),
            Self::Sends => crate::i18n::tr("安全发送"),
            Self::Accounts => crate::i18n::tr("账户"),
            Self::Settings => crate::i18n::tr("设置"),
        }
    }

    /// 页头副标题（Wave 10 i18n 同上）。
    pub fn subtitle(self) -> &'static str {
        match self {
            Self::Vault => crate::i18n::tr("统一密码库 · 跨账户合并视图"),
            Self::Generator => crate::i18n::tr("密码 · 助记词 · PIN · SSH 密钥"),
            Self::Watchtower => crate::i18n::tr("14 项安全风险体检"),
            Self::Sends => crate::i18n::tr("加密临时分享草稿"),
            Self::Accounts => crate::i18n::tr("本地 · Bitwarden · KeePass"),
            Self::Settings => crate::i18n::tr("外观 · 安全 · 热键 · 工具 · 浏览器 · 备份"),
        }
    }
}

/// 过滤结果缓存条目：`rev`（保险库修订号）一致 + 全部过滤维度一致时复用 `ids`。
#[derive(Debug, Clone)]
struct FilteredCache {
    /// 保险库修订号（缓存失效依据）。
    rev: u64,
    /// 搜索词。
    query: String,
    /// 类型筛选。
    kind: ItemKindTag,
    /// 仅看收藏。
    favorites_only: bool,
    /// 显示回收站。
    show_trash: bool,
    /// 文件夹筛选。
    folder: Option<String>,
    /// 命中的条目 ID 序列。
    ids: Vec<String>,
}

/// 全局应用状态机。
pub struct KeyVaultApp {
    // ===== 配置与主题 =====
    /// 持久化应用配置。
    pub cfg: keyvault_core::config::AppConfig,
    /// 配置文件路径。
    pub cfg_path: PathBuf,
    /// 保险库文件路径。
    pub vault_path: PathBuf,
    /// 主密码（解锁期间驻留内存，锁定 / 退出时擦除）。
    pub master_password: Option<SecretString>,
    /// 缓存的主密钥（Wave 8：解锁时 Argon2id 派生一次，之后每次
    /// `save_vault` 经 `relock_with_key` 复用，免二次 KDF；锁定时丢弃）。
    pub cached_master_key: Option<keyvault_core::crypto::MasterKey>,
    /// 打开的加密保险库文件头（密文驻留）。
    pub vault_file: Option<store::VaultFile>,
    /// 解锁后的明文保险库。
    pub vault: Option<keyvault_core::model::Vault>,
    /// 是否处于锁定态。
    pub locked: bool,
    /// 是否首次运行（文件不存在 → 引导创建）。
    pub first_run: bool,

    // ===== 锁定页输入 =====
    /// 主密码输入。
    pub lock_password: String,
    /// 确认主密码（仅首次创建）。
    pub lock_confirm: String,
    /// 锁定页错误提示。
    pub lock_error: Option<String>,

    // ===== 密码库视图状态 =====
    /// 搜索词。
    pub vault_search: String,
    /// 类型筛选。
    pub vault_filter_kind: ItemKindTag,
    /// 仅看收藏。
    pub vault_favorites_only: bool,
    /// 显示回收站。
    pub vault_show_trash: bool,
    /// 当前文件夹筛选。
    pub vault_folder: Option<String>,
    /// 选中条目 ID（右侧详情面板）。
    pub vault_selected: Option<String>,
    /// 详情面板是否显示明文密码。
    pub vault_reveal_pw: bool,
    /// 快速搜索面板一次性触发器（全局热键 / 页头入口置位，`quick_search.rs` 消费）。
    pub quick_search_trigger: bool,

    // ===== 生成器视图状态 =====
    /// 生成器子页签。
    pub gen_tab: GenTab,
    /// 密码选项。
    pub gen_pw_opts: keyvault_core::generator::PasswordOptions,
    /// 助记词条数。
    pub gen_pp_words: usize,
    /// 助记词分隔符。
    pub gen_pp_sep: String,
    /// 助记词首字母大写。
    pub gen_pp_capitalize: bool,
    /// PIN 长度。
    pub gen_pin_len: usize,
    /// PIN 无重复数字。
    pub gen_pin_norepeats: bool,
    /// SSH 密钥注释。
    pub gen_ssh_comment: String,
    /// 当前生成结果（密码 / 助记词 / PIN）。
    pub gen_result: String,
    /// 当前 SSH 密钥对。
    pub gen_ssh: Option<keyvault_core::generator::SshKeyPair>,
    /// 生成历史。
    pub gen_history: Vec<GenHistoryEntry>,

    // ===== 安全体检视图状态 =====
    /// 最近一次体检报告。
    pub wt_report: Option<WatchtowerReport>,
    /// 下钻的分类。
    pub wt_focus: Option<Check>,
    /// 弱密码阈值（zxcvbn score ≤ 此值算弱）。
    pub wt_weak_score_max: u8,
    /// 即将过期天数。
    pub wt_expiring_days: u64,
    /// HIBP 在线泄露检测命中的条目 ID 集（watchtower 在线模式）。
    pub wt_hibp_items: std::collections::HashSet<String>,

    // ===== 云端同步状态（Bitwarden / HIBP / Sends，Wave 1） =====
    /// Bitwarden 同步口令弹窗目标账户 ID（`None` = 关闭）。
    pub bw_sync_target: Option<String>,
    /// Bitwarden 登录会话（同步后常驻内存；推送 / Sends 云端动作复用）。
    pub bw_session: Option<BitwardenClient>,
    /// `bw_session` 对应的本地账户 ID（会话与账户匹配依据）。
    pub bw_session_account: Option<String>,
    /// 云端发送列表缓存（`list_remote_sends` 回报）。
    pub cloud_sends: Vec<SendItem>,
    /// 云端同步 / 推送进行中（Bitwarden）。
    pub sync_busy: bool,
    /// HIBP 在线泄露检测进行中。
    pub hibp_busy: bool,
    /// 云端 Sends 操作进行中。
    pub sends_busy: bool,
    /// 同步冲突队列 + 弹窗触发（见 `views::modals_sync`）。
    pub sync_conflicts: SyncConflictUi,

    // ===== 安全发送视图状态 =====
    /// 新建 Send 表单。
    pub send_draft: SendDraft,

    // ===== 设置页草稿（autofill 守卫见字段） =====
    /// 主题模式。
    pub set_theme: ThemeMode,
    /// 强调色种子。
    pub set_accent: u32,
    /// 紧凑模式。
    pub set_compact: bool,
    /// 自动锁定分钟数。
    pub set_auto_lock: u32,
    /// 剪贴板清空秒数。
    pub set_clip_clear: u32,
    /// 关闭时驻留托盘。
    pub set_close_tray: bool,
    /// 唤窗热键（草稿）。
    pub set_hotkey_show: String,
    /// 快速搜索热键（草稿）。
    pub set_hotkey_search: String,
    /// git-ssh 工具路径草稿。
    pub set_git_path: String,
    /// git-ssh 自动回填守卫（首次探测才回填；用户清空后不抢输入）。
    pub set_git_autofilled: bool,
    /// git-ssh 路径是否已识别。
    pub set_git_ok: bool,
    /// 浏览器路径草稿。
    pub set_browser_path: String,
    /// 浏览器自动回填守卫。
    pub set_browser_autofilled: bool,
    /// 浏览器路径是否已识别。
    pub set_browser_ok: bool,

    // ===== 弹窗状态 =====
    /// 条目编辑弹窗是否打开。
    pub modal_edit_open: bool,
    /// 条目编辑草稿。
    pub edit_draft: EditDraft,
    /// 添加账户弹窗。
    pub modal_add_account: Option<AddAccountDraft>,
    /// 待确认删除的条目 ID。
    pub modal_confirm_delete: Option<String>,
    /// 导出备份弹窗。
    pub modal_export_open: bool,
    /// 导出备份口令。
    pub modal_export_password: String,
    /// 快捷键说明弹窗。
    pub modal_hotkeys_open: bool,

    // ===== Toast 队列 =====
    /// 待弹出 Toast（`App::ui` 每帧 drain）。
    pub toasts: VecDeque<ToastMsg>,

    // ===== 平台生命周期 =====
    /// 单实例锁。
    pub instance: Option<SingleInstance>,
    /// 托盘句柄。
    pub tray: Option<Tray>,
    /// 托盘是否已尝试初始化。
    pub tray_tried: bool,
    /// 全局热键后端。
    pub shortcuts: Option<GlobalShortcuts>,
    /// 已注册的唤窗热键。
    pub hotkey_show: Option<cpui::Shortcut>,
    /// 已注册的快速搜索热键。
    pub hotkey_search: Option<cpui::Shortcut>,
    pub hotkey_autotype: Option<cpui::Shortcut>, // Wave 10 P1-26：Auto-Type 直达热键。
    /// 热键是否已绑定过一次（`update` 内懒绑定守卫）。
    pub hotkey_bound: bool,
    /// 通知句柄。
    pub notifications: Option<Notifications>,
    /// 通知是否已尝试初始化。
    pub notify_tried: bool,
    /// 异步消息总线（`update` 内懒初始化）。
    pub bus: Option<UiBus>,
    /// 总线接收端。
    pub rx: std::sync::mpsc::Receiver<crate::bus::AppMsg>,
    /// 总线发送端（克隆给总线）。
    pub tx: std::sync::mpsc::Sender<crate::bus::AppMsg>,
    /// 外部工具探测是否已发起（一次性）。
    pub tool_probe_started: bool,
    /// 是否应退出。
    pub should_quit: bool,
    /// 是否需要重新打开主窗。
    pub reopen_main: bool,
    /// 重开主窗的 Wayland activation token。
    pub reopen_main_token: Option<String>,
    /// 剪贴板自动清空截止时刻。
    pub clipboard_deadline: Option<Instant>,
    /// 剪贴板当前内容标签。
    pub clipboard_label: String,
    /// 自动锁定截止时刻。
    pub auto_lock_deadline: Option<Instant>,
    /// 锁定纪元（每次 `lock_now` 递增；模块级 / 视图局部明文据此失效）。
    pub lock_epoch: u64,
    /// keyvaultd 最近一次异步探测结果（`DaemonProbed` 回写；锁定页入口消费）。
    pub daemon_status: Option<crate::daemon_client::StatusInfo>,
    /// 启动一次性服务模式接管判断是否已做（防轮询到达的探测重复触发接管）。
    pub daemon_takeover_checked: bool,
    /// 待确认删除的账户 ID（确认弹窗见 `views::accounts`）。
    pub modal_confirm_delete_account: Option<String>,

    // ===== 主导航 =====
    /// 当前页签。
    pub tab: Tab,
    /// SSH Agent 集成 UI 状态（Wave 2；见 `ssh_agent_ui.rs`）。
    pub ssh_agent: crate::ssh_agent_ui::SshAgentUiState,
    /// 浏览器集成 UI 状态（KeePassXC-Browser 桥接；见 `browser.rs`）。
    pub browser: crate::browser::BrowserUiState,
    /// 浏览器集成是否已做过启动初始化（载入配对 + 按需开监听）。
    pub browser_bootstrapped: bool,
    // ===== 过滤缓存（纯内部：无外部访问者） =====
    /// 保险库修订号（任何保险库内容变更时递增，作缓存失效依据）。
    pub(crate) vault_rev: u64,
    /// 过滤结果缓存（RefCell 内部可变性：`filtered_item_ids` 保持 `&self`，
    /// 避免纯重绘帧的重复字符串筛选；key 含修订号 + 全部过滤维度）。
    filtered_cache: std::cell::RefCell<Option<FilteredCache>>,
}

impl KeyVaultApp {
    /// 构建应用状态（`main.rs` / 视觉测试共用入口）。
    #[allow(clippy::field_reassign_with_default)]
    pub fn new(
        instance: Option<SingleInstance>,
        cfg: keyvault_core::config::AppConfig,
        cfg_path: PathBuf,
        vault_path: PathBuf,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        Self {
            locked: true,
            first_run: !vault_path.exists(),
            tab: Tab::Vault,
            ssh_agent: crate::ssh_agent_ui::SshAgentUiState::default(),
            browser: crate::browser::BrowserUiState::default(),
            browser_bootstrapped: false,
            vault_path,
            cfg_path,
            cfg: cfg.clone(),
            master_password: None,
            cached_master_key: None,
            vault_file: None,
            vault: None,
            lock_password: String::new(),
            lock_confirm: String::new(),
            lock_error: None,
            vault_search: String::new(),
            vault_filter_kind: ItemKindTag::All,
            vault_favorites_only: false,
            vault_show_trash: false,
            vault_folder: None,
            vault_selected: None,
            vault_reveal_pw: false,
            quick_search_trigger: false,
            gen_tab: GenTab::Password,
            gen_pw_opts: keyvault_core::generator::PasswordOptions::default(),
            gen_pp_words: 6,
            gen_pp_sep: "-".to_owned(),
            gen_pp_capitalize: true,
            gen_pin_len: 6,
            gen_pin_norepeats: false,
            gen_ssh_comment: "keyvault".to_owned(),
            gen_result: String::new(),
            gen_ssh: None,
            gen_history: Vec::new(),
            wt_report: None,
            wt_focus: None,
            wt_weak_score_max: 2,
            wt_expiring_days: 30,
            wt_hibp_items: std::collections::HashSet::new(),
            bw_sync_target: None,
            bw_session: None,
            bw_session_account: None,
            cloud_sends: Vec::new(),
            sync_busy: false,
            hibp_busy: false,
            sends_busy: false,
            sync_conflicts: SyncConflictUi::default(),
            send_draft: SendDraft::default(),
            set_theme: cfg.theme,
            set_accent: cfg.accent,
            set_compact: cfg.compact,
            set_auto_lock: cfg.auto_lock_minutes,
            set_clip_clear: cfg.clipboard_clear_secs,
            set_close_tray: cfg.close_to_tray,
            set_hotkey_show: cfg.hotkeys.show_app.clone(),
            set_hotkey_search: cfg.hotkeys.quick_search.clone(),
            set_git_path: cfg.tools.git_ssh_path.clone(),
            set_git_autofilled: false,
            set_git_ok: platform::tool_status(&cfg.tools.git_ssh_path),
            set_browser_path: cfg.tools.browser_path.clone(),
            set_browser_autofilled: false,
            set_browser_ok: platform::tool_status(&cfg.tools.browser_path),
            modal_edit_open: false,
            edit_draft: EditDraft::blank(),
            modal_add_account: None,
            modal_confirm_delete: None,
            modal_export_open: false,
            modal_export_password: String::new(),
            modal_hotkeys_open: false,
            toasts: VecDeque::new(),
            vault_rev: 0,
            filtered_cache: std::cell::RefCell::new(None),
            instance,
            tray: None,
            tray_tried: false,
            shortcuts: None,
            hotkey_show: None,
            hotkey_search: None,
            hotkey_autotype: None,
            hotkey_bound: false,
            notifications: None,
            notify_tried: false,
            bus: None,
            rx,
            tx,
            tool_probe_started: false,
            should_quit: false,
            reopen_main: false,
            reopen_main_token: None,
            clipboard_deadline: None,
            clipboard_label: String::new(),
            auto_lock_deadline: None,
            lock_epoch: 0,
            daemon_status: None,
            daemon_takeover_checked: false,
            modal_confirm_delete_account: None,
        }
    }

    /// 主窗口 Options（`app_id` 与 `APP_ID` 严格对齐）。
    pub fn main_window_options(&self) -> Options {
        let light = build_theme(false, self.cfg.accent, self.cfg.compact);
        let dark = build_theme(true, self.cfg.accent, self.cfg.compact);
        let appearance = match self.cfg.theme {
            ThemeMode::System => Appearance::System,
            ThemeMode::Light => Appearance::Light,
            ThemeMode::Dark => Appearance::Dark,
        };
        Options::new("KeyVault")
            .size(1280.0, 800.0)
            .min_size(1000.0, 680.0)
            .appearance(appearance)
            .themes(light, dark)
            .app_id(platform::APP_ID)
    }

    /// 推入一条 Toast。
    pub fn push_toast(
        &mut self,
        tone: ToastTone,
        title: impl Into<String>,
        body: impl Into<String>,
    ) {
        self.toasts.push_back(ToastMsg {
            tone,
            title: title.into(),
            body: body.into(),
        });
    }

    /// 成功 Toast。
    pub fn toast_ok(&mut self, title: impl Into<String>, body: impl Into<String>) {
        self.push_toast(ToastTone::Success, title, body);
    }

    /// 错误 Toast。
    pub fn toast_err(&mut self, title: impl Into<String>, body: impl Into<String>) {
        self.push_toast(ToastTone::Error, title, body);
    }

    /// 托盘状态刷新（锁定态 / 驻留勾选变化后调用）。
    pub fn refresh_tray(&mut self) {
        if let Some(tray) = &self.tray {
            let tooltip = if self.locked { "KeyVault · 已锁定" } else { "KeyVault" };
            tray.set_tooltip(tooltip);
            tray.set_menu(&platform::build_tray_menu(self.locked, self.set_close_tray));
        }
    }

    /// 以主密码解锁保险库文件。
    pub fn try_unlock(&mut self, password: &str) -> Result<(), CoreError> {
        let mut file = store::open(&self.vault_path)?;
        let key = keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf)?;
        let vault = file.unlock_with_key(&key)?;
        file.drop_ciphertext();
        self.cached_master_key = Some(key);
        self.vault_file = Some(file);
        self.vault = Some(vault);
        self.vault_rev += 1;
        self.master_password = Some(SecretString::new(password));
        self.locked = false;
        let vp = self.vault_path.clone();
        self.cfg.record_recent_vault(&vp);
        self.save_cfg();
        self.refresh_tray();
        self.touch_auto_lock();
        self.refresh_watchtower();
        Ok(())
    }

    /// 首次创建主密码并初始化空保险库（含本地默认账户）。
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn try_create(&mut self, password: &str) -> Result<(), CoreError> {
        let mut vault = keyvault_core::model::Vault::default();
        vault.accounts.push(keyvault_core::model::Account {
            id: keyvault_core::model::Vault::new_uuid(),
            label: "本地保险库".to_owned(),
            kind: AccountKind::Local,
            color_seed: self.cfg.accent,
            locked: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_sync_at: None,
        });
        let mut file = store::create(&self.vault_path, password, &vault)?;
        self.cached_master_key =
            keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf).ok();
        file.drop_ciphertext();
        self.vault_file = Some(file);
        self.vault = Some(vault);
        self.vault_rev += 1;
        self.master_password = Some(SecretString::new(password));
        self.locked = false;
        self.first_run = false;
        let vp = self.vault_path.clone();
        self.cfg.record_recent_vault(&vp);
        self.save_cfg();
        self.refresh_tray();
        self.touch_auto_lock();
        Ok(())
    }

    /// 载入演示数据（用户点击触发 / 离屏验收）。
    pub fn seed_demo(&mut self) {
        let vault = crate::demo::demo_vault();
        let password = crate::demo::DEMO_PASSWORD;
        if let Ok(mut file) = store::create(&self.vault_path, password, &vault) {
            self.cached_master_key =
                keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf).ok();
            file.drop_ciphertext();
            self.vault_file = Some(file);
            self.vault = Some(vault);
            self.vault_rev += 1;
            self.master_password = Some(SecretString::new(password));
            self.locked = false;
            self.first_run = false;
            self.refresh_tray();
            self.touch_auto_lock();
            self.refresh_watchtower();
            self.push_toast(ToastTone::Info, "演示数据就绪", "已载入示例条目，可随意浏览");
        }
    }

    /// 立即保存保险库（重新加密 + 原子写 + 备份轮换）。
    ///
    /// Wave 8：优先复用缓存的主密钥走 `relock_with_key`（免二次 Argon2id）；
    /// 缓存缺失时回退主密码现派生。`vault` / `vault_file` 不可用即返回
    /// `Err`（此前 `vault_file` 为 `None` 时静默成功的路径会让调用方误以为
    /// 已落盘——错误必须向上传播由 UI 提示）。
    pub fn save_vault(&mut self) -> Result<(), CoreError> {
        // 修订号递增：过滤缓存随之失效（所有内容变更路径都经过本方法）。
        self.vault_rev += 1;
        let vault = self
            .vault
            .as_ref()
            .ok_or_else(|| CoreError::other("保险库未解锁"))?;
        let file = self
            .vault_file
            .as_ref()
            .ok_or_else(|| CoreError::other("保险库文件句柄不可用"))?;
        if let Some(key) = self.cached_master_key.as_ref() {
            file.relock_with_key(vault, key)?;
        } else {
            let password = self
                .master_password
                .as_ref()
                .map(SecretString::as_str)
                .ok_or_else(|| CoreError::other("主密码不可用"))?;
            let key = keyvault_core::crypto::MasterKey::derive(password, &file.salt, &file.kdf)?;
            file.relock_with_key(vault, &key)?;
        }
        self.toast_ok("已保存", "保险库已加密写入并轮换备份");
        Ok(())
    }

    /// 重跑安全体检（弱密码 zxcvbn + 在线 HIBP 命中集 + 已泄露前缀）。
    pub fn refresh_watchtower(&mut self) {
        if let Some(vault) = &self.vault {
            let opts = WatchtowerOptions {
                weak_score_max: self.wt_weak_score_max,
                expiring_days: self.wt_expiring_days,
                // 离线前缀模式保留字段（当前恒空）；在线 HIBP 命中集由 worker 回写。
                compromised_prefixes: Default::default(),
                compromised_items: self.wt_hibp_items.clone(),
            };
            let extras = crate::views::watchtower::extras_from_cfg(
                &self.cfg.watchtower_opts, crate::views::watchtower::normalized_rp_ids(vault));
            self.wt_report = Some(watchtower::scan_with(&vault.items, &opts, &extras));
        }
    }

    /// 应用设置草稿 → 持久化 + 重绑热键 + 刷新托盘。
    pub fn apply_settings(&mut self) {
        let cfg = &mut self.cfg;
        cfg.theme = self.set_theme;
        cfg.accent = self.set_accent;
        cfg.compact = self.set_compact;
        cfg.auto_lock_minutes = self.set_auto_lock;
        cfg.clipboard_clear_secs = self.set_clip_clear;
        cfg.close_to_tray = self.set_close_tray;
        cfg.hotkeys.show_app = self.set_hotkey_show.clone();
        cfg.hotkeys.quick_search = self.set_hotkey_search.clone();
        cfg.tools.git_ssh_path = self.set_git_path.trim().to_owned();
        cfg.tools.browser_path = self.set_browser_path.trim().to_owned();
        let _ = keyvault_core::config::save(&self.cfg, &self.cfg_path);
        self.rebind_hotkeys();
        self.refresh_tray();
        self.touch_auto_lock();
        self.toast_ok("设置已保存", "改动已写入 config.toml");
    }

    /// 保存配置（不提示）。
    pub fn save_cfg(&mut self) {
        let _ = keyvault_core::config::save(&self.cfg, &self.cfg_path);
    }

    /// 重绑全局热键（Wayland Portal）。
    pub fn rebind_hotkeys(&mut self) {
        if let Some(shortcuts) = &self.shortcuts {
            for prev in [self.hotkey_show.take(), self.hotkey_search.take(), self.hotkey_autotype.take()]
                .into_iter().flatten()
            {
                shortcuts.unregister(prev);
            }
            if let Some(show) = platform::parse_shortcut(&self.cfg.hotkeys.show_app)
                && shortcuts.register(show, "唤出 KeyVault 主窗").is_ok() {
                    self.hotkey_show = Some(show);
                }
            if let Some(search) = platform::parse_shortcut(&self.cfg.hotkeys.quick_search)
                && shortcuts.register(search, "快速搜索条目").is_ok() {
                    self.hotkey_search = Some(search);
                }
            // Wave 10 P1-26：Auto-Type 直达热键（cfg.auto_type_hotkey）。
            if let Some(autotype) = platform::parse_shortcut(&self.cfg.auto_type_hotkey)
                && shortcuts.register(autotype, "Auto-Type 直达搜索").is_ok() {
                    self.hotkey_autotype = Some(autotype);
                }
        }
    }

    /// 唤出主窗（带 Wayland activation token）。
    pub fn request_open_main(&mut self, token: Option<String>) {
        self.reopen_main = true;
        self.reopen_main_token = token;
    }

    /// 当前搜索过滤器。
    pub fn search_filter(&self) -> SearchFilter {
        SearchFilter {
            query: self.vault_search.clone(),
            kind: (self.vault_filter_kind != ItemKindTag::All).then_some(self.vault_filter_kind),
            favorites_only: self.vault_favorites_only,
            show_trash: self.vault_show_trash,
            folder: self.vault_folder.clone(),
            tag: None,
            account: None,
        }
    }

    /// 过滤 + 排序后的条目 ID 列表（表格渲染顺序：更新时间倒序）。
    ///
    /// 轻量缓存：保险库修订号 + 全部过滤维度一致时直接复用上次结果，
    /// 避免纯指针移动 / TOTP 倒计时重绘帧的重复字符串筛选（RefCell 保持
    /// `&self` 签名，视图层无需改动）。
    pub fn filtered_item_ids(&self) -> Vec<String> {
        let Some(vault) = &self.vault else {
            return Vec::new();
        };
        // 缓存命中（维度全等 + 修订号一致）。
        let cache_hit = self
            .filtered_cache
            .borrow()
            .as_ref()
            .filter(|c| {
                c.rev == self.vault_rev
                    && c.query == self.vault_search
                    && c.kind == self.vault_filter_kind
                    && c.favorites_only == self.vault_favorites_only
                    && c.show_trash == self.vault_show_trash
                    && c.folder == self.vault_folder
            })
            .map(|c| c.ids.clone());
        if let Some(ids) = cache_hit {
            return ids;
        }
        let mut filter = self.search_filter();
        let query_trash =
            keyvault_core::search_query::parse(&self.vault_search).is_trash == Some(true);
        if query_trash {
            filter.show_trash = true;
        }
        let mut hits: Vec<&VaultItem> = keyvault_core::search::filter_items_named(vault, &filter);
        // 回收站模式或 `is:trash` 只显示已删除条目；普通模式只显示存活条目。
        if self.vault_show_trash || query_trash {
            hits.retain(|item| item.deleted);
        } else {
            hits.retain(|item| !item.deleted);
        }
        hits.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.name.cmp(&a.name))
        });
        let ids: Vec<String> = hits.iter().map(|item| item.id.clone()).collect();
        // 计算结果写回缓存（RefCell：与 `vault` 的不可变借用无冲突）。
        *self.filtered_cache.borrow_mut() = Some(FilteredCache {
            rev: self.vault_rev,
            query: self.vault_search.clone(),
            kind: self.vault_filter_kind,
            favorites_only: self.vault_favorites_only,
            show_trash: self.vault_show_trash,
            folder: self.vault_folder.clone(),
            ids: ids.clone(),
        });
        ids
    }

    /// 按 ID 引用条目。
    pub fn item(&self, id: Option<&str>) -> Option<&VaultItem> {
        self.vault.as_ref()?.item(id?)
    }

    /// 按 ID 可变引用条目。
    pub fn item_mut(&mut self, id: &str) -> Option<&mut VaultItem> {
        self.vault.as_mut()?.item_mut(id)
    }

    /// 开始编辑：`item_id = None` 表示新建。
    pub fn open_edit(&mut self, item_id: Option<&str>) {
        let account_id = self
            .vault
            .as_ref()
            .and_then(|v| v.primary_account())
            .map(|a| a.id.clone())
            .unwrap_or_default();
        let draft = match item_id.and_then(|id| self.item(Some(id))) {
            Some(item) => EditDraft::from_item(item, &account_id),
            None => EditDraft::blank_with(account_id, self.edit_draft.kind_tag),
        };
        self.edit_draft = draft;
        self.modal_edit_open = true;
    }

    /// 提交编辑草稿（更新走 [`EditDraft::merge_into`] 合并语义，保留草稿外字段）。
    pub fn commit_edit(&mut self) -> Result<(), CoreError> {
        let editing_id = self.edit_draft.editing_id.clone();
        let now = chrono::Utc::now();
        let vault = self
            .vault
            .as_mut()
            .ok_or_else(|| CoreError::other("保险库未解锁"))?;
        match editing_id {
            Some(id) => {
                if let Some(item) = vault.item_mut(&id) {
                    EditDraft::merge_into(&self.edit_draft, item, now);
                    item.updated_at = now;
                }
                keyvault_core::bitwarden::sync::mark_dirty(vault, &id);
            }
            None => {
                let account_id = self.edit_draft.account_id.clone();
                let item = self.edit_draft.to_item(&account_id, &keyvault_core::model::Vault::new_uuid(), now);
                vault.items.push(item);
            }
        }
        self.modal_edit_open = false;
        self.save_vault()?;
        self.refresh_watchtower();
        Ok(())
    }

    /// 删除条目（已删除 → 彻底删除；否则移入回收站）。
    pub fn delete_item(&mut self, id: &str) -> Result<(), CoreError> {
        let vault = self
            .vault
            .as_mut()
            .ok_or_else(|| CoreError::other("保险库未解锁"))?;
        let purge = vault.item(id).is_some_and(|item| item.deleted);
        if purge {
            vault.items.retain(|item| item.id != id);
        } else if let Some(item) = vault.item_mut(id) {
            let now = chrono::Utc::now();
            (item.deleted, item.deleted_at, item.updated_at) = (true, Some(now), now);
            keyvault_core::bitwarden::sync::mark_dirty(vault, id);
        }
        if self.vault_selected.as_deref() == Some(id) {
            self.vault_selected = None;
        }
        self.save_vault()?;
        self.refresh_watchtower();
        Ok(())
    }
}
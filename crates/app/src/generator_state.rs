//! 生成器视图状态类型、词表缓存、选项持久化与加密历史同步（Wave 10 / Wave C）。

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use keyvault_core::CoreError;
use keyvault_core::generator::{PasswordOptions, UsernameScheme};
use keyvault_core::model::{GenHistoryEntry as VaultGenHistoryEntry, SecretString};

use crate::app::KeyVaultApp;

/// 生成历史最大条数（内存与加密保险库共用上限）。
pub const MAX_GEN_HISTORY: usize = 64;
/// 允许导入的自定义词表文件大小上限（8 MiB，防误选大文件占满内存）。
const MAX_WORDLIST_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// 生成器子页签。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenTab {
    /// 密码。
    Password,
    /// 助记词（Passphrase）。
    Passphrase,
    /// PIN。
    Pin,
    /// 用户名（Wave 10 P1-15：词组 / 随机字符 / 邮箱前缀）。
    Username,
    /// SSH 密钥。
    SshKey,
    /// 邮箱别名（Email Relay，Wave 4）。
    EmailRelay,
}

impl GenTab {
    /// 子页签名。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Password => "密码",
            Self::Passphrase => "助记词",
            Self::Pin => "PIN",
            Self::Username => "用户名",
            Self::SshKey => "SSH 密钥",
            Self::EmailRelay => "邮箱别名",
        }
    }

    /// 从持久化标签解析子页签（未知值回退密码页签）。
    pub fn from_label(label: &str) -> Self {
        match label.trim() {
            "助记词" | "passphrase" => Self::Passphrase,
            "PIN" | "pin" => Self::Pin,
            "用户名" | "username" => Self::Username,
            "SSH 密钥" | "ssh" => Self::SshKey,
            "邮箱别名" | "relay" => Self::EmailRelay,
            _ => Self::Password,
        }
    }
}

/// 生成历史一条记录。
#[derive(Debug, Clone)]
pub struct GenHistoryEntry {
    /// 子页签。
    pub tab: GenTab,
    /// 生成结果。
    pub value: String,
    /// 时间。
    pub at: DateTime<Utc>,
}

/// 用户名生成模式（P1-15）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsernameMode {
    /// 词组式（EFF 词表 + 数字后缀）。
    Words,
    /// 随机字符（首字符恒为小写字母）。
    RandomChars,
    /// 邮箱前缀（plus-addressing / catch-all，P2-7）。
    EmailAlias,
}

/// 用户名选项（会话内存；`regenerate` 无 `ui` 参数，经静态槽跨帧读取）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsernameUi {
    /// 模式。
    pub mode: UsernameMode,
    /// 词组式词数。
    pub words: usize,
    /// 词组式数字后缀位数。
    pub digits: usize,
    /// 词组式分隔符。
    pub sep: String,
    /// 随机字符长度。
    pub length: usize,
    /// 随机字符含大写。
    pub upper: bool,
    /// 随机字符含数字。
    pub use_digits: bool,
    /// plus 模式基础邮箱本地部（子域寻址下可选作固定本地部）。
    pub local: String,
    /// 域名。
    pub domain: String,
    /// plus 模式追加标记（子域寻址下可选作子域标签）。
    pub tag: String,
    /// catch-all 模式。
    pub catch_all: bool,
    /// 子域寻址模式（`user@sub.domain`，Wave C P2-7）。
    pub subdomain: bool,
}

impl Default for UsernameUi {
    fn default() -> Self {
        Self {
            mode: UsernameMode::Words,
            words: 2,
            digits: 2,
            sep: "-".to_owned(),
            length: 12,
            upper: false,
            use_digits: true,
            local: String::new(),
            domain: String::new(),
            tag: String::new(),
            catch_all: false,
            subdomain: false,
        }
    }
}

impl UsernameUi {
    /// 转为 core 生成方案。
    pub fn to_scheme(&self) -> UsernameScheme {
        match self.mode {
            UsernameMode::Words => UsernameScheme::Words {
                count: self.words,
                sep: self.sep.clone(),
                digits: self.digits,
            },
            UsernameMode::RandomChars => UsernameScheme::RandomChars {
                length: self.length,
                upper: self.upper,
                digits: self.use_digits,
            },
            UsernameMode::EmailAlias if self.subdomain => UsernameScheme::EmailSubdomain {
                domain: self.domain.clone(),
                local_prefix: if self.catch_all {
                    String::new()
                } else {
                    self.local.clone()
                },
                tag: self.tag.clone(),
            },
            UsernameMode::EmailAlias => UsernameScheme::EmailAlias {
                local: self.local.clone(),
                domain: self.domain.clone(),
                tag: self.tag.clone(),
                catch_all: self.catch_all,
            },
        }
    }

    /// 模式持久化编号（0=词组 1=随机字符 2=邮箱前缀）。
    pub const fn mode_code(mode: UsernameMode) -> u8 {
        match mode {
            UsernameMode::Words => 0,
            UsernameMode::RandomChars => 1,
            UsernameMode::EmailAlias => 2,
        }
    }

    /// 从持久化编号解析模式。
    pub const fn mode_from_code(code: u8) -> UsernameMode {
        match code {
            1 => UsernameMode::RandomChars,
            2 => UsernameMode::EmailAlias,
            _ => UsernameMode::Words,
        }
    }
}

/// 用户名选项静态槽（单窗口应用；锁损坏按默认值重建，绝不 panic）。
static USERNAME_OPTS: Mutex<Option<UsernameUi>> = Mutex::new(None);
/// 自定义词表内存缓存：`(wordlists_dir, name, words)`。
static WORDLIST_CACHE: Mutex<Option<(PathBuf, String, Vec<String>)>> = Mutex::new(None);

/// 读取用户名选项（未初始化 / 锁损坏 → 默认值副本）。
pub fn username_opts() -> UsernameUi {
    USERNAME_OPTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default()
}

/// 写回用户名选项（锁损坏时重建槽位）。
pub fn set_username_opts(opts: UsernameUi) {
    *USERNAME_OPTS.lock().unwrap_or_else(|e| e.into_inner()) = Some(opts);
}

/// 应用自定义词表目录（`<data_dir>/wordlists`）。
pub fn app_wordlists_dir(app: &KeyVaultApp) -> PathBuf {
    let data_dir = app
        .vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| {
            keyvault_core::store::vault_default_path()
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        });
    keyvault_core::wordlist::wordlists_dir(&data_dir)
}

/// 清空自定义词表缓存（导入 / 删除 / 重新加载配置后调用）。
pub fn invalidate_wordlist_cache() {
    *WORDLIST_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 读取自定义词表（带单槽缓存，避免每帧重复读盘）。
pub fn load_custom_wordlist(app: &KeyVaultApp, name: &str) -> Result<Vec<String>, CoreError> {
    let dir = app_wordlists_dir(app);
    {
        let cache = WORDLIST_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((cached_dir, cached_name, words)) = cache.as_ref()
            && *cached_dir == dir
            && cached_name == name
        {
            return Ok(words.clone());
        }
    }
    let words = keyvault_core::wordlist::load_wordlist(&dir, name)?;
    *WORDLIST_CACHE.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((dir, name.to_owned(), words.clone()));
    Ok(words)
}

/// 当前选定助记词词表的词数（未选或缺失时回退 EFF 长词表）。
pub fn active_wordlist_len(app: &KeyVaultApp) -> usize {
    let name = app.cfg.generator_opts.wordlist.trim();
    if name.is_empty() {
        return keyvault_core::generator::eff_wordlist_len();
    }
    load_custom_wordlist(app, name)
        .map(|w| w.len())
        .unwrap_or_else(|_| keyvault_core::generator::eff_wordlist_len())
}

/// 按当前词表设置生成助记词（自定义词表缺失时 Toast 并回退 EFF 词表）。
pub fn generate_passphrase_value(app: &mut KeyVaultApp) -> String {
    let words = app.gen_pp_words;
    let sep = if app.gen_pp_sep.is_empty() {
        "-".to_owned()
    } else {
        app.gen_pp_sep.clone()
    };
    let capitalize = app.gen_pp_capitalize;
    let custom_name = app.cfg.generator_opts.wordlist.trim().to_owned();
    if custom_name.is_empty() {
        return keyvault_core::generator::generate_passphrase(words, &sep, capitalize);
    }
    match load_custom_wordlist(app, &custom_name) {
        Ok(list) => keyvault_core::generator::generate_passphrase_from_words(
            &list, words, &sep, capitalize,
        ),
        Err(e) => {
            app.toast_err("词表加载失败，已回退 EFF 词表", e.to_string());
            keyvault_core::generator::generate_passphrase(words, &sep, capitalize)
        }
    }
}

/// 处理文件对话框选中的自定义词表文件，成功返回 `true`。
pub fn handle_wordlist_import(app: &mut KeyVaultApp, path: &Path) -> bool {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) => {
            app.toast_err("导入词表失败", e.to_string());
            return false;
        }
    };
    if meta.len() > MAX_WORDLIST_FILE_BYTES {
        app.toast_err("导入词表失败", "词表文件超过 8 MiB 上限");
        return false;
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let name = keyvault_core::wordlist::sanitize_name(stem);
    if name.is_empty() {
        app.toast_err("导入词表失败", "文件名不含有效字符");
        return false;
    }
    let content = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            app.toast_err("导入词表失败", format!("读取 UTF-8 文本失败：{e}"));
            return false;
        }
    };
    let dir = app_wordlists_dir(app);
    match keyvault_core::wordlist::import_wordlist(&dir, &name, &content) {
        Ok(count) => {
            invalidate_wordlist_cache();
            app.cfg.generator_opts.wordlist = name.clone();
            app.save_cfg();
            app.toast_ok("词表已导入", format!("已导入「{name}」（{count} 词）"));
            true
        }
        Err(e) => {
            app.toast_err("导入词表失败", e.to_string());
            false
        }
    }
}

/// 从 `app.cfg.generator_opts` 加载全部生成器选项到内存态（Wave C P2-9）。
pub fn load_opts_into_app(app: &mut KeyVaultApp) {
    let g = app.cfg.generator_opts.clone();
    app.gen_pw_opts = PasswordOptions {
        length: g.password_length,
        upper: g.password_upper,
        lower: g.password_lower,
        digits: g.password_digits,
        symbols: g.password_symbols,
        exclude_ambiguous: g.password_exclude_ambiguous,
    };
    app.gen_pp_words = g.passphrase_words;
    app.gen_pp_sep = g.passphrase_sep;
    app.gen_pp_capitalize = g.passphrase_capitalize;
    app.gen_pin_len = g.pin_length;
    app.gen_pin_norepeats = g.pin_no_repeat;
    app.gen_ssh_comment = g.ssh_comment;
    let mut u = username_opts();
    u.mode = UsernameUi::mode_from_code(g.username_mode);
    u.words = g.username_words;
    u.digits = g.username_digits;
    u.length = g.username_len;
    u.domain = g.username_domain;
    u.local = g.username_local;
    u.tag = g.username_tag;
    u.catch_all = g.username_catch_all;
    u.subdomain = g.username_subdomain;
    set_username_opts(u);
    invalidate_wordlist_cache();
}

/// 把当前生成器参数（密码/助记词/PIN/SSH/用户名）写回 `app.cfg.generator_opts` 并落盘。
pub fn persist_generator_opts(app: &mut KeyVaultApp, ssh_algorithm: Option<String>) {
    let u = username_opts();
    let g = &mut app.cfg.generator_opts;
    g.password_length = app.gen_pw_opts.length;
    g.password_upper = app.gen_pw_opts.upper;
    g.password_lower = app.gen_pw_opts.lower;
    g.password_digits = app.gen_pw_opts.digits;
    g.password_symbols = app.gen_pw_opts.symbols;
    g.password_exclude_ambiguous = app.gen_pw_opts.exclude_ambiguous;
    g.passphrase_words = app.gen_pp_words;
    g.passphrase_sep = app.gen_pp_sep.clone();
    g.passphrase_capitalize = app.gen_pp_capitalize;
    g.pin_length = app.gen_pin_len;
    g.pin_no_repeat = app.gen_pin_norepeats;
    g.ssh_comment = app.gen_ssh_comment.clone();
    if let Some(algorithm) = ssh_algorithm {
        g.ssh_algorithm = algorithm;
    }
    g.username_mode = UsernameUi::mode_code(u.mode);
    g.username_words = u.words;
    g.username_digits = u.digits;
    g.username_len = u.length;
    g.username_domain = u.domain;
    g.username_local = u.local;
    g.username_tag = u.tag;
    g.username_catch_all = u.catch_all;
    g.username_subdomain = u.subdomain;
    app.save_cfg();
}

/// 记入生成历史（上限 64 条），开启加密持久化时同步写入 `.kvlt`。
pub fn push_history(app: &mut KeyVaultApp, tab: GenTab, value: String) {
    app.gen_history.push(GenHistoryEntry {
        tab,
        value,
        at: Utc::now(),
    });
    if app.gen_history.len() > MAX_GEN_HISTORY {
        let overflow = app.gen_history.len() - MAX_GEN_HISTORY;
        app.gen_history.drain(..overflow);
    }
    if app.cfg.generator_opts.persist_history {
        sync_history_to_vault(app);
    }
}

/// 清空加密保险库内的生成器历史并保存（仅在库内原本非空时触发落盘）。
pub fn clear_vault_history(app: &mut KeyVaultApp) {
    let had_entries = app
        .vault
        .as_ref()
        .is_some_and(|v| !v.gen_history.is_empty());
    if !had_entries {
        return;
    }
    if let Some(vault) = app.vault.as_mut() {
        vault.gen_history.clear();
    }
    if app.vault_file.is_some()
        && let Err(e) = app.save_vault()
    {
        app.toast_err("保存失败", e.to_string());
    }
}

/// 将内存生成历史镜像至加密保险库 `vault.gen_history`（关闭开关时清空并保存）。
pub fn sync_history_to_vault(app: &mut KeyVaultApp) {
    if !app.cfg.generator_opts.persist_history {
        clear_vault_history(app);
        return;
    }
    let Some(vault) = app.vault.as_mut() else {
        return;
    };
    let entries: Vec<VaultGenHistoryEntry> = app
        .gen_history
        .iter()
        .rev()
        .take(MAX_GEN_HISTORY)
        .rev()
        .map(|entry| VaultGenHistoryEntry {
            kind: entry.tab.label().to_owned(),
            value: SecretString::new(entry.value.clone()),
            created_at: entry.at,
        })
        .collect();
    vault.gen_history = entries;
    if app.vault_file.is_some()
        && let Err(e) = app.save_vault()
    {
        app.toast_err("保存失败", e.to_string());
    }
}

/// 解锁时从加密保险库加载生成器历史（仅当 `persist_history == true`）。
pub fn load_history_from_vault(app: &mut KeyVaultApp) {
    if !app.cfg.generator_opts.persist_history {
        return;
    }
    let Some(vault) = app.vault.as_ref() else {
        return;
    };
    let skip = vault.gen_history.len().saturating_sub(MAX_GEN_HISTORY);
    app.gen_history = vault
        .gen_history
        .iter()
        .skip(skip)
        .map(|entry| GenHistoryEntry {
            tab: GenTab::from_label(&entry.kind),
            value: entry.value.as_str().to_owned(),
            at: entry.created_at,
        })
        .collect();
}

//! 生成器视图状态类型（含 Wave 10 用户名生成选项的会话内存槽）。

use std::sync::Mutex;

use chrono::{DateTime, Utc};
use keyvault_core::generator::UsernameScheme;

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
#[derive(Debug, Clone)]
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
    /// plus 模式基础邮箱本地部。
    pub local: String,
    /// 域名。
    pub domain: String,
    /// plus 模式追加标记。
    pub tag: String,
    /// catch-all 模式。
    pub catch_all: bool,
}

impl Default for UsernameUi {
    fn default() -> Self {
        Self {
            mode: UsernameMode::Words,
            words: 2,
            digits: 2,
            sep: "-".to_owned(),
            length: 10,
            upper: false,
            use_digits: true,
            local: String::new(),
            domain: String::new(),
            tag: String::new(),
            catch_all: false,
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
            UsernameMode::EmailAlias => UsernameScheme::EmailAlias {
                local: self.local.clone(),
                domain: self.domain.clone(),
                tag: self.tag.clone(),
                catch_all: self.catch_all,
            },
        }
    }
}

/// 用户名选项静态槽（单窗口应用；锁损坏按默认值重建，绝不 panic）。
static USERNAME_OPTS: Mutex<Option<UsernameUi>> = Mutex::new(None);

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

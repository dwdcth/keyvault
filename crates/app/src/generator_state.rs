//! 生成器视图状态类型。

use chrono::{DateTime, Utc};

/// 生成器子页签。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenTab {
    /// 密码。
    Password,
    /// 助记词（Passphrase）。
    Passphrase,
    /// PIN。
    Pin,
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
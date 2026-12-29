//! 生成器参数持久化（`[generator_opts]` 段，自 `config.rs` 拆出控行数红线）。
//!
//! 全部字段带 `#[serde(default)]` 保证旧 `config.toml` 无缝兼容。
//! **安全红线**：绝不存放 `api_key` 或任何明文密码 / 生成历史！

use serde::{Deserialize, Serialize};

const fn default_true() -> bool {
    true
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
const fn default_username_words() -> usize {
    2
}
const fn default_username_digits() -> usize {
    2
}
const fn default_username_len() -> usize {
    12
}

/// 生成器参数持久化（`[generator_opts]` 段）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
    /// 助记词词表（空串 = 内置 EFF 长词表；否则为自定义词表名）。
    #[serde(default)]
    pub wordlist: String,
    /// PIN 长度。
    #[serde(default = "default_pin_length")]
    pub pin_length: usize,
    /// PIN 无重复数字。
    #[serde(default)]
    pub pin_no_repeat: bool,
    /// SSH 密钥算法（`ed25519` / `ecdsa-p256` / `rsa-4096`…）。
    #[serde(default = "default_ssh_algorithm")]
    pub ssh_algorithm: String,
    /// SSH 密钥注释。
    #[serde(default)]
    pub ssh_comment: String,
    /// 是否将生成器历史加密持久化至 `.kvlt` 保险库（默认关闭）。
    #[serde(default)]
    pub persist_history: bool,
    /// 用户名方案（0=词组 1=随机字符 2=邮箱别名）。
    #[serde(default)]
    pub username_mode: u8,
    /// 用户名词组数。
    #[serde(default = "default_username_words")]
    pub username_words: usize,
    /// 用户名数字后缀位数。
    #[serde(default = "default_username_digits")]
    pub username_digits: usize,
    /// 随机用户名字符长度。
    #[serde(default = "default_username_len")]
    pub username_len: usize,
    /// 用户名邮箱域名。
    #[serde(default)]
    pub username_domain: String,
    /// 用户名邮箱本地部。
    #[serde(default)]
    pub username_local: String,
    /// 用户名邮箱标签（plus-addressing）。
    #[serde(default)]
    pub username_tag: String,
    /// 用户名邮箱 catch-all 开关。
    #[serde(default)]
    pub username_catch_all: bool,
    /// 用户名邮箱子域寻址开关（`user@sub.domain`）。
    #[serde(default)]
    pub username_subdomain: bool,
    /// 转发邮箱非秘密字段：自有域名（绝不存 API Key）。
    #[serde(default)]
    pub relay_domain: String,
    /// 转发邮箱非秘密字段：目标邮箱（绝不存 API Key）。
    #[serde(default)]
    pub relay_destination: String,
    /// 转发邮箱非秘密字段：Cloudflare Zone ID（绝不存 API Key）。
    #[serde(default)]
    pub relay_zone_id: String,
    /// 转发邮箱非秘密字段：账户名（绝不存 API Key）。
    #[serde(default)]
    pub relay_account: String,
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
            wordlist: String::new(),
            pin_length: default_pin_length(),
            pin_no_repeat: false,
            ssh_algorithm: default_ssh_algorithm(),
            ssh_comment: String::new(),
            persist_history: false,
            username_mode: 0,
            username_words: default_username_words(),
            username_digits: default_username_digits(),
            username_len: default_username_len(),
            username_domain: String::new(),
            username_local: String::new(),
            username_tag: String::new(),
            username_catch_all: false,
            username_subdomain: false,
            relay_domain: String::new(),
            relay_destination: String::new(),
            relay_zone_id: String::new(),
            relay_account: String::new(),
        }
    }
}

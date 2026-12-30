//! 核心错误类型（thiserror）。

use keepass::db::DatabaseOpenError;

/// `keyvault-core` 的统一错误。所有用户数据 / IO / 加解密路径一律返回
/// `Result<_, CoreError>`，禁止 `unwrap()`。
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// AEAD / Argon2 底层密码学失败。
    #[error("密码学操作失败: {0}")]
    Crypto(String),

    /// 保险库文件头或格式无效。
    #[error("保险库文件格式无效: {0}")]
    Format(String),

    /// 密码错误（解密校验失败）。
    #[error("主密码不正确，或保险库文件已损坏")]
    BadPassword,

    /// 文件系统错误。
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),

    /// JSON 序列化 / 反序列化失败。
    #[error("JSON 处理失败: {0}")]
    Json(#[from] serde_json::Error),

    /// TOML 反序列化失败。
    #[error("TOML 解析失败: {0}")]
    TomlDe(#[from] toml::de::Error),

    /// TOML 序列化失败。
    #[error("TOML 序列化失败: {0}")]
    TomlSer(#[from] toml::ser::Error),

    /// `.kdbx` 导入失败（含密码错误 / 文件损坏）。
    #[error("KDBX 导入失败: {0}")]
    Kdbx(#[from] DatabaseOpenError),

    /// TOTP 配置 / otpauth URI 无效。
    #[error("TOTP 配置无效: {0}")]
    Totp(String),

    /// URL 解析失败。
    #[error("URL 无效: {0}")]
    Url(#[from] url::ParseError),

    /// SSH 密钥生成 / 编码失败。
    #[error("SSH 密钥错误: {0}")]
    Ssh(#[from] ssh_key::Error),

    /// 当前版本不支持的输入或操作（如 KDBX 3.x 写回）。
    #[error("暂不支持: {0}")]
    Unsupported(String),

    /// 并发冲突（HTTP 412 / 本地资源库并发修改 / 会话代际变更）。
    #[error("{0}")]
    Conflict(String),

    /// 其他错误。
    #[error("{0}")]
    Other(String),
}

impl CoreError {
    /// 以 `Other` 包装任意字符串错误。
    pub fn other(message: impl Into<String>) -> CoreError {
        CoreError::Other(message.into())
    }
}
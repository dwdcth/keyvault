//! CLI 上下文：保险库路径 / 主密码来源 / secrets 策略与打开解锁辅助，
//! 以及统一错误类型（单行 `[错误] …` → stderr，退出码 1）。

use std::path::PathBuf;

use keyvault_core::store::{self, VaultFile};
use keyvault_core::{CoreError, ItemKindTag, SecretString, Vault};

/// 主密码环境变量（`--password` 缺省时读取）。
pub const PASSWORD_ENV: &str = "KEYVAULT_PASSWORD";

/// CLI 统一错误：`main` 捕获后输出单行 `[错误] {err}` 并以退出码 1 结束。
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// `keyvault-core` 错误。
    #[error("{0}")]
    Core(#[from] CoreError),
    /// `keyvault-browser-bridge` 错误。
    #[error("{0}")]
    Bridge(#[from] keyvault_browser_bridge::BridgeError),
    /// IO 错误（stdio 读写等）。
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    /// CLI 层错误（密码缺失 / 条目未找到 / 参数语义非法等）。
    #[error("{0}")]
    Message(String),
}

/// 命令上下文：已解析的保险库路径、主密码与机密放行策略。
#[derive(Debug, Clone)]
pub struct CliCtx {
    /// 保险库文件路径（`--vault` 或默认 `store::vault_default_path()`）。
    pub vault_path: PathBuf,
    /// 主密码（`--password` 优先，空串视同未提供；否则 `KEYVAULT_PASSWORD`）。
    pub password: String,
    /// 是否放行明文机密（`mcp serve --allow-secrets`）。
    pub allow_secrets: bool,
}

impl CliCtx {
    /// 解析密码来源：`--password` → 环境变量 → 单行错误（不做交互式提示）。
    pub fn resolve(
        vault_path: PathBuf,
        password: Option<&str>,
        allow_secrets: bool,
    ) -> Result<Self, CliError> {
        let password = match password.filter(|p| !p.is_empty()) {
            Some(p) => p.to_owned(),
            None => std::env::var(PASSWORD_ENV).map_err(|_| {
                CliError::Message(format!(
                    "未提供主密码：请传 --password 或设置环境变量 {PASSWORD_ENV}"
                ))
            })?,
        };
        Ok(Self {
            vault_path,
            password,
            allow_secrets,
        })
    }

    /// 打开保险库文件（不存在 → 友好单行错误；其余交给 core）。
    pub fn open(&self) -> Result<VaultFile, CliError> {
        if !self.vault_path.exists() {
            return Err(CliError::Message(format!(
                "保险库文件不存在：{}",
                self.vault_path.display()
            )));
        }
        Ok(store::open(&self.vault_path)?)
    }

    /// 打开并用主密码解锁保险库（口令错误 → `CoreError::BadPassword`）。
    pub fn unlock(&self) -> Result<Vault, CliError> {
        Ok(self.open()?.unlock(&self.password)?)
    }
}

/// 机密遮蔽显示：`•••（N 位）`；空值显示 `（空）`。
pub fn mask(secret: &SecretString) -> String {
    if secret.is_empty() {
        "（空）".to_owned()
    } else {
        format!("•••（{} 位）", secret.len())
    }
}

/// 当前 Unix 秒（TOTP 取码用，免 chrono 依赖的轻量实现）。
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 条目类型的稳定英文标识（JSON 输出与 MCP 工具载荷用）。
pub fn kind_key(tag: ItemKindTag) -> &'static str {
    match tag {
        ItemKindTag::All => "all",
        ItemKindTag::Login => "login",
        ItemKindTag::Card => "card",
        ItemKindTag::Identity => "identity",
        ItemKindTag::Note => "note",
        ItemKindTag::SshKey => "ssh_key",
        ItemKindTag::Env => "env",
        ItemKindTag::BankAccount => "bank_account",
        ItemKindTag::DriversLicense => "drivers_license",
        ItemKindTag::Passport => "passport",
        ItemKindTag::GpgKey => "gpg_key",
    }
}

/// `Value` → pretty JSON 字符串（`--json` 输出统一入口）。
pub fn json_pretty(value: &serde_json::Value) -> Result<String, CliError> {
    serde_json::to_string_pretty(value).map_err(|e| CliError::Core(CoreError::from(e)))
}

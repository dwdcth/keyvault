//! # KeyVault CLI 库面（`keyvault_cli`）
//!
//! clap 定义与 dispatch 放在**库目标**（而非 `main.rs`），使
//! `tests/cli_e2e.rs` 能 `Cli::try_parse_from` 断言解析、直接调用命令函数
//! 断言输出——全部命令 / 协议逻辑不需要真实进程即可测试。
//!
//! 完整命令面、退出码与测试纪律契约见 `src/main.rs` 模块文档（冻结）。
//!
//! 模块布局：
//! - `ctx.rs`：`CliCtx`（vault 路径 / 密码来源 / secrets 策略 / 打开解锁）
//!   与 `CliError`（统一单行 `[错误] …`）；
//! - `vault_cmd.rs` / `gen_cmd.rs` / `watchtower_cmd.rs` / `kdbx_cmd.rs` /
//!   `host_cmd.rs`：各命令实现（人读文本；`--json` 走 serde_json）；
//! - `mcp.rs`：MCP stdio 服务（`serve_stdio` 主循环 + 可单测的
//!   `handle_request` 行级处理器）。

pub mod ctx;
pub mod env_cmd;
pub mod gen_cmd;
pub mod host_cmd;
pub mod kdbx_cmd;
pub mod mcp;
pub mod vault_cmd;
pub mod watchtower_cmd;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use keyvault_core::store;

use env_cmd::EnvCmd;

pub use ctx::{CliCtx, CliError, PASSWORD_ENV};

/// 顶层命令行（全局选项 + 子命令）。
#[derive(Debug, Parser)]
#[command(
    name = "keyvault-cli",
    version,
    about = "KeyVault 命令行与 MCP Server（stdio JSON-RPC 2.0，默认禁止明文输出密码）",
    disable_help_subcommand = true
)]
pub struct Cli {
    /// 保险库文件路径（默认 $XDG_DATA_HOME/keyvault/vault.kvlt）
    #[arg(long, global = true, value_name = "PATH")]
    pub vault: Option<PathBuf>,

    /// 主密码（缺省读环境变量 KEYVAULT_PASSWORD；再缺省报错退出）
    #[arg(long, global = true, value_name = "STR")]
    pub password: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

/// 一级子命令。
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// 保险库操作（status / list / search / get / totp）
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// 生成器（password / passphrase / pin / ssh）
    Gen {
        #[command(subcommand)]
        cmd: GenCmd,
    },
    /// 安全体检
    Watchtower {
        #[command(subcommand)]
        cmd: WatchtowerCmd,
    },
    /// KeePass .kdbx 导入 / 导出
    Kdbx {
        #[command(subcommand)]
        cmd: KdbxCmd,
    },
    /// 浏览器 Native Messaging 清单管理
    BrowserHost {
        #[command(subcommand)]
        cmd: HostCmd,
    },
    /// 环境变量条目（list / export / run，Wave 4）
    Env {
        #[command(subcommand)]
        cmd: EnvCmd,
    },
    /// MCP stdio Server
    Mcp {
        #[command(subcommand)]
        cmd: McpCmd,
    },
}

/// `vault` 子命令。
#[derive(Debug, Subcommand)]
pub enum VaultCmd {
    /// 保险库存在性 / 条目统计 / 账户列表
    Status,
    /// 全部存活条目（id / 名称 / 用户名 / 类型 / 更新时间）
    List {
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 名称 / 用户名 / URL 模糊匹配
    Search {
        /// 搜索关键词（按空白拆词，AND 语义）
        #[arg(value_name = "QUERY")]
        query: String,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
    /// 条目详情（密码 / TOTP 密钥默认遮蔽）
    Get {
        /// 条目 ID 或名称（名称需唯一命中）
        #[arg(value_name = "ID-OR-NAME")]
        id_or_name: String,
        /// 输出密码 / TOTP 密钥明文
        #[arg(long)]
        allow_secrets: bool,
    },
    /// 当前 TOTP 验证码（明文；本命令语义即取码）
    Totp {
        /// 条目 ID 或名称
        #[arg(value_name = "ID-OR-NAME")]
        id_or_name: String,
    },
}

/// `gen` 子命令。
#[derive(Debug, Subcommand)]
pub enum GenCmd {
    /// 随机密码（四类字符默认全开；`--upper=false` 可关单类）
    Password {
        /// 长度（默认 20）
        #[arg(long, default_value_t = 20)]
        length: usize,
        /// 大写字母（默认开；`--upper=false` 关闭）
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        upper: Option<bool>,
        /// 小写字母（默认开）
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        lower: Option<bool>,
        /// 数字（默认开）
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        digits: Option<bool>,
        /// 符号（默认开）
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        symbols: Option<bool>,
        /// 排除易混字符（默认开）
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        exclude_ambiguous: Option<bool>,
    },
    /// EFF 词表助记词
    Passphrase {
        /// 词数（默认 6）
        #[arg(long, default_value_t = 6)]
        words: usize,
        /// 分隔符（默认 -）
        #[arg(long, default_value = "-")]
        sep: String,
        /// 不做首字母大写
        #[arg(long)]
        no_capitalize: bool,
    },
    /// 纯数字 PIN
    Pin {
        /// 长度（默认 6）
        #[arg(long, default_value_t = 6)]
        length: usize,
        /// 各位互不重复（最多 10 位）
        #[arg(long)]
        no_repeats: bool,
    },
    /// Ed25519 SSH 密钥对
    Ssh {
        /// 注释（默认 keyvault）
        #[arg(long, default_value = "keyvault")]
        comment: String,
    },
}

/// `watchtower` 子命令。
#[derive(Debug, Subcommand)]
pub enum WatchtowerCmd {
    /// 安全体检：8 类发现 + 总分
    Scan {
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
}

/// `kdbx` 子命令。
#[derive(Debug, Subcommand)]
pub enum KdbxCmd {
    /// 导入 .kdbx 条目并入本地保险库后保存
    Import {
        /// .kdbx 文件路径
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// .kdbx 口令（缺省回退主密码）
        #[arg(long, value_name = "STR")]
        kdbx_password: Option<String>,
    },
    /// 把指定账户条目导出为 .kdbx4（口令 = 主密码）
    Export {
        /// 目标 .kdbx 文件路径
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// 账户 ID
        #[arg(long)]
        account: String,
    },
}

/// `browser-host` 子命令。
#[derive(Debug, Subcommand)]
pub enum HostCmd {
    /// 安装全部浏览器的 Native Messaging 清单
    Install,
    /// 卸载全部清单
    Uninstall,
    /// 逐浏览器报告清单状态
    Status,
}

/// `mcp` 子命令。
#[derive(Debug, Subcommand)]
pub enum McpCmd {
    /// 启动 stdio JSON-RPC 2.0 MCP Server（行分隔 JSON）
    Serve {
        /// 工具输出放行密码明文（vault_get_metadata 附密码与 TOTP 密钥）
        #[arg(long)]
        allow_secrets: bool,
    },
}

/// dispatch：执行命令。错误由 `main` 统一转单行 `[错误] …` + 退出码 1。
pub fn run(cli: &Cli) -> Result<(), CliError> {
    let vault_path = cli
        .vault
        .clone()
        .unwrap_or_else(store::vault_default_path);
    match &cli.command {
        Commands::Gen { cmd } => {
            let out = gen_cmd::dispatch(cmd)?;
            println!("{out}");
        }
        Commands::BrowserHost { cmd } => {
            let out = host_cmd::dispatch(cmd)?;
            println!("{out}");
        }
        Commands::Vault { cmd } => {
            let ctx = CliCtx::resolve(vault_path, cli.password.as_deref(), false)?;
            let out = vault_cmd::dispatch(&ctx, cmd)?;
            println!("{out}");
        }
        Commands::Watchtower { cmd } => {
            let ctx = CliCtx::resolve(vault_path, cli.password.as_deref(), false)?;
            let out = watchtower_cmd::dispatch(&ctx, cmd)?;
            println!("{out}");
        }
        Commands::Kdbx { cmd } => {
            let ctx = CliCtx::resolve(vault_path, cli.password.as_deref(), false)?;
            let out = kdbx_cmd::dispatch(&ctx, cmd)?;
            println!("{out}");
        }
        Commands::Env { cmd } => {
            // env run 的输出 / 退出码由子进程透传（dispatch 内不额外打印）。
            let ctx = CliCtx::resolve(vault_path, cli.password.as_deref(), false)?;
            env_cmd::dispatch(&ctx, cmd)?;
        }
        Commands::Mcp { cmd } => {
            let McpCmd::Serve { allow_secrets } = cmd;
            let ctx = CliCtx::resolve(vault_path, cli.password.as_deref(), *allow_secrets)?;
            // stdout 由 serve 独占（纯 JSON-RPC），此处不再打印。
            mcp::serve_stdio(&ctx)?;
        }
    }
    Ok(())
}

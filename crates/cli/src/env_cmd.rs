//! `env` 子命令（Wave 4）：Env 条目的列表 / `.env` 导出 / 子进程注入运行。
//!
//! `env run` 把条目内的环境变量注入子进程（继承父环境 + 覆盖同名），
//! 明文仅存于本进程与子进程内存，**不落盘**；子进程 stdio 直接透传，
//! 其退出码即本命令退出码。

use clap::Subcommand;

use keyvault_core::env_export;
use keyvault_core::model::{EnvData, ItemKind};

use crate::ctx::{CliCtx, CliError};
use crate::vault_cmd::find_item;

/// `env` 子命令。
#[derive(Debug, Subcommand)]
pub enum EnvCmd {
    /// 列出全部环境变量条目（ID / 名称 / 变量数）
    List,
    /// 导出条目为 .env 文本（缺省打印到 stdout）
    Export {
        /// 条目 ID 或名称
        #[arg(value_name = "ID-OR-NAME")]
        id_or_name: String,
        /// 写入文件（缺省打印 stdout）
        #[arg(long, value_name = "PATH")]
        out: Option<String>,
    },
    /// 以条目环境变量运行子进程（`--` 后接命令与参数）
    Run {
        /// 条目 ID 或名称
        #[arg(value_name = "ID-OR-NAME")]
        id_or_name: String,
        /// `--` 之后的子命令与参数（至少一个）
        #[arg(value_name = "CMD", last = true, required = true)]
        cmd: Vec<String>,
    },
}

/// dispatch。
pub fn dispatch(ctx: &CliCtx, cmd: &EnvCmd) -> Result<(), CliError> {
    match cmd {
        EnvCmd::List => list(ctx),
        EnvCmd::Export { id_or_name, out } => export(ctx, id_or_name, out.as_deref()),
        EnvCmd::Run { id_or_name, cmd } => run(ctx, id_or_name, cmd),
    }
}

/// 取条目的 Env 载荷（非 Env 类型 → 错误）。
fn env_data(vault_item: &keyvault_core::model::VaultItem) -> Result<&EnvData, CliError> {
    match &vault_item.kind {
        ItemKind::Env(data) => Ok(data),
        _ => Err(CliError::Message(format!(
            "条目「{}」不是环境变量类型（type: env）",
            vault_item.name
        ))),
    }
}

/// `env list`：表格输出全部 Env 条目。
fn list(ctx: &CliCtx) -> Result<(), CliError> {
    let vault = ctx.unlock()?;
    let rows: Vec<(&str, &str, usize)> = vault
        .items
        .iter()
        .filter(|i| !i.deleted)
        .filter_map(|i| match &i.kind {
            ItemKind::Env(data) => Some((i.id.as_str(), i.name.as_str(), data.variables.len())),
            _ => None,
        })
        .collect();
    if rows.is_empty() {
        println!("（无环境变量条目）");
        return Ok(());
    }
    println!("{:<38} {:<16} {:>6}", "ID", "名称", "变量数");
    for (id, name, count) in rows {
        println!("{:<38} {:<16} {:>6}", id, name, count);
    }
    Ok(())
}

/// `env export`：`.env` 文本导出（stdout 或 `--out` 文件）。
fn export(ctx: &CliCtx, id_or_name: &str, out: Option<&str>) -> Result<(), CliError> {
    let vault = ctx.unlock()?;
    let item = find_item(&vault, id_or_name)?;
    let text = env_export::to_env_text(&env_data(item)?.variables);
    match out {
        Some(path) => {
            std::fs::write(path, text)
                .map_err(|e| CliError::Message(format!("写入 {path} 失败：{e}")))?;
            println!("已导出 {} 个变量到 {path}", item.name);
        }
        None => print!("{text}"),
    }
    Ok(())
}

/// `env run -- <cmd>`：注入环境变量运行子进程，透传 stdio 与退出码。
fn run(ctx: &CliCtx, id_or_name: &str, cmd: &[String]) -> Result<(), CliError> {
    let (program, args): (&String, Vec<&str>) = match cmd.split_first() {
        Some((head, tail)) => (head, tail.iter().map(String::as_str).collect()),
        None => return Err(CliError::Message("缺少子命令（用法：env run <ID> -- <cmd> …）".to_owned())),
    };
    let vault = ctx.unlock()?;
    let item = find_item(&vault, id_or_name)?;
    let data = env_data(item)?;
    if data.variables.is_empty() {
        return Err(CliError::Message(format!("条目「{}」没有变量", item.name)));
    }
    let code = env_export::run_with_env(&data.variables, program, &args)?;
    // 子进程退出码即本命令退出码（stdout 已被透传，无收尾输出）。
    std::process::exit(code);
}

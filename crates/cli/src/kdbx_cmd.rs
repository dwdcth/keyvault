//! `kdbx` 子命令：KeePass `.kdbx` 导入 / 导出。
//!
//! - import：`kdbx::import_kdbx` 读条目 → `account_id` 归一到主账户 →
//!   `VaultFile::relock` 原子保存（口令缺省回退主密码）；
//! - export：`kdbx::export_kdbx` 新建 `.kdbx4`（口令 = 主密码）。

use std::path::Path;

use keyvault_core::kdbx;

use crate::ctx::{CliCtx, CliError};
use crate::KdbxCmd;

/// dispatch `kdbx` 子命令，返回待打印文本。
pub fn dispatch(ctx: &CliCtx, cmd: &KdbxCmd) -> Result<String, CliError> {
    match cmd {
        KdbxCmd::Import {
            file,
            kdbx_password,
        } => import(ctx, file, kdbx_password.as_deref()),
        KdbxCmd::Export { file, account } => export(ctx, file, account),
    }
}

/// 导入 `.kdbx` 条目并入本地保险库后保存。
fn import(ctx: &CliCtx, file: &Path, kdbx_password: Option<&str>) -> Result<String, CliError> {
    let vault_file = ctx.open()?;
    let mut vault = vault_file.unlock(&ctx.password)?;
    // 口令语义：--kdbx-password 优先，缺省回退主密码。
    let kdbx_password = kdbx_password.unwrap_or(ctx.password.as_str());
    let (label, items) = kdbx::import_kdbx(file, Some(kdbx_password))?;
    let account_id = vault
        .primary_account()
        .map(|acc| acc.id.clone())
        .ok_or_else(|| CliError::Message("保险库没有任何账户，无法导入".into()))?;
    let count = items.len();
    for mut item in items {
        item.account_id = account_id.clone();
        vault.items.push(item);
    }
    vault_file.relock(&vault, &ctx.password)?;
    Ok(format!(
        "已从 {} 导入 {count} 条条目（账户标签：{label}）→ {}",
        file.display(),
        ctx.vault_path.display()
    ))
}

/// 把指定账户条目导出为 `.kdbx4`。
fn export(ctx: &CliCtx, file: &Path, account: &str) -> Result<String, CliError> {
    let vault = ctx.unlock()?;
    if !vault.accounts.iter().any(|acc| acc.id == account) {
        return Err(CliError::Message(format!(
            "账户不存在：{account}（用 vault status 查看账户列表）"
        )));
    }
    let count = vault
        .items
        .iter()
        .filter(|item| item.account_id == account)
        .count();
    kdbx::export_kdbx(file, &ctx.password, &vault, account)?;
    Ok(format!(
        "已导出 {count} 条条目（账户 {account}）→ {}",
        file.display()
    ))
}

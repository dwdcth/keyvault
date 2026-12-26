//! `gen` 子命令：密码 / 助记词 / PIN / SSH 密钥生成。
//!
//! 生成结果直接输出（刚生成的随机值不算库内机密，不加 `--allow-secrets` 门）。

use keyvault_core::generator::{self, PasswordOptions};

use crate::ctx::CliError;
use crate::GenCmd;

/// dispatch `gen` 子命令，返回待打印文本。
pub fn dispatch(cmd: &GenCmd) -> Result<String, CliError> {
    match cmd {
        // 字符类标志默认全开（与 core `PasswordOptions::default()` 一致），
        // `--upper=false` 形态可关闭单类。
        GenCmd::Password {
            length,
            upper,
            lower,
            digits,
            symbols,
            exclude_ambiguous,
        } => {
            let opts = PasswordOptions {
                length: *length,
                upper: upper.unwrap_or(true),
                lower: lower.unwrap_or(true),
                digits: digits.unwrap_or(true),
                symbols: symbols.unwrap_or(true),
                exclude_ambiguous: exclude_ambiguous.unwrap_or(true),
            };
            Ok(generator::generate_password(&opts)?)
        }
        GenCmd::Passphrase {
            words,
            sep,
            no_capitalize,
        } => Ok(generator::generate_passphrase(*words, sep, !*no_capitalize)),
        GenCmd::Pin { length, no_repeats } => Ok(generator::generate_pin(*length, *no_repeats)?),
        GenCmd::Ssh { comment } => {
            let pair = generator::generate_ed25519_keypair(comment)?;
            Ok(format!(
                "类型：{}\n指纹：{}\n公钥：{}\n私钥：\n{}",
                pair.key_type, pair.fingerprint, pair.public_key, pair.private_key.as_str()
            ))
        }
    }
}

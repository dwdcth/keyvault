//! `gpg` 子命令：OpenPGP 密钥生成 / 指纹 / 签名 / 验签 / 加解密。
//!
//! 全部复用 `keyvault-gpg-tools`（纯 Rust rPGP），**零外部 `gpg` 进程调用**。
//! `--out*` / `--out` 给出则把内容（Armor / 签名 / 密文 / 明文）写入文件并
//! 打印确认行，否则直接打印到 stdout；verify 失败返回错误（退出码 1）。
//! 需要保险库的只有 `import` 等命令——本组命令不涉及 vault / `CliCtx`。

use std::path::Path;

use keyvault_gpg_tools::{self, GpgError};

use crate::ctx::CliError;
use crate::GpgCmd;

/// dispatch `gpg` 子命令，返回待打印文本（或确认行）。
pub fn dispatch(cmd: &GpgCmd) -> Result<String, CliError> {
    match cmd {
        GpgCmd::Keygen {
            user_id,
            password,
            out_pub,
            out_sec,
        } => keygen(
            user_id,
            password.as_deref(),
            out_pub.as_deref(),
            out_sec.as_deref(),
        ),
        GpgCmd::Fingerprint { pub_file } => fingerprint(pub_file),
        GpgCmd::Sign {
            key,
            password,
            input,
            out,
        } => sign(key, password.as_deref(), input, out.as_deref()),
        GpgCmd::Verify { pub_key, sig, input } => verify(pub_key, sig, input),
        GpgCmd::Encrypt {
            pub_keys,
            input,
            out,
        } => encrypt(pub_keys, input, out.as_deref()),
        GpgCmd::Decrypt {
            key,
            password,
            input,
            out,
        } => decrypt(key, password.as_deref(), input, out.as_deref()),
    }
}

/// 生成 Ed25519 + Curve25519 密钥对；公私钥分别按 `--out-pub/--out-sec`
/// 落盘或打印 Armor（可只给其中一个，另一个打印到 stdout）。
fn keygen(
    user_id: &str,
    password: Option<&str>,
    out_pub: Option<&Path>,
    out_sec: Option<&Path>,
) -> Result<String, CliError> {
    let pair = keyvault_gpg_tools::generate(user_id, password).map_err(gpg_err)?;
    let mut out = format!(
        "指纹：{}\n用户 ID：{}\n算法：{}\n",
        pair.fingerprint, pair.user_id, pair.key_type
    );
    match out_pub {
        Some(path) => {
            write_file(path, &pair.armored_public)?;
            out.push_str(&format!("公钥已写入 → {}\n", path.display()));
        }
        None => out.push_str(&format!("\n{}\n", pair.armored_public.trim_end())),
    }
    match out_sec {
        Some(path) => {
            write_file(path, &pair.armored_secret)?;
            out.push_str(&format!("私钥已写入 → {}\n", path.display()));
        }
        None => out.push_str(&format!("\n{}\n", pair.armored_secret.trim_end())),
    }
    Ok(out)
}

/// 计算公钥 Armor 文件的主键指纹。
fn fingerprint(pub_file: &Path) -> Result<String, CliError> {
    let armor = read_text(pub_file, "公钥")?;
    let fp = keyvault_gpg_tools::fingerprint_of_public(&armor).map_err(gpg_err)?;
    Ok(format!("指纹：{fp}"))
}

/// 对文本文件做 detached ASCII Armor 签名。
fn sign(
    key: &Path,
    password: Option<&str>,
    input: &Path,
    out: Option<&Path>,
) -> Result<String, CliError> {
    let secret = read_text(key, "私钥")?;
    let text = read_text(input, "待签名文件")?;
    let signature = keyvault_gpg_tools::sign_text(&secret, password, &text).map_err(gpg_err)?;
    emit(signature, out, "签名")
}

/// 验证 detached 签名；失败返回错误（退出码 1）。
fn verify(pub_key: &Path, sig: &Path, input: &Path) -> Result<String, CliError> {
    let armor = read_text(pub_key, "公钥")?;
    let signature = read_text(sig, "签名")?;
    let text = read_text(input, "待验签文件")?;
    keyvault_gpg_tools::verify_text(&armor, &text, &signature).map_err(gpg_err)?;
    let fp = keyvault_gpg_tools::fingerprint_of_public(&armor).map_err(gpg_err)?;
    Ok(format!("验签通过（公钥指纹 {fp}）"))
}

/// 加密给一个或多个收件人公钥（`--pub` 可多次）。
fn encrypt(pub_keys: &[std::path::PathBuf], input: &Path, out: Option<&Path>) -> Result<String, CliError> {
    let mut recipients = Vec::with_capacity(pub_keys.len());
    for path in pub_keys {
        recipients.push(read_text(path, "公钥")?);
    }
    let refs: Vec<&str> = recipients.iter().map(String::as_str).collect();
    let text = read_text(input, "待加密文件")?;
    let message = keyvault_gpg_tools::encrypt_text(&refs, &text).map_err(gpg_err)?;
    emit(message, out, "密文")
}

/// 用私钥解密（口令缺省视为无口令私钥）。
fn decrypt(
    key: &Path,
    password: Option<&str>,
    input: &Path,
    out: Option<&Path>,
) -> Result<String, CliError> {
    let secret = read_text(key, "私钥")?;
    let message = read_text(input, "密文")?;
    let plain = keyvault_gpg_tools::decrypt_text(&secret, password, &message).map_err(gpg_err)?;
    emit(plain, out, "明文")
}

// ===== 输出辅助 =====

/// 内容输出：`--out` 给出则写文件并返回确认行，否则原样返回内容。
fn emit(content: String, out: Option<&Path>, what: &str) -> Result<String, CliError> {
    match out {
        Some(path) => {
            write_file(path, &content)?;
            Ok(format!("{what}已写入 → {}", path.display()))
        }
        None => Ok(content),
    }
}

/// 读文件为 UTF-8 文本（IO / 编码错误带路径与用途提示）。
fn read_text(file: &Path, what: &str) -> Result<String, CliError> {
    let bytes = std::fs::read(file).map_err(|e| {
        CliError::Message(format!("读取{what}失败：{}（{e}）", file.display()))
    })?;
    String::from_utf8(bytes)
        .map_err(|_| CliError::Message(format!("{what}不是有效的 UTF-8 文本：{}", file.display())))
}

/// 写文件（失败带路径提示）。
fn write_file(path: &Path, content: &str) -> Result<(), CliError> {
    std::fs::write(path, content)
        .map_err(|e| CliError::Message(format!("写入失败：{}（{e}）", path.display())))
}

/// `GpgError` 统一包成 `CliError::Message`。
fn gpg_err(e: GpgError) -> CliError {
    CliError::Message(e.to_string())
}

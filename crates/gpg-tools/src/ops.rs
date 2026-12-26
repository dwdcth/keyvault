//! 文本签名 / 验签 / 加解密（冻结契约见 `lib.rs`）。
//!
//! rPGP 0.23 说明：
//! - detached 签名走 [`pgp::composed::DetachedSignature`]（`sign_text_data`
//!   生成 `SignatureType::Text` 签名，对换行符风格变化稳健）；
//! - 加密走 [`pgp::composed::MessageBuilder`]（SEIPDv1 + AES256， Armor
//!   输出由 builder 直接产生）；
//! - 解密走 [`pgp::composed::Message::decrypt`]（口令错误 / 收件人不符 /
//!   报文损坏均返回 `Err`，统一映射到 [`GpgError::Decrypt`]）。

use std::io::Read;

use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, Message, MessageBuilder, SignedPublicKey,
    SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::Signature;
use pgp::types::{CompressionAlgorithm, KeyDetails, Password};

use crate::GpgError;

/// 文本 detached 签名：用私钥主键（SHA2-256）对 `text` 签名，返回
/// ASCII Armor 签名块（`-----BEGIN PGP SIGNATURE-----`）。
pub fn sign_text(
    armored_secret: &str,
    password: Option<&str>,
    text: &str,
) -> Result<String, GpgError> {
    let secret = parse_secret(armored_secret)?;
    let pw = password_of(password);
    let mut rng = rand::rng();

    let signature = DetachedSignature::sign_text_data(
        &mut rng,
        &secret.primary_key,
        &pw,
        HashAlgorithm::Sha256,
        text.as_bytes(),
    )
    .map_err(|e| GpgError::Sign(format!("签名失败（口令错误或密钥不可用）：{e}")))?;

    signature
        .to_armored_string(ArmorOptions::default())
        .map_err(|e| GpgError::Armor(format!("签名 Armor 导出失败：{e}")))
}

/// 验证 detached 签名：签名不匹配 / 文本被篡改 / 密钥不符 →
/// `Err(GpgError::Verify)`。
pub fn verify_text(
    armored_public: &str,
    text: &str,
    armored_signature: &str,
) -> Result<(), GpgError> {
    let public = parse_public(armored_public)?;
    let (signature, _headers) = DetachedSignature::from_string(armored_signature)
        .map_err(|e| GpgError::Armor(format!("签名块解析失败：{e}")))?;

    signature
        .verify(&public, text.as_bytes())
        .map_err(|e| GpgError::Verify(format!("验签失败：{e}")))
}

enum EncryptedOutput {
    Armored(String),
    Binary(Vec<u8>),
}

/// 文本加密：对全部收件人公钥（至少 1 条）加密 `text`，输出 ASCII Armor
/// 加密报文（`-----BEGIN PGP MESSAGE-----`，SEIPDv1 + AES256）。
///
/// 每个收件人取其首个「算法可加密且绑定签名声明加密用途」的子键；无合格
/// 子键时回退到可加密的主键；两者皆无则报错。
pub fn encrypt_text(recipients: &[&str], text: &str) -> Result<String, GpgError> {
    match encrypt_inner(recipients, text, None, true)? {
        EncryptedOutput::Armored(armored) => Ok(armored),
        EncryptedOutput::Binary(_) => unreachable!("armored mode always returns Armored"),
    }
}

/// 二进制 OpenPGP 加密：对全部收件人公钥加密 `text`，输出原始二进制报文
/// （SEIPDv1 + AES256，匹配 `pass` `.gpg` 文件的常见形态）。
pub fn encrypt_bytes(recipients: &[&str], text: &str) -> Result<Vec<u8>, GpgError> {
    match encrypt_inner(recipients, text, None, false)? {
        EncryptedOutput::Binary(bytes) => Ok(bytes),
        EncryptedOutput::Armored(_) => unreachable!("binary mode always returns Binary"),
    }
}

fn encrypt_inner(
    recipients: &[&str],
    text: &str,
    compression: Option<CompressionAlgorithm>,
    armored: bool,
) -> Result<EncryptedOutput, GpgError> {
    if recipients.is_empty() {
        return Err(GpgError::Encrypt("收件人公钥列表为空（至少 1 条）".to_owned()));
    }
    let mut rng = rand::rng();

    let mut builder = MessageBuilder::from_bytes("", text.as_bytes().to_vec());
    if let Some(alg) = compression {
        builder.compression(alg);
    }
    let mut builder = builder.seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);

    for armored_recipient in recipients {
        let public = parse_public(armored_recipient)?;
        if let Some(subkey) = public
            .public_subkeys
            .iter()
            .find(|sub| usable_for_encryption(sub.key.algorithm(), &sub.signatures))
        {
            builder
                .encrypt_to_key(&mut rng, subkey)
                .map_err(|e| GpgError::Encrypt(format!("加密子键封装失败：{e}")))?;
        } else if public.primary_key.algorithm().can_encrypt() {
            // 老式 RSA 密钥可能直接用主键加密。
            builder
                .encrypt_to_key(&mut rng, &public)
                .map_err(|e| GpgError::Encrypt(format!("加密主键封装失败：{e}")))?;
        } else {
            return Err(GpgError::Encrypt(format!(
                "收件人公钥没有可用的加密密钥：{}",
                public.fingerprint()
            )));
        }
    }

    if armored {
        builder
            .to_armored_string(&mut rng, ArmorOptions::default())
            .map(EncryptedOutput::Armored)
            .map_err(|e| GpgError::Encrypt(format!("加密报文 Armor 导出失败：{e}")))
    } else {
        builder
            .to_vec(&mut rng)
            .map(EncryptedOutput::Binary)
            .map_err(|e| GpgError::Encrypt(format!("加密报文二进制导出失败：{e}")))
    }
}

/// 文本解密：私钥 + 口令解出明文；口令错误 / 收件人不符 / 报文损坏 →
/// `Err(GpgError::Decrypt)`。
pub fn decrypt_text(
    armored_secret: &str,
    password: Option<&str>,
    armored_message: &str,
) -> Result<String, GpgError> {
    let secret = parse_secret(armored_secret)?;
    let pw = password_of(password);

    let (message, _headers) = Message::from_string(armored_message)
        .map_err(|e| GpgError::Decrypt(format!("加密报文解析失败：{e}")))?;

    decrypt_message(&secret, &pw, message)
}

/// 解密明文流式读取硬上限（4 MiB，防止恶意压缩 OpenPGP 报文造成解压炸弹 OOM）。
const MAX_PLAINTEXT_BYTES: u64 = 4 * 1024 * 1024;

/// 原始字节解密：优先按二进制 OpenPGP 报文解析（`pass` `.gpg` 文件默认形态），
/// 解析失败时若为合法 UTF-8 则回退按 ASCII Armor 解析；自动流式解压（上限 4 MiB）并校验 UTF-8。
pub fn decrypt_bytes(
    armored_secret: &str,
    password: Option<&str>,
    raw_bytes: &[u8],
) -> Result<String, GpgError> {
    let secret = parse_secret(armored_secret)?;
    let pw = password_of(password);

    let bin_err = match Message::from_bytes(raw_bytes) {
        Ok(message) => return decrypt_message(&secret, &pw, message),
        Err(e) => e,
    };
    if let Ok(armored) = std::str::from_utf8(raw_bytes) {
        match Message::from_string(armored) {
            Ok((message, _headers)) => return decrypt_message(&secret, &pw, message),
            Err(armor_err) => {
                return Err(GpgError::Decrypt(format!(
                    "加密报文解析失败（二进制：{bin_err}；Armor：{armor_err}）"
                )));
            }
        }
    }
    Err(GpgError::Decrypt(format!(
        "加密报文解析失败（二进制 OpenPGP：{bin_err}，且非 UTF-8 ASCII Armor）"
    )))
}

fn decrypt_message(
    secret: &SignedSecretKey,
    pw: &Password,
    message: Message<'_>,
) -> Result<String, GpgError> {
    let mut decrypted = message
        .decrypt(pw, secret)
        .map_err(|e| GpgError::Decrypt(format!("解密失败（口令错误或收件人不符）：{e}")))?;
    if decrypted.is_compressed() {
        decrypted = decrypted
            .decompress()
            .map_err(|e| GpgError::Decrypt(format!("解压失败：{e}")))?;
    }

    // 流式限长读取（Read::take(MAX+1)），防止解压炸弹一次性撑爆内存。
    let mut plaintext = Vec::new();
    decrypted
        .take(MAX_PLAINTEXT_BYTES + 1)
        .read_to_end(&mut plaintext)
        .map_err(|e| GpgError::Decrypt(format!("明文读取失败：{e}")))?;
    if plaintext.len() as u64 > MAX_PLAINTEXT_BYTES {
        return Err(GpgError::Decrypt(format!(
            "明文超过安全上限（{} MiB），已拒绝解压",
            MAX_PLAINTEXT_BYTES / (1024 * 1024)
        )));
    }
    String::from_utf8(plaintext)
        .map_err(|e| GpgError::Decrypt(format!("明文不是合法 UTF-8：{e}")))
}

/// 解析 Armor 私钥。
fn parse_secret(armored: &str) -> Result<SignedSecretKey, GpgError> {
    let (secret, _headers) = SignedSecretKey::from_string(armored)
        .map_err(|e| GpgError::Key(format!("私钥解析失败：{e}")))?;
    Ok(secret)
}

/// 解析 Armor 公钥。
fn parse_public(armored: &str) -> Result<SignedPublicKey, GpgError> {
    let (public, _headers) = SignedPublicKey::from_string(armored)
        .map_err(|e| GpgError::Key(format!("公钥解析失败：{e}")))?;
    Ok(public)
}

/// `Option<&str>` → rPGP 口令（`None` 视为空口令）。
fn password_of(password: Option<&str>) -> Password {
    password.unwrap_or("").into()
}

/// 公钥组件是否可用于加密：算法支持加密，且任一绑定签名声明了
/// 通信 / 存储加密用途。
fn usable_for_encryption(algorithm: PublicKeyAlgorithm, signatures: &[Signature]) -> bool {
    algorithm.can_encrypt()
        && signatures.iter().any(|sig| {
            let flags = sig.key_flags();
            flags.encrypt_comms() || flags.encrypt_storage()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_bytes_handles_compressed_binary_message() {
        let kp = crate::generate("Pass <pass@example.com>", None).expect("generate");
        let text = "secret-line-1\nusername: alice\nurl: https://example.com\n";
        let bytes = match encrypt_inner(
            &[kp.armored_public.as_str()],
            text,
            Some(CompressionAlgorithm::ZIP),
            false,
        )
        .expect("encrypt compressed binary")
        {
            EncryptedOutput::Binary(b) => b,
            EncryptedOutput::Armored(_) => unreachable!(),
        };
        assert!(!bytes.starts_with(b"-----BEGIN"));
        let plain = decrypt_bytes(&kp.armored_secret, None, &bytes).expect("decrypt compressed");
        assert_eq!(plain, text);
    }
}

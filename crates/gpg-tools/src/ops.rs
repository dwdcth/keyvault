//! 文本签名 / 验签 / 加解密（冻结契约见 `lib.rs`）。
//!
//! rPGP 0.23 说明：
//! - detached 签名走 [`pgp::composed::DetachedSignature`]（`sign_text_data`
//!   生成 `SignatureType::Text` 签名，对换行符风格变化稳健）；
//! - 加密走 [`pgp::composed::MessageBuilder`]（SEIPDv1 + AES256， Armor
//!   输出由 builder 直接产生）；
//! - 解密走 [`pgp::composed::Message::decrypt`]（口令错误 / 收件人不符 /
//!   报文损坏均返回 `Err`，统一映射到 [`GpgError::Decrypt`]）。

use pgp::composed::{
    ArmorOptions, Deserializable, DetachedSignature, Message, MessageBuilder, SignedPublicKey,
    SignedSecretKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::Signature;
use pgp::types::{KeyDetails, Password};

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

/// 文本加密：对全部收件人公钥（至少 1 条）加密 `text`，输出 ASCII Armor
/// 加密报文（`-----BEGIN PGP MESSAGE-----`，SEIPDv1 + AES256）。
///
/// 每个收件人取其首个「算法可加密且绑定签名声明加密用途」的子键；无合格
/// 子键时回退到可加密的主键；两者皆无则报错。
pub fn encrypt_text(recipients: &[&str], text: &str) -> Result<String, GpgError> {
    if recipients.is_empty() {
        return Err(GpgError::Encrypt("收件人公钥列表为空（至少 1 条）".to_owned()));
    }
    let mut rng = rand::rng();

    let mut builder = MessageBuilder::from_bytes("", text.as_bytes().to_vec())
        .seipd_v1(&mut rng, SymmetricKeyAlgorithm::AES256);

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

    builder
        .to_armored_string(&mut rng, ArmorOptions::default())
        .map_err(|e| GpgError::Encrypt(format!("加密报文 Armor 导出失败：{e}")))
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

    let mut decrypted = message
        .decrypt(&pw, &secret)
        .map_err(|e| GpgError::Decrypt(format!("解密失败（口令错误或收件人不符）：{e}")))?;
    if decrypted.is_compressed() {
        decrypted = decrypted
            .decompress()
            .map_err(|e| GpgError::Decrypt(format!("解压失败：{e}")))?;
    }

    let plaintext = decrypted
        .as_data_vec()
        .map_err(|e| GpgError::Decrypt(format!("明文读取失败：{e}")))?;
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

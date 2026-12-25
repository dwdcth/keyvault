//! 密钥生成与 Armor 往返（冻结契约见 `lib.rs`）。
//!
//! 密钥形态（对应 `gpg --quick-generate-key` 的 `ed25519` 标准组合）：v4
//! 主键 EdDSA Ed25519（`can_sign` + `can_certify`，签名摘要取 SHA2-256），
//! 另带 ECDH Curve25519 加密子键（`can_encrypt` 通信/存储）；`key_type`
//! 恒为 `"ed25519"`，加密报文的会话对称算法在 [`crate::ops::encrypt_text`]
//! 中显式取 AES256。
//!
//! rPGP 0.23 说明：`KeyType` 为无哈希参数的枚举（旧版 `KeyType::EdDSA
//! { curve, hash }` 已不存在），EdDSA Ed25519 对应 `KeyType::Ed25519Legacy`
//! （RFC 9580 之前的标准 Ed25519 形态，与 GnuPG 默认输出互通）。

use pgp::composed::{
    Deserializable, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey,
    SubkeyParamsBuilder,
};
use pgp::crypto::{ecc_curve::ECCCurve, hash::HashAlgorithm, sym::SymmetricKeyAlgorithm};
use pgp::types::{CompressionAlgorithm, KeyDetails};

use crate::GpgError;

/// 生成的 OpenPGP 密钥对（ASCII Armor 字符串承载）。
#[derive(Debug, Clone)]
pub struct PgpKeyPair {
    /// ASCII Armor 公钥。
    pub armored_public: String,
    /// ASCII Armor 私钥。
    pub armored_secret: String,
    /// 主键指纹（40 位大写 hex，v4）。
    pub fingerprint: String,
    /// 用户 ID（`Name <email>`）。
    pub user_id: String,
    /// 算法标识（`"ed25519"` = EdDSA Ed25519 主键 + ECDH Curve25519 加密子键）。
    pub key_type: &'static str,
}

/// 生成 Ed25519（签名主键）+ Curve25519（加密子键）密钥对。
///
/// - `user_id`：`"Name <email>"` 形态，写入首个（primary）user id 并由主键
///   自签署；
/// - `password`：`Some` 时私钥（主键 + 子键）以该口令做 S2K 加密保护，
///   `None` 生成无口令私钥；
/// - 输出公钥 / 私钥均为 ASCII Armor（`BEGIN PGP PUBLIC KEY BLOCK` /
///   `BEGIN PGP PRIVATE KEY BLOCK`）。
pub fn generate(user_id: &str, password: Option<&str>) -> Result<PgpKeyPair, GpgError> {
    if user_id.trim().is_empty() {
        return Err(GpgError::Key("user id 不能为空".to_owned()));
    }
    let passphrase = password.map(ToOwned::to_owned);
    let mut rng = rand::rng();

    // 加密子键：ECDH Curve25519（通信 + 存储加密）。
    let encrypt_subkey = SubkeyParamsBuilder::default()
        .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
        .can_encrypt(EncryptionCaps::All)
        .passphrase(passphrase.clone())
        .build()
        .map_err(|e| GpgError::Key(format!("加密子键参数无效：{e}")))?;

    // 主键：EdDSA Ed25519，仅签名 + 认证（certify），不做加密。
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_sign(true)
        .can_certify(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id(user_id.to_owned())
        .passphrase(passphrase)
        .preferred_symmetric_algorithms(
            vec![
                SymmetricKeyAlgorithm::AES256,
                SymmetricKeyAlgorithm::AES192,
                SymmetricKeyAlgorithm::AES128,
            ]
            .into(),
        )
        .preferred_hash_algorithms(
            vec![
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha384,
                HashAlgorithm::Sha512,
            ]
            .into(),
        )
        .preferred_compression_algorithms(
            vec![CompressionAlgorithm::ZLIB, CompressionAlgorithm::ZIP].into(),
        )
        .subkeys(vec![encrypt_subkey]);

    let secret = params
        .build()
        .map_err(|e| GpgError::Key(format!("密钥参数构建失败：{e}")))?
        .generate(&mut rng)
        .map_err(|e| GpgError::Key(format!("密钥生成失败：{e}")))?;

    let armored_secret = secret
        .to_armored_string(None.into())
        .map_err(|e| GpgError::Armor(format!("私钥 Armor 导出失败：{e}")))?;
    let armored_public = secret
        .to_public_key()
        .to_armored_string(None.into())
        .map_err(|e| GpgError::Armor(format!("公钥 Armor 导出失败：{e}")))?;

    Ok(PgpKeyPair {
        armored_public,
        armored_secret,
        fingerprint: secret.fingerprint().to_string().to_uppercase(),
        user_id: user_id.to_owned(),
        key_type: "ed25519",
    })
}

/// 从 Armor 公钥计算主键指纹（40 位大写 hex，v4）。
pub fn fingerprint_of_public(armored_public: &str) -> Result<String, GpgError> {
    let (public, _headers) = SignedPublicKey::from_string(armored_public)
        .map_err(|e| GpgError::Key(format!("公钥解析失败：{e}")))?;
    Ok(public.fingerprint().to_string().to_uppercase())
}

/// 从 Armor 公钥读取首个 user id（`Name <email>`）。
pub fn user_id_of_public(armored_public: &str) -> Result<String, GpgError> {
    let (public, _headers) = SignedPublicKey::from_string(armored_public)
        .map_err(|e| GpgError::Key(format!("公钥解析失败：{e}")))?;
    let user = public
        .details
        .users
        .first()
        .ok_or_else(|| GpgError::Key("公钥不含 user id".to_owned()))?;
    user.id
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| GpgError::Key("user id 不是合法 UTF-8".to_owned()))
}

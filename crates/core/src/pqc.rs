//! 纯 Rust 后量子密码学工具集（FIPS 203 / 204 / 205）。
//!
//! 全部底层算法直接复用 RustCrypto 成熟实现，严禁手写密码学原语：
//! - **FIPS 205 `SLH-DSA-SHAKE-128f`**（`slh-dsa 0.2`）：无状态哈希签名（零椭圆曲线、零格假设，最保守抗量子路线）。
//! - **FIPS 204 `ML-DSA-87`**（`ml-dsa 0.1`）：CNSA 2.0 最高安全等级格签名。
//! - **FIPS 203 `ML-KEM-1024`**（`ml-kem 0.3`）：CNSA 2.0 最高安全等级密钥封装（KEM）。
//!
//! 所有私钥 / 种子 / 共享密钥字节缓冲均以 [`Zeroizing`] 包裹，并以 [`SecretString`] 返回，
//! 确保 Drop 时自动零化内存且 `Debug` 输出永远遮蔽。

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::model::SecretString;

/// FIPS 205 算法标识（无状态哈希签名，fast 变体）。
pub const ALGO_SLH_DSA: &str = "SLH-DSA-SHAKE-128f";

/// FIPS 204 算法标识（CNSA 2.0 最高档格签名）。
pub const ALGO_ML_DSA_87: &str = "ML-DSA-87";

/// FIPS 203 算法标识（CNSA 2.0 最高档密钥封装）。
pub const ALGO_ML_KEM_1024: &str = "ML-KEM-1024";

/// 后量子密钥对（Base64 标准编码；私钥受 [`SecretString`] 零化保护）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcKeyPair {
    /// 算法名称（见 [`ALGO_SLH_DSA`] / [`ALGO_ML_DSA_87`] / [`ALGO_ML_KEM_1024`]）。
    pub algorithm: String,
    /// 公钥（Base64 标准编码）。
    pub public_key_b64: String,
    /// 私钥或种子（Base64 标准编码；Drop 时自动零化）。
    pub secret_key_b64: SecretString,
    /// 公钥 SHA-256 十六进制指纹（64 位小写 hex）。
    pub fingerprint: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn decode_b64(label: &str, input: &str) -> Result<Vec<u8>, CoreError> {
    B64.decode(input.trim())
        .map_err(|e| CoreError::Format(format!("{label} Base64 解码失败: {e}")))
}

fn decode_secret_b64(label: &str, input: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    decode_b64(label, input).map(Zeroizing::new)
}

/// 生成 FIPS 205 `SLH-DSA-SHAKE-128f` 密钥对（无状态纯哈希签名）。
pub fn slh_dsa_keygen() -> Result<PqcKeyPair, CoreError> {
    use slh_dsa::signature::Keypair as _;
    use slh_dsa::{Shake128f, SigningKey};

    let mut rng = rand::rng();
    let sk = SigningKey::<Shake128f>::new(&mut rng);
    let vk = sk.verifying_key();
    let pk_bytes = vk.to_vec();
    let sk_bytes = Zeroizing::new(sk.to_vec());
    Ok(PqcKeyPair {
        algorithm: ALGO_SLH_DSA.to_owned(),
        public_key_b64: B64.encode(&pk_bytes),
        secret_key_b64: SecretString::new(B64.encode(sk_bytes.as_slice())),
        fingerprint: sha256_hex(&pk_bytes),
    })
}

/// 使用 FIPS 205 `SLH-DSA-SHAKE-128f` 私钥对消息签名，返回 Base64 编码签名。
pub fn slh_dsa_sign(secret_b64: &str, message: &[u8]) -> Result<String, CoreError> {
    use slh_dsa::signature::Signer as _;
    use slh_dsa::{Shake128f, SigningKey};

    let sk_bytes = decode_secret_b64("SLH-DSA 私钥", secret_b64)?;
    let sk = SigningKey::<Shake128f>::try_from(sk_bytes.as_slice())
        .map_err(|_| CoreError::Format("SLH-DSA 私钥长度或格式无效（期望 64 字节）".into()))?;
    let sig = sk
        .try_sign(message)
        .map_err(|_| CoreError::Crypto("SLH-DSA 签名失败".into()))?;
    Ok(B64.encode(sig.to_vec()))
}

/// 校验 FIPS 205 `SLH-DSA-SHAKE-128f` 签名。
///
/// 签名或消息不匹配返回 `Ok(false)`；编码 / 长度非法返回 `Err(CoreError::Format(_))`。
pub fn slh_dsa_verify(public_b64: &str, message: &[u8], sig_b64: &str) -> Result<bool, CoreError> {
    use slh_dsa::signature::Verifier as _;
    use slh_dsa::{Shake128f, Signature, VerifyingKey};

    let pk_bytes = decode_b64("SLH-DSA 公钥", public_b64)?;
    let sig_bytes = decode_b64("SLH-DSA 签名", sig_b64)?;
    let vk = VerifyingKey::<Shake128f>::try_from(pk_bytes.as_slice())
        .map_err(|_| CoreError::Format("SLH-DSA 公钥长度或格式无效（期望 32 字节）".into()))?;
    let sig = Signature::<Shake128f>::try_from(sig_bytes.as_slice())
        .map_err(|_| CoreError::Format("SLH-DSA 签名长度或格式无效（期望 17088 字节）".into()))?;
    Ok(vk.verify(message, &sig).is_ok())
}

/// 生成 FIPS 204 `ML-DSA-87` 密钥对（私钥以 32 字节种子形态编码）。
pub fn ml_dsa_87_keygen() -> Result<PqcKeyPair, CoreError> {
    use ml_dsa::{Keypair as _, MlDsa87, Seed, SigningKey};

    let mut raw_seed = Zeroizing::new([0u8; 32]);
    rand::rng().fill(&mut *raw_seed);
    let seed = Seed::from(*raw_seed);
    let sk = SigningKey::<MlDsa87>::from_seed(&seed);
    let vk = sk.verifying_key();
    let pk_bytes = vk.encode();
    Ok(PqcKeyPair {
        algorithm: ALGO_ML_DSA_87.to_owned(),
        public_key_b64: B64.encode(pk_bytes.as_slice()),
        secret_key_b64: SecretString::new(B64.encode(raw_seed.as_slice())),
        fingerprint: sha256_hex(pk_bytes.as_slice()),
    })
}

/// 使用 FIPS 204 `ML-DSA-87` 私钥（32 字节种子 Base64）确定性签名，返回 Base64 编码签名。
pub fn ml_dsa_87_sign(secret_b64: &str, message: &[u8]) -> Result<String, CoreError> {
    use ml_dsa::{MlDsa87, Seed, Signer as _, SigningKey};

    let sk_bytes = decode_secret_b64("ML-DSA-87 私钥种子", secret_b64)?;
    let seed = Seed::try_from(sk_bytes.as_slice())
        .map_err(|_| CoreError::Format("ML-DSA-87 私钥种子长度无效（期望 32 字节）".into()))?;
    let sk = SigningKey::<MlDsa87>::from_seed(&seed);
    let sig = sk
        .try_sign(message)
        .map_err(|_| CoreError::Crypto("ML-DSA-87 签名失败".into()))?;
    Ok(B64.encode(sig.encode().as_slice()))
}

/// 校验 FIPS 204 `ML-DSA-87` 签名。
///
/// 签名或消息不匹配（含篡改导致内部边界解码失败）返回 `Ok(false)`；
/// 公钥 / 签名长度或 Base64 非法返回 `Err(CoreError::Format(_))`。
pub fn ml_dsa_87_verify(
    public_b64: &str,
    message: &[u8],
    sig_b64: &str,
) -> Result<bool, CoreError> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, Verifier as _, VerifyingKey};

    let pk_bytes = decode_b64("ML-DSA-87 公钥", public_b64)?;
    let sig_bytes = decode_b64("ML-DSA-87 签名", sig_b64)?;
    let enc_vk = EncodedVerifyingKey::<MlDsa87>::try_from(pk_bytes.as_slice())
        .map_err(|_| CoreError::Format("ML-DSA-87 公钥长度无效（期望 2592 字节）".into()))?;
    let enc_sig = EncodedSignature::<MlDsa87>::try_from(sig_bytes.as_slice())
        .map_err(|_| CoreError::Format("ML-DSA-87 签名长度无效（期望 4627 字节）".into()))?;
    let vk = VerifyingKey::<MlDsa87>::decode(&enc_vk);
    let Some(sig) = Signature::<MlDsa87>::decode(&enc_sig) else {
        return Ok(false);
    };
    Ok(vk.verify(message, &sig).is_ok())
}

/// 生成 FIPS 203 `ML-KEM-1024` 密钥对（解封装密钥以 64 字节种子形态编码）。
pub fn ml_kem_1024_keygen() -> Result<PqcKeyPair, CoreError> {
    use ml_kem::{KeyExport as _, Kem as _, MlKem1024};

    let (dk, ek) = MlKem1024::generate_keypair();
    let ek_bytes = ek.to_bytes();
    let seed = dk
        .to_seed()
        .ok_or_else(|| CoreError::Crypto("ML-KEM-1024 无法导出私钥种子".into()))?;
    let seed_bytes = Zeroizing::new(seed.as_slice().to_vec());
    Ok(PqcKeyPair {
        algorithm: ALGO_ML_KEM_1024.to_owned(),
        public_key_b64: B64.encode(ek_bytes.as_slice()),
        secret_key_b64: SecretString::new(B64.encode(seed_bytes.as_slice())),
        fingerprint: sha256_hex(ek_bytes.as_slice()),
    })
}

/// 使用 FIPS 203 `ML-KEM-1024` 封装公钥生成 `(密文 Base64, 共享密钥 Base64)`。
pub fn ml_kem_1024_encapsulate(ek_b64: &str) -> Result<(String, SecretString), CoreError> {
    use ml_kem::{Encapsulate as _, EncapsulationKey1024, Key};

    let ek_bytes = decode_b64("ML-KEM-1024 封装公钥", ek_b64)?;
    let ek_arr = Key::<EncapsulationKey1024>::try_from(ek_bytes.as_slice())
        .map_err(|_| CoreError::Format("ML-KEM-1024 公钥长度无效（期望 1568 字节）".into()))?;
    let ek = EncapsulationKey1024::new(&ek_arr)
        .map_err(|_| CoreError::Crypto("ML-KEM-1024 公钥校验失败".into()))?;
    let (ct, ss) = ek.encapsulate();
    let mut ss_raw = Zeroizing::new([0u8; 32]);
    ss_raw.copy_from_slice(ss.as_slice());
    Ok((
        B64.encode(ct.as_slice()),
        SecretString::new(B64.encode(ss_raw.as_slice())),
    ))
}

/// 使用 FIPS 203 `ML-KEM-1024` 解封装私钥（64 字节种子 Base64）恢复共享密钥 Base64。
///
/// 按 FIPS 203 隐式拒绝语义：密文被篡改或私钥不匹配时不会报错，而是确定性输出不同的共享密钥。
pub fn ml_kem_1024_decapsulate(
    dk_b64: &str,
    ciphertext_b64: &str,
) -> Result<SecretString, CoreError> {
    use ml_kem::{Decapsulate as _, DecapsulationKey1024, Seed};

    let dk_bytes = decode_secret_b64("ML-KEM-1024 私钥种子", dk_b64)?;
    let ct_bytes = decode_b64("ML-KEM-1024 密文", ciphertext_b64)?;
    let seed = Seed::try_from(dk_bytes.as_slice())
        .map_err(|_| CoreError::Format("ML-KEM-1024 私钥种子长度无效（期望 64 字节）".into()))?;
    let dk = DecapsulationKey1024::from_seed(seed);
    let ss = dk
        .decapsulate_slice(ct_bytes.as_slice())
        .map_err(|_| CoreError::Format("ML-KEM-1024 密文长度无效（期望 1568 字节）".into()))?;
    let mut ss_raw = Zeroizing::new([0u8; 32]);
    ss_raw.copy_from_slice(ss.as_slice());
    Ok(SecretString::new(B64.encode(ss_raw.as_slice())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flip_first_byte_b64(input: &str) -> String {
        let mut bytes = B64.decode(input).expect("valid b64");
        bytes[0] ^= 0xFF;
        B64.encode(bytes)
    }

    #[test]
    fn slh_dsa_roundtrip_tamper_and_wrong_key() {
        let kp = slh_dsa_keygen().expect("SLH-DSA keygen 失败");
        let other = slh_dsa_keygen().expect("SLH-DSA other keygen 失败");
        assert_eq!(kp.algorithm, ALGO_SLH_DSA);
        assert_eq!(kp.fingerprint.len(), 64);

        let msg = b"keyvault fips-205 slh-dsa test";
        let sig = slh_dsa_sign(kp.secret_key_b64.as_str(), msg).expect("SLH-DSA 签名失败");
        assert!(slh_dsa_verify(&kp.public_key_b64, msg, &sig).expect("SLH-DSA 验签失败"));
        assert!(!slh_dsa_verify(&kp.public_key_b64, b"tampered", &sig).expect("篡改消息验签异常"));
        assert!(!slh_dsa_verify(&other.public_key_b64, msg, &sig).expect("错误公钥验签异常"));

        let bad_sig = flip_first_byte_b64(&sig);
        assert!(!slh_dsa_verify(&kp.public_key_b64, msg, &bad_sig).expect("篡改签名验签异常"));
        assert!(matches!(
            slh_dsa_verify(&kp.public_key_b64, msg, "AAAA"),
            Err(CoreError::Format(_))
        ));
    }

    #[test]
    fn ml_dsa_87_roundtrip_tamper_and_wrong_key() {
        let kp = ml_dsa_87_keygen().expect("ML-DSA-87 keygen 失败");
        let other = ml_dsa_87_keygen().expect("ML-DSA-87 other keygen 失败");
        assert_eq!(kp.algorithm, ALGO_ML_DSA_87);
        assert_eq!(kp.fingerprint.len(), 64);

        let msg = b"keyvault fips-204 ml-dsa-87 test";
        let sig = ml_dsa_87_sign(kp.secret_key_b64.as_str(), msg).expect("ML-DSA-87 签名失败");
        assert!(ml_dsa_87_verify(&kp.public_key_b64, msg, &sig).expect("ML-DSA-87 验签失败"));
        assert!(!ml_dsa_87_verify(&kp.public_key_b64, b"tampered", &sig).expect("篡改消息异常"));
        assert!(!ml_dsa_87_verify(&other.public_key_b64, msg, &sig).expect("错误公钥异常"));

        let bad_sig = flip_first_byte_b64(&sig);
        assert!(!ml_dsa_87_verify(&kp.public_key_b64, msg, &bad_sig).expect("篡改签名异常"));
        assert!(matches!(
            ml_dsa_87_sign("AAAA", msg),
            Err(CoreError::Format(_))
        ));
        assert!(matches!(
            ml_dsa_87_verify(&kp.public_key_b64, msg, "AAAA"),
            Err(CoreError::Format(_))
        ));
    }

    #[test]
    fn ml_kem_1024_roundtrip_tamper_and_wrong_key() {
        let kp = ml_kem_1024_keygen().expect("ML-KEM-1024 keygen 失败");
        let other = ml_kem_1024_keygen().expect("ML-KEM-1024 other keygen 失败");
        assert_eq!(kp.algorithm, ALGO_ML_KEM_1024);
        assert_eq!(kp.fingerprint.len(), 64);

        let (ct, ss_send) =
            ml_kem_1024_encapsulate(&kp.public_key_b64).expect("ML-KEM-1024 封装失败");
        let ss_recv = ml_kem_1024_decapsulate(kp.secret_key_b64.as_str(), &ct)
            .expect("ML-KEM-1024 解封装失败");
        assert_eq!(ss_send, ss_recv);
        assert_eq!(B64.decode(ss_send.as_str()).expect("valid b64").len(), 32);

        // FIPS 203 隐式拒绝：篡改密文或错误私钥产生不同的共享密钥。
        let bad_ct = flip_first_byte_b64(&ct);
        let ss_tampered = ml_kem_1024_decapsulate(kp.secret_key_b64.as_str(), &bad_ct)
            .expect("隐式拒绝不应报错");
        assert_ne!(ss_send, ss_tampered);

        let ss_wrong = ml_kem_1024_decapsulate(other.secret_key_b64.as_str(), &ct)
            .expect("隐式拒绝不应报错");
        assert_ne!(ss_send, ss_wrong);

        assert!(matches!(
            ml_kem_1024_encapsulate("AAAA"),
            Err(CoreError::Format(_))
        ));
        assert!(matches!(
            ml_kem_1024_decapsulate(kp.secret_key_b64.as_str(), "AAAA"),
            Err(CoreError::Format(_))
        ));
    }

    #[test]
    fn keypair_debug_masks_secret() {
        let kp = ml_kem_1024_keygen().expect("keygen 失败");
        let dbg = format!("{kp:?}");
        assert!(!dbg.contains(kp.secret_key_b64.as_str()));
        assert!(dbg.contains("«已遮蔽»"));
    }
}

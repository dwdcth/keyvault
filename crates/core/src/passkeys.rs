//! WebAuthn 软件凭据（冻结契约见 `lib.rs`）。
//!
//! ES256（P-256 ECDSA，`p256 0.14`）/ EdDSA（Ed25519，`ed25519-dalek 2`）；
//! COSE 公钥与 attestation 数据的 CBOR 用 `ciborium 0.2`。**软件凭据边界**：
//! 与硬件 CTAP2（USB/NFC authenticator）清晰分离——本模块只做凭据模型、
//! 生成、断言签名与 RP ID 匹配，不模拟 HID/CTAP 传输。
//!
//! ## 编码选择（以 p256 0.14 默认 features 实测支持为准）
//! - ES256 私钥：**PKCS#8 PEM**（`to_pkcs8_pem(LineEnding::LF)`，
//!   `-----BEGIN PRIVATE KEY-----`）；解析先 PKCS#8，失败回退 SEC1 PEM
//!   （`-----BEGIN EC PRIVATE KEY-----`，`SecretKey::from_sec1_pem`）。
//! - EdDSA 私钥：32 字节 seed 的 base64（STANDARD，带填充）。
//! - ES256 公钥：uncompressed SEC1 65 字节 `0x04||x(32)||y(32)`；EdDSA 公钥：32 字节裸公钥。
//!
//! ## authenticatorData 逐字节布局（不得偏离）
//! `sha256(rp_id) (32) || flags (1) || signCount (4 BE)`
//! `|| [attested=Some: aaguid(16 全零) || cred_id_len (2 BE) || cred_id || cose_pubkey]`
//! flags：注册（attested=Some）= `0x45`（UP|UV|AT）；认证（attested=None）= `0x05`（UP|UV）。
//!
//! ## 签名规范
//! 消息 = `authenticator_data || sha256(client_data_json)`；ES256 输出 P-256
//! ECDSA/SHA-256 的 ASN.1 DER；EdDSA 输出 Ed25519 纯签名 64 字节。
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciborium::Value;
use p256::ecdsa::DerSignature;
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use crate::error::CoreError;
use crate::model::SecretString;

/// 重导出 `ciborium`（契约外补充）：桥接层与回环测试需要解 `attestationObject`
/// / COSE 公钥 CBOR，而 `keyvault-browser-bridge` 不直接声明该依赖。
pub use ciborium;

/// COSE 公钥 map 的固定整数键。
const COSE_KTY: i64 = 1;
const COSE_ALG: i64 = 3;
const COSE_CRV: i64 = -1;
const COSE_X: i64 = -2;
const COSE_Y: i64 = -3;

/// COSE 算法标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasskeyAlg {
    /// ES256（COSE alg -7，P-256 ECDSA + SHA-256）。
    Es256,
    /// EdDSA（COSE alg -8，Ed25519）。
    EdDsa,
}

/// 一个 WebAuthn 软件凭据（serde 可序列化，供后续持久化入保险库）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    /// credential id（UUID 或显示标识字符串）。
    pub id: String,
    /// WebAuthn 线上原始凭据字节（Bitwarden `"b64."` / UUID 解码产物；
    /// 为空时回退 `id.as_bytes()` 以兼容本地生成及旧库凭据）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_id: Vec<u8>,
    /// RP ID（注册时域名，如 `example.com`）。
    pub rp_id: String,
    /// 用户名（account name）。
    pub user_name: String,
    /// 用户显示名。
    pub user_display_name: String,
    /// user handle（WebAuthn user id，原始字节）。
    pub user_id: Vec<u8>,
    /// 算法。
    pub alg: PasskeyAlg,
    /// 私钥字符串承载（Es256 = PKCS#8 PEM，解析兼容 SEC1 PEM；
    /// EdDsa = 32 字节 seed 的 base64；`SecretString` 零化保护）。
    pub private_key: SecretString,
    /// COSE CBOR 公钥（`cose_key_bytes` 产物）。
    pub cose_public_key: Vec<u8>,
    /// 签名计数器（单调递增，随断言 +1 由调用方回写）。
    pub sign_count: u32,
    /// 创建时间。
    pub created_at: DateTime<Utc>,
}

impl PasskeyCredential {
    /// 返回 WebAuthn 线上协议使用的原始 credentialId 字节。
    pub fn wire_id(&self) -> &[u8] {
        if self.raw_id.is_empty() {
            self.id.as_bytes()
        } else {
            &self.raw_id
        }
    }
}

/// 生成新凭据（随机密钥对 + COSE 公钥）。
pub fn generate(
    alg: PasskeyAlg,
    rp_id: &str,
    user_name: &str,
    user_display_name: &str,
    user_id: Vec<u8>,
) -> Result<PasskeyCredential, CoreError> {
    use p256::elliptic_curve::Generate as _;
    use rand::Rng as _;

    let (private_key, cose_public_key) = match alg {
        PasskeyAlg::Es256 => {
            // p256 0.14 的随机构造经 `Generate` trait（`random` 已 deprecated）。
            let signing_key = P256SigningKey::generate_from_rng(&mut rand::rng());
            // 公钥：uncompressed SEC1 = 0x04 || x(32) || y(32)（65 字节）。
            let point = signing_key.verifying_key().to_sec1_point(false);
            let encoded = point.as_bytes();
            if encoded.len() != 65 || encoded[0] != 0x04 {
                return Err(CoreError::Crypto(
                    "ES256 公钥 SEC1 编码异常（期望 65 字节未压缩点）".to_owned(),
                ));
            }
            let cose = cose_key_bytes(alg, &encoded[1..65])?;
            // 私钥承载：PKCS#8 PEM（LF 行尾）。
            let pem = signing_key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| CoreError::Crypto(format!("ES256 私钥 PKCS#8 编码失败: {e}")))?;
            (SecretString::new(pem.as_str().to_owned()), cose)
        }
        PasskeyAlg::EdDsa => {
            // 32 字节随机 seed（rand 0.10 与 ed25519-dalek 的 rand_core 0.6
            // 不互通，直接取随机字节后 `from_bytes`）；Wave 8 Perf：seed 以
            // [`zeroize::Zeroizing`] 包裹，出作用域即擦除（base64 副本由
            // `SecretString` 自行保护）。
            let mut seed = zeroize::Zeroizing::new([0_u8; 32]);
            rand::rng().fill_bytes(&mut *seed);
            let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
            let public = signing_key.verifying_key().to_bytes();
            let cose = cose_key_bytes(alg, &public)?;
            (SecretString::new(B64.encode(*seed)), cose)
        }
    };

    let id = uuid::Uuid::new_v4().to_string();
    let raw_id = id.as_bytes().to_vec();
    Ok(PasskeyCredential {
        id,
        raw_id,
        rp_id: rp_id.to_owned(),
        user_name: user_name.to_owned(),
        user_display_name: user_display_name.to_owned(),
        user_id,
        alg,
        private_key,
        cose_public_key,
        sign_count: 0,
        created_at: Utc::now(),
    })
}

/// WebAuthn 有效 RP ID 匹配（origin host == rp_id 或以 "."+rp_id 结尾）。
///
/// 保守规则：rp_id 须为合法域名串（小写归一、`[a-z0-9-]`、无空标签、标签
/// 1..=63 且不以 `-` 起止、至少两段——单标签仅放行 `localhost`）；origin 须
/// 可解析且为安全上下文（`https`，`http` 仅本机回环）；host 为 IP 字面量时
/// 只允许精确相等，不做后缀匹配。
pub fn rp_id_matches(rp_id: &str, origin: &str) -> bool {
    let rp_id = rp_id.to_ascii_lowercase();
    if !valid_rp_id(&rp_id) {
        return false;
    }
    let Ok(url) = Url::parse(origin) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.to_ascii_lowercase();
    let loopback = matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]");
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => loopback,
        _ => false,
    };
    if !scheme_ok {
        return false;
    }
    if host == rp_id {
        return true;
    }
    // IP 字面量（如 127.0.0.1）不做 ".rp_id" 后缀匹配，防 "0.0.1" 之类伪后缀。
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.ends_with(&format!(".{rp_id}"))
}

/// rp_id 合法性检查（已小写归一）：LDH 标签、无空标签、至少两段（localhost 例外）。
fn valid_rp_id(rp_id: &str) -> bool {
    if rp_id.is_empty() || rp_id.len() > 253 {
        return false;
    }
    let mut labels = 0_usize;
    for label in rp_id.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        labels += 1;
    }
    labels >= 2 || rp_id == "localhost"
}

/// authenticatorData 字节布局（注册 / 认证共用构造器）：`sha256(rp_id)(32)
/// || flags(1) || signCount(4 BE)`；注册 flags `0x45`（UP|UV|AT），认证 `0x05`
/// （UP|UV）；`attested=Some((credential_id, cose_public_key))` 追加 aaguid(16
/// 全零) || cred_id_len(2 BE) || credential_id || cose_public_key。
pub fn authenticator_data(
    rp_id: &str,
    sign_count: u32,
    attested: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let rp_hash = Sha256::digest(rp_id.as_bytes());
    let flags: u8 = match attested {
        Some(_) => 0x01 | 0x04 | 0x40, // UP | UV | AT（对齐官方 KeePassXC BrowserPasskeys.cpp）
        None => 0x01 | 0x04,           // UP | UV
    };
    let mut out = Vec::with_capacity(37);
    out.extend_from_slice(&rp_hash[..]);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    if let Some((credential_id, cose_public_key)) = attested {
        let cred_len = u16::try_from(credential_id.len()).unwrap_or(u16::MAX);
        let cred_len = usize::from(cred_len);
        out.extend_from_slice(&[0_u8; 16]);
        out.extend_from_slice(&(cred_len as u16).to_be_bytes());
        out.extend_from_slice(&credential_id[..cred_len]);
        out.extend_from_slice(cose_public_key);
    }
    out
}

/// 导出凭据公钥的 SubjectPublicKeyInfo（SPKI）DER 字节（WebAuthn `getPublicKey()`）。
pub fn spki_public_key(cred: &PasskeyCredential) -> Result<Vec<u8>, CoreError> {
    match cred.alg {
        PasskeyAlg::Es256 => {
            use p256::pkcs8::EncodePublicKey as _;
            let signing_key = parse_p256_signing_key(cred.private_key.as_str())?;
            let der = signing_key
                .verifying_key()
                .to_public_key_der()
                .map_err(|e| CoreError::Crypto(format!("ES256 SPKI 编码失败: {e}")))?;
            Ok(der.as_bytes().to_vec())
        }
        PasskeyAlg::EdDsa => {
            let signing_key = parse_ed25519_signing_key(cred.private_key.as_str())?;
            let pk = signing_key.verifying_key().to_bytes();
            // RFC 8410 Ed25519 SubjectPublicKeyInfo 固定 12 字节 ASN.1 DER 前缀。
            const ED25519_SPKI_PREFIX: [u8; 12] = [
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            let mut out = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + pk.len());
            out.extend_from_slice(&ED25519_SPKI_PREFIX);
            out.extend_from_slice(&pk);
            Ok(out)
        }
    }
}

/// 断言签名（`authenticator_data || sha256(client_data_json)`）。
pub fn sign_assertion(
    cred: &PasskeyCredential,
    authenticator_data: &[u8],
    client_data_json: &str,
) -> Result<Vec<u8>, CoreError> {
    let message = assertion_message(authenticator_data, client_data_json);
    match cred.alg {
        PasskeyAlg::Es256 => {
            let signing_key = parse_p256_signing_key(cred.private_key.as_str())?;
            use p256::ecdsa::signature::Signer as _;
            let signature: DerSignature = signing_key.sign(&message);
            Ok(signature.to_bytes().to_vec())
        }
        PasskeyAlg::EdDsa => {
            let signing_key = parse_ed25519_signing_key(cred.private_key.as_str())?;
            use ed25519_dalek::Signer as _;
            let signature: ed25519_dalek::Signature = signing_key.sign(&message);
            Ok(signature.to_bytes().to_vec())
        }
    }
}

/// 独立验签（契约外补充，供桥接层 / 回环测试以 COSE 公钥校验断言签名）。
///
/// 仅使用 `cred.cose_public_key`（不接触私钥）验证
/// `signature` 对 `authenticator_data || sha256(client_data_json)` 的签名；
/// 任何解析 / 验签失败 → `false`。
pub fn verify_assertion(
    cred: &PasskeyCredential,
    authenticator_data: &[u8],
    client_data_json: &str,
    signature: &[u8],
) -> bool {
    let message = assertion_message(authenticator_data, client_data_json);
    let Ok(map) = decode_cose_map(&cred.cose_public_key) else {
        return false;
    };
    match cred.alg {
        PasskeyAlg::Es256 => {
            let (Some(x), Some(y)) = (map.get(&COSE_X), map.get(&COSE_Y)) else {
                return false;
            };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(x);
            point.extend_from_slice(y);
            let Ok(verifying_key) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point) else {
                return false;
            };
            let Ok(sig) = DerSignature::try_from(signature) else {
                return false;
            };
            use p256::ecdsa::signature::Verifier as _;
            verifying_key.verify(&message, &sig).is_ok()
        }
        PasskeyAlg::EdDsa => {
            let Some(pk) = map.get(&COSE_X) else {
                return false;
            };
            let Ok(pk_arr) = <[u8; 32]>::try_from(pk.as_slice()) else {
                return false;
            };
            let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr) else {
                return false;
            };
            let Ok(sig_arr) = <[u8; 64]>::try_from(signature) else {
                return false;
            };
            let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
            use ed25519_dalek::Verifier as _;
            verifying_key.verify(&message, &sig).is_ok()
        }
    }
}

/// COSE Key CBOR 编码：`Es256` public 64 字节 `x||y` → `{1:2, 3:-7, -1:1, -2:x,
/// -3:y}`；`EdDsa` public 32 字节裸公钥 → `{1:1, 3:-8, -1:6, -2:pk}`。
/// 键顺序按 CTAP2 实际设备惯例：正数键在前、负数键按 -1/-2/-3 递增。
pub fn cose_key_bytes(alg: PasskeyAlg, public: &[u8]) -> Result<Vec<u8>, CoreError> {
    let entries: Vec<(i64, Value)> = match alg {
        PasskeyAlg::Es256 => {
            if public.len() != 64 {
                return Err(CoreError::Format(format!(
                    "ES256 公钥应为 64 字节（x||y），实际 {} 字节",
                    public.len()
                )));
            }
            vec![
                (COSE_KTY, cbor_int(2)),
                (COSE_ALG, cbor_int(-7)),
                (COSE_CRV, cbor_int(1)),
                (COSE_X, Value::Bytes(public[..32].to_vec())),
                (COSE_Y, Value::Bytes(public[32..64].to_vec())),
            ]
        }
        PasskeyAlg::EdDsa => {
            if public.len() != 32 {
                return Err(CoreError::Format(format!(
                    "EdDSA 公钥应为 32 字节，实际 {} 字节",
                    public.len()
                )));
            }
            vec![
                (COSE_KTY, cbor_int(1)),
                (COSE_ALG, cbor_int(-8)),
                (COSE_CRV, cbor_int(6)),
                (COSE_X, Value::Bytes(public.to_vec())),
            ]
        }
    };
    let map = Value::Map(
        entries
            .into_iter()
            .map(|(key, value)| (Value::Integer(key.into()), value))
            .collect(),
    );
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out)
        .map_err(|e| CoreError::Crypto(format!("COSE 公钥 CBOR 编码失败: {e:?}")))?;
    Ok(out)
}

/// CBOR 整数键。
fn cbor_int(value: i64) -> Value {
    Value::Integer(value.into())
}

/// 断言签名消息：`authenticator_data || sha256(client_data_json)`。
fn assertion_message(authenticator_data: &[u8], client_data_json: &str) -> Vec<u8> {
    let client_hash = Sha256::digest(client_data_json.as_bytes());
    let mut message = Vec::with_capacity(authenticator_data.len() + client_hash.len());
    message.extend_from_slice(authenticator_data);
    message.extend_from_slice(&client_hash[..]);
    message
}

/// 解 COSE 公钥 CBOR map → `{整数键: 字节值}`（非整数键 / 非字节值忽略）。
fn decode_cose_map(bytes: &[u8]) -> Result<std::collections::HashMap<i64, Vec<u8>>, CoreError> {
    let value: Value = ciborium::from_reader(bytes)
        .map_err(|_| CoreError::Crypto("COSE 公钥 CBOR 解析失败".to_owned()))?;
    let Value::Map(entries) = value else {
        return Err(CoreError::Crypto("COSE 公钥不是 CBOR map".to_owned()));
    };
    let mut out = std::collections::HashMap::new();
    for (key, val) in entries {
        let Value::Integer(int) = key else {
            continue;
        };
        let Ok(key) = i64::try_from(i128::from(int)) else {
            continue;
        };
        if let Value::Bytes(bytes) = val {
            out.insert(key, bytes);
        }
    }
    Ok(out)
}

/// 解析 ES256 私钥：先 PKCS#8 PEM，失败回退 SEC1 PEM；损坏 → `CoreError::Crypto`。
fn parse_p256_signing_key(pem: &str) -> Result<P256SigningKey, CoreError> {
    if let Ok(key) = P256SigningKey::from_pkcs8_pem(pem) {
        return Ok(key);
    }
    let secret = p256::SecretKey::from_sec1_pem(pem)
        .map_err(|_| CoreError::Crypto("ES256 私钥 PEM 解析失败（PKCS#8 / SEC1 均无效）".to_owned()))?;
    Ok(P256SigningKey::from(&secret))
}

/// 解析 EdDSA 私钥：base64 → 32 字节 seed；损坏 → `CoreError::Crypto`。
fn parse_ed25519_signing_key(secret_b64: &str) -> Result<ed25519_dalek::SigningKey, CoreError> {
    let bytes = B64
        .decode(secret_b64)
        .map_err(|_| CoreError::Crypto("EdDSA 私钥不是合法 base64".to_owned()))?;
    let seed = <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| CoreError::Crypto("EdDSA 私钥长度不是 32 字节".to_owned()))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// COSE map 里所有整数键（含非字节值，用于断言 alg 等标量）。
    fn cose_ints(bytes: &[u8]) -> HashMap<i64, i128> {
        let value: Value = ciborium::from_reader(bytes).unwrap();
        let Value::Map(entries) = value else {
            panic!("COSE 公钥应为 map");
        };
        let mut out = HashMap::new();
        for (k, v) in entries {
            let Value::Integer(k) = k else { continue };
            let Value::Integer(v) = v else { continue };
            out.insert(i64::try_from(i128::from(k)).unwrap(), i128::from(v));
        }
        out
    }

    #[test]
    fn es256_generate_cose_and_verify_roundtrip() {
        let cred = generate(PasskeyAlg::Es256, "example.com", "alice", "Alice", vec![1, 2, 3]).unwrap();
        assert_eq!((cred.alg, cred.sign_count), (PasskeyAlg::Es256, 0));
        assert!(!cred.id.is_empty());
        assert!(cred.private_key.as_str().contains("-----BEGIN PRIVATE KEY-----"));

        // COSE 字段表：{1:2, 3:-7, -1:1, -2:x, -3:y}。
        let ints = cose_ints(&cred.cose_public_key);
        assert_eq!((ints.get(&1), ints.get(&3), ints.get(&-1)), (Some(&2), Some(&-7), Some(&1)));
        let fields = decode_cose_map(&cred.cose_public_key).unwrap();
        assert_eq!(fields[&-2].len(), 32);
        assert_eq!(fields[&-3].len(), 32);

        // 用 COSE 里的 x/y 还原 VerifyingKey，独立验签一条自制消息。
        let mut point = vec![0x04_u8];
        point.extend_from_slice(&fields[&-2]);
        point.extend_from_slice(&fields[&-3]);
        let verifying_key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).unwrap();
        let auth_data = authenticator_data("example.com", 1, None);
        let client_data = r#"{"type":"webauthn.get","challenge":"AAAA","origin":"https://example.com"}"#;
        let sig = sign_assertion(&cred, &auth_data, client_data).unwrap();
        // DER 签名（首字节 0x30 SEQUENCE）。
        assert_eq!(sig.first(), Some(&0x30));

        let message = assertion_message(&auth_data, client_data);
        let der = DerSignature::try_from(sig.as_slice()).unwrap();
        use p256::ecdsa::signature::Verifier as _;
        verifying_key.verify(&message, &der).unwrap();

        // verify_assertion（用 COSE 公钥）通过；篡改一字节失败。
        assert!(verify_assertion(&cred, &auth_data, client_data, &sig));
        let mut tampered = sig.clone();
        tampered[10] ^= 0x01;
        assert!(!verify_assertion(&cred, &auth_data, client_data, &tampered));
        let mut bad_auth = auth_data.clone();
        bad_auth[36] ^= 0x01;
        assert!(!verify_assertion(&cred, &bad_auth, client_data, &sig));
    }

    #[test]
    fn eddsa_generate_cose_and_verify_roundtrip() {
        let cred = generate(PasskeyAlg::EdDsa, "example.com", "bob", "Bob", vec![9, 8, 7]).unwrap();
        assert_eq!(cred.alg, PasskeyAlg::EdDsa);
        // 私钥 = 32 字节 seed 的 base64。
        assert_eq!(B64.decode(cred.private_key.as_str()).unwrap().len(), 32);

        // COSE 字段表：{1:1, 3:-8, -1:6, -2:pk}。
        let ints = cose_ints(&cred.cose_public_key);
        assert_eq!((ints.get(&1), ints.get(&3), ints.get(&-1)), (Some(&1), Some(&-8), Some(&6)));
        let fields = decode_cose_map(&cred.cose_public_key).unwrap();
        assert_eq!(fields[&-2].len(), 32);

        // 用 COSE 里的 pk 还原 VerifyingKey，独立验签。
        let pk: [u8; 32] = fields[&-2].as_slice().try_into().unwrap();
        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pk).unwrap();
        let auth_data = authenticator_data("example.com", 0, None);
        let client_data = r#"{"type":"webauthn.get","challenge":"BBBB","origin":"https://example.com"}"#;
        let sig = sign_assertion(&cred, &auth_data, client_data).unwrap();
        assert_eq!(sig.len(), 64);

        let message = assertion_message(&auth_data, client_data);
        let sig_arr: [u8; 64] = sig.as_slice().try_into().unwrap();
        let dalek_sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
        use ed25519_dalek::Verifier as _;
        verifying_key.verify(&message, &dalek_sig).unwrap();

        assert!(verify_assertion(&cred, &auth_data, client_data, &sig));
        let mut tampered = sig.clone();
        tampered[0] ^= 0x01;
        assert!(!verify_assertion(&cred, &auth_data, client_data, &tampered));
    }

    #[test]
    fn rp_id_matches_positive_and_negative() {
        // 正例：相等 / 子域 / 端口 / 路径 / 大小写。
        assert!(rp_id_matches("example.com", "https://example.com"));
        assert!(rp_id_matches("example.com", "https://example.com:8443"));
        assert!(rp_id_matches("example.com", "https://example.com/login?x=1"));
        assert!(rp_id_matches("example.com", "https://shop.example.com"));
        assert!(rp_id_matches("example.com", "https://a.b.example.com/path"));
        assert!(rp_id_matches("Example.COM", "https://EXAMPLE.com"));
        assert!(rp_id_matches("localhost", "http://localhost:5173")
            && rp_id_matches("localhost", "https://localhost"));

        // 反例：跨域 / 伪后缀 / 反向子域 / scheme 差异 / 坏 URL / 畸形 rp_id。
        assert!(!rp_id_matches("example.com", "https://badexample.com"));
        assert!(!rp_id_matches("example.com", "https://example.com.evil.org"));
        assert!(!rp_id_matches("example.com", "https://com"));
        assert!(!rp_id_matches("example.com", "http://example.com"));
        assert!(!rp_id_matches("example.com", "ftp://example.com"));
        assert!(!rp_id_matches("example.com", "not a url"));
        assert!(!rp_id_matches("example.com", "://bad"));
        assert!(!rp_id_matches("example.com", ""));
        assert!(!rp_id_matches("", "https://example.com"));
        assert!(!rp_id_matches(".example.com", "https://example.com"));
        assert!(!rp_id_matches("example..com", "https://a.example.com"));
        assert!(!rp_id_matches("example.com.", "https://example.com"));
        assert!(!rp_id_matches("https://example.com", "https://example.com"));
        assert!(!rp_id_matches("example.com:443", "https://example.com"));
        assert!(!rp_id_matches("-example.com", "https://-example.com"));
        // 保守：裸 TLD 不匹配（单标签仅 localhost）。
        assert!(!rp_id_matches("com", "https://example.com"));
        // IP 字面量仅精确相等，不做后缀匹配。
        assert!(rp_id_matches("127.0.0.1", "http://127.0.0.1:8080"));
        assert!(!rp_id_matches("0.0.1", "http://127.0.0.1:8080"));
    }

    #[test]
    fn authenticator_data_layout_byte_exact() {
        let rp_hash = Sha256::digest(b"example.com");

        // 认证形态：37 字节（rpIdHash 32 + flags 0x05 + signCount 4 BE）。
        let auth = authenticator_data("example.com", 0x0102_0304, None);
        assert_eq!(auth.len(), 37);
        assert_eq!(&auth[..32], &rp_hash[..]);
        assert_eq!(auth[32], 0x05);
        assert_eq!(&auth[33..37], &[0x01, 0x02, 0x03, 0x04]);

        // 注册形态：37 + 16(aaguid) + 2(len) + cred_id + cose。
        let cred_id = b"credential-id-123";
        let cose = [0xAA_u8, 0xBB, 0xCC];
        let reg = authenticator_data("example.com", 0, Some((cred_id, &cose)));
        assert_eq!(reg.len(), 37 + 18 + cred_id.len() + cose.len());
        assert_eq!(&reg[..32], &rp_hash[..]);
        assert_eq!(reg[32], 0x45);
        assert_eq!(&reg[33..37], &[0, 0, 0, 0]);
        assert_eq!(&reg[37..53], &[0_u8; 16]);
        assert_eq!(&reg[53..55], &(cred_id.len() as u16).to_be_bytes());
        assert_eq!(&reg[55..55 + cred_id.len()], cred_id);
        assert_eq!(&reg[55 + cred_id.len()..], &cose);
    }

    #[test]
    fn cose_key_bytes_rejects_bad_lengths() {
        assert!(cose_key_bytes(PasskeyAlg::Es256, &[0_u8; 63]).is_err());
        assert!(cose_key_bytes(PasskeyAlg::Es256, &[0_u8; 65]).is_err());
        assert!(cose_key_bytes(PasskeyAlg::EdDsa, &[0_u8; 31]).is_err());
        assert!(cose_key_bytes(PasskeyAlg::EdDsa, &[0_u8; 33]).is_err());
    }

    #[test]
    fn corrupt_private_keys_rejected_with_crypto() {
        let mut es = generate(PasskeyAlg::Es256, "example.com", "u", "U", vec![]).unwrap();
        es.private_key = SecretString::new("-----BEGIN PRIVATE KEY-----\n!!!\n");
        let err = sign_assertion(&es, &[1, 2, 3], "{}").unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "应为 Crypto 错误: {err:?}");

        let mut ed = generate(PasskeyAlg::EdDsa, "example.com", "u", "U", vec![]).unwrap();
        for bad in ["not-base64!!!".to_owned(), B64.encode([0_u8; 16])] {
            ed.private_key = SecretString::new(bad);
            let err = sign_assertion(&ed, &[1, 2, 3], "{}").unwrap_err();
            assert!(matches!(err, CoreError::Crypto(_)), "应为 Crypto 错误: {err:?}");
        }
    }

    #[test]
    fn credential_serde_roundtrip() {
        let cred = generate(PasskeyAlg::EdDsa, "example.com", "alice", "Alice", vec![7]).unwrap();
        let json = serde_json::to_string(&cred).unwrap();
        // serde 形态冻结：alg 小写。
        assert!(json.contains("\"alg\":\"eddsa\""), "alg serde 形态应为小写: {json}");
        let back: PasskeyCredential = serde_json::from_str(&json).unwrap();
        assert_eq!(back.private_key.as_str(), cred.private_key.as_str());
        assert_eq!(back.cose_public_key, cred.cose_public_key);
        // 私钥不因 Debug 泄露。
        assert!(!format!("{cred:?}").contains(cred.private_key.as_str()));
    }

    #[test]
    fn spki_public_key_der_es256_and_eddsa() {
        let es = generate(PasskeyAlg::Es256, "example.com", "a", "A", vec![1]).unwrap();
        let es_spki = spki_public_key(&es).unwrap();
        assert_eq!(es_spki.first(), Some(&0x30));
        assert_eq!(es_spki.len(), 91);

        let ed = generate(PasskeyAlg::EdDsa, "example.com", "b", "B", vec![2]).unwrap();
        let ed_spki = spki_public_key(&ed).unwrap();
        assert_eq!(&ed_spki[..2], &[0x30, 0x2a]);
        assert_eq!(ed_spki.len(), 44);
    }
}

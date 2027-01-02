//! Passkey 反向编码：本地 `PasskeyCredential` → Bitwarden `login.fido2Credentials`。
//!
//! 同时支持 **ES256**（ECDSA / P-256）与 **EdDSA**（Ed25519，RFC 8410 PKCS#8 DER），
//! 与 `sync_extra::decode_fido2_key_material` 完全对偶。

use base64::{Engine as _, engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL}};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::passkeys::{PasskeyAlg, PasskeyCredential};

use super::enc::UserKey;
use super::models::Fido2CredentialDto;

/// RFC 8410 Ed25519 48 字节 PKCS#8 DER 固定前缀（后接 32 字节裸种子）。
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
    0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

fn opt_enc(key: &UserKey, value: &str) -> Result<Option<String>, CoreError> {
    if value.is_empty() {
        Ok(None)
    } else {
        Ok(Some(key.encrypt_str(value)?.to_ciphertext()))
    }
}

/// 编码单个 Passkey 的 `(keyAlgorithm, keyCurve, keyValue_b64)`；无法解析返回 `None`。
fn encode_key_material(cred: &PasskeyCredential) -> Option<(&'static str, &'static str, Zeroizing<String>)> {
    match cred.alg {
        PasskeyAlg::Es256 => {
            use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
            let signing_key = p256::ecdsa::SigningKey::from_pkcs8_pem(cred.private_key.as_str())
                .ok()
                .or_else(|| {
                    p256::SecretKey::from_sec1_pem(cred.private_key.as_str())
                        .ok()
                        .map(p256::ecdsa::SigningKey::from)
                })?;
            let der = signing_key.to_pkcs8_der().ok()?;
            Some(("ECDSA", "P-256", Zeroizing::new(B64_URL.encode(der.as_bytes()))))
        }
        PasskeyAlg::EdDsa => {
            let raw = Zeroizing::new(
                B64_STD
                    .decode(cred.private_key.as_str().trim())
                    .or_else(|_| B64_URL.decode(cred.private_key.as_str().trim()))
                    .ok()?,
            );
            let seed: &[u8] = if raw.len() == 32 {
                &raw
            } else if raw.len() == 48 && raw.starts_with(&ED25519_PKCS8_PREFIX) {
                &raw[16..48]
            } else {
                return None;
            };
            let mut der = Zeroizing::new(Vec::with_capacity(48));
            der.extend_from_slice(&ED25519_PKCS8_PREFIX);
            der.extend_from_slice(seed);
            Some(("EdDSA", "Ed25519", Zeroizing::new(B64_URL.encode(&*der))))
        }
    }
}

/// 本地 Passkey → Bitwarden `login.fido2Credentials` 反向编码（支持 ES256 与 Ed25519）。
///
/// 返回 `(编码结果, 跳过数)`——空列表返回 `(None, 0)`；不可编码凭据跳过并计数。
pub fn encode_fido2_credentials(
    key: &UserKey,
    credentials: &[PasskeyCredential],
) -> Result<(Option<Vec<Fido2CredentialDto>>, usize), CoreError> {
    if credentials.is_empty() {
        return Ok((None, 0));
    }
    let mut encoded = Vec::with_capacity(credentials.len());
    let mut skipped = 0_usize;
    for cred in credentials {
        let Some((alg_name, curve_name, key_value_b64)) = encode_key_material(cred) else {
            skipped += 1;
            continue;
        };
        let credential_id = if cred.raw_id.is_empty() || !cred.id.is_empty() {
            cred.id.clone()
        } else {
            format!("b64.{}", B64_URL.encode(&cred.raw_id))
        };
        encoded.push(Fido2CredentialDto {
            credential_id: Some(key.encrypt_str(&credential_id)?.to_ciphertext()),
            key_type: Some(key.encrypt_str("public-key")?.to_ciphertext()),
            key_algorithm: Some(key.encrypt_str(alg_name)?.to_ciphertext()),
            key_curve: Some(key.encrypt_str(curve_name)?.to_ciphertext()),
            key_value: Some(key.encrypt_str(&key_value_b64)?.to_ciphertext()),
            rp_id: Some(key.encrypt_str(&cred.rp_id)?.to_ciphertext()),
            rp_name: None,
            user_handle: (!cred.user_id.is_empty())
                .then(|| key.encrypt_str(&B64_URL.encode(&cred.user_id)))
                .transpose()?
                .map(|enc| enc.to_ciphertext()),
            user_name: opt_enc(key, &cred.user_name)?,
            user_display_name: opt_enc(key, &cred.user_display_name)?,
            counter: Some(key.encrypt_str(&cred.sign_count.to_string())?.to_ciphertext()),
            creation_date: Some(cred.created_at),
        });
    }
    Ok(((!encoded.is_empty()).then_some(encoded), skipped))
}

/// 宽松解码 base64url / standard base64（Bitwarden 客户端与 Vaultwarden 并存两种变体）。
pub(crate) fn decode_b64_flex(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    B64_URL
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| B64_STD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .ok()
}

fn dec_field(key: &UserKey, raw: &str) -> Option<String> {
    let enc = super::enc::EncString::parse(raw).ok()?;
    key.decrypt_str(&enc).ok()
}

/// 解密单个 Bitwarden `login.fido2Credentials` 项为本地 [`PasskeyCredential`]。
///
/// 支持 `ECDSA` + `P-256`（ES256）与 `EdDSA` + `Ed25519`。
pub(crate) fn decrypt_fido2_credential(
    dto: &Fido2CredentialDto,
    key: &UserKey,
) -> Option<PasskeyCredential> {
    let id = dec_field(key, dto.credential_id.as_deref()?)?;
    let rp_id = dec_field(key, dto.rp_id.as_deref()?)?;
    if id.is_empty() || rp_id.is_empty() {
        return None;
    }
    let raw_id = if let Some(b64) = id.strip_prefix("b64.").or_else(|| id.strip_prefix("b64:")) {
        decode_b64_flex(b64)?
    } else if let Ok(uuid) = uuid::Uuid::parse_str(&id) {
        uuid.as_bytes().to_vec()
    } else {
        id.as_bytes().to_vec()
    };
    if raw_id.is_empty() {
        return None;
    }
    let alg_name = dto
        .key_algorithm
        .as_deref()
        .and_then(|s| dec_field(key, s))
        .unwrap_or_else(|| "ECDSA".to_owned());
    let curve_name = dto
        .key_curve
        .as_deref()
        .and_then(|s| dec_field(key, s))
        .unwrap_or_else(|| "P-256".to_owned());
    let key_value_b64 = Zeroizing::new(dec_field(key, dto.key_value.as_deref()?)?);
    let key_der = Zeroizing::new(decode_b64_flex(&key_value_b64)?);

    let (alg, private_key, cose_public_key) =
        super::sync_extra::decode_fido2_key_material(&alg_name, &curve_name, &key_der)?;

    let user_name = dto
        .user_name
        .as_deref()
        .and_then(|s| dec_field(key, s))
        .unwrap_or_default();
    let user_display_name = dto
        .user_display_name
        .as_deref()
        .and_then(|s| dec_field(key, s))
        .unwrap_or_else(|| user_name.clone());
    let user_id = dto
        .user_handle
        .as_deref()
        .and_then(|s| dec_field(key, s))
        .and_then(|b64| decode_b64_flex(&b64))
        .unwrap_or_default();
    let sign_count = dto
        .counter
        .as_deref()
        .and_then(|s| {
            dec_field(key, s)
                .and_then(|plain| plain.trim().parse::<u32>().ok())
                .or_else(|| s.trim().parse::<u32>().ok())
        })
        .unwrap_or(0);
    let created_at = dto.creation_date.unwrap_or_else(chrono::Utc::now);

    Some(PasskeyCredential {
        id,
        raw_id,
        rp_id,
        user_name,
        user_display_name,
        user_id,
        alg,
        private_key,
        cose_public_key,
        sign_count,
        created_at,
    })
}

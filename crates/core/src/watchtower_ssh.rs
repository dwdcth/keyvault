//! Watchtower SSH 公钥与 OpenSSH 证书检查（P2-3；经 `#[path]` 挂载于
//! `watchtower.rs`，同时控制主文件行数）。

use chrono::{DateTime, Utc};
use ssh_key::{Certificate, public::KeyData};

/// 证书即将过期告警窗口（秒：30 天）。
const CERT_EXPIRING_SECS: u64 = 30 * 86_400;

/// 弱 RSA 密钥阈值（位）。
const MIN_RSA_BITS: u32 = 3072;

/// SSH 公钥弱点判定（解析失败 / 未知算法 → `None` 不报）：
/// - `ssh-dss`：DSA 已淘汰，恒弱；
/// - `ssh-rsa`：模数位长 < 3072 视为弱。
pub(super) fn ssh_key_weakness(public_key: &str) -> Option<&'static str> {
    let mut parts = public_key.split_whitespace();
    let algo = parts.next()?;
    let blob_b64 = parts.next()?;
    match algo {
        "ssh-dss" => Some("DSA 算法已淘汰（建议 Ed25519）"),
        "ssh-rsa" => {
            let bits = rsa_modulus_bits(blob_b64)?;
            if bits < MIN_RSA_BITS {
                Some("RSA 密钥位长低于 3072（建议 4096 或 Ed25519）")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// 从 OpenSSH RSA 公钥 blob（base64）解析模数位长。
///
/// blob 布局：`string "ssh-rsa" | string e | string n`；n 前导零字节不计，
/// 首个有效字节再减去前导零位。
pub(super) fn rsa_modulus_bits(blob_b64: &str) -> Option<u32> {
    use base64::Engine as _;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(blob_b64)
        .ok()?;
    /// 读一个 SSH string（4 字节大端长度 + 内容），游标前移。
    fn read_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
        if rest.len() < 4 {
            return None;
        }
        let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        // checked_add 防 `4 + len` 在 32 位目标上回绕。
        let end = 4usize.checked_add(len)?;
        let out = rest.get(..end)?;
        *rest = &rest[end..];
        Some(out)
    }
    let mut rest = blob.as_slice();
    let _algo = read_string(&mut rest)?;
    let _exponent = read_string(&mut rest)?;
    let modulus = read_string(&mut rest)?;
    let significant = modulus.iter().position(|b| *b != 0)?;
    let leading_zero_bits = modulus[significant].leading_zeros();
    Some(((modulus.len() - significant) * 8) as u32 - leading_zero_bits)
}

/// SSH 证书弱点 / 到期 / 格式检查（空白串跳过返回 `None`）。
pub(super) fn ssh_cert_weakness(certificate: &str) -> Option<String> {
    let now_secs = u64::try_from(Utc::now().timestamp()).unwrap_or(0);
    ssh_cert_weakness_at(certificate, now_secs)
}

/// 可注入当前 Unix 秒时间戳的 SSH 证书检查（便于单测确定性断言）。
pub(super) fn ssh_cert_weakness_at(certificate: &str, now_secs: u64) -> Option<String> {
    let trimmed = certificate.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cert = match Certificate::from_openssh(trimmed) {
        Ok(cert) => cert,
        Err(err) => return Some(format!("SSH 证书无法解析：{err}")),
    };
    let valid_before = cert.valid_before();
    if valid_before < now_secs {
        return Some(format!(
            "SSH 证书已过期（到期于 {}）",
            fmt_unix_date(valid_before)
        ));
    }
    if valid_before <= now_secs.saturating_add(CERT_EXPIRING_SECS) {
        return Some(format!(
            "SSH 证书将在 30 天内过期（到期于 {}）",
            fmt_unix_date(valid_before)
        ));
    }
    if cert.algorithm().is_dsa() {
        return Some("SSH 证书使用已淘汰的 DSA 算法（建议 Ed25519）".to_owned());
    }
    if cert.signature().algorithm().is_dsa() {
        return Some("SSH 证书签名使用已淘汰的 DSA 算法（建议 Ed25519）".to_owned());
    }
    if let Some(reason) = key_data_weakness(cert.public_key(), "SSH 证书公钥") {
        return Some(reason);
    }
    key_data_weakness(cert.signature_key(), "SSH 证书签发 CA 公钥")
}

/// 检查证书内嵌公钥或 CA 签名公钥是否弱（DSA 或 RSA < 3072 位）。
fn key_data_weakness(key: &KeyData, role: &str) -> Option<String> {
    if key.is_dsa() {
        return Some(format!("{role}使用已淘汰的 DSA 算法（建议 Ed25519）"));
    }
    if let Some(rsa) = key.rsa()
        && rsa.key_size() < MIN_RSA_BITS
    {
        return Some(format!(
            "{role}使用弱 RSA 密钥（{} 位，建议 >= {MIN_RSA_BITS} 位或 Ed25519）",
            rsa.key_size()
        ));
    }
    None
}

/// Unix 秒 → `YYYY-MM-DD`（越界时回退为时间戳文本）。
fn fmt_unix_date(unix_secs: u64) -> String {
    i64::try_from(unix_secs)
        .ok()
        .and_then(|s| DateTime::from_timestamp(s, 0))
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| format!("{unix_secs}s"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{
        Algorithm, Mpint, PrivateKey,
        certificate::{Builder, CertType},
        public::RsaPublicKey,
    };

    fn build_cert(subject: KeyData, valid_after: u64, valid_before: u64) -> String {
        let mut rng = rand::rng();
        let ca_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("生成 CA 密钥");
        let mut builder =
            Builder::new(vec![0x42u8; 16], subject, valid_after, valid_before).expect("构建证书");
        builder.cert_type(CertType::User).expect("设置类型");
        builder.valid_principal("alice").expect("设置 principal");
        builder
            .sign(&ca_key)
            .expect("签发证书")
            .to_openssh()
            .expect("编码证书")
    }

    #[test]
    fn valid_ed25519_cert_passes() {
        let mut rng = rand::rng();
        let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("生成用户密钥");
        let now = 1_750_000_000u64;
        let cert = build_cert(user_key.public_key().key_data().clone(), now - 60, now + 90 * 86_400);
        assert_eq!(ssh_cert_weakness_at(&cert, now), None);
        assert_eq!(ssh_cert_weakness_at("   ", now), None);
    }

    #[test]
    fn expired_and_expiring_certs_are_flagged() {
        let mut rng = rand::rng();
        let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("生成用户密钥");
        let now = 1_750_000_000u64;

        let expired = build_cert(user_key.public_key().key_data().clone(), now - 7_200, now - 60);
        let msg = ssh_cert_weakness_at(&expired, now).expect("已过期必须告警");
        assert!(msg.contains("已过期"), "实际: {msg}");

        let soon = build_cert(user_key.public_key().key_data().clone(), now - 60, now + 7 * 86_400);
        let msg = ssh_cert_weakness_at(&soon, now).expect("30 天内过期必须告警");
        assert!(msg.contains("30 天内过期"), "实际: {msg}");
    }

    #[test]
    fn malformed_cert_is_flagged() {
        let msg = ssh_cert_weakness_at("ssh-ed25519-cert-v01@openssh.com not-base64!", 1_750_000_000)
            .expect("畸形证书必须告警");
        assert!(msg.contains("无法解析"), "实际: {msg}");
    }

    #[test]
    fn weak_rsa_subject_key_cert_is_flagged() {
        let e = Mpint::from_bytes(&[0x01, 0x00, 0x01]).expect("e");
        let n = Mpint::from_bytes(&[0xC1u8; 256]).expect("n"); // 2048 位
        let rsa_pub = RsaPublicKey::new(e, n).expect("RSA 公钥");
        let now = 1_750_000_000u64;
        let cert = build_cert(KeyData::Rsa(rsa_pub), now - 60, now + 90 * 86_400);
        let msg = ssh_cert_weakness_at(&cert, now).expect("RSA-2048 证书必须告警");
        assert!(msg.contains("2048"), "实际: {msg}");
    }
}

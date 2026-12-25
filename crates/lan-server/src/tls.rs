//! 自签 TLS 证书生成（rcgen 0.14 + rustls ring provider）。
//!
//! 安全红线：
//! - 每次 `serve()` 启动都重新生成密钥对（不落盘、不复用）；
//! - 显式 `ServerConfig::with_crypto_provider(ring)`，绝不走 aws-lc-rs 路径；
//! - 指纹 = 证书 DER 的 SHA-256，大写 hex、冒号两两分组（95 字符），
//!   供主机 UI 与手机浏览器用户人工比对。

use std::net::IpAddr;
use std::sync::Arc;

use sha2::{Digest, Sha256};

/// TLS 材料（证书 DER + PKCS#8 私钥 DER + 展示指纹）。
pub(crate) struct TlsMaterial {
    /// 自签证书 DER（用于 rustls 与指纹计算）。
    pub cert_der: Vec<u8>,
    /// 私钥 PKCS#8 DER（仅驻留内存，随进程消亡）。
    pub key_pkcs8_der: Vec<u8>,
    /// 证书 DER SHA-256 指纹（`AA:BB:…` 95 字符）。
    pub fingerprint: String,
}

/// 生成自签证书：SAN = bind 的 IP + `keyvault.local`，CN = `KeyVault LAN`。
pub(crate) fn generate(bind_ip: IpAddr) -> std::io::Result<TlsMaterial> {
    let io_err = |e: String| std::io::Error::other(e);
    let mut params = rcgen::CertificateParams::new(vec![bind_ip.to_string(), "keyvault.local".into()])
        .map_err(|e| io_err(format!("证书参数构造失败: {e}")))?;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, "KeyVault LAN");
    params.distinguished_name = dn;
    let key = rcgen::KeyPair::generate().map_err(|e| io_err(format!("密钥生成失败: {e}")))?;
    let cert = params
        .self_signed(&key)
        .map_err(|e| io_err(format!("自签证书签发失败: {e}")))?;
    let der = cert.der().to_vec();
    let fingerprint = fingerprint_hex_colons(&der);
    Ok(TlsMaterial {
        cert_der: der,
        key_pkcs8_der: key.serialize_der(),
        fingerprint,
    })
}

/// DER → SHA-256 → 大写 hex 冒号分组（32 字节 → 95 字符）。
pub(crate) fn fingerprint_hex_colons(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// 由 TLS 材料构建 rustls 服务端配置（显式 ring provider，无客户端认证）。
///
/// 注：`rustls::crypto::ring::default_provider` 自 0.23.48 起 deprecated，仅因
/// ring 无抗量子算法；workspace rustls 已 default-features=false + ring（禁
/// aws-lc-rs 路径），ring 是唯一后端，故显式 allow。0.23.49 的等价 API 为
/// `builder_with_provider(...)` + `with_safe_default_protocol_versions()`。
pub(crate) fn server_config(m: &TlsMaterial) -> std::io::Result<rustls::ServerConfig> {
    let certs = vec![rustls::pki_types::CertificateDer::from(m.cert_der.clone())];
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
        m.key_pkcs8_der.clone(),
    ));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("TLS 协议版本失败: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("TLS 配置失败: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    trait AsciiUppercaseHex {
        fn is_ascii_uppercase_hex(&self) -> bool;
    }
    impl AsciiUppercaseHex for u8 {
        fn is_ascii_uppercase_hex(&self) -> bool {
            self.is_ascii_digit() || (b'A'..=b'F').contains(self)
        }
    }
    impl AsciiUppercaseHex for char {
        fn is_ascii_uppercase_hex(&self) -> bool {
            self.is_ascii_digit() || ('A'..='F').contains(self)
        }
    }

    #[test]
    fn fingerprint_shape() {
        let m = generate("127.0.0.1".parse().unwrap()).unwrap();
        assert_eq!(m.fingerprint.len(), 95);
        assert!(m.fingerprint.starts_with(|c: char| c.is_ascii_uppercase_hex()));
        // 32 组大写 hex 两两冒号分隔
        let parts: Vec<&str> = m.fingerprint.split(':').collect();
        assert_eq!(parts.len(), 32);
        assert!(parts.iter().all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_uppercase_hex())));
        // 同一证书重算指纹一致
        assert_eq!(fingerprint_hex_colons(&m.cert_der), m.fingerprint);
    }

    #[test]
    fn server_config_builds() {
        let m = generate("192.168.1.10".parse().unwrap()).unwrap();
        assert!(server_config(&m).is_ok());
    }
}

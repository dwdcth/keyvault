//! 自签 TLS 证书生成（rcgen 0.14 + rustls ring / rustls-pq-rustcrypto provider）。
//!
//! 安全红线：
//! - 每次 `serve()` 启动都重新生成密钥对（不落盘、不复用）；
//! - 默认显式 `ring` provider；`pqc_tls = true` 时显式使用纯 Rust
//!   `rustls-pq-rustcrypto` provider（`X25519MLKEM768` 优先，零 C / 绝不走 aws-lc-rs）；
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

/// 由 TLS 材料构建 rustls 服务端配置（无客户端认证）。
///
/// - `pqc_tls == true`：显式 `rustls-pq-rustcrypto` 纯 Rust provider（优先协商
///   `X25519MLKEM768` 混合密钥交换，保留经典组回退，零 C 依赖）；
/// - `pqc_tls == false`：显式 `ring` provider（`rustls::crypto::ring::default_provider`
///   自 0.23.48 起因无抗量子算法而 deprecated，故显式 allow）。
pub(crate) fn server_config(m: &TlsMaterial, pqc_tls: bool) -> std::io::Result<rustls::ServerConfig> {
    let certs = vec![rustls::pki_types::CertificateDer::from(m.cert_der.clone())];
    let key = rustls::pki_types::PrivateKeyDer::from(rustls::pki_types::PrivatePkcs8KeyDer::from(
        m.key_pkcs8_der.clone(),
    ));
    let provider = if pqc_tls {
        Arc::new(rustls_pq_rustcrypto::provider())
    } else {
        #[allow(deprecated)]
        Arc::new(rustls::crypto::ring::default_provider())
    };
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
        assert!(server_config(&m, false).is_ok());
    }

    #[test]
    fn server_config_pqc_builds() {
        let m = generate("192.168.1.10".parse().unwrap()).unwrap();
        let srv_cfg = server_config(&m, true).expect("PQC ServerConfig 构建失败");
        assert_eq!(
            srv_cfg.crypto_provider().kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768,
            "PQC provider 必须优先提供 X25519MLKEM768"
        );

        let cert = rustls::pki_types::CertificateDer::from(m.cert_der.clone());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).expect("加入自签根证书失败");
        let cli_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls_pq_rustcrypto::provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 版本配置失败")
        .with_root_certificates(roots)
        .with_no_client_auth();

        let server_name = rustls::pki_types::ServerName::try_from("keyvault.local")
            .unwrap()
            .to_owned();
        let mut client = rustls::ClientConnection::new(Arc::new(cli_cfg), server_name).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(srv_cfg)).unwrap();
        for _ in 0..10 {
            let mut to_server = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut to_server).unwrap();
            }
            let mut rd = &to_server[..];
            while !rd.is_empty() {
                server.read_tls(&mut rd).unwrap();
            }
            server.process_new_packets().unwrap();

            let mut to_client = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut to_client).unwrap();
            }
            let mut rd = &to_client[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).unwrap();
            }
            client.process_new_packets().unwrap();

            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking(), "PQC TLS 1.3 握手未完成");
        assert_eq!(
            client.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}

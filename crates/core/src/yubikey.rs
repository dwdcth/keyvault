//! YubiKey Challenge-Response 统一 trait（冻结契约见 `lib.rs`）。
//!
//! 决策（见根 Cargo.toml NOTE）：keepass 0.18.9 的 `challenge_response` feature
//! 会经 nusb USB 栈增重全部 core 二进制，Wave 3 保持关闭——本模块只交付
//! trait 边界 + 确定性 mock + 真实 HMAC-SHA1 语义测试；后续波次接真硬件时
//! 实现本 trait（如 `YubiKeyUsb`）即可，调用方零改动。
//!
//! YubiKey Challenge-Response slot 的标准语义：设备内部持有 20 字节密钥，
//! 对任意长度 challenge 计算 HMAC-SHA1 返回 20 字节。mock 用固定公开密钥按
//! 同一原语计算——确定性、可在测试中独立复算，绝不与真实凭据混用。

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::error::CoreError;

/// HMAC-SHA1 Challenge-Response 设备抽象（YubiKey slot 标准语义）。
pub trait ChallengeResponse: Send + Sync {
    /// 以 challenge 计算响应（20 字节 HMAC-SHA1；设备不可用 / 通信失败 → Err）。
    fn respond(&self, challenge: &[u8]) -> Result<[u8; 20], CoreError>;

    /// 设备是否在场（默认 `false`；UI 状态显示用）。
    fn present(&self) -> bool {
        false
    }
}

/// mock 设备的固定密钥（30 字节，仅测试 / 离线开发用）。
const MOCK_SECRET: &[u8] = b"keyvault-yubikey-mock-secret!";

/// 确定性 mock 设备：固定 mock 密钥的真实 HMAC-SHA1（测试与离线开发用）。
///
/// `present()` 沿用 trait 默认 `false`——mock 不是物理设备，不谎报在位。
pub struct MockChallengeResponse;

impl ChallengeResponse for MockChallengeResponse {
    fn respond(&self, challenge: &[u8]) -> Result<[u8; 20], CoreError> {
        let mut mac = Hmac::<Sha1>::new_from_slice(MOCK_SECRET)
            .map_err(|e| CoreError::other(format!("mock HMAC 初始化失败：{e}")))?;
        mac.update(challenge);
        let out: [u8; 20] = mac.finalize().into_bytes().into();
        Ok(out)
    }
}

/// 组合出 keepass challenge-response credential 材料（respond 原样转 Vec）。
///
/// 20 字节响应即 keepass `challenge_response` 凭据的原始材料；后续波次接
/// 真硬件（如 `YubiKeyUsb` 实现 trait）后此处逻辑不变。
pub fn yubikey_credential_bytes(
    cr: &dyn ChallengeResponse,
    challenge: &[u8],
) -> Result<Vec<u8>, CoreError> {
    Ok(cr.respond(challenge)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 与生产路径解耦的独立复算：直接用 hmac 原语对同一固定密钥重算 HMAC-SHA1。
    fn independent_hmac_sha1(challenge: &[u8]) -> [u8; 20] {
        let mut mac =
            Hmac::<Sha1>::new_from_slice(MOCK_SECRET).expect("固定 30 字节密钥长度合法");
        mac.update(challenge);
        mac.finalize().into_bytes().into()
    }

    #[test]
    fn mock_is_deterministic_for_same_challenge() {
        let cr = MockChallengeResponse;
        let a = cr.respond(b"keyvault-challenge").expect("mock 永不失败");
        let b = cr.respond(b"keyvault-challenge").expect("mock 永不失败");
        assert_eq!(a, b);
    }

    #[test]
    fn mock_differs_across_challenges() {
        let cr = MockChallengeResponse;
        let a = cr.respond(b"challenge-a").expect("mock 永不失败");
        let b = cr.respond(b"challenge-b").expect("mock 永不失败");
        assert_ne!(a, b);
    }

    #[test]
    fn mock_output_is_exactly_20_bytes() {
        let cr = MockChallengeResponse;
        // 空与超长 challenge（YubiKey 硬件单次上限 64 字节，trait 边界不设限）均出 20 字节。
        assert_eq!(cr.respond(b"").expect("mock 永不失败").len(), 20);
        let long = vec![0xABu8; 512];
        assert_eq!(cr.respond(&long).expect("mock 永不失败").len(), 20);
    }

    #[test]
    fn mock_matches_direct_hmac_recomputation() {
        for challenge in [b"".as_slice(), b"x".as_slice(), b"the quick brown fox".as_slice()] {
            let got = MockChallengeResponse
                .respond(challenge)
                .expect("mock 永不失败");
            assert_eq!(got, independent_hmac_sha1(challenge));
        }
    }

    #[test]
    fn credential_bytes_passes_through_respond() {
        let cr = MockChallengeResponse;
        let expected = cr.respond(b"kv-challenge").expect("mock 永不失败");
        let bytes = yubikey_credential_bytes(&cr, b"kv-challenge").expect("mock 永不失败");
        assert_eq!(bytes, expected.to_vec());
    }

    /// 「设备不可用」的 Err 型 fake：测试拒绝路径（不覆写 `present`）。
    struct UnavailableDevice;

    impl ChallengeResponse for UnavailableDevice {
        fn respond(&self, _challenge: &[u8]) -> Result<[u8; 20], CoreError> {
            Err(CoreError::other("YubiKey 设备不可用（测试 fake）"))
        }
    }

    #[test]
    fn unavailable_device_errors_and_credential_bytes_propagates() {
        let cr = UnavailableDevice;
        assert!(cr.respond(b"any").is_err());
        assert!(yubikey_credential_bytes(&cr, b"any").is_err());
        // 未覆写 present → 沿用 trait 默认 false。
        assert!(!cr.present());
    }

    #[test]
    fn present_defaults_to_false() {
        // 最小实现（不覆写 present）验证 trait 默认值；mock 同样不覆写。
        struct Bare;
        impl ChallengeResponse for Bare {
            fn respond(&self, _challenge: &[u8]) -> Result<[u8; 20], CoreError> {
                Ok([0u8; 20])
            }
        }
        assert!(!MockChallengeResponse.present());
        assert!(!Bare.present());
    }
}

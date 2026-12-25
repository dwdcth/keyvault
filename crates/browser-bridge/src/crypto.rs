//! 加解密模块：NaCl `crypto_box`（X25519 + XSalsa20-Poly1305）会话密钥对
//! 封装、对端公钥解析与随机 24 字节 nonce。
//!
//! 零自研密码学：全部委托 `crypto_box 0.9`（RustCrypto nacl-compat 成熟实现）。
//! 服务端私钥在 [`SessionKeys`] Drop 时由 `crypto_box::SecretKey` 自带的
//! zeroize 实现擦除。
//!
//! base64 编解码用 base64 0.23 engine API（`STANDARD` 引擎）。

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use crypto_box::aead::Aead;
use rand::Rng;

use crate::BridgeError;

/// nonce 字节数（XSalsa20 为 24 字节）。
const NONCE_LEN: usize = 24;
/// X25519 公钥字节数。
const PUBLIC_KEY_LEN: usize = 32;

/// 服务端会话密钥对（私钥 Drop 擦除）。
///
/// `seal` = 用「对端公钥 + 本端私钥」加密（发给对端的密文）；
/// `open` = 用同一组共享密钥解密（对端发来的密文）。X25519 交换对称，
/// 双方各自构造同一个 `SalsaBox`。
pub struct SessionKeys {
    /// 本端私钥。
    secret: crypto_box::SecretKey,
}

impl SessionKeys {
    /// 随机生成密钥对。
    ///
    /// 说明：本 workspace 的 rand 0.10 与 crypto_box 依赖的
    /// `aead::rand_core`（0.6 系）不互通，无法直接用
    /// `SecretKey::generate(&mut rand::rng())`；改用 rand 0.10 生成
    /// 32 字节随机数再以 [`crypto_box::SecretKey::from_bytes`] 构建，
    /// 安全性等价。
    pub fn generate() -> SessionKeys {
        let mut rng = rand::rng();
        let mut bytes = [0_u8; PUBLIC_KEY_LEN];
        rng.fill_bytes(&mut bytes);
        SessionKeys {
            secret: crypto_box::SecretKey::from_bytes(bytes),
        }
    }

    /// 本端临时公钥（base64，32 字节）。
    pub fn public_b64(&self) -> String {
        B64.encode(self.secret.public_key().to_bytes())
    }

    /// 用对端公钥加密明文（→ 发给对端的密文）。
    ///
    /// 对端公钥非法（不是 base64 / 解出不足或超过 32 字节）返回
    /// [`BridgeError::Protocol`]；AEAD 加密失败返回 [`BridgeError::Crypto`]。
    pub fn seal(
        &self,
        peer_public_b64: &str,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BridgeError> {
        let peer = parse_public_key(peer_public_b64)?;
        let salsa_box = crypto_box::SalsaBox::new(&peer, &self.secret);
        salsa_box
            .encrypt(crypto_box::Nonce::from_slice(nonce), plaintext)
            .map_err(|_| BridgeError::Crypto("AEAD 加密失败".to_owned()))
    }

    /// 解密对端发来的密文（← 对端用「本端公钥 + 它的私钥」加密）。
    ///
    /// 对端公钥非法返回 [`BridgeError::Protocol`]；密文被篡改 / nonce 不对
    /// 等 AEAD 校验失败返回 [`BridgeError::Crypto`]。
    pub fn open(
        &self,
        peer_public_b64: &str,
        nonce: &[u8; NONCE_LEN],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, BridgeError> {
        let peer = parse_public_key(peer_public_b64)?;
        let salsa_box = crypto_box::SalsaBox::new(&peer, &self.secret);
        salsa_box
            .decrypt(crypto_box::Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| BridgeError::Crypto("AEAD 校验失败（密文被篡改或 nonce 不匹配）".to_owned()))
    }
}

/// 随机 24 字节 nonce（每次调用独立随机）。
pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0_u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    nonce
}

/// 解析对端公钥：base64 → 32 字节 → X25519 公钥。
fn parse_public_key(peer_public_b64: &str) -> Result<crypto_box::PublicKey, BridgeError> {
    let bytes = B64
        .decode(peer_public_b64)
        .map_err(|_| BridgeError::Protocol("对端公钥不是合法 base64".to_owned()))?;
    let arr: [u8; PUBLIC_KEY_LEN] = bytes
        .try_into()
        .map_err(|_| BridgeError::Protocol("对端公钥长度须为 32 字节".to_owned()))?;
    Ok(crypto_box::PublicKey::from_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 双端真实加解密往返（模拟浏览器 / 服务端两侧）。
    #[test]
    fn seal_open_roundtrip() {
        let server = SessionKeys::generate();
        let client = SessionKeys::generate();
        let nonce = random_nonce();

        // 客户端用「服务端公钥 + 客户端私钥」加密 → 服务端用对称的一侧解密。
        let ct = client
            .seal(&server.public_b64(), &nonce, b"hello keyvault")
            .unwrap();
        let pt = server
            .open(&client.public_b64(), &nonce, &ct)
            .unwrap();
        assert_eq!(pt, b"hello keyvault");

        // 反向同理（服务端 → 客户端）。
        let ct2 = server.seal(&client.public_b64(), &nonce, b"reply").unwrap();
        let pt2 = client.open(&server.public_b64(), &nonce, &ct2).unwrap();
        assert_eq!(pt2, b"reply");
    }

    /// 篡改密文 → AEAD 校验失败 → [`BridgeError::Crypto`]。
    #[test]
    fn tampered_ciphertext_is_crypto_error() {
        let alice = SessionKeys::generate();
        let bob = SessionKeys::generate();
        let nonce = random_nonce();
        let mut ct = alice.seal(&bob.public_b64(), &nonce, b"data").unwrap();
        ct[0] ^= 0x01;
        let err = bob.open(&alice.public_b64(), &nonce, &ct).unwrap_err();
        assert!(matches!(err, BridgeError::Crypto(_)));
        // nonce 不匹配同样校验失败。
        let other = random_nonce();
        let ct2 = alice.seal(&bob.public_b64(), &nonce, b"data").unwrap();
        assert!(matches!(
            bob.open(&alice.public_b64(), &other, &ct2),
            Err(BridgeError::Crypto(_))
        ));
    }

    /// 对端公钥非法（非 base64 / 长度不对）→ [`BridgeError::Protocol`]。
    #[test]
    fn bad_peer_key_is_protocol_error() {
        let keys = SessionKeys::generate();
        let nonce = random_nonce();
        // 非 base64 文本。
        assert!(matches!(
            keys.seal("not-base64!!!", &nonce, b"x"),
            Err(BridgeError::Protocol(_))
        ));
        // 合法 base64 但长度不足 32 字节。
        let short = B64.encode([0_u8; 31]);
        assert!(matches!(
            keys.seal(&short, &nonce, b"x"),
            Err(BridgeError::Protocol(_))
        ));
        // open 侧同样。
        assert!(matches!(
            keys.open(&short, &nonce, b"x"),
            Err(BridgeError::Protocol(_))
        ));
    }

    /// 每次生成的密钥对与 nonce 互不相同。
    #[test]
    fn generated_keys_and_nonces_differ() {
        assert_ne!(SessionKeys::generate().public_b64(), SessionKeys::generate().public_b64());
        assert_ne!(random_nonce(), random_nonce());
    }
}
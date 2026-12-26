//! # KeyVault GPG 工具（`keyvault-gpg-tools`）
//!
//! 纯 Rust OpenPGP 工具库（底层 `pgp 0.23.1` / rPGP，零系统 `gpg` / `gpgme`
//! 动态库依赖）：Ed25519 / Curve25519 密钥对生成、ASCII Armor 导入导出、
//! 指纹计算、文本 detached 签名 / 验签、文本加解密。
//!
//! ## 模块 API 冻结契约（实现者请勿更改签名）
//!
//! ```ignore
//! // ===== keys：密钥生成与 Armor 往返 =====
//! pub struct PgpKeyPair {
//!     pub armored_public: String,   // ASCII Armor 公钥（-----BEGIN PGP PUBLIC KEY BLOCK-----）
//!     pub armored_secret: String,   // ASCII Armor 私钥（-----BEGIN PGP PRIVATE KEY BLOCK-----）
//!     pub fingerprint: String,      // 40 位大写 hex（v4 Ed25519）——主键指纹
//!     pub user_id: String,          // "Name <email>" 形态
//!     pub key_type: &'static str,   // "ed25519" / "curve25519"
//! }
//! pub fn generate(user_id: &str, password: Option<&str>) -> Result<PgpKeyPair, GpgError>;
//! // 主键 EdDSA Ed25519（can_sign + can_certify）+ 加密子键 ECDH Curve25519
//! // （AES256，SHA2-256）——两种“类型”共用同一结构生成，key_type 恒 "ed25519"
//! // 时表示 Ed25519+ECDH 标准组合；password = None 生成无口令私钥。
//! pub fn fingerprint_of_public(armored_public: &str) -> Result<String, GpgError>;
//! pub fn user_id_of_public(armored_public: &str) -> Result<String, GpgError>;
//!
//! // ===== ops：签名 / 验签 / 加解密（文本面向） =====
//! pub fn sign_text(
//!     armored_secret: &str,
//!     password: Option<&str>,
//!     text: &str,
//! ) -> Result<String, GpgError>;   // detached ASCII Armor 签名（BEGIN PGP SIGNATURE）
//! pub fn verify_text(
//!     armored_public: &str,
//!     text: &str,
//!     armored_signature: &str,
//! ) -> Result<(), GpgError>;       // 验签失败 / 篡改 → Err(GpgError::Verify)
//! pub fn encrypt_text(
//!     recipients: &[&str],          // 收件人 Armor 公钥列表（至少 1 条）
//!     text: &str,
//! ) -> Result<String, GpgError>;   // ASCII Armor 加密报文（BEGIN PGP MESSAGE）
//! pub fn decrypt_text(
//!     armored_secret: &str,
//!     password: Option<&str>,
//!     armored_message: &str,
//! ) -> Result<String, GpgError>;   // 解密出的明文
//! ```
//!
//! ### `GpgError`（thiserror）
//! `Key(String)`（密钥生成 / 解析失败）/ `Sign(String)` / `Verify(String)` /
//! `Encrypt(String)` / `Decrypt(String)` / `Armor(String)` / `Io(std::io::Error)`。
//!
//! ## rPGP 0.23 API 求证纪律
//!
//! rPGP 0.23 的 API 与旧版本（≤0.11）差异较大，**禁止凭记忆写**。实现前先
//! `cargo fetch`，然后实读 `~/.cargo/registry/src/*/pgp-0.23.1/`：
//! - `examples/generate_key.rs` / `examples/encrypt_decrypt.rs` /
//!   `examples/decrypt_seipd*.rs` —— 官方示例，密钥生成与加解密的正确姿势；
//! - `tests/signature_test.rs` / `tests/key_test.rs` / `tests/message_test.rs`
//!   —— detached 签名与验签的端到端写法；
//! - Armor 编解码：`pgp::armor` 模块；消息：`pgp::Message`。
//!
//! ## 测试纪律（全往返、绝不依赖外部 gpg 二进制）
//!
//! `tests/roundtrip.rs`：generate → fingerprint 一致 → sign_text →
//! verify_text 通过 → 篡改一字节 verify 失败 → encrypt_text（收件人公钥）→
//! decrypt_text（私钥 + 口令）→ 明文相等 → armored_public/secret 再导入
//! （`Deserializable::from_string`）往返指纹不变。另覆盖：带口令生成 /
//! 错误口令解密失败 / 多收件人加密任一私钥可解。
pub mod keys;
pub mod ops;

pub use keys::{fingerprint_of_public, generate, user_id_of_public, PgpKeyPair};
pub use ops::{decrypt_bytes, decrypt_text, encrypt_bytes, encrypt_text, sign_text, verify_text};

/// 本 crate 错误类型（thiserror；对上层只呈现字符串文案）。
#[derive(Debug, thiserror::Error)]
pub enum GpgError {
    /// 密钥生成 / 解析失败。
    #[error("密钥错误：{0}")]
    Key(String),
    /// 签名失败。
    #[error("签名失败：{0}")]
    Sign(String),
    /// 验签失败（签名不匹配 / 报文被篡改）。
    #[error("验签失败：{0}")]
    Verify(String),
    /// 加密失败。
    #[error("加密失败：{0}")]
    Encrypt(String),
    /// 解密失败（口令错误 / 报文损坏 / 收件人不匹配）。
    #[error("解密失败：{0}")]
    Decrypt(String),
    /// Armor 编解码失败。
    #[error("Armor 格式错误：{0}")]
    Armor(String),
    /// IO 错误。
    #[error("IO 错误：{0}")]
    Io(#[from] std::io::Error),
}

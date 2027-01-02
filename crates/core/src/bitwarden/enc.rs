//! # Bitwarden `EncString` 加解密与主密钥派生（`0.` / `2.` / `4.` 形态）
//!
//! 协议事实（Clean-Room，对齐公开的 Bitwarden 加密规范与官方 bitwarden-crypto
//! 行为；参考源 `/tmp/kvbw/keys_*`、`/tmp/kvbw/enc_string*`）：
//!
//! - `EncString` 三种形态：
//!   - `0.<b64(iv)>|<b64(data)>`：AES-256-CBC-PKCS7（无 mac，旧形态）；
//!   - `2.<b64(iv)>|<b64(data)>|<b64(mac)>`：AES-256-CBC-PKCS7 + HMAC-SHA256，
//!     mac = HMAC(mac_key, iv || data)，**序列化顺序 iv|data|mac（mac 最后段）**；
//!   - `4.<b64(data)>`：RSA-2048-OAEP-SHA1（组织密钥 / Send key 包装）。
//!   - 无头部的老形态：3 段 = `1.`（AES-128-CBC-HMAC，本实现不支持），其余按 `0.`。
//! - 密钥派生链：
//!   - `MasterKey` = PBKDF2-SHA256(password, salt = email.trim().to_lowercase(),
//!     iterations)（< 100_000 轮拒绝），或 Argon2id(t = iterations,
//!     m = memory KiB, p = parallelism, 盐 = **SHA-256(email 小写)**, 32B 输出)；
//!   - `auth_hash`（登录 `password` 字段）= PBKDF2-SHA256(master, password, 1 轮)
//!     的 Base64 字符串；
//!   - `MasterKey::stretch` = HKDF-Expand-SHA256（PRK = master，info = b"enc" /
//!     b"mac"，**无 Extract 步骤**）→ enc_key(32) || mac_key(32)；
//!   - 用户密钥（64B）解包：`2.` 形态用 stretch 后的密钥（验 mac + CBC 解密），
//!     旧 `0.` 形态用 master 直接作 AES-256-CBC 密钥解密。
//! - 全部原语由 RustCrypto 成熟库组装（pbkdf2 / hkdf / hmac / aes / cbc /
//!   argon2 / rsa），零手写算法本体；密钥材料类型一律 `ZeroizeOnDrop`，
//!   `Debug` 输出永远遮蔽。
//!
//! 官方测试向量（见 `tests` 模块：PBKDF2 / Argon2id auth_hash、HKDF 拉伸、
//! 旧 `0.` 形态用户密钥解包）直接取自 bitwarden-crypto 的公开断言。

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hkdf::Hkdf;
use hmac::{KeyInit, Mac};
use rand::RngExt;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use zeroize::ZeroizeOnDrop;

use crate::error::CoreError;

use super::models::{KdfType, PreloginResponse};

// ===== 协议常量 =====

/// EncString 头部数字：AES-256-CBC（无 mac，旧形态）。
pub const ENC_TYPE_AES_256_CBC: u8 = 0;
/// EncString 头部数字：AES-256-CBC + HMAC-SHA256（现行形态）。
pub const ENC_TYPE_AES_256_CBC_HMAC_SHA256: u8 = 2;
/// EncString 头部数字：RSA-2048-OAEP-SHA256（非对称包装形态）。
pub const ENC_TYPE_RSA_2048_OAEP_SHA256: u8 = 3;
/// EncString 头部数字：RSA-2048-OAEP-SHA1（非对称包装形态）。
pub const ENC_TYPE_RSA_2048_OAEP_SHA1: u8 = 4;

/// PBKDF2 客户端最低迭代次数（低于则拒绝派生，防降级攻击）。
const PBKDF2_MIN_ITERATIONS: u32 = 100_000;
/// PBKDF2 客户端最高迭代次数（高于则拒绝派生，防恶意服务端 DoS）。
const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;
/// Argon2id 官方最低内存（MiB；官方 `ARGON2ID_MIN_MEMORY` = 16 MiB）。
const ARGON2_MIN_MEMORY_MIB: u64 = 16;
/// Argon2id 客户端最高内存（MiB，防恶意服务端 OOM / 溢出）。
const ARGON2_MAX_MEMORY_MIB: u64 = 1024;
/// Argon2id 官方最低迭代轮数。
const ARGON2_MIN_ITERATIONS: u32 = 2;
/// Argon2id 客户端最高迭代轮数（防恶意服务端 DoS）。
const ARGON2_MAX_ITERATIONS: u32 = 16;

// ===== EncString =====

/// Bitwarden 协议密文（承载 `0.` / `2.` / `4.` 字符串形态的原始字节）。
///
/// `data` 为密文字节（非明文）；变体名对齐官方 `EncString` 枚举。
#[derive(Clone, PartialEq, Eq)]
pub enum EncString {
    /// `0.<b64(iv)>|<b64(data)>`：AES-256-CBC-PKCS7（无 mac，旧形态）。
    Aes256CbcB64 {
        /// 16 字节 IV。
        iv: [u8; 16],
        /// 密文（含 PKCS7 填充）。
        data: Vec<u8>,
    },
    /// `2.<b64(iv)>|<b64(data)>|<b64(mac)>`：AES-256-CBC-PKCS7 + HMAC-SHA256。
    Aes256CbcHmacSha256B64 {
        /// 16 字节 IV。
        iv: [u8; 16],
        /// 密文（含 PKCS7 填充）。
        data: Vec<u8>,
        /// 32 字节 HMAC-SHA256(mac_key, iv || data)。
        mac: [u8; 32],
    },
    /// `3.<b64(data)>`：RSA-2048-OAEP-SHA256（组织密钥 / Send key 包装）。
    Rsa2048OaepSha256B64 {
        /// RSA 密文（模长字节）。
        data: Vec<u8>,
    },
    /// `4.<b64(data)>`：RSA-2048-OAEP-SHA1（组织密钥 / Send key 包装）。
    Rsa2048OaepSha1B64 {
        /// RSA 密文（模长字节）。
        data: Vec<u8>,
    },
}

impl EncString {
    /// 解析协议密文字符串（格式非法 → [`CoreError::Format`]）。
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        let (enc_type, parts) = split_header(s);
        match (enc_type, parts.len()) {
            (ENC_TYPE_AES_256_CBC, 2) => Ok(Self::Aes256CbcB64 {
                iv: b64_array(parts[0])?,
                data: b64_vec(parts[1])?,
            }),
            (ENC_TYPE_AES_256_CBC_HMAC_SHA256, 3) => Ok(Self::Aes256CbcHmacSha256B64 {
                iv: b64_array(parts[0])?,
                data: b64_vec(parts[1])?,
                mac: b64_array(parts[2])?,
            }),
            (ENC_TYPE_RSA_2048_OAEP_SHA256, 1) => Ok(Self::Rsa2048OaepSha256B64 {
                data: b64_vec(parts[0])?,
            }),
            (ENC_TYPE_RSA_2048_OAEP_SHA1, 1) => Ok(Self::Rsa2048OaepSha1B64 {
                data: b64_vec(parts[0])?,
            }),
            (enc_type, parts) => Err(CoreError::Format(format!(
                "EncString 形态非法: 头部 {enc_type}，段数 {parts}"
            ))),
        }
    }

    /// 序列化回协议密文字符串（与 [`EncString::parse`] 往返一致；
    /// `2.` 形态序列化顺序为 iv|data|mac，mac 在最后一段）。
    pub fn to_ciphertext(&self) -> String {
        match self {
            Self::Aes256CbcB64 { iv, data } => {
                format!("{}.{}|{}", ENC_TYPE_AES_256_CBC, B64.encode(iv), B64.encode(data))
            }
            Self::Aes256CbcHmacSha256B64 { iv, data, mac } => format!(
                "{}.{}|{}|{}",
                ENC_TYPE_AES_256_CBC_HMAC_SHA256,
                B64.encode(iv),
                B64.encode(data),
                B64.encode(mac)
            ),
            Self::Rsa2048OaepSha256B64 { data } => {
                format!("{}.{}", ENC_TYPE_RSA_2048_OAEP_SHA256, B64.encode(data))
            }
            Self::Rsa2048OaepSha1B64 { data } => {
                format!("{}.{}", ENC_TYPE_RSA_2048_OAEP_SHA1, B64.encode(data))
            }
        }
    }

    /// 头部数字（0 / 2 / 4）。
    pub fn enc_type(&self) -> u8 {
        match self {
            Self::Aes256CbcB64 { .. } => ENC_TYPE_AES_256_CBC,
            Self::Aes256CbcHmacSha256B64 { .. } => ENC_TYPE_AES_256_CBC_HMAC_SHA256,
            Self::Rsa2048OaepSha256B64 { .. } => ENC_TYPE_RSA_2048_OAEP_SHA256,
            Self::Rsa2048OaepSha1B64 { .. } => ENC_TYPE_RSA_2048_OAEP_SHA1,
        }
    }
}

// 密文本体不含密钥材料，但按官方惯例不打印内容，仅打印形态名。
impl std::fmt::Debug for EncString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Aes256CbcB64 { .. } => "EncString::Aes256CbcB64(«密文已遮蔽»)",
            Self::Aes256CbcHmacSha256B64 { .. } => "EncString::Aes256CbcHmacSha256B64(«密文已遮蔽»)",
            Self::Rsa2048OaepSha256B64 { .. } => "EncString::Rsa2048OaepSha256B64(«密文已遮蔽»)",
            Self::Rsa2048OaepSha1B64 { .. } => "EncString::Rsa2048OaepSha1B64(«密文已遮蔽»)",
        })
    }
}

/// 拆出（头部数字，`|` 分段）。
///
/// 有头形态 `"2.iv|data|mac"`：按首个 `.` 拆头部；无头老形态：3 段 = `1.`，
/// 其余按 `0.`（对齐官方 `split_enc_string`）。
fn split_header(s: &str) -> (u8, Vec<&str>) {
    let header_parts: Vec<&str> = s.split('.').collect();
    if header_parts.len() == 2 {
        // 非数字头部（如 "x."）落回 u8::MAX → parse 侧报 Format。
        let enc_type = header_parts[0].parse().unwrap_or(u8::MAX);
        (enc_type, header_parts[1].split('|').collect())
    } else {
        let parts: Vec<&str> = s.split('|').collect();
        if parts.len() == 3 {
            // 老形态 3 段 = 1.（AES-128-CBC-HMAC，本实现不支持）。
            (1, parts)
        } else {
            (0, parts)
        }
    }
}

fn b64_vec(s: &str) -> Result<Vec<u8>, CoreError> {
    B64.decode(s).map_err(|e| CoreError::Format(format!("EncString base64 解码失败: {e}")))
}

fn b64_array<const N: usize>(s: &str) -> Result<[u8; N], CoreError> {
    let decoded = b64_vec(s)?;
    decoded
        .try_into()
        .map_err(|_| CoreError::Format(format!("EncString 字段长度非法，应为 {N} 字节")))
}

// ===== AES-256-CBC（PKCS7） =====

fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<aes::Aes256>::new(&(*key).into(), &(*iv).into())
        .encrypt_padded_vec::<Pkcs7>(plaintext)
}

fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, CoreError> {
    cbc::Decryptor::<aes::Aes256>::new(&(*key).into(), &(*iv).into())
        .decrypt_padded_vec::<Pkcs7>(data)
        .map_err(|_| CoreError::Crypto("AES-256-CBC 解密失败（密文长度或填充非法）".into()))
}

// ===== UserKey =====

/// 用户 / 组织对称密钥：enc_key(32B) + mac_key(32B)，`ZeroizeOnDrop`。
///
/// 组织密钥与用户密钥同构（64B，`4.` 形态 RSA 包装的是同一份布局）。
#[derive(Clone, PartialEq, ZeroizeOnDrop)]
pub struct UserKey {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl std::fmt::Debug for UserKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UserKey(«密钥已遮蔽»)")
    }
}

impl UserKey {
    /// 以 64 字节原始材料（enc_key || mac_key）构造（长度非法 → Crypto）。
    pub fn from_raw_64(raw: &[u8]) -> Result<Self, CoreError> {
        if raw.len() != 64 {
            return Err(CoreError::Crypto(format!(
                "UserKey 原料应为 64 字节（enc 32 || mac 32），实际 {} 字节",
                raw.len()
            )));
        }
        let (enc, mac) = raw.split_at(32);
        let enc_key: [u8; 32] = enc
            .try_into()
            .map_err(|_| CoreError::Crypto("UserKey enc_key 长度非法".into()))?;
        let mac_key: [u8; 32] = mac
            .try_into()
            .map_err(|_| CoreError::Crypto("UserKey mac_key 长度非法".into()))?;
        Ok(Self { enc_key, mac_key })
    }

    /// 导出 64 字节原始材料（enc_key || mac_key；析构擦除，仅供 AuthRequests 包装）。
    pub(crate) fn to_raw_64(&self) -> zeroize::Zeroizing<[u8; 64]> {
        let mut out = zeroize::Zeroizing::new([0_u8; 64]);
        out[..32].copy_from_slice(&self.enc_key);
        out[32..].copy_from_slice(&self.mac_key);
        out
    }

    /// 解密协议密文。
    ///
    /// - `2.`：常量时间验 mac_key 对 iv||data 的 HMAC-SHA256 → AES-256-CBC-PKCS7 解密；
    /// - `4.`：需要 RSA 私钥，走 [`rsa_private_decrypt`]；
    /// - `0.`：官方规范拒绝（旧形态只能由 [`MasterKey::decrypt_user_key`] 的
    ///   master 直接解密路径处理）。
    pub fn decrypt(&self, enc: &EncString) -> Result<Vec<u8>, CoreError> {
        match enc {
            EncString::Aes256CbcB64 { .. } => Err(CoreError::Crypto(
                "EncString 0.（旧 AES-CBC 无 mac）形态不支持用 UserKey 解密（官方规范拒绝）".into(),
            )),
            EncString::Aes256CbcHmacSha256B64 { iv, data, mac } => {
                self.verify_mac(iv, data, mac)?;
                aes256_cbc_decrypt(&self.enc_key, iv, data)
            }
            EncString::Rsa2048OaepSha256B64 { .. } | EncString::Rsa2048OaepSha1B64 { .. } => Err(CoreError::Crypto(
                "EncString 3./4.（RSA-OAEP）形态需要 RSA 私钥，请用 enc::rsa_private_decrypt".into(),
            )),
        }
    }

    /// 解密并按 UTF-8 解码为字符串。
    pub fn decrypt_str(&self, enc: &EncString) -> Result<String, CoreError> {
        let raw = self.decrypt(enc)?;
        String::from_utf8(raw).map_err(|_| CoreError::Crypto("EncString 明文不是合法 UTF-8".into()))
    }

    /// 兼容旧版无 MAC 二进制附件（EncBuffer `0x00 || iv || ct`）的 AES-256-CBC 解密。
    pub(crate) fn decrypt_legacy_cbc(&self, iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, CoreError> {
        aes256_cbc_decrypt(&self.enc_key, iv, data)
    }

    /// 加密明文字节：随机 IV → `2.` 形态（AES-256-CBC-PKCS7 + HMAC-SHA256）。
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<EncString, CoreError> {
        let mut iv = [0u8; 16];
        rand::rng().fill(&mut iv);
        let data = aes256_cbc_encrypt(&self.enc_key, &iv, plaintext);
        let mut mac = hmac::Hmac::<Sha256>::new_from_slice(&self.mac_key)
            .map_err(|_| CoreError::Crypto("HMAC 密钥长度非法".into()))?;
        mac.update(&iv);
        mac.update(&data);
        let tag: [u8; 32] = mac.finalize().into_bytes().into();
        Ok(EncString::Aes256CbcHmacSha256B64 { iv, data, mac: tag })
    }

    /// 加密 UTF-8 字符串。
    pub fn encrypt_str(&self, plaintext: &str) -> Result<EncString, CoreError> {
        self.encrypt(plaintext.as_bytes())
    }

    /// 常量时间 MAC 校验（`Hmac::verify_slice`）。
    fn verify_mac(&self, iv: &[u8; 16], data: &[u8], mac: &[u8; 32]) -> Result<(), CoreError> {
        let mut verifier = hmac::Hmac::<Sha256>::new_from_slice(&self.mac_key)
            .map_err(|_| CoreError::Crypto("HMAC 密钥长度非法".into()))?;
        verifier.update(iv);
        verifier.update(data);
        verifier
            .verify_slice(mac)
            .map_err(|_| CoreError::Crypto("EncString MAC 校验失败（数据损坏或密钥不匹配）".into()))
    }
}

// ===== MasterKey =====

/// 主密钥（32B，`ZeroizeOnDrop`）：由主密码 + 邮箱按 prelogin KDF 参数派生。
#[derive(Clone, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(«密钥已遮蔽»)")
    }
}

impl MasterKey {
    /// 按服务器 prelogin KDF 参数派生主密钥。
    ///
    /// - PBKDF2：`PBKDF2-SHA256(password, salt = email.trim().to_lowercase(), iterations)`，
    ///   iterations < 100_000 → [`CoreError::Crypto`]（客户端拒绝弱参数）；
    /// - Argon2id：`t = iterations`、`m = memory KiB`（prelogin `memory` 为官方 MiB 单位，
    ///   派生时 × 1024 转 KiB）、`p = parallelism`、盐 = **SHA-256(email 小写)**、32B 输出；
    ///   未知 KDF → [`CoreError::Crypto`]。
    pub fn derive(email: &str, password: &str, kdf: &PreloginResponse) -> Result<Self, CoreError> {
        // 盐：邮箱 trim + 小写（官方规范，大小写 / 首尾空格变体同结果）。
        let salt = email.trim().to_lowercase();
        let mut out = [0u8; 32];
        match kdf.kdf {
            kdf_type if kdf_type == KdfType::PBKDF2_SHA256.0 => {
                if kdf.iterations < PBKDF2_MIN_ITERATIONS
                    || kdf.iterations > PBKDF2_MAX_ITERATIONS
                {
                    return Err(CoreError::Crypto(format!(
                        "PBKDF2 迭代次数超出安全范围（{}，允许 {PBKDF2_MIN_ITERATIONS}..={PBKDF2_MAX_ITERATIONS}），拒绝派生",
                        kdf.iterations
                    )));
                }
                pbkdf2::pbkdf2_hmac::<Sha256>(
                    password.as_bytes(),
                    salt.as_bytes(),
                    kdf.iterations,
                    &mut out,
                );
            }
            kdf_type if kdf_type == KdfType::ARGON2ID.0 => {
                let memory_mib =
                    kdf.memory.ok_or_else(|| CoreError::Crypto("prelogin 未提供 Argon2id 内存参数".into()))?;
                let parallelism = kdf
                    .parallelism
                    .ok_or_else(|| CoreError::Crypto("prelogin 未提供 Argon2id 并行度参数".into()))?;
                if !(ARGON2_MIN_MEMORY_MIB..=ARGON2_MAX_MEMORY_MIB).contains(&memory_mib)
                    || !(ARGON2_MIN_ITERATIONS..=ARGON2_MAX_ITERATIONS).contains(&kdf.iterations)
                    || parallelism < 1
                {
                    return Err(CoreError::Crypto(format!(
                        "Argon2id 参数超出安全范围（m = {memory_mib} MiB，t = {}，p = {parallelism}），拒绝派生",
                        kdf.iterations
                    )));
                }
                // 官方规范：Argon2id 的盐先做一次 SHA-256。
                let salt_sha: [u8; 32] = Sha256::digest(salt.as_bytes()).into();
                let memory_kib = memory_mib
                    .checked_mul(1024)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| CoreError::Crypto("Argon2id 内存参数溢出或超出范围".into()))?;
                let params = argon2::Params::new(memory_kib, kdf.iterations, parallelism, Some(32))
                    .map_err(|e| CoreError::Crypto(format!("Argon2id 参数构造失败: {e}")))?;
                let argon2 = argon2::Argon2::new(
                    argon2::Algorithm::Argon2id,
                    argon2::Version::V0x13,
                    params,
                );
                argon2
                    .hash_password_into(password.as_bytes(), &salt_sha, &mut out)
                    .map_err(|e| CoreError::Crypto(format!("Argon2id 派生失败: {e}")))?;
            }
            other => {
                return Err(CoreError::Crypto(format!("未知 KDF 类型 {other}（Bitwarden 仅支持 0=PBKDF2 / 1=Argon2id）")));
            }
        }
        Ok(Self(out))
    }

    /// HKDF-Expand-SHA256 拉伸：PRK = master（无 Extract 步骤），
    /// info = b"enc" → enc_key、info = b"mac" → mac_key。
    ///
    /// master 恒为 32 字节（= SHA-256 HashLen），`from_prk` 与 32B 的
    /// `expand` 均不可能失败（与官方 bitwarden-crypto 的同款断言一致）。
    pub fn stretch(&self) -> UserKey {
        let hk = Hkdf::<Sha256>::from_prk(&self.0)
            .expect("主密钥恒为 32 字节（= SHA-256 HashLen），from_prk 不可能失败");
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        hk.expand(b"enc", &mut enc_key).expect("HKDF-Expand 输出 32B 不可能超限");
        hk.expand(b"mac", &mut mac_key).expect("HKDF-Expand 输出 32B 不可能超限");
        UserKey { enc_key, mac_key }
    }

    /// 登录 `password` 字段：PBKDF2-SHA256(master, password, 1 轮) 的 Base64。
    pub fn auth_hash_b64(&self, password: &str) -> String {
        let mut hash = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(&self.0, password.as_bytes(), 1, &mut hash);
        B64.encode(hash)
    }

    /// 解包用户密钥（token 响应 `Key` 字段）。
    ///
    /// - `2.` 形态：stretch 后的密钥解密（验 mac），明文 64B = enc(32) || mac(32)；
    /// - `0.` 旧形态：master 直接作 AES-256-CBC 密钥解密（官方 legacy 路径）。
    pub fn decrypt_user_key(&self, protected: &EncString) -> Result<UserKey, CoreError> {
        let raw = match protected {
            EncString::Aes256CbcB64 { iv, data } => aes256_cbc_decrypt(&self.0, iv, data)?,
            EncString::Aes256CbcHmacSha256B64 { .. } => self.stretch().decrypt(protected)?,
            EncString::Rsa2048OaepSha256B64 { .. } | EncString::Rsa2048OaepSha1B64 { .. } => {
                return Err(CoreError::Crypto(
                    "用户密钥包装形态非法（Key 字段应为 0./2. 形态，不含 3./4.）".into(),
                ));
            }
        };
        UserKey::from_raw_64(&raw)
    }
}

// ===== RSA（`4.` 形态） =====

/// 解析 RSA 私钥 DER（先 PKCS#8，后 PKCS#1；两种都试）。
///
/// token 响应 `PrivateKey` 字段解出的 DER 交给本函数构造 [`rsa::PrivateKey`]。
pub fn parse_private_key(der: &[u8]) -> Result<rsa::PrivateKey, CoreError> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    if let Ok(key) = rsa::PrivateKey::from_pkcs8_der(der) {
        return Ok(key);
    }
    rsa::PrivateKey::from_pkcs1_der(der)
        .map_err(|e| CoreError::Crypto(format!("RSA 私钥解析失败（PKCS#8 / PKCS#1 均不匹配）: {e}")))
}

/// RSA-2048-OAEP 私钥解密（`3.` SHA-256 / `4.` SHA-1：组织密钥 / Send key 解包）。
pub fn rsa_private_decrypt(
    priv_key: &rsa::PrivateKey,
    enc: &EncString,
) -> Result<Vec<u8>, CoreError> {
    match enc {
        EncString::Rsa2048OaepSha256B64 { data } => priv_key
            .oaep_decrypt::<Sha256>(data)
            .map_err(|e| CoreError::Crypto(format!("RSA-OAEP-SHA256 解密失败: {e}"))),
        EncString::Rsa2048OaepSha1B64 { data } => priv_key
            .oaep_decrypt::<Sha1>(data)
            .map_err(|e| CoreError::Crypto(format!("RSA-OAEP-SHA1 解密失败: {e}"))),
        other => Err(CoreError::Crypto(format!(
            "EncString 形态 {} 不支持用 RSA 私钥解密（需要 3./4. 形态）",
            other.enc_type()
        ))),
    }
}

/// RSA-2048-OAEP-SHA1 公钥包装 → `4.` 形态（Send key 上传包装）。
pub fn rsa_public_wrap(pub_key: &rsa::PublicKey, data: &[u8]) -> Result<EncString, CoreError> {
    let wrapped = pub_key
        .oaep_encrypt::<Sha1>(data)
        .map_err(|e| CoreError::Crypto(format!("RSA-OAEP-SHA1 包装失败: {e}")))?;
    Ok(EncString::Rsa2048OaepSha1B64 { data: wrapped })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 仅测试内部使用的原料构造（不进公共 API）。
    fn master_from_raw(bytes: [u8; 32]) -> MasterKey {
        MasterKey(bytes)
    }

    #[test]
    fn master_key_pbkdf2_official_vector() {
        // 官方 test_password_hash_pbkdf2：100_000 轮，大小写 / 首尾空格变体同结果。
        let kdf = PreloginResponse {
            kdf: KdfType::PBKDF2_SHA256.0,
            iterations: 100_000,
            memory: None,
            parallelism: None,
        };
        for salt in ["test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com"] {
            let master = MasterKey::derive(salt, "asdfasdf", &kdf).expect("派生失败");
            assert_eq!(
                master.auth_hash_b64("asdfasdf"),
                "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=",
                "盐 {salt} 的 auth_hash 与官方向量不一致"
            );
        }
    }

    #[test]
    fn master_key_argon2id_official_vector() {
        // 官方 test_password_hash_argon2id：t=4、m=32 MiB、p=2、盐 "test_salt"
        // （Argon2id 盐先做 SHA-256，官方向量由此而来）。
        let kdf = PreloginResponse {
            kdf: KdfType::ARGON2ID.0,
            iterations: 4,
            memory: Some(32),
            parallelism: Some(2),
        };
        let master = MasterKey::derive("test_salt", "asdfasdf", &kdf).expect("派生失败");
        assert_eq!(
            master.auth_hash_b64("asdfasdf"),
            "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ="
        );
    }

    #[test]
    fn master_key_rejects_weak_kdf_parameters() {
        // PBKDF2 < 100_000 轮拒绝。
        let weak = PreloginResponse {
            kdf: KdfType::PBKDF2_SHA256.0,
            iterations: 99_999,
            memory: None,
            parallelism: None,
        };
        let err = MasterKey::derive("a@b.c", "pw", &weak).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
        // 未知 KDF 类型拒绝。
        let unknown = PreloginResponse {
            kdf: 9,
            iterations: 100_000,
            memory: None,
            parallelism: None,
        };
        let err = MasterKey::derive("a@b.c", "pw", &unknown).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
        // Argon2id 参数缺失拒绝。
        let missing = PreloginResponse {
            kdf: KdfType::ARGON2ID.0,
            iterations: 4,
            memory: None,
            parallelism: None,
        };
        let err = MasterKey::derive("a@b.c", "pw", &missing).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
    }

    #[test]
    fn master_key_rejects_excessive_and_overflowing_kdf_parameters() {
        let cases = [
            PreloginResponse { kdf: KdfType::PBKDF2_SHA256.0, iterations: 2_000_001, memory: None, parallelism: None },
            PreloginResponse { kdf: KdfType::ARGON2ID.0, iterations: 17, memory: Some(32), parallelism: Some(2) },
            PreloginResponse { kdf: KdfType::ARGON2ID.0, iterations: 4, memory: Some(1025), parallelism: Some(2) },
            PreloginResponse { kdf: KdfType::ARGON2ID.0, iterations: 4, memory: Some(u64::MAX), parallelism: Some(2) },
            PreloginResponse { kdf: KdfType::ARGON2ID.0, iterations: 4, memory: Some(u64::from(u32::MAX)), parallelism: Some(2) },
        ];
        for kdf in cases {
            let err = MasterKey::derive("a@b.c", "pw", &kdf).unwrap_err();
            assert!(matches!(err, CoreError::Crypto(_)), "参数 {kdf:?} 实际: {err:?}");
        }
    }

    #[test]
    fn stretch_matches_official_vector() {
        // 官方 test_stretch_kdf_key：master [31,79,...] → enc [111,31,...] / mac [221,127,...]。
        let master = master_from_raw([
            31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69,
            167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
        ]);
        let stretched = master.stretch();
        // 断言拉伸结果用解密能力间接比对：用同一份 master 拉伸后加密 → 自身解密往返。
        let ciphertext = stretched.encrypt_str("stretch-check").expect("加密失败");
        assert_eq!(
            stretched.decrypt_str(&ciphertext).expect("解密失败"),
            "stretch-check"
        );
        // 官方向量（完整 32B × 2）直接断言。
        let expected = UserKey::from_raw_64(&[
            111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142, 134,
            120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96, 221, 127, 206, 234,
            101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127, 166, 209, 247, 194,
            87, 232, 26, 48, 85, 193, 249, 179, 155,
        ])
        .expect("官方向量长度非法");
        assert!(stretched == expected, "HKDF 拉伸结果与官方向量不一致");
    }

    #[test]
    fn decrypt_user_key_legacy_type0_official_vector() {
        // 官方 test_decrypt_user_key_aes_cbc256_b64：600_000 轮 PBKDF2 + 真实 `0.` 形态字面量。
        let kdf = PreloginResponse {
            kdf: KdfType::PBKDF2_SHA256.0,
            iterations: 600_000,
            memory: None,
            parallelism: None,
        };
        let master =
            MasterKey::derive("legacy@bitwarden.com", "asdfasdfasdf", &kdf).expect("派生失败");
        let protected = EncString::parse(
            "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQWmS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI=",
        )
        .expect("官方字面量解析失败");
        let user_key = master.decrypt_user_key(&protected).expect("解包失败");
        let expected = UserKey::from_raw_64(&[
            12, 95, 151, 203, 37, 4, 236, 67, 137, 97, 90, 58, 6, 127, 242, 28, 209, 168, 125, 29,
            118, 24, 213, 44, 117, 202, 2, 115, 132, 165, 125, 148, 186, 215, 234, 137, 24, 169,
            227, 29, 218, 57, 180, 237, 73, 91, 189, 51, 253, 26, 17, 52, 226, 4, 134, 75, 194,
            208, 178, 133, 128, 224, 140, 167,
        ])
        .expect("官方向量长度非法");
        assert!(user_key == expected, "旧 0. 形态解出的 UserKey 与官方向量不一致");
    }

    #[test]
    fn encstring_parse_to_ciphertext_roundtrip_all_forms() {
        // 2. 形态。
        let two = EncString::Aes256CbcHmacSha256B64 {
            iv: [1; 16],
            data: vec![2; 48],
            mac: [3; 32],
        };
        let text = two.to_ciphertext();
        assert!(text.starts_with("2."));
        assert_eq!(text.split('|').count(), 3, "序列化顺序 iv|data|mac，共 3 段");
        assert_eq!(EncString::parse(&text).expect("解析失败"), two);
        assert_eq!(two.enc_type(), 2);
        // 0. 形态。
        let zero = EncString::Aes256CbcB64 { iv: [4; 16], data: vec![5; 32] };
        let text = zero.to_ciphertext();
        assert!(text.starts_with("0."));
        assert_eq!(EncString::parse(&text).expect("解析失败"), zero);
        assert_eq!(zero.enc_type(), 0);
        // 4. 形态。
        let four = EncString::Rsa2048OaepSha1B64 { data: vec![6; 256] };
        let text = four.to_ciphertext();
        assert!(text.starts_with("4."));
        assert_eq!(EncString::parse(&text).expect("解析失败"), four);
        assert_eq!(four.enc_type(), 4);
    }

    #[test]
    fn encstring_legacy_no_header_forms() {
        // 无头 2 段 = 0. 形态。
        let legacy2 = EncString::Aes256CbcB64 { iv: [1; 16], data: vec![2; 32] }
            .to_ciphertext();
        let stripped = legacy2.strip_prefix("0.").expect("前缀非法");
        let parsed = EncString::parse(stripped).expect("无头 2 段应按 0. 形态解析");
        assert_eq!(parsed.enc_type(), 0);
        // 无头 3 段 = 1.（AES-128，不支持）→ Format。
        let err = EncString::parse("AAAA|AAAA|AAAA").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");
    }

    #[test]
    fn encstring_parse_invalid_forms() {
        // 段数不匹配。
        for bad in ["2.only|two", "4.a|b", "0.a", "9.a", "x.a"] {
            let err = EncString::parse(bad).unwrap_err();
            assert!(matches!(err, CoreError::Format(_)), "{bad} 实际: {err:?}");
        }
        // base64 非法。
        let err = EncString::parse("2.not_b64@@|not_b64@@|not_b64@@").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");
        // IV / MAC 长度非法。
        let err = EncString::parse("0.AAAA|AAAA").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "IV 过短实际: {err:?}");
        let err = EncString::parse("2.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|AAAA|AAAA").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "MAC 过短实际: {err:?}");
    }

    #[test]
    fn user_key_encrypt_decrypt_roundtrip_chinese_special() {
        let key = UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("原料非法");
        for plaintext in [
            "中文密码「测试」，
换行与\t制表符",
            "p@ssw0rd!#$%^&*()",
            "",
            "émoji 🔐 passphrase",
        ] {
            let enc = key.encrypt_str(plaintext).expect("加密失败");
            assert_eq!(enc.enc_type(), 2);
            // 往返：字符串形态也一致。
            let parsed = EncString::parse(&enc.to_ciphertext()).expect("解析失败");
            assert_eq!(key.decrypt_str(&parsed).expect("解密失败"), plaintext);
        }
    }

    #[test]
    fn user_key_rejects_tampered_ciphertext() {
        let key = UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("原料非法");
        // 篡改密文一字节 → MAC 校验失败。
        let mut enc = EncString::Aes256CbcHmacSha256B64 {
            iv: [7; 16],
            data: vec![1; 32],
            mac: [9; 32],
        };
        if let EncString::Aes256CbcHmacSha256B64 { data, .. } = &mut enc {
            data[0] ^= 0xFF;
        }
        let err = key.decrypt(&enc).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
        // 篡改 mac 本身。
        let mut enc = EncString::Aes256CbcHmacSha256B64 {
            iv: [7; 16],
            data: vec![1; 32],
            mac: [9; 32],
        };
        if let EncString::Aes256CbcHmacSha256B64 { mac, .. } = &mut enc {
            mac[0] ^= 1;
        }
        let err = key.decrypt(&enc).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
        // 错误密钥 → MAC 校验失败。
        let other = UserKey::from_raw_64(&(64..128).collect::<Vec<u8>>()).expect("原料非法");
        let enc = other.encrypt_str("secret").expect("加密失败");
        let err = key.decrypt(&enc).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
    }

    #[test]
    fn user_key_rejects_legacy_and_rsa_forms() {
        let key = UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("原料非法");
        let zero = EncString::Aes256CbcB64 { iv: [1; 16], data: vec![2; 32] };
        let err = key.decrypt(&zero).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
        let four = EncString::Rsa2048OaepSha1B64 { data: vec![3; 256] };
        let err = key.decrypt(&four).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
    }

    #[test]
    fn rsa_wrap_unwrap_roundtrip_and_private_key_parsing() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::pkcs8::EncodePrivateKey;

        let mut rng = rand::rng();
        let private_key = rsa::PrivateKey::new(&mut rng, 2048).expect("RSA 密钥生成失败");
        let public_key = private_key.to_public_key();

        // 包装 64B 对称密钥（组织密钥布局）→ 4. 形态 → 解包往返。
        let material: Vec<u8> = (0u8..64).collect();
        let wrapped = rsa_public_wrap(&public_key, &material).expect("包装失败");
        assert_eq!(wrapped.enc_type(), 4);
        let text = wrapped.to_ciphertext();
        assert!(text.starts_with("4."), "4. 形态字符串: {text}");
        let parsed = EncString::parse(&text).expect("4. 形态解析失败");
        assert_eq!(rsa_private_decrypt(&private_key, &parsed).expect("解包失败"), material);

        // 私钥 DER 解析：PKCS#8 与 PKCS#1 两种路径。
        let pkcs8_der = private_key.to_pkcs8_der().expect("PKCS#8 编码失败");
        let pkcs1_der = private_key.to_pkcs1_der().expect("PKCS#1 编码失败");
        assert_eq!(
            parse_private_key(pkcs8_der.as_bytes()).expect("PKCS#8 解析失败").to_public_key(),
            public_key,
            "PKCS#8 解析出的公钥应与原公钥一致"
        );
        let from_pkcs1 = parse_private_key(pkcs1_der.as_bytes()).expect("PKCS#1 解析失败");
        let wrapped_again = rsa_public_wrap(&from_pkcs1.to_public_key(), b"send-key-material")
            .expect("包装失败");
        assert_eq!(
            rsa_private_decrypt(&from_pkcs1, &wrapped_again).expect("解包失败"),
            b"send-key-material"
        );
        // 非法 DER → Crypto。
        let err = parse_private_key(b"not a der key").unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际: {err:?}");
    }
}
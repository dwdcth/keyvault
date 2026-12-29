//! 密码学基元：Argon2id 密钥派生、XChaCha20-Poly1305 / AES-256-GCM AEAD 加解密、
//! 随机盐与常量时间比较。
//!
//! 全部基于 RustCrypto 成熟实现（`argon2 0.6` + `chacha20poly1305 0.11` +
//! `aes-gcm 0.11` + `constant_time_eq 0.4`），本模块不自研任何密码学算法。
//!
//! - 主密钥统一为 32 字节对称密钥（[`MasterKey`] 在 Drop 时自动擦除内存）；
//! - [`seal`] 输出布局为 `nonce(24) || ciphertext+tag(16)`；
//! - [`open`] 解密失败（tag 校验不通过）时返回 `CoreError::Crypto`，
//!   上层（`store::unlock` / `export::import_backup`）将其归一化为 [`CoreError::BadPassword`]。

use aes_gcm::{Aes256Gcm, Nonce as GcmNonce};
use argon2::{Algorithm as Argon2Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

use crate::error::CoreError;

/// 对称密钥长度（字节）。
pub const KEY_LEN: usize = 32;

/// 保险库文件头 nonce 槽位长度（字节；XChaCha20 用满 24B，AES-256-GCM 仅用前 12B）。
pub const NONCE_LEN: usize = 24;

/// AES-256-GCM nonce 长度（字节）。
pub const GCM_NONCE_LEN: usize = 12;

/// AEAD 认证标签长度（字节；Poly1305 与 GCM 均为 16 字节）。
pub const TAG_LEN: usize = 16;

/// Argon2 盐长度（字节）。
pub const SALT_LEN: usize = 16;

/// 保险库对称加密算法（随 KVLT v2 文件头落盘）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultCipher {
    /// XChaCha20-Poly1305（默认 · 256位对称 · 抗量子，192位扩展 nonce）。
    #[default]
    XChaCha20Poly1305 = 0,
    /// AES-256-GCM（NIST 256位对称 · 硬件加速 · 抗量子，96位 nonce）。
    Aes256Gcm = 1,
}

impl VaultCipher {
    /// 文件头单字节编码。
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// 从文件头单字节编码解码（未知编码 → [`CoreError::Format`]）。
    pub fn from_code(code: u8) -> Result<Self, CoreError> {
        match code {
            0 => Ok(Self::XChaCha20Poly1305),
            1 => Ok(Self::Aes256Gcm),
            other => Err(CoreError::Format(format!(
                "不支持的保险库加密算法编号：{other}"
            ))),
        }
    }

    /// 面向用户的中文显示名。
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305（默认 · 256位对称 · 抗量子）",
            Self::Aes256Gcm => "AES-256-GCM（NIST 256位对称 · 硬件加速 · 抗量子）",
        }
    }

    /// 全部可选算法列表。
    pub const fn all() -> [VaultCipher; 2] {
        [Self::XChaCha20Poly1305, Self::Aes256Gcm]
    }
}

/// Argon2id KDF 参数（随保险库文件头一起落盘，见 `store` 模块）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// 内存开销，单位 KiB。
    pub m_kib: u32,
    /// 时间成本（迭代次数）。
    pub t_cost: u32,
    /// 并行度（lanes）。
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        ARGON2_DEFAULT
    }
}

impl KdfParams {
    /// 转换为 `argon2` crate 的 [`Params`]（输出长度固定 32 字节）。
    fn to_argon_params(self) -> Result<Params, CoreError> {
        Params::new(self.m_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|e| CoreError::Crypto(format!("Argon2 参数无效: {e}")))
    }
}

/// 默认 Argon2id 参数：64 MiB 内存、3 次迭代、4 并行（桌面端推荐强度）。
pub const ARGON2_DEFAULT: KdfParams = KdfParams {
    m_kib: 65_536,
    t_cost: 3,
    p_cost: 4,
};

/// 增强 Argon2id 参数：128 MiB 内存、4 次迭代、4 并行。
pub const ARGON2_STRONG: KdfParams = KdfParams {
    m_kib: 131_072,
    t_cost: 4,
    p_cost: 4,
};

/// 极高 Argon2id 参数：256 MiB 内存、4 次迭代、4 并行。
pub const ARGON2_PARANOID: KdfParams = KdfParams {
    m_kib: 262_144,
    t_cost: 4,
    p_cost: 4,
};

/// 返回 KDF 参数对应的中文档位名称。
pub fn kdf_tier_name(kdf: &KdfParams) -> &'static str {
    if *kdf == ARGON2_DEFAULT {
        "标准（64 MiB）"
    } else if *kdf == ARGON2_STRONG {
        "增强（128 MiB）"
    } else if *kdf == ARGON2_PARANOID {
        "极高（256 MiB）"
    } else {
        "自定义"
    }
}

/// 根据档位 ID（`"standard"` / `"strong"` / `"paranoid"`）返回对应 Argon2id 参数；
/// 未知 ID 回退 [`ARGON2_DEFAULT`]。
pub fn kdf_tier_params(id: &str) -> KdfParams {
    match id {
        "strong" => ARGON2_STRONG,
        "paranoid" => ARGON2_PARANOID,
        _ => ARGON2_DEFAULT,
    }
}

/// 主密钥（32 字节对称密钥）：Drop 时自动擦除，`Debug` 输出永远遮蔽。
#[derive(Clone, ZeroizeOnDrop)]
pub struct MasterKey([u8; KEY_LEN]);

impl MasterKey {
    /// 从 32 字节原始密钥构建。
    pub const fn from_array(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// 用口令 + 盐 + 参数派生主密钥（同参数确定性输出）。
    pub fn derive(password: &str, salt: &[u8], params: &KdfParams) -> Result<Self, CoreError> {
        Ok(Self(derive_key(password, salt, params)?))
    }

    /// 原始密钥引用。
    pub const fn as_array(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// AEAD 加密（随机 nonce，返回 `nonce || ct+tag`）。
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        seal(&self.0, plaintext)
    }

    /// AEAD 解密。
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, CoreError> {
        open(&self.0, sealed)
    }
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(«已遮蔽»)")
    }
}

/// Argon2id 口令派生：同口令 + 同盐 + 同参数 → 确定性 32 字节输出。
///
/// 盐建议使用 [`random_salt`] 生成的 16 字节随机值（每个保险库文件唯一）。
pub fn derive_key(password: &str, salt: &[u8], params: &KdfParams) -> Result<[u8; KEY_LEN], CoreError> {
    if salt.len() < argon2::MIN_SALT_LEN {
        return Err(CoreError::Crypto(format!(
            "盐过短：{} 字节（最少 {} 字节）",
            salt.len(),
            argon2::MIN_SALT_LEN
        )));
    }
    let argon = Argon2::new(
        Argon2Algorithm::Argon2id,
        Version::V0x13,
        params.to_argon_params()?,
    );
    let mut out = [0u8; KEY_LEN];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut out)
        .map_err(|e| CoreError::Crypto(format!("Argon2id 派生失败: {e}")))?;
    trim_heap();
    Ok(out)
}

/// 将临时堆内存（如 Argon2id 64 MiB 工作区、关窗或锁定后释放的对象）归还操作系统：
/// - Linux (glibc)：`libc::malloc_trim(0)`
/// - macOS：`malloc_zone_pressure_relief(NULL, 0)`（libSystem）
/// - 其他平台：空操作
pub fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

/// AEAD 加密：随机 24 字节 nonce，返回 `nonce(24) || ciphertext+tag(16)`。
pub fn seal(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    let nonce = random_nonce();
    let mut sealed =
        Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext_with_nonce(key, &nonce, plaintext)?);
    Ok(sealed)
}

/// AEAD 解密：输入为 [`seal`] 输出（`nonce(24) || ct+tag`）。
///
/// 密钥错误或数据被篡改 → `CoreError::Crypto`（tag 校验失败）。
pub fn open(key: &[u8; KEY_LEN], sealed: &[u8]) -> Result<Vec<u8>, CoreError> {
    if sealed.len() < NONCE_LEN + TAG_LEN {
        return Err(CoreError::Format(format!(
            "封数据过短（{} 字节，最少 {} 字节）",
            sealed.len(),
            NONCE_LEN + TAG_LEN
        )));
    }
    let (nonce_bytes, ct) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| CoreError::Format("nonce 长度必须为 24 字节".into()))?;
    decrypt(key, &nonce, ct)
}

/// 生成 16 字节随机盐。
pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill(&mut salt);
    salt
}

/// 生成 32 字节随机对称密钥（如资源库 `.kvres` 独立主密钥）。
pub fn random_key() -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    rand::rng().fill(&mut key);
    key
}

/// 常量时间字节比较（防时序侧信道，长度不等直接返回 false）。
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq::constant_time_eq(a, b)
}

/// 生成 24 字节随机 XChaCha20 nonce。
pub(crate) fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill(&mut nonce);
    nonce
}

/// 按算法生成 24 字节文件头 nonce 槽位：
/// - [`VaultCipher::XChaCha20Poly1305`]：填满 24 字节随机值；
/// - [`VaultCipher::Aes256Gcm`]：前 12 字节填随机值，后 12 字节保持全零。
pub(crate) fn random_nonce_for(cipher: VaultCipher) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    match cipher {
        VaultCipher::XChaCha20Poly1305 => rand::rng().fill(&mut nonce),
        VaultCipher::Aes256Gcm => rand::rng().fill(&mut nonce[..GCM_NONCE_LEN]),
    }
    nonce
}

/// 按指定算法与 nonce 加密（返回 `ct+tag`，不含 nonce）。
///
/// [`VaultCipher::XChaCha20Poly1305`] 使用完整 24 字节 `nonce`；
/// [`VaultCipher::Aes256Gcm`] 仅使用前 12 字节（`&nonce[..12]`）。
pub fn ciphertext_with_cipher(
    cipher: VaultCipher,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    match cipher {
        VaultCipher::XChaCha20Poly1305 => ciphertext_with_nonce(key, nonce, plaintext),
        VaultCipher::Aes256Gcm => {
            let gcm_nonce: [u8; GCM_NONCE_LEN] = nonce[..GCM_NONCE_LEN]
                .try_into()
                .expect("长度已保证 12");
            let aead = Aes256Gcm::new(&aes_gcm::Key::<Aes256Gcm>::from(*key));
            aead.encrypt(&GcmNonce::from(gcm_nonce), plaintext)
                .map_err(|_| CoreError::Crypto("AES-256-GCM 加密失败".into()))
        }
    }
}

/// 按指定算法与 nonce 解密（输入为 `ct+tag`，不含 nonce）。
///
/// [`VaultCipher::XChaCha20Poly1305`] 使用完整 24 字节 `nonce`；
/// [`VaultCipher::Aes256Gcm`] 仅使用前 12 字节（`&nonce[..12]`）。
pub fn decrypt_with_cipher(
    cipher: VaultCipher,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    match cipher {
        VaultCipher::XChaCha20Poly1305 => decrypt(key, nonce, ciphertext),
        VaultCipher::Aes256Gcm => {
            if ciphertext.len() < TAG_LEN {
                return Err(CoreError::Format(format!(
                    "密文过短（{} 字节，最少 {} 字节）",
                    ciphertext.len(),
                    TAG_LEN
                )));
            }
            let gcm_nonce: [u8; GCM_NONCE_LEN] = nonce[..GCM_NONCE_LEN]
                .try_into()
                .expect("长度已保证 12");
            let aead = Aes256Gcm::new(&aes_gcm::Key::<Aes256Gcm>::from(*key));
            aead.decrypt(&GcmNonce::from(gcm_nonce), ciphertext)
                .map_err(|_| {
                    CoreError::Crypto("AES-256-GCM 认证失败（密钥错误或数据被篡改）".into())
                })
        }
    }
}

/// 指定 nonce 的加密（返回 `ct+tag`，不含 nonce）。
///
/// 失败（真实输入规模下不会发生；超出 AEAD 单密文上限时触发）返回
/// [`CoreError::Crypto`]，由调用方显式传播——不再静默产出空密文。
pub(crate) fn ciphertext_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .encrypt(&XNonce::from(*nonce), plaintext)
        .map_err(|_| CoreError::Crypto("XChaCha20-Poly1305 加密失败".into()))
}

/// 指定 nonce 的解密（输入为 `ct+tag`，不含 nonce）。
///
/// 失败（密钥错误 / 数据被篡改 / 长度不足）返回 `CoreError::Crypto`，
/// 调用方可按语境映射为 [`CoreError::BadPassword`]。
pub(crate) fn decrypt(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if ciphertext.len() < TAG_LEN {
        return Err(CoreError::Format(format!(
            "密文过短（{} 字节，最少 {} 字节）",
            ciphertext.len(),
            TAG_LEN
        )));
    }
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(&XNonce::from(*nonce), ciphertext)
        .map_err(|_| CoreError::Crypto("XChaCha20-Poly1305 认证失败（密钥错误或数据被篡改）".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = rand::random::<[u8; KEY_LEN]>();
        for plaintext in [
            &b""[..],
            b"a",
            b"hello keyvault",
            &[0u8; 256][..],
            &[0xFF; 1024][..],
        ] {
            let sealed = seal(&key, plaintext).expect("加密必须成功");
            assert_eq!(sealed.len(), plaintext.len() + NONCE_LEN + TAG_LEN);
            let opened = open(&key, &sealed).expect("解密必须成功");
            assert_eq!(opened, plaintext);
        }
    }

    #[test]
    fn wrong_key_is_rejected() {
        let key = rand::random::<[u8; KEY_LEN]>();
        let other = rand::random::<[u8; KEY_LEN]>();
        let sealed = seal(&key, b"top secret").expect("加密必须成功");
        // 同 nonce 布局，错误密钥必须被拒（tag 校验失败）。
        let err = open(&other, &sealed).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)), "实际错误: {err:?}");
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let key = rand::random::<[u8; KEY_LEN]>();
        let mut sealed = seal(&key, b"integrity matters").expect("加密必须成功");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;
        assert!(open(&key, &sealed).is_err());
    }

    #[test]
    fn short_input_is_format_error() {
        let key = rand::random::<[u8; KEY_LEN]>();
        assert!(matches!(open(&key, &[]), Err(CoreError::Format(_))));
        assert!(matches!(open(&key, b"tooshort"), Err(CoreError::Format(_))));
    }

    #[test]
    fn seal_nonce_is_random_per_call() {
        let key = rand::random::<[u8; KEY_LEN]>();
        let a = seal(&key, b"same plaintext").expect("加密必须成功");
        let b = seal(&key, b"same plaintext").expect("加密必须成功");
        // nonce 随机 → 两次封装置不同（2^-192 概率碰撞可忽略）。
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN]);
        assert_ne!(a[NONCE_LEN..], b[NONCE_LEN..]);
    }

    #[test]
    fn derive_key_is_deterministic() {
        let salt = random_salt();
        let mut a = [0u8; KEY_LEN];
        let mut b = [0u8; KEY_LEN];
        let fast = KdfParams {
            m_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        };
        a.copy_from_slice(&derive_key("主密码", &salt, &fast).expect("派生失败"));
        b.copy_from_slice(&derive_key("主密码", &salt, &fast).expect("派生失败"));
        assert_eq!(a, b);

        let c = derive_key("另一个口令", &salt, &fast).expect("派生失败");
        assert_ne!(a.as_slice(), c.as_slice());

        let d = derive_key("主密码", &random_salt(), &fast).expect("派生失败");
        assert_ne!(a.as_slice(), d.as_slice());
    }

    #[test]
    fn derive_key_rejects_short_salt() {
        let err = derive_key("pw", b"123", &ARGON2_DEFAULT).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)));
    }

    #[test]
    fn default_params_are_the_contracted_one() {
        assert_eq!(ARGON2_DEFAULT.m_kib, 65_536);
        assert_eq!(ARGON2_DEFAULT.t_cost, 3);
        assert_eq!(ARGON2_DEFAULT.p_cost, 4);
        assert_eq!(KdfParams::default(), ARGON2_DEFAULT);
    }

    #[test]
    fn master_key_masks_debug_and_zeroizes() {
        let key = MasterKey::from_array([0x41; KEY_LEN]);
        assert_eq!(std::format!("{key:?}"), "MasterKey(«已遮蔽»)");
        assert_eq!(key.as_array(), &[0x41; KEY_LEN]);
        // derive / seal / open 与自由函数行为一致。
        let sealed = key.seal(b"payload").expect("加密必须成功");
        assert_eq!(key.open(&sealed).expect("解密失败"), b"payload");
    }

    #[test]
    fn constant_time_eq_matches_semantics() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(&[], &[]));
    }

    #[test]
    fn trim_heap_is_safe_to_call() {
        trim_heap();
    }

    #[test]
    fn aes_gcm_roundtrip_and_rejections() {
        let key = rand::random::<[u8; KEY_LEN]>();
        let other = rand::random::<[u8; KEY_LEN]>();
        let nonce = random_nonce_for(VaultCipher::Aes256Gcm);
        assert_eq!(&nonce[GCM_NONCE_LEN..], &[0u8; NONCE_LEN - GCM_NONCE_LEN]);

        for plaintext in [&b""[..], b"a", b"hello aes-256-gcm", &[0x5A; 1024][..]] {
            let ct = ciphertext_with_cipher(VaultCipher::Aes256Gcm, &key, &nonce, plaintext)
                .expect("AES-256-GCM 加密失败");
            assert_eq!(ct.len(), plaintext.len() + TAG_LEN);
            let plain = decrypt_with_cipher(VaultCipher::Aes256Gcm, &key, &nonce, &ct)
                .expect("AES-256-GCM 解密失败");
            assert_eq!(plain, plaintext);
        }

        let ct = ciphertext_with_cipher(VaultCipher::Aes256Gcm, &key, &nonce, b"secret")
            .expect("AES-256-GCM 加密失败");
        // 错误密钥拒绝。
        assert!(matches!(
            decrypt_with_cipher(VaultCipher::Aes256Gcm, &other, &nonce, &ct).unwrap_err(),
            CoreError::Crypto(_)
        ));
        // 篡改密文拒绝。
        let mut tampered = ct.clone();
        tampered[0] ^= 0x80;
        assert!(matches!(
            decrypt_with_cipher(VaultCipher::Aes256Gcm, &key, &nonce, &tampered).unwrap_err(),
            CoreError::Crypto(_)
        ));
        // 短密文报 Format 错误。
        assert!(matches!(
            decrypt_with_cipher(VaultCipher::Aes256Gcm, &key, &nonce, b"short").unwrap_err(),
            CoreError::Format(_)
        ));
    }

    #[test]
    fn wrong_cipher_is_rejected() {
        let key = rand::random::<[u8; KEY_LEN]>();
        let nonce_xc = random_nonce_for(VaultCipher::XChaCha20Poly1305);
        let ct_xc =
            ciphertext_with_cipher(VaultCipher::XChaCha20Poly1305, &key, &nonce_xc, b"payload")
                .expect("XChaCha 加密失败");
        assert!(matches!(
            decrypt_with_cipher(VaultCipher::Aes256Gcm, &key, &nonce_xc, &ct_xc).unwrap_err(),
            CoreError::Crypto(_)
        ));

        let nonce_aes = random_nonce_for(VaultCipher::Aes256Gcm);
        let ct_aes = ciphertext_with_cipher(VaultCipher::Aes256Gcm, &key, &nonce_aes, b"payload")
            .expect("AES-GCM 加密失败");
        assert!(matches!(
            decrypt_with_cipher(VaultCipher::XChaCha20Poly1305, &key, &nonce_aes, &ct_aes)
                .unwrap_err(),
            CoreError::Crypto(_)
        ));
    }

    #[test]
    fn vault_cipher_and_kdf_tiers_match_contract() {
        assert_eq!(VaultCipher::all(), [VaultCipher::XChaCha20Poly1305, VaultCipher::Aes256Gcm]);
        for cipher in VaultCipher::all() {
            assert_eq!(VaultCipher::from_code(cipher.code()).unwrap(), cipher);
            let json = serde_json::to_string(&cipher).unwrap();
            assert_eq!(serde_json::from_str::<VaultCipher>(&json).unwrap(), cipher);
        }
        assert!(matches!(VaultCipher::from_code(99), Err(CoreError::Format(_))));

        assert_eq!(kdf_tier_params("standard"), ARGON2_DEFAULT);
        assert_eq!(kdf_tier_params("strong"), ARGON2_STRONG);
        assert_eq!(kdf_tier_params("paranoid"), ARGON2_PARANOID);
        assert_eq!(kdf_tier_params("unknown"), ARGON2_DEFAULT);

        assert_eq!(kdf_tier_name(&ARGON2_DEFAULT), "标准（64 MiB）");
        assert_eq!(kdf_tier_name(&ARGON2_STRONG), "增强（128 MiB）");
        assert_eq!(kdf_tier_name(&ARGON2_PARANOID), "极高（256 MiB）");
        assert_eq!(
            kdf_tier_name(&KdfParams { m_kib: 8192, t_cost: 1, p_cost: 1 }),
            "自定义"
        );
    }
}
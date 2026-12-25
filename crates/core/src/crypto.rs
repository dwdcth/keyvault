//! 密码学基元：Argon2id 密钥派生、XChaCha20-Poly1305 AEAD 加解密、随机盐与常量时间比较。
//!
//! 全部基于 RustCrypto 成熟实现（`argon2 0.6` + `chacha20poly1305 0.11` +
//! `constant_time_eq 0.4`），本模块不自研任何密码学算法。
//!
//! - 主密钥统一为 32 字节对称密钥（[`MasterKey`] 在 Drop 时自动擦除内存）；
//! - [`seal`] 输出布局为 `nonce(24) || ciphertext+tag(16)`；
//! - [`open`] 解密失败（tag 校验不通过）时返回 `CoreError::Crypto`，
//!   上层（`store::unlock` / `export::import_backup`）将其归一化为 [`CoreError::BadPassword`]。

use argon2::{Algorithm as Argon2Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305, XNonce};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

use crate::error::CoreError;

/// 对称密钥长度（字节）。
pub const KEY_LEN: usize = 32;

/// XChaCha20 扩展 nonce 长度（字节）。
pub const NONCE_LEN: usize = 24;

/// Poly1305 认证标签长度（字节）。
pub const TAG_LEN: usize = 16;

/// Argon2 盐长度（字节）。
pub const SALT_LEN: usize = 16;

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
    // Linux / glibc：Argon2id 的 64 MiB 工作内存来自进程堆的临时 arena，
    // 派生完成后归还内核（glibc 的 `free` 不缩 RSS，会留下数十 MiB 虚高）。
    // 放在 `derive_key` 尾部单点：`store` 的 create / unlock / relock、
    // `export` 的备份导入导出、app 侧附件解锁等**全部**调用路径一并覆盖；
    // 多次调用幂等无害（daemon 的 `trim_heap` 同款调用不受影响）。
    // 桌面端（keyvault-app）经 core 间接获得同样收益。非 Linux 零编译。
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
    Ok(out)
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
}
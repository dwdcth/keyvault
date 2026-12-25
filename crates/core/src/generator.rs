//! 密码 / 助记词 / PIN / SSH 密钥生成器与强度评估。
//!
//! 底层复用成熟 crate：`passwords`（随机密码，strict 模式保证每个启用的
//! 字符类都出现）、`diceware_wordlists`（EFF large 词表 7776 词）、
//! `zxcvbn`（强度评分）、`ssh-key`（Ed25519 密钥对）。本模块只做参数
//! 适配与领域语义（熵估算、中文强度标签、别名邮箱、SHA-256 指纹）。

use rand::RngExt;
use ssh_key::{Algorithm as SshAlgorithm, HashAlg, LineEnding, PrivateKey};

use crate::error::CoreError;

/// 随机密码选项（字段与 `crates/app` 视图层一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordOptions {
    /// 长度。
    pub length: usize,
    /// 大写字母。
    pub upper: bool,
    /// 小写字母。
    pub lower: bool,
    /// 数字。
    pub digits: bool,
    /// 符号。
    pub symbols: bool,
    /// 排除易混字符（`0 O 1 l I | " ' ` ` 等形近字符）。
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    /// 20 位、四类全开、排除易混字符。
    fn default() -> Self {
        Self {
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        }
    }
}

/// 随机密码长度上限（DoS / 内存防护；lan-server 侧另有更紧的 128 上限）。
pub const MAX_PASSWORD_LEN: usize = 1024;

/// 生成随机密码：`passwords` crate 的 strict 模式保证每个启用的字符类都出现；
/// 四类全关（字符池为空）或长度越界（`1..=1024`）返回 [`CoreError::Other`]。
pub fn generate_password(opts: &PasswordOptions) -> Result<String, CoreError> {
    if !opts.upper && !opts.lower && !opts.digits && !opts.symbols {
        return Err(CoreError::other("密码字符集为空"));
    }
    if opts.length == 0 || opts.length > MAX_PASSWORD_LEN {
        return Err(CoreError::other(format!(
            "密码长度必须在 1..={MAX_PASSWORD_LEN}（当前 {}）",
            opts.length
        )));
    }
    let generator = passwords::PasswordGenerator::new()
        .length(opts.length)
        .uppercase_letters(opts.upper)
        .lowercase_letters(opts.lower)
        .numbers(opts.digits)
        .symbols(opts.symbols)
        .exclude_similar_characters(opts.exclude_ambiguous)
        .strict(true);
    generator
        .generate_one()
        .map_err(|e| CoreError::other(format!("密码生成失败: {e}")))
}

/// 估算密码熵（位）：实际字符池大小的 log2 × 长度；池为空或长度为 0 时为 0。
pub fn password_entropy_bits(opts: &PasswordOptions) -> f64 {
    let pool = password_pool_size(opts);
    if pool == 0 || opts.length == 0 {
        return 0.0;
    }
    opts.length as f64 * (pool as f64).log2()
}

/// 实际字符池大小（与 `passwords` crate 的分组一致，含排除易混字符后的缩减）。
fn password_pool_size(opts: &PasswordOptions) -> usize {
    // 各分组大小与 passwords 3.1.19 的内置字符表一致
    const LOWERCASE: usize = 26;
    const LOWERCASE_EX: usize = 23; // 去掉 i l o
    const UPPERCASE: usize = 26;
    const UPPERCASE_EX: usize = 24; // 去掉 I L O
    const DIGITS: usize = 10;
    const DIGITS_EX: usize = 8; // 去掉 0 1
    const SYMBOLS: usize = 32;
    const SYMBOLS_EX: usize = 28; // 去掉 " ' ` |

    let excluded = opts.exclude_ambiguous;
    let mut pool = 0;
    if opts.lower {
        pool += if excluded { LOWERCASE_EX } else { LOWERCASE };
    }
    if opts.upper {
        pool += if excluded { UPPERCASE_EX } else { UPPERCASE };
    }
    if opts.digits {
        pool += if excluded { DIGITS_EX } else { DIGITS };
    }
    if opts.symbols {
        pool += if excluded { SYMBOLS_EX } else { SYMBOLS };
    }
    pool
}

/// EFF large 词表（7776 词）。
fn eff_long() -> &'static [&'static str] {
    diceware_wordlists::Wordlist::EffLong.get_list()
}

/// 生成 diceware 助记词：EFF large 词表随机抽词，`capitalize` 时首字母大写。
///
/// `words = 0` 返回空字符串；分隔符 `sep` 原样拼接。
pub fn generate_passphrase(words: usize, sep: &str, capitalize: bool) -> String {
    let list = eff_long();
    let mut rng = rand::rng();
    let mut picked: Vec<String> = Vec::with_capacity(words);
    for _ in 0..words {
        let index = rng.random_range(0..list.len());
        let word = list[index];
        picked.push(if capitalize {
            capitalize_word(word)
        } else {
            word.to_string()
        });
    }
    picked.join(sep)
}

/// 首字母大写（UTF-8 安全）。
fn capitalize_word(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// 助记词熵（位）：词数 × log2(词表大小)（按词表常量实际长度动态计算）。
pub fn passphrase_entropy_bits(words: usize) -> f64 {
    let per_word = (eff_long().len() as f64).log2();
    words as f64 * per_word
}

/// PIN 数字字符表。
const PIN_DIGITS: [char; 10] = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

/// 生成纯数字 PIN：`no_repeats` 时不放回抽样（0-9 十个数字最多十位），
/// 超过十位直接报错；`length = 0` 返回空字符串。
pub fn generate_pin(length: usize, no_repeats: bool) -> Result<String, CoreError> {
    if no_repeats && length > 10 {
        return Err(CoreError::other("10 位以上无重复 PIN 不可能"));
    }
    if length == 0 {
        return Ok(String::new());
    }
    let mut rng = rand::rng();
    if no_repeats {
        let mut pool: Vec<char> = PIN_DIGITS.to_vec();
        let mut pin = String::with_capacity(length);
        for _ in 0..length {
            // random_range 保证 index < pool.len()（pool 清空前不越界）
            let index = rng.random_range(0..pool.len());
            pin.push(pool.remove(index));
        }
        Ok(pin)
    } else {
        let mut pin = String::with_capacity(length);
        for _ in 0..length {
            let index = rng.random_range(0..PIN_DIGITS.len());
            pin.push(PIN_DIGITS[index]);
        }
        Ok(pin)
    }
}

/// 生成的 SSH 密钥对（文本形态，可直接展示 / 落盘）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyPair {
    /// 公钥（OpenSSH 单行格式，含注释）。
    pub public_key: String,
    /// 私钥（OpenSSH PEM 格式）。
    pub private_key: String,
    /// SHA-256 指纹（`SHA256:` 前缀 + Base64 无填充）。
    pub fingerprint: String,
    /// 算法名。
    pub key_type: &'static str,
}

/// 生成 Ed25519 SSH 密钥对（未加密私钥 PEM + 单行公钥 + SHA-256 指纹），
/// `comment` 拼进私钥与公钥的注释字段。
pub fn generate_ed25519_keypair(comment: &str) -> Result<SshKeyPair, CoreError> {
    let mut rng = rand::rng();
    let mut key = PrivateKey::random(&mut rng, SshAlgorithm::Ed25519)?;
    if !comment.is_empty() {
        key.set_comment(comment);
    }
    let private_key = key.to_openssh(LineEnding::LF)?.to_string();
    let public_key = key.public_key().to_openssh()?;
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    Ok(SshKeyPair {
        public_key,
        private_key,
        fingerprint,
        key_type: "ssh-ed25519",
    })
}

/// 生成别名邮箱：`user+tag@domain`（同一邮箱下可追踪、可整组停用的地址）。
pub fn alias_email(user: &str, domain: &str, tag: &str) -> String {
    format!("{user}+{tag}@{domain}")
}

/// 按密码熵（位）返回中文强度标签与档位（0-4）：
/// <28 弱 / <36 一般 / <60 良好 / <80 很强 / >=80 极佳。
pub fn entropy_label(bits: f64) -> (&'static str, u8) {
    if bits < 28.0 {
        ("弱", 0)
    } else if bits < 36.0 {
        ("一般", 1)
    } else if bits < 60.0 {
        ("良好", 2)
    } else if bits < 80.0 {
        ("很强", 3)
    } else {
        ("极佳", 4)
    }
}

/// zxcvbn 强度评分（0-4，0 最弱；3 分以下视为弱密码；空密码恒为 0）。
pub fn zxcvbn_score(password: &str) -> u8 {
    u8::from(zxcvbn::zxcvbn(password, &[]).score())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 易混字符全集（passwords crate 的 exclude_similar 集合）。
    const AMBIGUOUS: [char; 9] = ['0', 'O', '1', 'l', 'I', '|', '"', '\'', '`'];

    #[test]
    fn password_length_bounds_are_enforced() {
        let mut opts = PasswordOptions { length: 0, ..Default::default() };
        assert!(generate_password(&opts).is_err(), "长度 0 必须拒绝");
        opts.length = MAX_PASSWORD_LEN + 1;
        assert!(generate_password(&opts).is_err(), "超上限必须拒绝");
        opts.length = MAX_PASSWORD_LEN;
        let password = generate_password(&opts).expect("上限内应成功");
        assert_eq!(password.chars().count(), MAX_PASSWORD_LEN);
    }

    #[test]
    fn password_contains_each_enabled_class() {
        let password = generate_password(&PasswordOptions {
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        })
        .expect("生成失败");
        assert_eq!(password.chars().count(), 20);
        assert!(password.chars().any(|c| c.is_ascii_uppercase()), "应含大写: {password}");
        assert!(password.chars().any(|c| c.is_ascii_lowercase()), "应含小写: {password}");
        assert!(password.chars().any(|c| c.is_ascii_digit()), "应含数字: {password}");
        assert!(
            password.chars().any(|c| !c.is_alphanumeric()),
            "应含符号: {password}"
        );
    }

    #[test]
    fn password_excludes_ambiguous_characters() {
        let password = generate_password(&PasswordOptions {
            length: 64,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        })
        .expect("生成失败");
        assert_eq!(password.chars().count(), 64);
        assert!(
            !password.chars().any(|c| AMBIGUOUS.contains(&c)),
            "出现易混字符: {password}"
        );
    }

    #[test]
    fn password_empty_pool_is_error() {
        let opts = PasswordOptions {
            length: 12,
            upper: false,
            lower: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        };
        let err = generate_password(&opts).expect_err("空池应报错");
        assert_eq!(err.to_string(), "密码字符集为空");
    }

    #[test]
    fn password_length_zero_is_error() {
        let opts = PasswordOptions {
            length: 0,
            ..Default::default()
        };
        assert!(generate_password(&opts).is_err(), "0 长度应报错");
    }

    #[test]
    fn entropy_bits_follow_pool_formula() {
        // 26 + 26 + 10 + 32 = 94
        let full = PasswordOptions {
            exclude_ambiguous: false,
            ..Default::default()
        };
        assert!((password_entropy_bits(&full) - 20.0 * 94f64.log2()).abs() < 1e-9);
        // 23 + 24 + 8 + 28 = 83（排除易混）
        let excluded = PasswordOptions {
            exclude_ambiguous: true,
            ..Default::default()
        };
        assert!((password_entropy_bits(&excluded) - 20.0 * 83f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn entropy_bits_grow_with_length() {
        let base = PasswordOptions {
            exclude_ambiguous: false,
            ..Default::default()
        };
        let short = PasswordOptions {
            length: 8,
            ..base
        };
        let long = PasswordOptions {
            length: 40,
            ..base
        };
        assert!(password_entropy_bits(&short) < password_entropy_bits(&base));
        assert!(password_entropy_bits(&base) < password_entropy_bits(&long));
        // 空池为 0 而非 NaN
        let empty = PasswordOptions {
            length: 20,
            upper: false,
            lower: false,
            digits: false,
            symbols: false,
            exclude_ambiguous: false,
        };
        assert_eq!(password_entropy_bits(&empty), 0.0);
    }

    #[test]
    fn passphrase_word_count_separator_capitalize() {
        let phrase = generate_passphrase(5, "-", true);
        let parts: Vec<&str> = phrase.split('-').collect();
        assert_eq!(parts.len(), 5, "应为 5 个词: {phrase}");
        for part in &parts {
            let mut chars = part.chars();
            let first = chars.next().expect("词非空");
            assert!(first.is_uppercase(), "首字母应大写: {part}");
            assert!(
                chars.all(|c| c.is_lowercase()),
                "其余应为小写: {part}"
            );
        }
        // 不大写 + 自定义分隔符
        let plain = generate_passphrase(3, ".", false);
        assert_eq!(plain.split('.').count(), 3);
        assert!(plain.chars().all(|c| c.is_lowercase() || c == '.'));
        // 0 词 = 空字符串
        assert!(generate_passphrase(0, "-", false).is_empty());
    }

    #[test]
    fn passphrase_entropy_matches_wordlist_size() {
        assert_eq!(eff_long().len(), 7776, "EFF large 词表应为 7776 词");
        let per_word = 7776f64.log2();
        assert!((passphrase_entropy_bits(1) - per_word).abs() < 1e-9);
        assert!((passphrase_entropy_bits(6) - 6.0 * per_word).abs() < 1e-9);
        assert_eq!(passphrase_entropy_bits(0), 0.0);
        assert!(passphrase_entropy_bits(5) > 60.0, "5 词超过 60 位熵");
    }

    #[test]
    fn pin_length_and_characters() {
        let pin = generate_pin(6, false).expect("生成失败");
        assert_eq!(pin.len(), 6);
        assert!(pin.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(generate_pin(0, false).expect("生成失败"), "");
    }

    #[test]
    fn pin_without_repeats_is_distinct() {
        let pin = generate_pin(10, true).expect("生成失败");
        assert_eq!(pin.len(), 10);
        let mut digits: Vec<char> = pin.chars().collect();
        digits.sort_unstable();
        digits.dedup();
        assert_eq!(digits.len(), 10, "10 位无重复 PIN 应覆盖 0-9: {pin}");
        // 短位数无重复：每位互不相同
        let short = generate_pin(5, true).expect("生成失败");
        let mut set: Vec<char> = short.chars().collect();
        set.sort_unstable();
        set.dedup();
        assert_eq!(set.len(), 5);
    }

    #[test]
    fn pin_no_repeats_over_ten_is_error() {
        let err = generate_pin(11, true).expect_err("11 位无重复应报错");
        assert_eq!(err.to_string(), "10 位以上无重复 PIN 不可能");
        // 允许重复时 11 位是合法的
        assert_eq!(generate_pin(11, false).expect("生成失败").len(), 11);
    }

    #[test]
    fn ed25519_keypair_roundtrip() {
        let pair = generate_ed25519_keypair("test@example.com").expect("生成失败");
        assert_eq!(pair.key_type, "ssh-ed25519");
        assert!(
            pair.public_key.starts_with("ssh-ed25519 "),
            "公钥应为单行 OpenSSH 格式: {}",
            pair.public_key
        );
        assert!(
            pair.private_key.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"),
            "私钥应为 OpenSSH PEM 格式"
        );
        assert!(pair.fingerprint.starts_with("SHA256:"), "指纹应有 SHA256: 前缀");

        // 私钥可解析回来，且公钥 / 指纹 / 注释一致
        let parsed = PrivateKey::from_openssh(pair.private_key.as_bytes()).expect("解析失败");
        assert_eq!(
            parsed.to_openssh(LineEnding::LF).expect("编码失败").as_str(),
            pair.private_key
        );
        assert_eq!(
            parsed.public_key().to_openssh().expect("编码失败"),
            pair.public_key
        );
        assert_eq!(
            parsed.fingerprint(HashAlg::Sha256).to_string(),
            pair.fingerprint
        );
        assert_eq!(
            parsed.comment().as_str().expect("注释应为 UTF-8"),
            "test@example.com"
        );
    }

    #[test]
    fn alias_email_format() {
        assert_eq!(
            alias_email("banshan", "example.com", "shop"),
            "banshan+shop@example.com"
        );
    }

    #[test]
    fn entropy_label_boundaries() {
        assert_eq!(entropy_label(0.0), ("弱", 0));
        assert_eq!(entropy_label(27.9), ("弱", 0));
        assert_eq!(entropy_label(28.0), ("一般", 1));
        assert_eq!(entropy_label(35.9), ("一般", 1));
        assert_eq!(entropy_label(36.0), ("良好", 2));
        assert_eq!(entropy_label(59.9), ("良好", 2));
        assert_eq!(entropy_label(60.0), ("很强", 3));
        assert_eq!(entropy_label(79.9), ("很强", 3));
        assert_eq!(entropy_label(80.0), ("极佳", 4));
        assert_eq!(entropy_label(f64::INFINITY), ("极佳", 4));
    }

    #[test]
    fn zxcvbn_scores_weak_and_strong() {
        assert!(
            zxcvbn_score("123456") <= 2,
            "连续数字密码评分应 <= 2"
        );
        assert!(
            zxcvbn_score("x7$Kq9#2mLvZTRp4") >= 3,
            "随机混合密码评分应 >= 3"
        );
        assert_eq!(zxcvbn_score(""), 0, "空密码评分恒为 0");
    }
}
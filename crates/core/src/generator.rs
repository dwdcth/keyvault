//! 密码 / 助记词 / PIN / SSH 密钥生成器与强度评估。
//!
//! 底层复用成熟 crate：`passwords`（随机密码，strict 模式保证每个启用的
//! 字符类都出现）、`diceware_wordlists`（EFF large 词表 7776 词）、
//! `zxcvbn`（强度评分）、`ssh-key`（Ed25519 密钥对）。本模块只做参数
//! 适配与领域语义（熵估算、中文强度标签、别名邮箱、SHA-256 指纹）。

use rand::RngExt;
use ssh_key::{Algorithm as SshAlgorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey};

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
    /// 私钥（OpenSSH PEM 格式；`SecretString` 承载——Drop 擦除，Debug 恒遮蔽，
    /// 与 `passkeys` / SSH 条目模型的私钥纪律一致）。
    pub private_key: crate::model::SecretString,
    /// SHA-256 指纹（`SHA256:` 前缀 + Base64 无填充）。
    pub fingerprint: String,
    /// 算法名。
    pub key_type: &'static str,
}

/// 生成 Ed25519 SSH 密钥对（未加密私钥 PEM + 单行公钥 + SHA-256 指纹），
/// `comment` 拼进私钥与公钥的注释字段。
pub fn generate_ed25519_keypair(comment: &str) -> Result<SshKeyPair, CoreError> {
    generate_ssh_keypair("ed25519", comment)
}

/// 按算法名生成 SSH 密钥对（P2-11 多算法：`ed25519`（默认）/ `ecdsa-p256` /
/// `rsa-4096`；大小写与常见别名兼容）。
///
/// **构建边界**：当前 workspace 仅启用 `ssh-key` 的 `ed25519` feature——
/// ECDSA / RSA 分支代码无条件编译（枚举变体不受 feature gate），但在未启用
/// `p256` / `rsa` feature 的构建里 `PrivateKey::random` 会返回算法不支持错误，
/// 此处映射为带说明的 [`CoreError::Other`]（启用 feature 属主控 Cargo.toml
/// 决策，见 Track C 报告）。
pub fn generate_ssh_keypair(algorithm: &str, comment: &str) -> Result<SshKeyPair, CoreError> {
    let (algo, key_type) = match algorithm.trim().to_ascii_lowercase().as_str() {
        "" | "ed25519" | "ssh-ed25519" => (SshAlgorithm::Ed25519, "ssh-ed25519"),
        "ecdsa" | "ecdsa-p256" | "ecdsa-sha2-nistp256" => (
            SshAlgorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            "ecdsa-sha2-nistp256",
        ),
        "rsa" | "rsa-4096" | "ssh-rsa" => (SshAlgorithm::Rsa { hash: None }, "ssh-rsa"),
        other => {
            return Err(CoreError::other(format!(
                "未知 SSH 算法：{other}（支持 ed25519 / ecdsa-p256 / rsa-4096）"
            )))
        }
    };
    let mut rng = rand::rng();
    let mut key = PrivateKey::random(&mut rng, algo).map_err(|e| {
        CoreError::other(format!(
            "生成 {key_type} 密钥失败：{e}（ECDSA/RSA 需构建启用 ssh-key 对应 feature）"
        ))
    })?;
    if !comment.is_empty() {
        key.set_comment(comment);
    }
    let private_key = key.to_openssh(LineEnding::LF)?.to_string();
    let public_key = key.public_key().to_openssh()?;
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    Ok(SshKeyPair {
        public_key,
        private_key: crate::model::SecretString::new(private_key),
        fingerprint,
        key_type,
    })
}

/// 生成别名邮箱：`user+tag@domain`（同一邮箱下可追踪、可整组停用的地址）。
pub fn alias_email(user: &str, domain: &str, tag: &str) -> String {
    format!("{user}+{tag}@{domain}")
}

// ============================ P1-15：用户名生成器 ============================

/// 用户名生成方案。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsernameScheme {
    /// 词组式：EFF 词表随机 `count` 个小写词 + 可选 `digits` 位数字后缀。
    Words {
        /// 词数（1..=8）。
        count: usize,
        /// 连接分隔符（空串回退 `-`）。
        sep: String,
        /// 数字后缀位数（0..=4）。
        digits: usize,
    },
    /// 随机字符：首字符恒为小写字母（兼容账号系统限制），后续从启用字符池抽取。
    RandomChars {
        /// 长度（4..=64）。
        length: usize,
        /// 含大写字母。
        upper: bool,
        /// 含数字。
        digits: bool,
    },
    /// 邮箱前缀模式（P2-7 plus-addressing / catch-all）：
    /// - `catch_all = false`：`local+tag@domain`（plus-addressing，复用
    ///   [`alias_email`]）；
    /// - `catch_all = true`：随机 `词+数字` 前缀 + `@domain`（自有域名 catch-all）。
    EmailAlias {
        /// 基础邮箱本地部（plus 模式必填）。
        local: String,
        /// 域名（必填）。
        domain: String,
        /// 追加标记（plus 模式必填，如 `shop`）。
        tag: String,
        /// 是否 catch-all 模式。
        catch_all: bool,
    },
}

/// 按方案生成用户名 / 邮箱别名。
///
/// 参数越界（词数 0 / 长度 0 / 必填字段为空等）→ [`CoreError::Other`]，
/// 与 [`generate_password`] 的校验口径一致。
pub fn generate_username(scheme: &UsernameScheme) -> Result<String, CoreError> {
    match scheme {
        UsernameScheme::Words { count, sep, digits } => {
            if *count == 0 || *count > 8 {
                return Err(CoreError::other("用户名词数必须在 1..=8"));
            }
            if *digits > 4 {
                return Err(CoreError::other("数字后缀必须在 0..=4 位"));
            }
            let sep = if sep.is_empty() { "-" } else { sep.as_str() };
            let mut value = generate_passphrase(*count, sep, false);
            if *digits > 0 {
                value.push_str(&generate_pin(*digits, false)?);
            }
            Ok(value)
        }
        UsernameScheme::RandomChars {
            length,
            upper,
            digits,
        } => {
            // P2：下界 4（与错误文案一致；此前只拦 0，1-3 位用户名照出）。
            if *length < 4 || *length > 64 {
                return Err(CoreError::other("用户名长度必须在 4..=64"));
            }
            let mut pool: Vec<char> = Vec::new();
            for code in b'a'..=b'z' {
                pool.push(code as char);
            }
            if *upper {
                for code in b'A'..=b'Z' {
                    pool.push(code as char);
                }
            }
            if *digits {
                pool.extend(PIN_DIGITS);
            }
            let mut rng = rand::rng();
            // 首字符恒为小写字母（多数账号系统不接受数字 / 大写开头）。
            let mut value = String::with_capacity(*length);
            value.push((b'a' + rng.random_range(0..26u8)) as char);
            for _ in 1..*length {
                let index = rng.random_range(0..pool.len());
                value.push(pool[index]);
            }
            Ok(value)
        }
        UsernameScheme::EmailAlias {
            local,
            domain,
            tag,
            catch_all,
        } => {
            let domain = domain.trim();
            if domain.is_empty() {
                return Err(CoreError::other("邮箱前缀模式需要填写域名"));
            }
            if *catch_all {
                // catch-all：随机 词+2位数字 前缀 @ 自有域名。
                let word = generate_passphrase(1, "", false);
                let suffix = generate_pin(2, false)?;
                Ok(format!("{word}{suffix}@{domain}"))
            } else {
                let local = local.trim();
                let tag = tag.trim();
                if local.is_empty() || tag.is_empty() {
                    return Err(CoreError::other(
                        "plus-addressing 需要填写基础邮箱本地部与追加标记",
                    ));
                }
                Ok(alias_email(local, domain, tag))
            }
        }
    }
}

/// 用户名方案的熵估值（位）：词组式按词表 + 数字后缀；随机字符按字符池；
/// 邮箱前缀为派生地址（无独立熵，返回 0）。
pub fn username_entropy_bits(scheme: &UsernameScheme) -> f64 {
    match scheme {
        UsernameScheme::Words { count, digits, .. } => {
            passphrase_entropy_bits(*count) + *digits as f64 * 10.0_f64.log2()
        }
        UsernameScheme::RandomChars {
            length,
            upper,
            digits,
        } => {
            let mut pool = 26.0_f64;
            if *upper {
                pool += 26.0;
            }
            if *digits {
                pool += 10.0;
            }
            // 首字符限定小写字母（log2(26)），其余按完整字符池；
            // P2：越界长度（如 0）不得产出负熵——下限钳 0。
            (26.0_f64.log2() + (*length as f64 - 1.0) * pool.log2()).max(0.0)
        }
        UsernameScheme::EmailAlias { .. } => 0.0,
    }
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
            pair.private_key.as_str().starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"),
            "私钥应为 OpenSSH PEM 格式"
        );
        assert!(pair.fingerprint.starts_with("SHA256:"), "指纹应有 SHA256: 前缀");
        // P2：私钥经 SecretString 承载——Debug 输出恒遮蔽。
        assert!(
            !format!("{pair:?}").contains("BEGIN OPENSSH PRIVATE KEY"),
            "Debug 不得泄漏私钥"
        );

        // 私钥可解析回来，且公钥 / 指纹 / 注释一致
        let parsed =
            PrivateKey::from_openssh(pair.private_key.as_str().as_bytes()).expect("解析失败");
        assert_eq!(
            parsed.to_openssh(LineEnding::LF).expect("编码失败").as_str(),
            pair.private_key.as_str()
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

    // ============================ P1-15：用户名生成器 ============================

    #[test]
    fn username_words_scheme_shape_and_bounds() {
        let value = generate_username(&UsernameScheme::Words {
            count: 2,
            sep: ".".into(),
            digits: 2,
        })
        .expect("生成失败");
        // 两词 + 2 位数字后缀。
        let (words, digits) = value.split_at(value.len() - 2);
        assert_eq!(words.split('.').count(), 2, "词数: {value}");
        assert!(digits.bytes().all(|b| b.is_ascii_digit()), "后缀: {value}");
        assert!(words.chars().all(|c| c.is_lowercase() || c == '.'));

        // 边界：0 词 / 9 词 / 5 位数字后缀报错。
        assert!(generate_username(&UsernameScheme::Words { count: 0, sep: String::new(), digits: 0 }).is_err());
        assert!(generate_username(&UsernameScheme::Words { count: 9, sep: String::new(), digits: 0 }).is_err());
        assert!(generate_username(&UsernameScheme::Words { count: 1, sep: String::new(), digits: 5 }).is_err());
        // 0 位后缀合法（纯词组）。
        let word_only = generate_username(&UsernameScheme::Words { count: 1, sep: String::new(), digits: 0 })
            .expect("生成失败");
        assert!(word_only.chars().all(|c| c.is_lowercase()));
    }

    #[test]
    fn username_random_chars_first_char_letter() {
        let value = generate_username(&UsernameScheme::RandomChars {
            length: 12,
            upper: true,
            digits: true,
        })
        .expect("生成失败");
        assert_eq!(value.chars().count(), 12);
        assert!(
            value.chars().next().expect("非空").is_ascii_lowercase(),
            "首字符应为小写字母: {value}"
        );
        assert!(value.chars().all(|c| c.is_ascii_alphanumeric()));
        // P2：下界收紧到 4（0-3 位拒绝），上界 64；4 位为下界合法值。
        let rc = |len| UsernameScheme::RandomChars { length: len, upper: false, digits: false };
        assert!(generate_username(&rc(3)).is_err(), "3 位必须拒绝");
        assert_eq!(generate_username(&rc(4)).expect("4 位合法").chars().count(), 4);
        assert!(generate_username(&rc(65)).is_err());
    }

    #[test]
    fn username_email_alias_plus_and_catch_all() {
        // plus-addressing。
        let plus = generate_username(&UsernameScheme::EmailAlias {
            local: "banshan".into(),
            domain: "example.com".into(),
            tag: "shop".into(),
            catch_all: false,
        })
        .expect("生成失败");
        assert_eq!(plus, "banshan+shop@example.com");
        // catch-all：随机词 + 2 位数字 @ 域名。
        let catch_all = generate_username(&UsernameScheme::EmailAlias {
            local: String::new(),
            domain: "mydomain.test".into(),
            tag: String::new(),
            catch_all: true,
        })
        .expect("生成失败");
        let (local, domain) = catch_all.split_once('@').expect("应含 @");
        assert_eq!(domain, "mydomain.test");
        let digits_len = local.chars().rev().take(2).filter(|c| c.is_ascii_digit()).count();
        assert_eq!(digits_len, 2, "末尾 2 位数字: {catch_all}");
        // 缺必填字段报错。
        assert!(generate_username(&UsernameScheme::EmailAlias {
            local: String::new(),
            domain: String::new(),
            tag: "x".into(),
            catch_all: false,
        })
        .is_err());
    }

    #[test]
    fn username_entropy_bounds() {
        let words = UsernameScheme::Words { count: 3, sep: "-".into(), digits: 0 };
        assert!((username_entropy_bits(&words) - 3.0 * 7776f64.log2()).abs() < 1e-9);
        let random = UsernameScheme::RandomChars { length: 10, upper: false, digits: false };
        // 26 + 9 * log2(26)。
        assert!((username_entropy_bits(&random) - (26.0f64.log2() + 9.0 * 26.0f64.log2())).abs() < 1e-9);
        assert_eq!(
            username_entropy_bits(&UsernameScheme::EmailAlias {
                local: "a".into(),
                domain: "b.test".into(),
                tag: "c".into(),
                catch_all: false,
            }),
            0.0
        );
        // P2：越界长度不产出负熵（下限钳 0）。
        let zero_len = UsernameScheme::RandomChars { length: 0, upper: true, digits: true };
        assert_eq!(username_entropy_bits(&zero_len), 0.0);
    }

    // ============================ P2-11：SSH 多算法 ============================

    #[test]
    fn ssh_algorithm_dispatch_and_unknown() {
        // Ed25519 在当前构建可用（ed25519 feature 已启用）。
        let pair = generate_ssh_keypair("ed25519", "t@h").expect("生成失败");
        assert_eq!(pair.key_type, "ssh-ed25519");
        // 别名归一。
        let alias = generate_ssh_keypair("SSH-Ed25519 ", "").expect("生成失败");
        assert_eq!(alias.key_type, "ssh-ed25519");
        // 未知算法名报错。
        let err = generate_ssh_keypair("dsa", "").expect_err("未知算法应报错");
        assert!(err.to_string().contains("未知 SSH 算法"), "{err}");
        // ECDSA / RSA：当前构建未启用 feature → 明确错误而非 panic
        //（启用 feature 后此断言将失效，届时由收口审查更新）。
        // feature 已启用：三算法都应成功（生成含随机性，仅断言不报错）。
        assert!(generate_ssh_keypair("ecdsa-p256", "").is_ok());
        assert!(generate_ssh_keypair("rsa-4096", "").is_ok());
    }
}
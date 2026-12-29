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

/// EFF large 词表词数（供上层估算熵值，免直接依赖 `diceware_wordlists`）。
pub fn eff_wordlist_len() -> usize {
    eff_long().len()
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

/// 从自定义词表随机抽取助记词（Wave C P2-10）。
///
/// `words` 为空或 `count == 0` 返回空串；`capitalize` 时首字母大写。
pub fn generate_passphrase_from_words(
    words: &[String],
    count: usize,
    sep: &str,
    capitalize: bool,
) -> String {
    if words.is_empty() || count == 0 {
        return String::new();
    }
    let mut rng = rand::rng();
    let mut picked: Vec<String> = Vec::with_capacity(count);
    for _ in 0..count {
        let index = rng.random_range(0..words.len());
        let word = words[index].as_str();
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
    /// 子域寻址模式（Wave C P2-7）：`{word_or_local}@{sub}.{domain}`。
    EmailSubdomain {
        /// 主域名（必填）。
        domain: String,
        /// 本地部前缀（空串时随机生成 `词+2位数字`）。
        local_prefix: String,
        /// 子域标签（清洗为 ASCII 小写字母/数字/连字符；空串时随机词）。
        tag: String,
    },
}

/// 清洗 DNS 子域标签：转为 ASCII 小写字母/数字/连字符，合并重复 `-`，
/// 去掉首尾 `-`，并截断到 63 字符（RFC 1035 单标签上限）。
pub fn sanitize_subdomain_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(63));
    let mut last_dash = false;
    for ch in raw.chars() {
        if out.len() >= 63 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == '-' || ch == '_' || ch == '.' || ch.is_whitespace())
            && !out.is_empty()
            && !last_dash
        {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_matches('-').to_owned()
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
        UsernameScheme::EmailSubdomain {
            domain,
            local_prefix,
            tag,
        } => {
            let domain = domain.trim().trim_start_matches('.');
            if domain.is_empty() {
                return Err(CoreError::other("子域寻址模式需要填写域名"));
            }
            let local = if local_prefix.trim().is_empty() {
                let word = generate_passphrase(1, "", false);
                let suffix = generate_pin(2, false)?;
                format!("{word}{suffix}")
            } else {
                local_prefix.trim().to_owned()
            };
            let clean_tag = sanitize_subdomain_label(tag);
            let sub = if clean_tag.is_empty() {
                generate_passphrase(1, "", false)
            } else {
                clean_tag
            };
            Ok(format!("{local}@{sub}.{domain}"))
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
        UsernameScheme::EmailAlias { .. } | UsernameScheme::EmailSubdomain { .. } => 0.0,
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
///
/// 内置 SHA-256 指纹缓存（上限 16,384 条，内存不存明文密码），
/// 避免大库重复安全体检时反复重跑 zxcvbn 阻塞线程。
pub fn zxcvbn_score(password: &str) -> u8 {
    use sha2::Digest as _;
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    const MAX_CACHE: usize = 16_384;
    if password.is_empty() {
        return 0;
    }
    static CACHE: OnceLock<Mutex<HashMap<[u8; 32], u8>>> = OnceLock::new();
    let digest: [u8; 32] = sha2::Sha256::digest(password.as_bytes()).into();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(&score) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&digest) {
        return score;
    }
    let score = u8::from(zxcvbn::zxcvbn(password, &[]).score());
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_CACHE {
        guard.clear();
    }
    guard.insert(digest, score);
    score
}

#[cfg(test)]
#[path = "generator_tests.rs"]
mod tests;

#[cfg(test)]
mod wave_c_tests {
    use super::*;

    #[test]
    fn passphrase_from_custom_words() {
        let list = vec!["alpha".into(), "beta".into(), "gamma".into()];
        let out = generate_passphrase_from_words(&list, 4, ".", true);
        let parts: Vec<&str> = out.split('.').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts.iter().all(|p| ["Alpha", "Beta", "Gamma"].contains(p)));
        assert!(generate_passphrase_from_words(&[], 4, "-", false).is_empty());
        assert!(generate_passphrase_from_words(&list, 0, "-", false).is_empty());
    }

    #[test]
    fn sanitize_subdomain_label_rules() {
        assert_eq!(sanitize_subdomain_label("Shop_App! 2026"), "shop-app-2026");
        assert_eq!(sanitize_subdomain_label("  --Foo..Bar-- "), "foo-bar");
        assert_eq!(sanitize_subdomain_label("中文!!!"), "");
        assert_eq!(sanitize_subdomain_label(&"A".repeat(80)).len(), 63);
    }

    #[test]
    fn email_subdomain_fixed_and_random() {
        let fixed = generate_username(&UsernameScheme::EmailSubdomain {
            domain: "example.com".into(),
            local_prefix: "alice".into(),
            tag: "My_Shop!".into(),
        })
        .expect("应成功");
        assert_eq!(fixed, "alice@my-shop.example.com");

        let random = generate_username(&UsernameScheme::EmailSubdomain {
            domain: ".example.com".into(),
            local_prefix: String::new(),
            tag: "---".into(),
        })
        .expect("应成功");
        let (local, host) = random.split_once('@').expect("应含 @");
        assert!(host.ends_with(".example.com"), "host: {host}");
        let sub = host.strip_suffix(".example.com").expect("sub");
        assert!(!sub.is_empty() && sub.chars().all(|c| c.is_ascii_lowercase()));
        assert_eq!(
            local.chars().rev().take(2).filter(|c| c.is_ascii_digit()).count(),
            2
        );

        let scheme_empty = UsernameScheme::EmailSubdomain {
            domain: " ".into(),
            local_prefix: "a".into(),
            tag: "b".into(),
        };
        assert!(generate_username(&scheme_empty).is_err());
        assert_eq!(username_entropy_bits(&scheme_empty), 0.0);
    }
}
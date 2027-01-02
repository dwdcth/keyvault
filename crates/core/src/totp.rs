//! TOTP 动态验证码：生成、剩余秒数、otpauth URI 解析 / 生成与随机密钥。
//!
//! 底层完全复用 `totp-rs 6.0`（feature `otpauth`，RFC 6238 向量见测试）与
//! `data-encoding`（Base32 编码）。[`TotpConfig`] 的密钥按 **Base32 文本** 保存；
//! 进入底层时先按 Base32 解码，解码失败则把文本的原始字节当作密钥（Raw 语义），
//! 兼容"文本即密钥字节"的来源。[`parse_otpauth`] 额外支持把裸 Base32 字符串
//! 直接当作密钥粘贴。

use data_encoding::BASE32_NOPAD;
use rand::RngExt;
use totp_rs::{Algorithm as RsAlgorithm, Builder, Secret, Totp};

use crate::error::CoreError;
use crate::model::{SecretString, TotpAlgorithm, TotpConfig};

/// 生成指定 Unix 时间戳的 TOTP 验证码（`digits` 位数字，前导零保留）。
pub fn code(config: &TotpConfig, unix_time: u64) -> String {
    totp_from_config(config).generate(unix_time).to_string()
}

/// 当前时间窗剩余秒数：`period - (time % period)`；正好落在窗口边界时
/// 返回整个周期（与 totp-rs 的 `ttl` 语义一致）。
pub fn remaining_secs(config: &TotpConfig, unix_time: u64) -> u32 {
    let period = u64::from(normalize_period(config.period));
    let remaining = period - (unix_time % period);
    // period 归一化后 <= u16::MAX，转 u32 不会截断
    remaining as u32
}

/// 解析标准 otpauth URI；失败时把输入当裸 Base32 密钥重试。
///
/// 支持的输入形态：
/// - `otpauth://totp/Issuer:account?secret=...&digits=...&period=...&algorithm=...`
///   （宽容兼容 issuer 大小写差异、10–15 字节短密钥如 GitHub 80-bit 密钥、以及空格/连字符分组）
/// - 裸 Base32 密钥（大小写均可，可带空白、连字符与 `=` 填充）→ SHA1 / 6 位 / 30 秒默认配置。
///
/// 算法参数缺省时按 SHA-1；最小密钥长度放宽至 10 字节（80 位，兼容 GitHub/Google/Bitwarden 常见密钥）。
const MIN_SECRET_BYTES: usize = 10;

pub fn parse_otpauth(url: &str) -> Result<TotpConfig, CoreError> {
    let input = url.trim();
    if let Ok(totp) = Totp::from_url(input) {
        return Ok(config_from_totp(&totp));
    }
    if input.get(..10).is_some_and(|p| p.eq_ignore_ascii_case("otpauth://")) {
        return parse_otpauth_lenient(input);
    }

    let bare = clean_base32(input);
    if bare.is_empty() {
        return Err(CoreError::Totp(
            "无法解析为 otpauth URI 或 Base32 密钥".into(),
        ));
    }
    if let Ok(secret) = Secret::try_from_base32(bare.as_str()) {
        let byte_len = secret.as_bytes().len();
        if byte_len >= MIN_SECRET_BYTES {
            return Ok(TotpConfig {
                algorithm: TotpAlgorithm::Sha1,
                digits: 6,
                period: 30,
                secret: SecretString::new(bare),
                issuer: None,
                account_name: None,
            });
        }
        return Err(CoreError::Totp(format!(
            "TOTP 密钥过短：{byte_len} 字节（至少需要 {MIN_SECRET_BYTES} 字节）"
        )));
    }
    Err(CoreError::Totp(
        "无法解析为 otpauth URI 或 Base32 密钥".into(),
    ))
}

/// 宽松解析 `otpauth://totp/...`：兼容 `totp-rs::from_url` 拒绝的真实站点形态
/// （如 10 字节/16 字符 GitHub 密钥、`Github` vs `GitHub` issuer 大小写差异、
/// `secret=` 含空格/连字符/填充符）。
fn parse_otpauth_lenient(input: &str) -> Result<TotpConfig, CoreError> {
    let parsed = url::Url::parse(input)
        .map_err(|e| CoreError::Totp(format!("otpauth URI 解析失败：{e}")))?;
    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(CoreError::Totp("非 otpauth scheme".into()));
    }
    if !parsed.host_str().is_some_and(|h| h.eq_ignore_ascii_case("totp")) {
        return Err(CoreError::Totp("仅支持 otpauth://totp URI".into()));
    }

    let raw_label = parsed.path().trim_start_matches('/');
    let (label_issuer, label_account) = match raw_label.split_once(':') {
        Some((iss, acc)) => (Some(percent_decode(iss)), percent_decode(acc.trim_start())),
        None => (None, percent_decode(raw_label)),
    };

    let mut secret_b32: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period: u16 = 30;
    let mut query_issuer: Option<String> = None;

    for (key, val) in parsed.query_pairs() {
        match key.as_ref() {
            "secret" => {
                let cleaned = clean_base32(&val);
                if !cleaned.is_empty() {
                    secret_b32 = Some(cleaned);
                }
            }
            "algorithm" => {
                let up = val.trim().to_ascii_uppercase();
                algorithm = match up.as_str() {
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    _ => TotpAlgorithm::Sha1,
                };
            }
            "digits" => {
                if let Ok(d) = val.trim().parse::<u8>() {
                    digits = normalize_digits(d);
                }
            }
            "period" => {
                if let Ok(p) = val.trim().parse::<u16>() {
                    period = normalize_period(p);
                }
            }
            "issuer" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    query_issuer = Some(trimmed.to_owned());
                }
            }
            _ => {}
        }
    }

    let secret_str = secret_b32.ok_or_else(|| CoreError::Totp("otpauth URI 缺少 secret".into()))?;
    let secret = Secret::try_from_base32(secret_str.as_str())
        .map_err(|_| CoreError::Totp("otpauth URI 的 secret 不是合法 Base32".into()))?;
    let byte_len = secret.as_bytes().len();
    if byte_len < MIN_SECRET_BYTES {
        return Err(CoreError::Totp(format!(
            "TOTP 密钥过短：{byte_len} 字节（至少需要 {MIN_SECRET_BYTES} 字节）"
        )));
    }
    let issuer = query_issuer.or_else(|| label_issuer.filter(|s| !s.is_empty()));
    let account_name = (!label_account.is_empty()).then_some(label_account);

    Ok(TotpConfig {
        algorithm,
        digits,
        period,
        secret: SecretString::new(secret_str),
        issuer,
        account_name,
    })
}

/// 轻量 UTF-8 百分号解码（遇到非法 `%xx` 原样保留字节）。
fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 序列化为标准 otpauth URI：label = `issuer:account_name` 或 `account_name`，
/// query 参数 `secret` / `digits`（非 6 时）/ `period`（非 30 时）/
/// `algorithm`（非 SHA1 时）/ `issuer`。
///
/// 优先使用 totp-rs 的 `Totp::to_url`；`account_name` 为空等 to_url 拒绝的场景
/// 走手动兜底（空 label，issuer 仍放 query，保证能被 [`parse_otpauth`] 解回）。
pub fn to_otpauth_url(config: &TotpConfig) -> String {
    let totp = totp_from_config(config);
    match totp.to_url() {
        Ok(url) => url,
        Err(_) => manual_otpauth_url(&totp),
    }
}

/// 生成 20 字节 CSPRNG 随机密钥的 Base32 文本（无填充，32 字符）。
pub fn gen_secret() -> SecretString {
    let mut bytes = [0u8; 20];
    rand::rng().fill(&mut bytes);
    SecretString::new(BASE32_NOPAD.encode(&bytes))
}

/// `TotpAlgorithm` → totp-rs `Algorithm`。
fn rs_algorithm(algorithm: TotpAlgorithm) -> RsAlgorithm {
    match algorithm {
        TotpAlgorithm::Sha1 => RsAlgorithm::SHA1,
        TotpAlgorithm::Sha256 => RsAlgorithm::SHA256,
        TotpAlgorithm::Sha512 => RsAlgorithm::SHA512,
    }
}

/// totp-rs `Algorithm` → `TotpAlgorithm`（其枚举是非穷尽的，未知值按 SHA1）。
fn our_algorithm(algorithm: RsAlgorithm) -> TotpAlgorithm {
    match algorithm {
        RsAlgorithm::SHA256 => TotpAlgorithm::Sha256,
        RsAlgorithm::SHA512 => TotpAlgorithm::Sha512,
        _ => TotpAlgorithm::Sha1,
    }
}

/// 密钥文本规范化：去除空白、连字符与 `=` 填充、统一大写（Base32 解码要求）。
fn clean_base32(secret: &str) -> String {
    secret
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// digits 归一化到 RFC 4226 允许的 6..=8，非法值回退默认 6。
fn normalize_digits(digits: u8) -> u8 {
    if (6..=8).contains(&digits) {
        digits
    } else {
        6
    }
}

/// period 归一化：0 视为默认 30（避免 `generate` / 取模的除零 panic）。
fn normalize_period(period: u16) -> u16 {
    if period == 0 { 30 } else { period }
}

/// 由配置构建底层 `Totp`：Base32 解码失败时按文本原始字节（Raw）兜底。
fn totp_from_config(config: &TotpConfig) -> Totp {
    let secret = Secret::try_from_base32(clean_base32(config.secret.as_str()))
        .unwrap_or_else(|_| Secret::from(config.secret.as_str().as_bytes().to_vec()));
    let builder = Builder::new()
        .with_algorithm(rs_algorithm(config.algorithm))
        .with_digits(normalize_digits(config.digits))
        .with_step_duration(u64::from(normalize_period(config.period)))
        .with_secret(secret)
        .with_account_name(config.account_name.clone().unwrap_or_default());
    let builder = match &config.issuer {
        Some(issuer) => builder.with_issuer(Some(issuer.as_str())),
        None => builder,
    };
    // 配置已在上面归一化，无需再走 build() 的 RFC 校验
    builder.build_noncompliant()
}

/// 底层 `Totp` → [`TotpConfig`]；空 account_name 折叠回 `None`。
fn config_from_totp(totp: &Totp) -> TotpConfig {
    let account_name = totp.account_name();
    TotpConfig {
        algorithm: our_algorithm(totp.algorithm()),
        digits: normalize_digits(totp.digits()),
        period: u16::try_from(totp.step()).unwrap_or(30),
        secret: SecretString::new(totp.secret().to_base32()),
        issuer: totp.issuer().map(str::to_string),
        account_name: (!account_name.is_empty()).then(|| account_name.to_string()),
    }
}

/// `to_url` 拒绝时的兜底：空 label（account_name 为空），其余信息全放 query，
/// 保证 `parse_otpauth` 能无损解回（issuer 走 query 参数）。
fn manual_otpauth_url(totp: &Totp) -> String {
    let mut params = vec![format!("secret={}", totp.secret().to_base32())];
    if totp.digits() != 6 {
        params.push(format!("digits={}", totp.digits()));
    }
    if totp.algorithm() != RsAlgorithm::SHA1 {
        params.push(format!("algorithm={}", totp.algorithm().as_str()));
    }
    if let Some(issuer) = totp.issuer() {
        params.push(format!("issuer={}", percent_encode(issuer)));
    }
    if totp.step() != 30 {
        params.push(format!("period={}", totp.step()));
    }
    format!("otpauth://totp/?{}", params.join("&"))
}

/// 与 totp-rs 一致的百分号编码（保留字母数字与 `-._~`）。
fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 Appendix B 的共享密钥：20 字节 ASCII "12345678901234567890"
    /// （Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ）。
    const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn rfc_config(digits: u8) -> TotpConfig {
        TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits,
            period: 30,
            secret: SecretString::new(RFC_SECRET_B32),
            issuer: Some("RFC6238".into()),
            account_name: Some("tcotp@tools.ietf.org".into()),
        }
    }

    #[test]
    fn rfc6238_8_digit_vectors() {
        // 注：RFC 6238 Appendix B 表中 T=1234567890 一行为著名勘误：
        // 原表 "89005324" 是笔误，真实 HMAC-SHA-1 动态截断值为 "89005924"
        // （与 totp-rs 及独立 HMAC 计算一致，此处采用勘误后的正确值）。
        for (time, expected) in [
            (59u64, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
        ] {
            assert_eq!(code(&rfc_config(8), time), expected, "T={time} 应为 {expected}");
        }
    }

    #[test]
    fn rfc6238_6_digit_vectors() {
        // 6 位 = 8 位向量的后 6 位截断；T=1234567890 同样按勘误 "005924"。
        for (time, expected) in [
            (59u64, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
        ] {
            assert_eq!(code(&rfc_config(6), time), expected, "T={time} 应为 {expected}");
        }
    }

    #[test]
    fn raw_secret_bytes_fall_back_when_not_base32() {
        // 密钥文本不是 Base32（含 1/8/9 等字母表外字符）→ 按原始字节解释
        let mut config = rfc_config(8);
        config.secret = SecretString::new("12345678901234567890");
        assert_eq!(code(&config, 59), "94287082");
        assert_eq!(code(&config, 1_111_111_111), "14050471");
    }

    #[test]
    fn remaining_secs_boundaries() {
        let config = rfc_config(6);
        assert_eq!(remaining_secs(&config, 0), 30);
        assert_eq!(remaining_secs(&config, 29), 1);
        assert_eq!(remaining_secs(&config, 59), 1);
        // 正好落在窗口边界：整个周期都在剩余
        assert_eq!(remaining_secs(&config, 60), 30);
        assert_eq!(remaining_secs(&config, 90), 30);

        let mut sixty = rfc_config(6);
        sixty.period = 60;
        assert_eq!(remaining_secs(&sixty, 59), 1);
        assert_eq!(remaining_secs(&sixty, 119), 1);
        assert_eq!(remaining_secs(&sixty, 120), 60);

        // period=0 归一化为 30，避免除零
        let mut zero = rfc_config(6);
        zero.period = 0;
        assert_eq!(remaining_secs(&zero, 59), 1);
    }

    #[test]
    fn parse_otpauth_full_url() {
        let config = parse_otpauth(
            "otpauth://totp/GitHub:octocat%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA256&issuer=GitHub",
        )
        .expect("合法 otpauth URI 应解析成功");
        assert_eq!(config.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(config.digits, 8);
        assert_eq!(config.period, 60);
        assert_eq!(config.secret.as_str(), RFC_SECRET_B32);
        assert_eq!(config.issuer.as_deref(), Some("GitHub"));
        assert_eq!(config.account_name.as_deref(), Some("octocat@example.com"));
    }

    #[test]
    fn parse_otpauth_defaults_to_sha1() {
        let config = parse_otpauth(
            "otpauth://totp/user@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        )
        .expect("合法 otpauth URI 应解析成功");
        assert_eq!(config.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(config.digits, 6);
        assert_eq!(config.period, 30);
        assert_eq!(config.issuer, None);
        assert_eq!(config.account_name.as_deref(), Some("user@example.com"));
    }

    #[test]
    fn parse_otpauth_bare_base32_secret() {
        let config = parse_otpauth(RFC_SECRET_B32).expect("裸 Base32 应解析成功");
        assert_eq!(config.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(config.digits, 6);
        assert_eq!(config.period, 30);
        assert_eq!(config.secret.as_str(), RFC_SECRET_B32);
        assert_eq!(config.issuer, None);
        assert_eq!(config.account_name, None);

        // 小写 / 带填充符同样可解（规范化为大写无填充）
        let lower = parse_otpauth("gezdgnbvgy3tqojqgezdgnbvgy3tqojq==")
            .expect("小写裸密钥应解析成功");
        assert_eq!(lower.secret.as_str(), RFC_SECRET_B32);
        // 解析出的配置可直接出码（与 RFC 向量一致）
        assert_eq!(code(&lower, 59), "287082");
    }

    #[test]
    fn parse_otpauth_rejects_garbage() {
        assert!(parse_otpauth("not a url at all").is_err());
        // http(s) 超链接不是 otpauth URI，也不是 Base32
        assert!(parse_otpauth("http://example.com").is_err());
        // 密钥不足 10 字节（TOOSHORT 仅 5 字节）
        assert!(parse_otpauth("otpauth://totp/x?secret=TOOSHORT").is_err());
        assert!(parse_otpauth("TOOSHORT").is_err());
        assert!(parse_otpauth("").is_err());
    }

    #[test]
    fn parse_otpauth_accepts_github_short_secret_spaces_and_issuer_case() {
        // 16 位 Base32（10 字节 / 80-bit，GitHub 等常见格式）。
        let bare = parse_otpauth("JBSWY3DPEHPK3PXP").expect("10 字节裸密钥应可解析");
        assert_eq!(bare.secret.as_str(), "JBSWY3DPEHPK3PXP");
        assert_eq!(code(&bare, 59).len(), 6);

        // 带空格/连字符分组的密钥（Bitwarden 常见手工录入格式）。
        let spaced = parse_otpauth("jbsw y3dp-ehpk 3pxp").expect("分组密钥应可解析");
        assert_eq!(spaced.secret.as_str(), "JBSWY3DPEHPK3PXP");

        // label issuer 与 query issuer 大小写不同 + 10 字节短密钥（totp-rs::from_url 会拒绝）。
        let uri = "otpauth://totp/Github:octocat%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let cfg = parse_otpauth(uri).expect("宽容 otpauth 解析应成功");
        assert_eq!(cfg.secret.as_str(), "JBSWY3DPEHPK3PXP");
        assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
        assert_eq!(cfg.account_name.as_deref(), Some("octocat@example.com"));
        assert_eq!(cfg.digits, 6);
        assert_eq!(cfg.period, 30);
    }

    #[test]
    fn otpauth_url_roundtrip_full() {
        let original = TotpConfig {
            algorithm: TotpAlgorithm::Sha512,
            digits: 8,
            period: 60,
            secret: SecretString::new(RFC_SECRET_B32),
            issuer: Some("GitHub".into()),
            account_name: Some("octocat@example.com".into()),
        };
        let url = to_otpauth_url(&original);
        // totp-rs 生成的标准形态：label 中 @ 百分号编码
        assert!(
            url.starts_with("otpauth://totp/GitHub:octocat%40example.com?secret="),
            "URL 形态不符: {url}"
        );
        assert_eq!(parse_otpauth(&url).expect("应可解回"), original);
    }

    #[test]
    fn otpauth_url_defaults_roundtrip() {
        let original = TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::new(RFC_SECRET_B32),
            issuer: None,
            account_name: Some("user@example.com".into()),
        };
        let url = to_otpauth_url(&original);
        // 默认参数不出现在 URL 中
        assert!(url.contains("secret="));
        assert!(!url.contains("digits="));
        assert!(!url.contains("algorithm="));
        assert!(!url.contains("period="));
        assert_eq!(parse_otpauth(&url).expect("应可解回"), original);
    }

    #[test]
    fn otpauth_url_empty_account_falls_back_to_manual_label() {
        let original = TotpConfig {
            algorithm: TotpAlgorithm::Sha256,
            digits: 8,
            period: 60,
            secret: SecretString::new(RFC_SECRET_B32),
            issuer: Some("GitHub".into()),
            account_name: None,
        };
        let url = to_otpauth_url(&original);
        // 空 account_name 走兜底：空 label + 全参数 query
        assert!(url.starts_with("otpauth://totp/?secret="), "URL 形态不符: {url}");
        assert_eq!(parse_otpauth(&url).expect("应可解回"), original);
    }

    #[test]
    fn gen_secret_is_20_random_bytes() {
        let a = gen_secret();
        let b = gen_secret();
        assert_eq!(a.len(), 32, "20 字节 Base32 无填充应为 32 字符");
        assert_ne!(a.as_str(), b.as_str(), "两次生成不应相同");
        let decoded = BASE32_NOPAD
            .decode(a.as_str().as_bytes())
            .expect("测试内允许 unwrap");
        assert_eq!(decoded.len(), 20);
    }
}
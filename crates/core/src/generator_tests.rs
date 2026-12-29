//! `core::generator` 单元测试（拆分自 `generator.rs` 以满足 800 行红线）。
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
    let full = PasswordOptions {
        exclude_ambiguous: false,
        ..Default::default()
    };
    assert!((password_entropy_bits(&full) - 20.0 * 94f64.log2()).abs() < 1e-9);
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
        assert!(chars.all(|c| c.is_lowercase()), "其余应为小写: {part}");
    }
    let plain = generate_passphrase(3, ".", false);
    assert_eq!(plain.split('.').count(), 3);
    assert!(plain.chars().all(|c| c.is_lowercase() || c == '.'));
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
    assert_eq!(generate_pin(11, false).expect("生成失败").len(), 11);
}

#[test]
fn ed25519_keypair_roundtrip() {
    let pair = generate_ed25519_keypair("test@example.com").expect("生成失败");
    assert_eq!(pair.key_type, "ssh-ed25519");
    assert!(pair.public_key.starts_with("ssh-ed25519 "));
    assert!(pair.private_key.as_str().starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(pair.fingerprint.starts_with("SHA256:"));
    assert!(!format!("{pair:?}").contains("BEGIN OPENSSH PRIVATE KEY"));

    let parsed = PrivateKey::from_openssh(pair.private_key.as_str().as_bytes()).expect("解析失败");
    assert_eq!(
        parsed.to_openssh(LineEnding::LF).expect("编码失败").as_str(),
        pair.private_key.as_str()
    );
    assert_eq!(parsed.public_key().to_openssh().expect("编码失败"), pair.public_key);
    assert_eq!(parsed.fingerprint(HashAlg::Sha256).to_string(), pair.fingerprint);
    assert_eq!(parsed.comment().as_str().expect("注释应为 UTF-8"), "test@example.com");
}

#[test]
fn alias_email_format() {
    assert_eq!(alias_email("banshan", "example.com", "shop"), "banshan+shop@example.com");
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
    assert!(zxcvbn_score("123456") <= 2);
    assert!(zxcvbn_score("x7$Kq9#2mLvZTRp4") >= 3);
    assert_eq!(zxcvbn_score(""), 0);
    // 二次命中缓存应返回一致分数。
    assert_eq!(zxcvbn_score("123456"), zxcvbn_score("123456"));
}

#[test]
fn username_words_scheme_shape_and_bounds() {
    let value = generate_username(&UsernameScheme::Words {
        count: 2,
        sep: ".".into(),
        digits: 2,
    })
    .expect("生成失败");
    let (words, digits) = value.split_at(value.len() - 2);
    assert_eq!(words.split('.').count(), 2);
    assert!(digits.bytes().all(|b| b.is_ascii_digit()));
    assert!(words.chars().all(|c| c.is_lowercase() || c == '.'));
    assert!(generate_username(&UsernameScheme::Words { count: 0, sep: String::new(), digits: 0 }).is_err());
    assert!(generate_username(&UsernameScheme::Words { count: 9, sep: String::new(), digits: 0 }).is_err());
    assert!(generate_username(&UsernameScheme::Words { count: 1, sep: String::new(), digits: 5 }).is_err());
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
    assert!(value.chars().next().expect("非空").is_ascii_lowercase());
    assert!(value.chars().all(|c| c.is_ascii_alphanumeric()));
    let rc = |len| UsernameScheme::RandomChars { length: len, upper: false, digits: false };
    assert!(generate_username(&rc(3)).is_err());
    assert_eq!(generate_username(&rc(4)).expect("4 位合法").chars().count(), 4);
    assert!(generate_username(&rc(65)).is_err());
}

#[test]
fn username_email_alias_plus_and_catch_all() {
    let plus = generate_username(&UsernameScheme::EmailAlias {
        local: "banshan".into(),
        domain: "example.com".into(),
        tag: "shop".into(),
        catch_all: false,
    })
    .expect("生成失败");
    assert_eq!(plus, "banshan+shop@example.com");
    let catch_all = generate_username(&UsernameScheme::EmailAlias {
        local: String::new(),
        domain: "mydomain.test".into(),
        tag: String::new(),
        catch_all: true,
    })
    .expect("生成失败");
    let (local, domain) = catch_all.split_once('@').expect("应含 @");
    assert_eq!(domain, "mydomain.test");
    assert_eq!(local.chars().rev().take(2).filter(|c| c.is_ascii_digit()).count(), 2);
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
    let zero_len = UsernameScheme::RandomChars { length: 0, upper: true, digits: true };
    assert_eq!(username_entropy_bits(&zero_len), 0.0);
}

#[test]
fn ssh_algorithm_dispatch_and_unknown() {
    let pair = generate_ssh_keypair("ed25519", "t@h").expect("生成失败");
    assert_eq!(pair.key_type, "ssh-ed25519");
    let alias = generate_ssh_keypair("SSH-Ed25519 ", "").expect("生成失败");
    assert_eq!(alias.key_type, "ssh-ed25519");
    let err = generate_ssh_keypair("dsa", "").expect_err("未知算法应报错");
    assert!(err.to_string().contains("未知 SSH 算法"), "{err}");
    assert!(generate_ssh_keypair("ecdsa-p256", "").is_ok());
    assert!(generate_ssh_keypair("rsa-4096", "").is_ok());
}

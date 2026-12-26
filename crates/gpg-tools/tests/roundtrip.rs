//! 全往返集成测试（纯内存、纯 rPGP）：generate → 指纹一致 → sign →
//! verify → 篡改失败 → encrypt → decrypt → 明文相等 → Armor 再导入指纹
//! 不变；另覆盖带口令生成 / 错误口令 / 多收件人 / 收件人不符。
//!
//! 不 spawn 外部 gpg 进程、不读网络、不落盘。

use keyvault_gpg_tools::{
    decrypt_bytes, decrypt_text, encrypt_bytes, encrypt_text, fingerprint_of_public, generate,
    sign_text, user_id_of_public, verify_text, GpgError,
};
use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::types::KeyDetails;

const ALICE: &str = "Alice <alice@example.com>";
const BOB: &str = "Bob <bob@example.com>";
const CAROL: &str = "Carol <carol@example.com>";
const SECRET_TEXT: &str = "KeyVault Wave 2 往返测试：hello 世界！\nsecond line\n";

/// Armor 再导入（`Deserializable::from_string`）：指纹不变、绑定自检通过。
#[test]
fn generate_then_reimport_keeps_fingerprint() {
    let pair = generate(ALICE, None).expect("generate");

    // 结构字段
    assert_eq!(pair.key_type, "ed25519");
    assert_eq!(pair.user_id, ALICE);
    assert!(pair.armored_public.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    assert!(pair.armored_secret.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"));

    // 指纹：40 位大写 hex，且与 Armor 公钥计算结果一致
    assert_eq!(pair.fingerprint.len(), 40);
    assert!(pair.fingerprint.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()));
    assert_eq!(fingerprint_of_public(&pair.armored_public).expect("fp of public"), pair.fingerprint);
    assert_eq!(user_id_of_public(&pair.armored_public).expect("uid of public"), ALICE);

    // Armor 再导入：公钥 / 私钥解析后主键指纹均不变，绑定签名有效
    let (public, _) = SignedPublicKey::from_string(&pair.armored_public).expect("reimport public");
    public.verify_bindings().expect("public bindings");
    assert_eq!(public.fingerprint().to_string().to_uppercase(), pair.fingerprint);

    let (secret, _) = SignedSecretKey::from_string(&pair.armored_secret).expect("reimport secret");
    secret.verify_bindings().expect("secret bindings");
    assert_eq!(secret.fingerprint().to_string().to_uppercase(), pair.fingerprint);
}

#[test]
fn sign_verify_roundtrip_and_tamper_detection() {
    let alice = generate(ALICE, None).expect("generate alice");
    let bob = generate(BOB, None).expect("generate bob");

    let signature = sign_text(&alice.armored_secret, None, SECRET_TEXT).expect("sign");
    assert!(signature.starts_with("-----BEGIN PGP SIGNATURE-----"));

    verify_text(&alice.armored_public, SECRET_TEXT, &signature).expect("verify");

    // 篡改一字节明文 → 验签失败
    let tampered: String = format!("{}!", SECRET_TEXT);
    let err = verify_text(&alice.armored_public, &tampered, &signature)
        .expect_err("tampered text must fail");
    assert!(matches!(err, GpgError::Verify(_)), "got {err:?}");

    // 密钥不符（拿 Bob 的公钥验 Alice 的签名）→ 验签失败
    let err = verify_text(&bob.armored_public, SECRET_TEXT, &signature)
        .expect_err("wrong key must fail");
    assert!(matches!(err, GpgError::Verify(_)), "got {err:?}");

    // 签名块损坏 → Armor / Verify 类错误
    let broken = format!("{}garbage", &signature[..signature.len() - 16]);
    let err = verify_text(&alice.armored_public, SECRET_TEXT, &broken)
        .expect_err("broken signature must fail");
    assert!(
        matches!(err, GpgError::Armor(_) | GpgError::Verify(_)),
        "got {err:?}"
    );
}

#[test]
fn encrypt_decrypt_roundtrip_without_password() {
    let alice = generate(ALICE, None).expect("generate alice");

    let message = encrypt_text(&[&alice.armored_public], SECRET_TEXT).expect("encrypt");
    assert!(message.contains("-----BEGIN PGP MESSAGE-----"));

    let decrypted = decrypt_text(&alice.armored_secret, None, &message).expect("decrypt");
    assert_eq!(decrypted, SECRET_TEXT);

    // 收件人不符：拿 Bob 的私钥解 Alice 的报文 → 解密失败
    let bob = generate(BOB, None).expect("generate bob");
    let err = decrypt_text(&bob.armored_secret, None, &message)
        .expect_err("wrong recipient must fail");
    assert!(matches!(err, GpgError::Decrypt(_)), "got {err:?}");

    // 空收件人列表 → 加密失败
    let err = encrypt_text(&[], SECRET_TEXT).expect_err("empty recipients must fail");
    assert!(matches!(err, GpgError::Encrypt(_)), "got {err:?}");
}

#[test]
fn password_protected_key_roundtrip() {
    let alice = generate(ALICE, Some("correct horse battery staple")).expect("generate locked");

    // 加密只依赖公钥，与口令无关
    let message = encrypt_text(&[&alice.armored_public], SECRET_TEXT).expect("encrypt");

    // 正确口令解密成功
    let decrypted =
        decrypt_text(&alice.armored_secret, Some("correct horse battery staple"), &message)
            .expect("decrypt with correct password");
    assert_eq!(decrypted, SECRET_TEXT);

    // 错误口令解密失败
    let err = decrypt_text(&alice.armored_secret, Some("wrong password"), &message)
        .expect_err("wrong password must fail");
    assert!(matches!(err, GpgError::Decrypt(_)), "got {err:?}");

    // 带口令私钥签名：正确口令成功、错误口令失败
    let signature = sign_text(&alice.armored_secret, Some("correct horse battery staple"), SECRET_TEXT)
        .expect("sign with password");
    verify_text(&alice.armored_public, SECRET_TEXT, &signature).expect("verify locked key");

    let err = sign_text(&alice.armored_secret, Some("wrong password"), SECRET_TEXT)
        .expect_err("sign with wrong password must fail");
    assert!(matches!(err, GpgError::Sign(_)), "got {err:?}");
}

#[test]
fn multiple_recipients_any_secret_decrypts() {
    let alice = generate(ALICE, None).expect("generate alice");
    let bob = generate(BOB, None).expect("generate bob");
    let carol = generate(CAROL, Some("carol-pass")).expect("generate locked carol");

    let recipients = vec![
        alice.armored_public.as_str(),
        bob.armored_public.as_str(),
        carol.armored_public.as_str(),
    ];
    let message = encrypt_text(&recipients, SECRET_TEXT).expect("encrypt to 3 recipients");
    assert!(message.contains("-----BEGIN PGP MESSAGE-----"));

    let decrypted = decrypt_text(&alice.armored_secret, None, &message).expect("alice decrypts");
    assert_eq!(decrypted, SECRET_TEXT);

    let decrypted = decrypt_text(&bob.armored_secret, None, &message).expect("bob decrypts");
    assert_eq!(decrypted, SECRET_TEXT);

    let decrypted = decrypt_text(&carol.armored_secret, Some("carol-pass"), &message)
        .expect("carol decrypts");
    assert_eq!(decrypted, SECRET_TEXT);

    // 局外人无法解密
    let dave = generate("Dave <dave@example.com>", None).expect("generate dave");
    let err = decrypt_text(&dave.armored_secret, None, &message)
        .expect_err("outsider must not decrypt");
    assert!(matches!(err, GpgError::Decrypt(_)), "got {err:?}");
}

#[test]
fn malformed_armor_inputs_are_rejected() {
    let err = fingerprint_of_public("not an armored key").expect_err("garbage public must fail");
    assert!(matches!(err, GpgError::Key(_)), "got {err:?}");

    let err = sign_text("not an armored secret", None, "text").expect_err("garbage secret");
    assert!(matches!(err, GpgError::Key(_)), "got {err:?}");

    let err = encrypt_text(&["garbage"], "text").expect_err("garbage recipient");
    assert!(matches!(err, GpgError::Key(_)), "got {err:?}");

    let alice = generate(ALICE, None).expect("generate alice");
    let err = decrypt_text(&alice.armored_secret, None, "-----BEGIN PGP MESSAGE-----\nbroken")
        .expect_err("garbage message must fail");
    assert!(matches!(err, GpgError::Decrypt(_)), "got {err:?}");

    let err = generate("   ", None).expect_err("blank user id must fail");
    assert!(matches!(err, GpgError::Key(_)), "got {err:?}");
}

#[test]
fn binary_encrypt_decrypt_roundtrip_and_wrong_password() {
    let alice = generate(ALICE, Some("pass-store-secret")).expect("generate alice");
    let bob = generate(BOB, None).expect("generate bob");

    let binary = encrypt_bytes(&[&alice.armored_public], SECRET_TEXT).expect("encrypt_bytes");
    assert!(!binary.starts_with(b"-----BEGIN"), "output must be binary OpenPGP");

    let plain = decrypt_bytes(&alice.armored_secret, Some("pass-store-secret"), &binary)
        .expect("decrypt_bytes with password");
    assert_eq!(plain, SECRET_TEXT);

    let err = decrypt_bytes(&alice.armored_secret, Some("wrong-pass"), &binary)
        .expect_err("wrong password must fail");
    assert!(matches!(err, GpgError::Decrypt(_)), "got {err:?}");

    let err = decrypt_bytes(&bob.armored_secret, None, &binary)
        .expect_err("wrong recipient must fail");
    assert!(matches!(err, GpgError::Decrypt(_)), "got {err:?}");
}

#[test]
fn decrypt_bytes_falls_back_to_ascii_armor_and_rejects_garbage() {
    let alice = generate(ALICE, None).expect("generate alice");
    let armored = encrypt_text(&[&alice.armored_public], SECRET_TEXT).expect("encrypt_text");

    let plain = decrypt_bytes(&alice.armored_secret, None, armored.as_bytes())
        .expect("armor fallback must succeed");
    assert_eq!(plain, SECRET_TEXT);

    for bad in [&b""[..], &b"not openpgp data"[..]] {
        let err = decrypt_bytes(&alice.armored_secret, None, bad)
            .expect_err("invalid payload must fail");
        assert!(matches!(err, GpgError::Decrypt(_)), "got {err:?}");
    }
}

#[test]
fn decrypt_bytes_rejects_oversized_plaintext_decompression_bomb() {
    let alice = generate(ALICE, None).expect("generate alice");
    // 4 MiB + 128 B 高重复度明文（压缩后远小于 1 MiB），必须被流式读取上限拒绝。
    let huge = "A".repeat(4 * 1024 * 1024 + 128);
    let binary = encrypt_bytes(&[&alice.armored_public], &huge).expect("encrypt huge");
    let err = decrypt_bytes(&alice.armored_secret, None, &binary)
        .expect_err("oversized plaintext must be rejected");
    assert!(matches!(err, GpgError::Decrypt(ref m) if m.contains("上限")), "got {err:?}");
}

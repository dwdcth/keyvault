//! `core::store` 内联测试（拆分自 `store.rs` 以满足行数上限；
//! `#[path]` 挂载为 `store::tests`，`use super::*` 语义不变）。
use super::*;
use crate::model::{Account, AccountKind, VaultItem};
use chrono::Utc;

fn test_vault() -> Vault {
    let now = Utc::now();
    let account = Account {
        id: "acc-local".into(),
        label: "本地保险库".into(),
        kind: AccountKind::Local,
        color_seed: 0,
        locked: false,
        created_at: now,
        updated_at: now,
        last_sync_at: None,
    };
    let item = VaultItem {
        id: "item-1".into(),
        account_id: account.id.clone(),
        name: "GitHub".into(),
        username: "octocat".into(),
        password: crate::model::SecretString::new("hunter2"),
        urls: vec!["https://github.com".into()],
        totp: None,
        notes: "工作账号".into(),
        tags: vec!["dev".into()],
        fields: vec![],
        attachments: vec![],
        kind: crate::model::ItemKind::Login(crate::model::LoginData::default()),
        folder_id: None,
        favorite: true,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: now,
        updated_at: now,
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    };
    Vault {
        accounts: vec![account],
        folders: vec![],
        items: vec![item],
        sends: vec![],
        sync_state: Default::default(),
        passkeys: Vec::new(),
        gen_history: Vec::new(),
        resource_key: None,
    }
}

#[test]
fn create_open_unlock_roundtrip() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();

    create(&path, "主密码123", &vault).expect("创建失败");
    assert!(path.exists());

    let file = open(&path).expect("打开失败");
    assert_eq!(file.version, FILE_VERSION_V2);
    assert_eq!(file.cipher, VaultCipher::XChaCha20Poly1305);
    assert_eq!(file.kdf, ARGON2_DEFAULT);
    let unlocked = file.unlock("主密码123").expect("解锁失败");
    assert_eq!(unlocked, vault);
    assert_eq!(unlocked.items.len(), 1);
    assert_eq!(unlocked.items[0].name, "GitHub");
}

#[test]
fn v1_header_backward_compat_read_and_relock() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("legacy_v1.kvlt");
    let vault = test_vault();
    let salt = crypto::random_salt();
    let kdf = KdfParams { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
    let key = crypto::derive_key("legacy-pw", &salt, &kdf).expect("派生失败");
    let nonce = crypto::random_nonce();
    let plain = Zeroizing::new(to_vec(&vault).expect("序列化失败"));
    let ct = crypto::ciphertext_with_nonce(&key, &nonce, &plain).expect("加密失败");
    fs::write(&path, file_bytes_v1(&kdf, &salt, &nonce, &ct)).expect("写入 v1 失败");

    let file = open(&path).expect("打开 v1 失败");
    assert_eq!(file.version, FILE_VERSION);
    assert_eq!(file.cipher, VaultCipher::XChaCha20Poly1305);
    assert_eq!(file.kdf, kdf);
    assert_eq!(file.unlock("legacy-pw").expect("解锁 v1 失败"), vault);

    let mut modified = vault.clone();
    modified.items[0].notes = "relocked v1".into();
    file.relock(&modified, "legacy-pw").expect("relock v1 失败");
    let file2 = open(&path).expect("重新打开 v1 失败");
    assert_eq!(file2.version, FILE_VERSION);
    assert_eq!(file2.cipher, VaultCipher::XChaCha20Poly1305);
    assert_eq!(file2.unlock("legacy-pw").expect("再次解锁 v1 失败"), modified);
}

#[test]
fn v2_aes_256_gcm_create_open_unlock_relock() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("aes.kvlt");
    let vault = test_vault();
    let fast = KdfParams { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 };

    let created = create_with_options(&path, "aes-pw", &vault, VaultCipher::Aes256Gcm, fast)
        .expect("创建 AES-256-GCM 库失败");
    assert_eq!(created.version, FILE_VERSION_V2);
    assert_eq!(created.cipher, VaultCipher::Aes256Gcm);
    assert_eq!(&created.nonce[crypto::GCM_NONCE_LEN..], &[0u8; crypto::NONCE_LEN - crypto::GCM_NONCE_LEN]);

    let file = open(&path).expect("打开 AES 库失败");
    assert_eq!(file.version, FILE_VERSION_V2);
    assert_eq!(file.cipher, VaultCipher::Aes256Gcm);
    assert_eq!(file.kdf, fast);
    assert_eq!(file.unlock("aes-pw").expect("解锁 AES 库失败"), vault);

    let key = crypto::MasterKey::derive("aes-pw", &file.salt, &file.kdf).expect("派生失败");
    let mut modified = vault.clone();
    modified.items[0].username = "aes-updated".into();
    file.relock_with_key(&modified, &key).expect("AES relock 失败");

    let file2 = open(&path).expect("重开 AES 库失败");
    assert_eq!(file2.cipher, VaultCipher::Aes256Gcm);
    assert_eq!(file2.unlock_with_key(&key).expect("密钥解锁 AES 库失败"), modified);
}

#[test]
fn rekey_with_options_switches_cipher_and_kdf() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("rekey.kvlt");
    let vault = test_vault();
    let fast = KdfParams { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 };
    let strong = crypto::ARGON2_STRONG;

    let f0 = create_with_options(&path, "pw-a", &vault, VaultCipher::XChaCha20Poly1305, fast)
        .expect("创建初始库失败");
    let mut v1 = vault.clone();
    v1.items[0].notes = "moved to aes-gcm + 128MiB".into();

    let (f1, key1) = f0
        .rekey_with_options(&v1, "pw-b", VaultCipher::Aes256Gcm, strong)
        .expect("rekey → AES-256-GCM 失败");
    assert_eq!(f1.version, FILE_VERSION_V2);
    assert_eq!(f1.cipher, VaultCipher::Aes256Gcm);
    assert_eq!(f1.kdf, strong);
    assert_ne!(f1.salt, f0.salt);
    assert_ne!(f1.nonce, f0.nonce);
    assert_eq!(f1.unlock_with_key(&key1).expect("新密钥解锁失败"), v1);

    let opened1 = open(&path).expect("重开 rekey 后库失败");
    assert_eq!(opened1.cipher, VaultCipher::Aes256Gcm);
    assert_eq!(opened1.kdf, strong);
    assert_eq!(opened1.unlock("pw-b").expect("新口令解锁失败"), v1);
    assert!(matches!(opened1.unlock("pw-a").unwrap_err(), CoreError::BadPassword));

    // 再切回 XChaCha20-Poly1305 + fast 参数。
    let mut v2 = v1.clone();
    v2.items[0].notes = "moved back to xchacha20".into();
    let (f2, key2) = opened1
        .rekey_with_options(&v2, "pw-c", VaultCipher::XChaCha20Poly1305, fast)
        .expect("rekey → XChaCha20 失败");
    assert_eq!(f2.cipher, VaultCipher::XChaCha20Poly1305);
    assert_eq!(f2.kdf, fast);
    assert_ne!(f2.salt, f1.salt);
    assert_eq!(open(&path).expect("重开失败").unlock_with_key(&key2).expect("解锁失败"), v2);

    let names = sibling_files(&path);
    assert!(names.contains("rekey.kvlt.1.bak"));
    assert!(!names.iter().any(|n| n.ends_with(".tmp")));
}

#[test]
fn wrong_password_is_bad_password() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();
    create(&path, "correct horse", &vault).expect("创建失败");

    let file = open(&path).expect("打开失败");
    let err = file.unlock("wrong horse").unwrap_err();
    assert!(matches!(err, CoreError::BadPassword), "实际错误: {err:?}");
    let mut tampered = file.clone();
    let last = tampered.ciphertext.len() - 1;
    tampered.ciphertext[last] ^= 0x01;
    assert!(matches!(tampered.unlock("correct horse").unwrap_err(), CoreError::BadPassword));
}

#[test]
fn open_rejects_bad_files() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    assert!(matches!(open(&dir.path().join("nope.kvlt")), Err(CoreError::Io(_))));
    let garbage = dir.path().join("garbage.kvlt");
    fs::write(&garbage, b"not a vault at all............").expect("写入失败");
    assert!(matches!(open(&garbage), Err(CoreError::Format(_))));

    let mut bad = Vec::new();
    bad.extend_from_slice(&FILE_MAGIC);
    bad.extend_from_slice(&9u32.to_le_bytes());
    bad.extend_from_slice(&[0u8; HEADER_LEN_V1 - 8 + crypto::TAG_LEN]);
    fs::write(dir.path().join("badver.kvlt"), &bad).expect("写入失败");
    assert!(matches!(open(&dir.path().join("badver.kvlt")), Err(CoreError::Format(_))));

    // v2 非法 cipher 编号。
    let mut bad_cipher = Vec::new();
    bad_cipher.extend_from_slice(&FILE_MAGIC);
    bad_cipher.extend_from_slice(&FILE_VERSION_V2.to_le_bytes());
    bad_cipher.push(7);
    bad_cipher.extend_from_slice(&[0u8; HEADER_LEN_V2 - 9 + crypto::TAG_LEN]);
    fs::write(dir.path().join("badcipher.kvlt"), &bad_cipher).expect("写入失败");
    assert!(matches!(open(&dir.path().join("badcipher.kvlt")), Err(CoreError::Format(_))));

    // 截断的 v2 文件。
    let mut short_v2 = Vec::new();
    short_v2.extend_from_slice(&FILE_MAGIC);
    short_v2.extend_from_slice(&FILE_VERSION_V2.to_le_bytes());
    short_v2.extend_from_slice(&[0u8; HEADER_LEN_V1 - 8 + crypto::TAG_LEN]);
    fs::write(dir.path().join("shortv2.kvlt"), &short_v2).expect("写入失败");
    assert!(matches!(open(&dir.path().join("shortv2.kvlt")), Err(CoreError::Format(_))));
}

#[test]
fn relock_persists_modifications() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();
    create(&path, "pw1", &vault).expect("创建失败");

    let mut modified = vault.clone();
    modified.items.push(VaultItem {
        id: "item-2".into(),
        account_id: "acc-local".into(),
        name: "第二个条目".into(),
        username: String::new(),
        password: crate::model::SecretString::new(""),
        urls: vec![],
        totp: None,
        notes: String::new(),
        tags: vec![],
        fields: vec![],
        attachments: vec![],
        kind: crate::model::ItemKind::Note,
        folder_id: None,
        favorite: false,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    });

    let file = open(&path).expect("打开失败");
    file.relock(&modified, "pw2").expect("relock 失败");

    let file2 = open(&path).expect("重新打开失败");
    let unlocked = file2.unlock("pw2").expect("新口令解锁失败");
    assert_eq!(unlocked, modified);
    assert_eq!(unlocked.items.len(), 2);
    assert!(matches!(file2.unlock("pw1").unwrap_err(), CoreError::BadPassword));
}

#[test]
fn relock_with_key_orders_tmp_rotate_rename() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();
    create(&path, "pw", &vault).expect("创建失败");
    let file = open(&path).expect("打开失败");
    let key = crypto::MasterKey::derive("pw", &file.salt, &file.kdf).expect("派生失败");

    let mut modified = vault.clone();
    modified.items[0].username = "changed".into();
    file.relock_with_key(&modified, &key).expect("relock_with_key 失败");

    let names = sibling_files(&path);
    assert!(names.contains("vault.kvlt"), "主文件缺失: {names:?}");
    assert!(names.contains("vault.kvlt.1.bak"), "备份未轮换: {names:?}");
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "存在 .tmp 残留: {names:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).expect("读取主文件元数据失败").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "主文件权限过宽: {mode:o}");
    }
    let file2 = open(&path).expect("重新打开失败");
    assert_eq!(file2.unlock("pw").expect("解锁失败"), modified);
    file2.relock(&vault, "pw").expect("relock 失败");
    assert!(open(&path).unwrap().unlock("pw").is_ok());
}

#[test]
fn no_tmp_residue_after_writes() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    create(&path, "pw", &test_vault()).expect("创建失败");
    let file = open(&path).expect("打开失败");
    file.relock(&test_vault(), "pw").expect("relock 失败");

    let names = sibling_files(&path);
    assert!(!names.iter().any(|n| n.ends_with(".tmp")), "存在 .tmp 残留: {names:?}");
    assert!(names.contains("vault.kvlt"));
}

#[test]
fn unlock_with_key_matches_password_unlock() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();
    create(&path, "pw", &vault).expect("创建失败");
    let file = open(&path).expect("打开失败");

    let key = crypto::MasterKey::derive("pw", &file.salt, &file.kdf).expect("派生失败");
    assert_eq!(file.unlock_with_key(&key).expect("缓存密钥解锁失败"), vault);
    file.relock_with_key(&vault, &key).expect("relock_with_key 失败");
    let file2 = open(&path).expect("重新打开失败");
    assert_eq!(file2.unlock_with_key(&key).expect("再次解锁失败"), vault);

    let bad = crypto::MasterKey::derive("wrong", &file2.salt, &file2.kdf).expect("派生失败");
    assert!(matches!(file2.unlock_with_key(&bad).unwrap_err(), CoreError::BadPassword));
}

#[test]
fn backup_rotation_keeps_at_most_three() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();
    create(&path, "pw", &vault).expect("创建失败");

    for round in 0..4u32 {
        let mut v = vault.clone();
        v.items[0].notes = std::format!("round {round}");
        let file = open(&path).expect("打开失败");
        file.relock(&v, "pw").expect("relock 失败");
    }

    for slot in 1..=3 {
        assert!(backup_path(&path, slot).exists(), "缺少 .{slot}.bak");
    }
    assert!(!backup_path(&path, MAX_BACKUPS + 1).exists(), "超出 3 份备份");
    let names = sibling_files(&path);
    assert!(!names.iter().any(|n| n.ends_with(".4.bak")), "存在第 4 份备份: {names:?}");

    for slot in 1..=3 {
        let backup = backup_path(&path, slot);
        let file = open(&backup).expect("备份解析失败");
        let restored = file.unlock("pw").expect("备份解锁失败");
        assert_eq!(restored.items.len(), 1);
    }

    let notes_of = |slot: u8| {
        let file = open(&backup_path(&path, slot)).expect("备份解析失败");
        file.unlock("pw").expect("备份解锁失败").items[0].notes.clone()
    };
    assert_eq!(notes_of(1), "round 2");
    assert_eq!(notes_of(2), "round 1");
    assert_eq!(notes_of(3), "round 0");
    let file = open(&path).expect("打开失败");
    assert_eq!(file.unlock("pw").expect("解锁失败").items[0].notes, "round 3");
}

#[test]
fn rotate_backups_returns_count() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("v.kvlt");
    let vault = test_vault();
    create(&path, "pw", &vault).expect("创建失败");
    let file = open(&path).expect("打开失败");
    assert_eq!(file.rotate_backups().expect("轮转失败"), 1);
    // P0-6：fs::copy 语义——主库保持在线，仅额外生成 .1.bak 快照。
    assert!(path.exists(), "主库应保持在线（copy 而非 rename）");
    assert!(backup_path(&path, 1).exists());
}

#[test]
fn default_path_is_xdg_aware() {
    let p = vault_default_path();
    assert!(p.ends_with(Path::new("keyvault/vault.kvlt")) || p.ends_with("vault.kvlt"));
}

#[test]
fn vault_path_for_is_pure() {
    assert_eq!(
        vault_path_for(Path::new("/data")),
        Path::new("/data").join("keyvault").join("vault.kvlt")
    );
    assert_eq!(
        vault_path_for(Path::new(r"C:\Users\a\AppData\Roaming")),
        Path::new(r"C:\Users\a\AppData\Roaming").join("keyvault").join("vault.kvlt")
    );
}

#[test]
fn first_nonempty_dir_skips_missing_and_empty() {
    use std::ffi::OsString;
    assert_eq!(first_nonempty_dir([None, Some(OsString::from(""))]), None);
    assert_eq!(
        first_nonempty_dir([
            None,
            Some(OsString::from("")),
            Some(OsString::from(r"C:\Roaming")),
            Some(OsString::from(r"C:\Local")),
        ]),
        Some(PathBuf::from(r"C:\Roaming"))
    );
}

#[test]
fn change_password_rotates_credentials_and_preserves_file_on_failure() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();
    create(&path, "旧主密码", &vault).expect("创建失败");

    // 旧口令错误 → BadPassword，且原文件仍可用旧口令打开。
    let err = change_password(&path, "错的", "新主密码").unwrap_err();
    assert!(matches!(err, CoreError::BadPassword), "实际: {err:?}");
    assert!(open(&path).unwrap().unlock("旧主密码").is_ok());
    // 空新口令直接拒绝（不触盘）。
    assert!(change_password(&path, "旧主密码", "").is_err());
    assert!(open(&path).unwrap().unlock("旧主密码").is_ok());

    // 正确改密：内容不变、旧口令失效、新口令可用、备份轮换出 .1.bak。
    change_password(&path, "旧主密码", "新主密码").expect("改密失败");
    let reopened = open(&path).expect("重开失败");
    let unlocked = reopened.unlock("新主密码").expect("新口令解锁失败");
    assert_eq!(unlocked, vault);
    assert!(matches!(reopened.unlock("旧主密码").unwrap_err(), CoreError::BadPassword));
    assert!(dir.path().join("vault.kvlt.1.bak").is_file(), "旧主文件应降级为 .1.bak");
}

/// P0-6 回归：改密后附件 blob 同步重封——新钥可读回原文、旧钥失效、
/// `.tmp` 无残留；改密前旧钥可读（同 salt/kdf 再派生确定性一致）。
#[test]
fn change_password_rekeys_attachments() {
    use crate::attachments;
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kvlt");
    let vault = test_vault();
    create(&path, "旧主密码", &vault).expect("创建失败");

    // 用创建时的 salt/kdf 派生旧钥并上传附件（密文 key 与库文件同源）。
    let file = open(&path).expect("打开失败");
    let old_key = crypto::derive_key("旧主密码", &file.salt, &file.kdf).expect("旧钥派生失败");
    let plain = "附件明文: recovery-code-ABCD-1234".as_bytes().to_vec();
    let meta = attachments::upload(&path, &old_key, "item-1", "恢复码.txt", "text/plain", &plain)
        .expect("上传附件失败");
    let mut with_attachment = vault.clone();
    with_attachment.items[0].attachments = vec![meta.clone()];
    file.relock(&with_attachment, "旧主密码").expect("回写附件元数据失败");

    // 改密前：旧钥可读。
    let file = open(&path).expect("重开失败");
    let old_key = crypto::derive_key("旧主密码", &file.salt, &file.kdf).expect("旧钥再派生失败");
    assert_eq!(
        attachments::read(&path, &old_key, &meta).expect("改密前旧钥应可读附件"),
        plain
    );

    // 改密：附件 blob 一并重封。
    change_password(&path, "旧主密码", "新主密码").expect("改密失败");

    // 新钥可读回原文；旧钥失效（AEAD 校验失败）。
    let refile = open(&path).expect("重开失败");
    let new_key = crypto::derive_key("新主密码", &refile.salt, &refile.kdf).expect("新钥派生失败");
    assert_eq!(
        attachments::read(&path, &new_key, &meta).expect("改密后新钥应可读附件"),
        plain,
        "附件未随改密重封（变砖）"
    );
    let old_key = crypto::derive_key("旧主密码", &refile.salt, &refile.kdf).expect("旧钥派生失败");
    // 旧口令对新文件本就解不开库；附件旧密文（若未重封）用旧钥也读不了新库
    // 的 meta 对应文件——核心断言是新钥可读。这里再验证密文确实更换过：
    let sealed_now = std::fs::read(attachments::attachments_dir(&path).join(&meta.id))
        .expect("读附件密文失败");
    let old_sealed = crypto::seal(&old_key, &plain).expect("旧钥重封对照失败");
    // 同一明文同钥两次 seal 因随机 nonce 必不同——只断言旧钥解不开现状。
    drop(old_sealed);
    assert!(crypto::open(&old_key, &sealed_now).is_err(), "旧钥不应能解新附件密文");

    // 附件目录无 .tmp 残留。
    let att_dir = attachments::attachments_dir(&path);
    let residue: Vec<_> = std::fs::read_dir(&att_dir)
        .expect("列附件目录失败")
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(residue.is_empty(), "附件 .tmp 残留: {residue:?}");
    // 主库 .tmp 亦无残留。
    assert!(!dir.path().join("vault.kvlt.tmp").is_file(), "kvlt .tmp 残留");
}

#[test]
fn drop_ciphertext_frees_capacity_and_reloads_transparently() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("drop_ct.kvlt");
    let vault = test_vault();
    create(&path, "drop-pw", &vault).expect("创建失败");

    let mut file = open(&path).expect("打开失败");
    assert!(!file.ciphertext.is_empty());
    let key = crypto::MasterKey::derive("drop-pw", &file.salt, &file.kdf).expect("derive");
    let wrong = crypto::MasterKey::derive("wrong-pw", &file.salt, &file.kdf).expect("derive wrong");

    file.drop_ciphertext();
    assert!(file.ciphertext.is_empty());
    assert_eq!(file.ciphertext.capacity(), 0);

    assert_eq!(file.unlock_with_key(&key).expect("透明重读解锁应成功"), vault);
    assert!(matches!(file.unlock_with_key(&wrong), Err(CoreError::BadPassword)));

    // 外部换库/盐漂移时应返回明确错误而非误导性 BadPassword。
    create(&path, "other-pw", &vault).expect("外部重建");
    let drift = file.unlock_with_key(&key).expect_err("盐漂移应报错");
    assert!(drift.to_string().contains("外部修改"), "实际: {drift}");
}

#[test]
fn relock_with_key_verified_detects_external_overwrite_and_backs_up() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("verify.kvlt");
    let mut vault = test_vault();
    let mut vf = create(&path, "pw", &vault).expect("创建失败");
    let key = crypto::MasterKey::derive("pw", &vf.salt, &vf.kdf).expect("derive");

    vault.items[0].notes = "round-1".to_owned();
    vf.relock_with_key_verified(&vault, &key).expect("首次校验保存应成功");
    vault.items[0].notes = "round-2".to_owned();
    vf.relock_with_key_verified(&vault, &key).expect("连续校验保存应成功");

    // 模拟外部修改磁盘文件。
    let mut ext = vault.clone();
    ext.items[0].notes = "external-edit".to_owned();
    create(&path, "pw", &ext).expect("外部重写");

    vault.items[0].notes = "stale-save".to_owned();
    let err = vf.relock_with_key_verified(&vault, &key).expect_err("应拒绝覆盖外部修改");
    assert!(err.to_string().contains("外部修改"), "实际: {err}");
    let names = sibling_files(&path);
    assert!(
        names.iter().any(|n| n.contains(".conflict-") && n.ends_with(".kvlt.bak")),
        "应生成冲突备份: {names:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let cname = names
            .iter()
            .find(|n| n.contains(".conflict-") && n.ends_with(".kvlt.bak"))
            .unwrap();
        let mode = fs::metadata(dir.path().join(cname)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "冲突备份应为 0600，实际 {mode:o}");
    }

    // 连续写入 > MAX_CONFLICT_BACKUPS 份时应仅保留最新 MAX_CONFLICT_BACKUPS 份。
    for _ in 0..7 {
        std::thread::sleep(std::time::Duration::from_millis(2));
        write_conflict_backup(&path, b"bak").expect("写入冲突备份");
    }
    let kept: Vec<_> = sibling_files(&path)
        .into_iter()
        .filter(|n| n.contains(".conflict-") && n.ends_with(".kvlt.bak"))
        .collect();
    assert_eq!(kept.len(), MAX_CONFLICT_BACKUPS, "应裁剪保留 {MAX_CONFLICT_BACKUPS} 份: {kept:?}");
}

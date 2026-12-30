//! `respack` 与 `respack_migrate` 单元测试。

use super::*;
use crate::model::{AttachmentMeta, ItemKind, SecretString, Vault, VaultItem};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

const TEST_PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
    0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00,
    0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x78,
    0x9c, 0x63, 0xf8, 0xcf, 0xc0, 0x00, 0x00, 0x03, 0x01, 0x01, 0x00, 0xc9, 0xfe, 0x92,
    0xef, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

#[test]
fn respack_path_and_vpath_validation() {
    assert_eq!(
        respack_path(Path::new("/a/b/vault.kvlt")),
        PathBuf::from("/a/b/vault.kvres")
    );
    assert_eq!(
        respack_path(Path::new("/a/b/custom")),
        PathBuf::from("/a/b/custom.kvres")
    );
    assert!(validate_vpath("/favicons/abc").is_ok());
    assert!(validate_vpath("/attachments/uuid-1").is_ok());
    for bad in ["", "/", "relative", "/a/", "/a//b", "/a/../b", "/a/./b", "/a\\b", "/a\0b"] {
        assert!(validate_vpath(bad).is_err(), "应拒绝非法路径 {bad:?}");
    }
}

#[test]
fn crud_overwrite_and_reopen_roundtrip() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kvres");
    let key = crypto::random_key();
    let pack = ResPack::open_or_create(&path, key).unwrap();
    assert!(!path.exists(), "空库惰性创建不得提前写盘");

    pack.put("/favicons/a", b"icon-v1").unwrap();
    pack.put("/attachments/id1", b"secret-body").unwrap();
    assert_eq!(pack.get("/favicons/a").unwrap().as_deref(), Some(b"icon-v1".as_slice()));
    assert_eq!(pack.list_prefix(NS_FAVICONS), vec!["/favicons/a"]);

    // 覆盖写增加 dead_bytes，重新打开后可读新值。
    pack.put("/favicons/a", b"icon-v2-longer").unwrap();
    let st = pack.stats();
    assert!(st.dead_bytes > 0);
    assert_eq!(st.total_entries, 2);
    drop(pack);

    let reopened = ResPack::open_or_create(&path, key).unwrap();
    assert_eq!(
        reopened.get("/favicons/a").unwrap().as_deref(),
        Some(b"icon-v2-longer".as_slice())
    );
    assert_eq!(
        reopened.get("/attachments/id1").unwrap().as_deref(),
        Some(b"secret-body".as_slice())
    );
    assert!(reopened.delete("/favicons/a").unwrap());
    assert!(!reopened.delete("/favicons/a").unwrap());
    assert_eq!(reopened.get("/favicons/a").unwrap(), None);

    // 错误密钥拒绝打开。
    let mut wrong_key = key;
    wrong_key[0] ^= 0xFF;
    assert!(ResPack::open_or_create(&path, wrong_key).is_err());
}

#[test]
fn delete_and_compact_and_clear_prefix_reclaim_space() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kvres");
    let key = crypto::random_key();
    let pack = ResPack::open_or_create(&path, key).unwrap();

    let big_secret = vec![0x5Au8; 64 * 1024];
    pack.put("/attachments/secret1", &big_secret).unwrap();
    pack.put("/favicons/f1", TEST_PNG_1X1).unwrap();
    let size_with_secret = fs::metadata(&path).unwrap().len();
    assert!(size_with_secret > 64 * 1024);

    let removed = pack.delete_and_compact(&["/attachments/secret1"]).unwrap();
    assert_eq!(removed, 1);
    let size_after = fs::metadata(&path).unwrap().len();
    assert!(size_after < 4096, "立即压缩后文件应大幅缩小: {size_after}");
    assert_eq!(pack.stats().dead_bytes, 0);
    assert_eq!(pack.get("/favicons/f1").unwrap().as_deref(), Some(TEST_PNG_1X1));

    let cleared = pack.clear_prefix(NS_FAVICONS).unwrap();
    assert_eq!(cleared, 1);
    assert_eq!(pack.stats().total_entries, 0);
    assert_eq!(pack.stats().dead_bytes, 0);
    assert!(path.is_file());
}

#[test]
fn ttl_expiry_and_crash_recovery_from_trailing_garbage() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kvres");
    let key = crypto::random_key();
    let pack = ResPack::open_or_create(&path, key).unwrap();
    let old_ts = Utc::now().timestamp() - 3600;
    pack.put_with_ts("/favicons/old", b"old", old_ts).unwrap();
    pack.put("/favicons/fresh", b"fresh").unwrap();

    assert_eq!(
        pack.get_if_fresh("/favicons/old", Duration::from_secs(60)).unwrap(),
        None
    );
    assert!(!pack.contains("/favicons/old"));
    assert_eq!(
        pack.get_if_fresh("/favicons/fresh", Duration::from_secs(60))
            .unwrap()
            .as_deref(),
        Some(b"fresh".as_slice())
    );
    let committed_len = fs::metadata(&path).unwrap().len();
    drop(pack);

    // 模拟写入中途断电，末尾留下一截残缺垃圾字节。
    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(b"partial-uncommitted-record-bytes-123456").unwrap();
    drop(f);
    assert!(fs::metadata(&path).unwrap().len() > committed_len);

    let recovered = ResPack::open_or_create(&path, key).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), committed_len);
    assert_eq!(
        recovered.get("/favicons/fresh").unwrap().as_deref(),
        Some(b"fresh".as_slice())
    );
}

#[test]
fn migrate_legacy_resources_moves_valid_and_preserves_invalid() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("vault.kvlt");
    let fav_dir = dir.path().join("favicons");
    let icon_dir = crate::kdbx::custom_icons_dir(&vault_path);
    fs::create_dir_all(&fav_dir).unwrap();
    fs::create_dir_all(&icon_dir).unwrap();

    let master_key = crypto::random_key();
    let res_key = crypto::random_key();
    let att_meta = crate::attachments::upload(
        &vault_path,
        &master_key,
        "item-1",
        "key.txt",
        "text/plain",
        b"my-recovery-code",
    )
    .unwrap();
    let mut vault = Vault::default();
    vault.items.push(VaultItem {
        id: "item-1".to_owned(),
        account_id: "a1".to_owned(),
        name: "Item".to_owned(),
        username: String::new(),
        password: SecretString::new(""),
        urls: Vec::new(),
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: vec![AttachmentMeta { ..att_meta.clone() }],
        kind: ItemKind::Note,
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

    let icon_sha = hex::encode(Sha256::digest(TEST_PNG_1X1));
    let fav_sha = hex::encode(Sha256::digest(b"example.com"));
    fs::write(icon_dir.join(format!("{icon_sha}.png")), TEST_PNG_1X1).unwrap();
    fs::write(icon_dir.join("broken.png"), b"not-a-png").unwrap();
    fs::write(fav_dir.join(format!("{fav_sha}.png")), TEST_PNG_1X1).unwrap();

    let pack = ResPack::open_or_create(&respack_path(&vault_path), res_key).unwrap();
    let report = migrate_legacy_resources(
        &vault_path,
        &vault,
        &master_key,
        &pack,
        Some(&fav_dir),
        Duration::from_secs(14 * 86400),
    );
    assert_eq!(report.attachments, 1);
    assert_eq!(report.custom_icons, 1);
    assert_eq!(report.favicons, 1);
    assert_eq!(report.skipped, 1);

    assert_eq!(
        pack.get(&format!("{NS_ATTACHMENTS}{}", att_meta.id))
            .unwrap()
            .as_deref(),
        Some(b"my-recovery-code".as_slice())
    );
    assert_eq!(
        pack.get(&format!("{NS_CUSTOM_ICONS}{icon_sha}"))
            .unwrap()
            .as_deref(),
        Some(TEST_PNG_1X1)
    );
    assert_eq!(
        pack.get(&format!("{NS_FAVICONS}{fav_sha}"))
            .unwrap()
            .as_deref(),
        Some(TEST_PNG_1X1)
    );
    assert!(!crate::attachments::attachments_dir(&vault_path).exists());
    assert!(!fav_dir.exists());
    assert!(icon_dir.join("broken.png").is_file(), "无效旧文件不得删除");
}

#[test]
fn list_entries_meta_read_bytes_and_swap_from_staged_rekey() {
    let dir = tempdir().unwrap();
    let active_path = dir.path().join("vault.kvres");
    let staged_path = dir.path().join("vault.staged.kvres");
    let k1 = crypto::random_key();
    let k2 = crypto::random_key();

    let pack = ResPack::open_or_create(&active_path, k1).unwrap();
    assert!(pack.read_file_bytes().unwrap().is_none());
    pack.put_with_ts("/attachments/a1", b"old-att", 100).unwrap();
    assert_eq!(pack.list_entries_meta(), vec![("/attachments/a1".to_owned(), 100)]);
    assert_eq!(pack.read_file_bytes().unwrap().unwrap(), fs::read(&active_path).unwrap());

    let staged = ResPack::open_or_create(&staged_path, k2).unwrap();
    staged.put_with_ts("/attachments/a2", b"new-att", 200).unwrap();
    drop(staged);

    // 错误密钥不得破坏现有活跃文件。
    let snap = pack.snapshot_capped(usize::MAX).unwrap();
    let active_sha = sha256_file(&active_path).unwrap();
    assert!(
        pack.swap_from_staged_if_unchanged(&staged_path, k1, Some(&active_sha), snap.epoch, snap.write_seq)
            .is_err()
    );
    assert_eq!(pack.get("/attachments/a1").unwrap().as_deref(), Some(b"old-att".as_slice()));

    pack.swap_from_staged_if_unchanged(&staged_path, k2, Some(&active_sha), snap.epoch, snap.write_seq)
        .unwrap();
    assert!(!staged_path.exists());
    assert_eq!(pack.get("/attachments/a1").unwrap(), None);
    assert_eq!(pack.get("/attachments/a2").unwrap().as_deref(), Some(b"new-att".as_slice()));
    assert_eq!(pack.list_entries_meta(), vec![("/attachments/a2".to_owned(), 200)]);
}

#[test]
fn swap_from_staged_if_unchanged_rejects_concurrent_write_and_epoch_change() {
    let dir = tempdir().unwrap();
    let active_path = dir.path().join("vault.kvres");
    let staged_path = dir.path().join("vault.staged.kvres");
    let key = crypto::random_key();

    let pack = ResPack::open_or_create(&active_path, key).unwrap();
    pack.put_with_ts("/attachments/base", b"base", 100).unwrap();
    let snap = pack.snapshot_capped(usize::MAX).unwrap();
    let snap_sha = sha256_file(&active_path).unwrap();

    // 模拟同步期间用户在 UI 上传了新附件（write_seq 递增且磁盘 SHA 变更）。
    pack.put_with_ts("/attachments/live", b"user-write", 101).unwrap();
    assert!(pack.write_seq() > snap.write_seq);

    let staged = ResPack::open_or_create(&staged_path, key).unwrap();
    staged.put_with_ts("/attachments/base", b"base", 100).unwrap();
    drop(staged);

    // 期望 SHA / write_seq 不匹配必须拒绝覆盖并保留并发写入。
    let err = pack
        .swap_from_staged_if_unchanged(&staged_path, key, Some(&snap_sha), snap.epoch, snap.write_seq)
        .unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)), "应返回 Conflict: {err:?}");
    assert_eq!(
        pack.get("/attachments/live").unwrap().as_deref(),
        Some(b"user-write".as_slice())
    );

    // 即使传入最新磁盘 SHA，旧 write_seq 仍必须拒绝覆盖。
    let fresh_sha = sha256_file(&active_path).unwrap();
    let err_seq = pack
        .swap_from_staged_if_unchanged(&staged_path, key, Some(&fresh_sha), snap.epoch, snap.write_seq)
        .unwrap_err();
    assert!(matches!(err_seq, CoreError::Conflict(_)), "旧 write_seq 应返回 Conflict: {err_seq:?}");

    // 代际变更（bump_epoch 与 inner 锁串行化）也必须拒绝覆盖。
    let fresh_seq = pack.write_seq();
    pack.bump_epoch();
    let err2 = pack
        .swap_from_staged_if_unchanged(&staged_path, key, Some(&fresh_sha), snap.epoch, fresh_seq)
        .unwrap_err();
    assert!(matches!(err2, CoreError::Conflict(_)), "代际变更应返回 Conflict: {err2:?}");
    assert_eq!(
        pack.get("/attachments/live").unwrap().as_deref(),
        Some(b"user-write".as_slice())
    );

    // 期望 SHA、write_seq 与代际均匹配时正常热切换并继续递增 write_seq。
    let staged2 = ResPack::open_or_create(&staged_path, key).unwrap();
    staged2.put_with_ts("/attachments/final", b"ok", 200).unwrap();
    drop(staged2);
    let seq_before = pack.write_seq();
    pack.swap_from_staged_if_unchanged(&staged_path, key, Some(&fresh_sha), pack.epoch(), seq_before)
        .unwrap();
    assert!(pack.write_seq() > seq_before);
    assert_eq!(pack.get("/attachments/final").unwrap().as_deref(), Some(b"ok".as_slice()));
}

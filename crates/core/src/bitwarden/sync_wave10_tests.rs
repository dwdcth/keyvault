//! `bitwarden::sync` Wave 10.1 追加测试（自 `sync_tests` 拆出，行数红线）。
use super::*;

/// Wave 10.1 P1-9：核心凭据字段（username / password / notes / totp）密文
/// **存在但解密失败** → 跳过整条目（不以空串覆盖本地有效值、不推进
/// revision_date）；字段缺失仍按空值导入。
#[test]
fn decrypt_sync_skips_cipher_with_corrupt_credential_ciphertext() {
    let user_key = test_key();
    let corrupt = "2.损坏@@@";
    let json = serde_json::json!({
        "profile": { "id": "p", "email": "e@x.com" },
        "folders": [],
        "ciphers": [
            // name 合法、username 密文损坏 → 整条跳过。
            { "id": "c-badu", "type": 1, "name": enc(&user_key, "用户名损坏条目"),
              "login": { "username": corrupt, "password": enc(&user_key, "pw") } },
            // name 合法、password 密文损坏 → 整条跳过。
            { "id": "c-badp", "type": 1, "name": enc(&user_key, "密码损坏条目"),
              "login": { "username": enc(&user_key, "u"), "password": corrupt } },
            // notes 密文损坏 → 整条跳过。
            { "id": "c-badn", "type": 1, "name": enc(&user_key, "备注损坏条目"),
              "login": {}, "notes": corrupt },
            // totp 密文损坏 → 整条跳过（防本地 TOTP 被静默清空）。
            { "id": "c-badt", "type": 1, "name": enc(&user_key, "TOTP损坏条目"),
              "login": { "totp": corrupt } },
            // 字段缺失（而非损坏）→ 正常导入空值。
            { "id": "c-ok", "type": 1, "name": enc(&user_key, "无凭据条目"), "login": {} }
        ],
        "organizations": []
    })
    .to_string();
    let response =
        crate::bitwarden::models::parse_sync_response(&json).expect("fixture 解析失败");
    let decrypted = decrypt_sync(&response, &user_key, &BTreeMap::new());
    assert_eq!(
        decrypted.items.len(),
        1,
        "四个损坏条目应全部跳过: {:?}",
        decrypted.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>()
    );
    assert_eq!(decrypted.items[0].name, "无凭据条目");
    assert_eq!(decrypted.mappings[0].cipher_id, "c-ok");
}

/// Wave 10.1 P2：远端软删除撞上本地 dirty 且远端更新 → 冲突提示
/// （保本地、映射不动），不再静默吞掉本地编辑。
#[test]
fn apply_sync_soft_delete_vs_dirty_reports_conflict() {
    let mut vault = vault_with_account();
    let mut item = plain_item("本地编辑中的条目");
    item.id = "local-softdel".to_owned();
    item.account_id = "local-acc".to_owned();
    vault.items.push(item.clone());
    vault.sync_state.mappings.insert(
        "local-softdel".to_owned(),
        CipherMapping {
            cipher_id: "cipher-softdel".to_owned(),
            revision_date: DateTime::<Utc>::UNIX_EPOCH,
            dirty: true,
        },
    );

    let mut remote_item = plain_item("远端已删条目");
    remote_item.deleted = true;
    remote_item.deleted_at = Some(ts(1_900_000_000));
    let remote = DecryptedSync {
        profile_id: "prof-1".to_owned(),
        folders: vec![],
        items: vec![remote_item.clone()],
        mappings: vec![CipherMapping {
            cipher_id: "cipher-softdel".to_owned(),
            revision_date: ts(1_900_000_000),
            dirty: false,
        }],
        passkeys: Vec::new(),
        equivalent_domains: Vec::new(),
        domains_from_remote: false,
        skipped_ciphers: 0,
    };
    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!(report.conflicted, 1, "软删撞 dirty 应报冲突");
    assert_eq!(report.trashed, 0);
    assert_eq!(report.conflicts.len(), 1);
    // 本地条目保持未删（保本地编辑）。
    let kept = vault.items.iter().find(|i| i.id == "local-softdel").unwrap();
    assert!(!kept.deleted);
    // 映射不动（dirty 保持，revision 不推进）。
    let mapping = vault.sync_state.mappings.get("local-softdel").unwrap();
    assert!(mapping.dirty);
    assert_eq!(mapping.revision_date, DateTime::<Utc>::UNIX_EPOCH);
}

#[test]
fn decrypt_sync_supports_per_cipher_keys_personal_org_and_fido2() {
    use base64::Engine as _;
    use p256::pkcs8::EncodePrivateKey as _;

    let user_key = test_key();
    let org = org_key();
    let personal_item_key =
        UserKey::from_raw_64(&(20u8..84).collect::<Vec<u8>>()).expect("个人条目密钥");
    let org_item_key =
        UserKey::from_raw_64(&(140u8..204).collect::<Vec<u8>>()).expect("组织条目密钥");
    let wrapped_personal = user_key
        .encrypt(&*personal_item_key.to_raw_64())
        .expect("包装个人条目密钥")
        .to_ciphertext();
    let wrapped_org = org
        .encrypt(&*org_item_key.to_raw_64())
        .expect("包装组织条目密钥")
        .to_ciphertext();

    let signing = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("P-256 密钥");
    let pkcs8_der = signing.to_pkcs8_der().expect("PKCS#8 DER");
    let pkcs8_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pkcs8_der.as_bytes());
    let json = serde_json::json!({
        "profile": { "id": "p", "email": "e@x.com" },
        "folders": [],
        "ciphers": [
            {
                "id": "c-personal-keyed",
                "type": 1,
                "key": wrapped_personal,
                "name": enc(&personal_item_key, "github.com"),
                "notes": enc(&personal_item_key, "per-cipher note"),
                "login": {
                    "username": enc(&personal_item_key, "dwdcth@163.com"),
                    "password": enc(&personal_item_key, "s3cr3t!"),
                    "uris": [ { "uri": enc(&personal_item_key, "https://github.com/login"), "match": 0 } ],
                    "totp": enc(&personal_item_key, TOTP_URI),
                    "fido2Credentials": [ {
                        "credentialId": enc(&personal_item_key, "b64.AQIDBA"),
                        "rpId": enc(&personal_item_key, "github.com"),
                        "keyAlgorithm": enc(&personal_item_key, "ECDSA"),
                        "keyCurve": enc(&personal_item_key, "P-256"),
                        "keyValue": enc(&personal_item_key, &pkcs8_b64),
                        "userName": enc(&personal_item_key, "dwdcth@163.com"),
                        "counter": enc(&personal_item_key, "3")
                    } ]
                },
                "fields": [
                    { "name": enc(&personal_item_key, "env"), "value": enc(&personal_item_key, "prod"), "type": 0 },
                    { "name": "", "value": enc(&personal_item_key, "unnamed") }
                ],
                "passwordHistory": [
                    { "password": enc(&personal_item_key, "old-pw"), "lastUsedDate": "2026-01-01T00:00:00Z" }
                ]
            },
            {
                "id": "c-org-keyed",
                "type": 1,
                "organizationId": "org-1",
                "key": wrapped_org,
                "name": enc(&org_item_key, "Org GitHub"),
                "login": {
                    "username": enc(&org_item_key, "org-member"),
                    "password": enc(&org_item_key, "org-pass"),
                    "uris": [ { "uri": enc(&org_item_key, "https://github.com/org") } ]
                }
            }
        ],
        "organizations": []
    })
    .to_string();
    let response = crate::bitwarden::models::parse_sync_response(&json).expect("fixture 解析失败");
    let mut org_keys = BTreeMap::new();
    org_keys.insert("org-1".to_owned(), org);
    let decrypted = decrypt_sync(&response, &user_key, &org_keys);
    assert_eq!(decrypted.skipped_ciphers, 0);
    assert_eq!(decrypted.items.len(), 2);
    let personal = &decrypted.items[0];
    assert_eq!(personal.name, "github.com");
    assert_eq!(personal.username, "dwdcth@163.com");
    assert_eq!(personal.password.as_str(), "s3cr3t!");
    assert_eq!(personal.urls, vec!["https://github.com/login"]);
    assert!(personal.totp.is_some());
    assert_eq!(personal.notes, "per-cipher note");
    assert_eq!(personal.fields.len(), 2);
    assert_eq!(personal.fields[1].label, "");
    assert_eq!(personal.fields[1].value.as_str(), "unnamed");
    assert_eq!(personal.password_history.len(), 1);
    assert_eq!(personal.password_history[0].password.as_str(), "old-pw");
    assert_eq!(decrypted.passkeys.len(), 1);
    assert_eq!(decrypted.passkeys[0].rp_id, "github.com");
    assert_eq!(decrypted.passkeys[0].sign_count, 3);
    assert_eq!(decrypted.items[1].username, "org-member");
}

#[test]
fn decrypt_sync_counts_bad_cipher_key_and_keeps_empty_fields_and_uris() {
    let user_key = test_key();
    let other_key = UserKey::from_raw_64(&(50u8..114).collect::<Vec<u8>>()).expect("错误密钥");
    let wrong_wrapped = other_key
        .encrypt(&*other_key.to_raw_64())
        .expect("错误包装")
        .to_ciphertext();
    let json = serde_json::json!({
        "profile": { "id": "p", "email": "e@x.com" },
        "folders": [],
        "ciphers": [
            {
                "id": "c-bad-key",
                "type": 1,
                "key": wrong_wrapped,
                "name": enc(&other_key, "should-skip"),
                "login": {}
            },
            {
                "id": "c-empty-fields",
                "type": 1,
                "organizationId": "",
                "name": enc(&user_key, "empty-optional"),
                "notes": "",
                "login": {
                    "username": "",
                    "password": "",
                    "totp": "",
                    "uris": [
                        { "uri": null, "match": null },
                        { "uri": enc(&user_key, "https://github.com/a"), "match": 0 }
                    ]
                }
            },
            {
                "id": "c-legacy-uri",
                "type": 1,
                "name": enc(&user_key, "legacy-uri"),
                "login": {
                    "username": enc(&user_key, "legacy"),
                    "uris": [],
                    "uri": enc(&user_key, "https://github.com/legacy")
                }
            }
        ],
        "organizations": []
    })
    .to_string();
    let response = crate::bitwarden::models::parse_sync_response(&json).expect("fixture 解析失败");
    let decrypted = decrypt_sync(&response, &user_key, &BTreeMap::new());
    assert_eq!(decrypted.skipped_ciphers, 1, "仅坏 cipher.key 应跳过");
    assert_eq!(decrypted.items.len(), 2);
    assert_eq!(decrypted.items[0].urls, vec!["https://github.com/a"]);
    assert_eq!(decrypted.items[0].username, "");
    assert_eq!(decrypted.items[0].notes, "");
    assert_eq!(decrypted.items[1].urls, vec!["https://github.com/legacy"]);
}

#[test]
fn per_account_mappings_and_mark_dirty_support_multi_bidirectional_accounts() {
    use crate::model::{Account, AccountKind};
    let mk_bw = |id: &str| Account {
        id: id.to_owned(),
        label: id.to_owned(),
        kind: AccountKind::Bitwarden {
            server_url: "https://bw.example.com".to_owned(),
            email: "a@b.c".to_owned(),
        },
        color_seed: 0,
        locked: false,
        created_at: ts(0),
        updated_at: ts(0),
        last_sync_at: None,
    };
    let mut item = plain_item("原始标题");
    item.id = "shared-1".to_owned();
    item.account_id = "local-acc".to_owned();
    let mut vault = vault_with_account();
    vault.accounts.push(mk_bw("bw-1"));
    vault.accounts.push(mk_bw("bw-2"));
    vault.items.push(item);

    set_mapping_for(&mut vault, "bw-1", "shared-1", "cipher-a", ts(100));
    set_mapping_for(&mut vault, "bw-2", "shared-1", "cipher-b", ts(100));
    assert_eq!(vault.item_mapping("bw-1", "shared-1").unwrap().cipher_id, "cipher-a");
    assert_eq!(vault.item_mapping("bw-2", "shared-1").unwrap().cipher_id, "cipher-b");

    mark_dirty(&mut vault, "shared-1");
    assert!(vault.item_mapping("bw-1", "shared-1").unwrap().dirty);
    assert!(vault.item_mapping("bw-2", "shared-1").unwrap().dirty);

    // 远端 bw-1 推回未变版本 → 不重复新增，bw-2 映射不受影响。
    let remote_item = plain_item("远端更新");
    let remote = DecryptedSync {
        profile_id: "p".to_owned(),
        folders: vec![],
        items: vec![remote_item],
        mappings: vec![CipherMapping {
            cipher_id: "cipher-a".to_owned(),
            revision_date: ts(200),
            dirty: false,
        }],
        passkeys: vec![],
        equivalent_domains: vec![],
        domains_from_remote: false,
        skipped_ciphers: 0,
    };
    let report = apply_sync(&mut vault, "bw-1", &remote);
    assert_eq!(report.added, 0, "已有 account_mappings 不得重复新增");
    assert_eq!(report.conflicted, 1);
    assert_eq!(vault.item_mapping("bw-2", "shared-1").unwrap().cipher_id, "cipher-b");
    assert!(vault.item_mapping("bw-2", "shared-1").unwrap().dirty);
}

#[test]
fn apply_sync_backfills_missing_totp_on_same_revision_only_when_clean() {
    let mut vault = vault_with_account();
    let mut clean_item = plain_item("GitHub");
    clean_item.id = "gh-1".to_owned();
    clean_item.totp = None;
    let mut dirty_item = plain_item("GitLab");
    dirty_item.id = "gl-1".to_owned();
    dirty_item.totp = None;
    vault.items.push(clean_item);
    vault.items.push(dirty_item);

    set_mapping_for(&mut vault, "local-acc", "gh-1", "cipher-gh", ts(100));
    set_mapping_for(&mut vault, "local-acc", "gl-1", "cipher-gl", ts(100));
    mark_dirty(&mut vault, "gl-1");

    let mut remote_gh = plain_item("GitHub");
    remote_gh.totp = Some(crate::totp::parse_otpauth("JBSWY3DPEHPK3PXP").unwrap());
    let mut remote_gl = plain_item("GitLab");
    remote_gl.totp = Some(crate::totp::parse_otpauth("JBSWY3DPEHPK3PXP").unwrap());
    let remote = DecryptedSync {
        profile_id: "p".to_owned(),
        folders: vec![],
        items: vec![remote_gh, remote_gl],
        mappings: vec![
            CipherMapping {
                cipher_id: "cipher-gh".to_owned(),
                revision_date: ts(100),
                dirty: false,
            },
            CipherMapping {
                cipher_id: "cipher-gl".to_owned(),
                revision_date: ts(100),
                dirty: false,
            },
        ],
        passkeys: vec![],
        equivalent_domains: vec![],
        domains_from_remote: false,
        skipped_ciphers: 0,
    };

    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!(report.updated, 1);
    assert!(vault.item("gh-1").unwrap().totp.is_some(), "非脏同版本条目应回填缺失 TOTP");
    assert!(vault.item("gl-1").unwrap().totp.is_none(), "脏条目不得被静默回填");
}

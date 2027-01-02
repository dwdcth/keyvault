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
        items: vec![remote_item.clone()],
        mappings: vec![CipherMapping {
            cipher_id: "cipher-softdel".to_owned(),
            revision_date: ts(1_900_000_000),
            dirty: false,
        }],
        ..Default::default()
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
        items: vec![remote_item],
        mappings: vec![CipherMapping {
            cipher_id: "cipher-a".to_owned(),
            revision_date: ts(200),
            dirty: false,
        }],
        ..Default::default()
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
        ..Default::default()
    };

    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!(report.updated, 1);
    assert!(vault.item("gh-1").unwrap().totp.is_some(), "非脏同版本条目应回填缺失 TOTP");
    assert!(vault.item("gl-1").unwrap().totp.is_none(), "脏条目不得被静默回填");
}

#[test]
fn local_kinds_roundtrip_via_secure_note_and_keep_extra_fields() {
    use crate::bitwarden::client_extra::cipher_request_payload;
    use crate::model::*;

    let key = test_key();
    let cases = [
        ItemKind::BankAccount(BankAccountData {
            bank_name: "招商银行".into(),
            account_type: "储蓄卡".into(),
            account_number: SecretString::new("6225880123456789"),
            routing_number: "CMBCCNBS".into(),
            expiry: "12/30".into(),
        }),
        ItemKind::Env(EnvData {
            variables: vec![EnvVar {
                key: "API_KEY".into(),
                value: SecretString::new("sk-test-123"),
            }],
        }),
        ItemKind::DriversLicense(DriversLicenseData {
            full_name: "张三".into(),
            number: SecretString::new("310101199001011234"),
            issuing_country: "CN".into(),
            expiry_date: "2032-05-01".into(),
        }),
        ItemKind::Passport(PassportData {
            full_name: "李四".into(),
            number: SecretString::new("E12345678"),
            issuing_country: "CN".into(),
            nationality: "中国".into(),
            expiry_date: "2035-08-15".into(),
        }),
        ItemKind::GpgKey(GpgKeyData {
            public_pem: "PUB-ARMOR".into(),
            private_pem: SecretString::new("PRIV-ARMOR"),
            fingerprint: "ABCDEF0123456789".into(),
            key_type: "EdDSA-25519".into(),
        }),
    ];

    let mut ciphers = Vec::new();
    for (idx, kind) in cases.iter().enumerate() {
        let mut item = plain_item(&format!("case-{idx}"));
        item.kind = kind.clone();
        item.fields.push(CustomField {
            label: "自定义备注".into(),
            value: SecretString::new("keep-me"),
            hidden: false,
            kind: FieldKind::Text,
        });
        let (req, _) = cipher_request_payload(&key, &item, &[], None).expect("encode");
        assert_eq!(req.cipher_type, 2);
        assert_eq!(req.secure_note.as_ref().map(|s| s.note_type), Some(0));
        ciphers.push(serde_json::json!({
            "id": format!("c-{idx}"),
            "type": 2,
            "name": req.name,
            "notes": req.notes,
            "fields": req.fields,
            "secureNote": { "type": 0 },
        }));
    }
    // 普通笔记不受影响。
    ciphers.push(serde_json::json!({
        "id": "c-plain-note",
        "type": 2,
        "name": enc(&key, "普通笔记"),
        "notes": enc(&key, "hello"),
        "secureNote": { "type": 0 },
    }));

    let json = serde_json::json!({
        "profile": { "id": "p", "email": "e@x.com" },
        "folders": [],
        "ciphers": ciphers,
    })
    .to_string();
    let decrypted = decrypt_sync(&crate::bitwarden::models::parse_sync_response(&json).unwrap(), &key, &BTreeMap::new());
    assert_eq!(decrypted.items.len(), 6);
    for (idx, expected) in cases.iter().enumerate() {
        assert_eq!(&decrypted.items[idx].kind, expected);
        assert_eq!(decrypted.items[idx].fields.len(), 1);
        assert_eq!(decrypted.items[idx].fields[0].label, "自定义备注");
    }
    assert!(matches!(decrypted.items[5].kind, ItemKind::Note));
}

#[test]
fn ssh_without_private_key_and_local_subfield_preservation() {
    let key = test_key();
    let json = serde_json::json!({
        "profile": { "id": "p", "email": "e@x.com" },
        "folders": [],
        "ciphers": [{
            "id": "c-ssh",
            "type": 5,
            "name": enc(&key, "Prod SSH"),
            "creationDate": "2025-01-02T03:04:05Z",
            "sshKey": {
                "publicKey": enc(&key, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@macbook"),
                "keyFingerprint": enc(&key, "SHA256:abc")
            }
        }],
    })
    .to_string();
    let decrypted = decrypt_sync(&crate::bitwarden::models::parse_sync_response(&json).unwrap(), &key, &BTreeMap::new());
    assert_eq!(decrypted.skipped_ciphers, 0, "无私钥 SSH 不应被跳过");
    let remote = &decrypted.items[0];
    assert_eq!(remote.created_at, DateTime::parse_from_rfc3339("2025-01-02T03:04:05Z").unwrap().with_timezone(&Utc));
    match &remote.kind {
        crate::model::ItemKind::SshKey(s) => {
            assert_eq!(s.key_type, "ssh-ed25519");
            assert_eq!(s.comment, "user@macbook");
        }
        other => panic!("期望 SshKey，实际 {other:?}"),
    }

    // overwrite_fields 保留本地 SSH certificate、Card from_month/year、Identity document。
    let mut local_ssh = remote.clone();
    if let crate::model::ItemKind::SshKey(ref mut s) = local_ssh.kind {
        s.certificate = "ssh-cert-local".into();
    }
    overwrite_fields(&mut local_ssh, remote);
    if let crate::model::ItemKind::SshKey(s) = &local_ssh.kind {
        assert_eq!(s.certificate, "ssh-cert-local");
    }

    let mut local_card = plain_item("card");
    local_card.kind = crate::model::ItemKind::Card(crate::model::CardData {
        from_month: "01".into(),
        from_year: "2024".into(),
        ..Default::default()
    });
    let mut remote_card = plain_item("card");
    remote_card.kind = crate::model::ItemKind::Card(crate::model::CardData {
        cardholder: "Alice".into(),
        ..Default::default()
    });
    overwrite_fields(&mut local_card, &remote_card);
    if let crate::model::ItemKind::Card(c) = &local_card.kind {
        assert_eq!(c.cardholder, "Alice");
        assert_eq!(c.from_month, "01");
        assert_eq!(c.from_year, "2024");
    }

    let mut local_id = plain_item("id");
    local_id.kind = crate::model::ItemKind::Identity(crate::model::IdentityData {
        document: "DOC-999".into(),
        ..Default::default()
    });
    let mut remote_id = plain_item("id");
    remote_id.kind = crate::model::ItemKind::Identity(crate::model::IdentityData {
        email: "a@b.com".into(),
        ..Default::default()
    });
    overwrite_fields(&mut local_id, &remote_id);
    if let crate::model::ItemKind::Identity(id) = &local_id.kind {
        assert_eq!(id.email, "a@b.com");
        assert_eq!(id.document, "DOC-999");
    }
}

#[test]
fn full_snapshot_prunes_hard_deleted_items_folders_and_passkeys_safely() {
    use crate::model::{AttachmentMeta, Folder};

    let mut vault = vault_with_account();
    let mut gone = plain_item("远端硬删");
    gone.id = "gone-1".into();
    gone.account_id = "local-acc".into();
    gone.attachments.push(AttachmentMeta {
        id: "att-1".into(),
        name: "secret.txt".into(),
        mime: "text/plain".into(),
        size_bytes: 5,
    });
    let mut dirty_gone = plain_item("脏编辑保留");
    dirty_gone.id = "dirty-1".into();
    dirty_gone.account_id = "local-acc".into();
    let mut skipped_alive = plain_item("跳过条目保留");
    skipped_alive.id = "skip-1".into();
    skipped_alive.account_id = "local-acc".into();
    vault.items.extend([gone, dirty_gone, skipped_alive]);
    set_mapping_for(&mut vault, "local-acc", "gone-1", "c-gone", ts(100));
    set_mapping_for(&mut vault, "local-acc", "dirty-1", "c-dirty", ts(100));
    mark_dirty(&mut vault, "dirty-1");
    set_mapping_for(&mut vault, "local-acc", "skip-1", "c-skip", ts(100));

    vault.folders.push(Folder { id: "f-remote-gone".into(), name: "旧远端".into(), parent_id: None });
    vault.folders.push(Folder { id: "f-local-keep".into(), name: "纯本地".into(), parent_id: None });
    vault.sync_state.synced_folder_ids.insert("local-acc".into(), ["f-remote-gone".into()].into_iter().collect());

    let mut remote = DecryptedSync {
        profile_id: "p".into(),
        has_full_snapshot: true,
        skipped_ciphers: 1,
        skipped_details: vec!["c-skip (缺少组织密钥 org-x)".into()],
        remote_cipher_ids: ["c-skip".into()].into_iter().collect(),
        ..Default::default()
    };
    remote.folders.push(Folder { id: "f-parent".into(), name: "工作".into(), parent_id: None });
    remote.folders.push(Folder { id: "f-child".into(), name: "工作/服务器".into(), parent_id: None });
    crate::bitwarden::sync_extra::build_folder_hierarchy(&mut remote.folders);
    assert_eq!(remote.folders[1].parent_id.as_deref(), Some("f-parent"));
    assert_eq!(remote.folders[1].name, "服务器");
    assert_eq!(crate::bitwarden::sync_extra::full_folder_path(&remote.folders, "f-child"), "工作/服务器");

    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!(report.purged, 1);
    assert_eq!(report.purged_attachments.len(), 1);
    assert!(vault.item("gone-1").is_none(), "非脏硬删条目应清理");
    assert!(vault.item("dirty-1").is_some(), "本地脏编辑条目应保留");
    assert!(vault.item_mapping("local-acc", "dirty-1").is_none(), "失效映射应解除");
    assert!(vault.item("skip-1").is_some(), "跳过条目绝不误删");
    assert!(vault.folders.iter().all(|f| f.id != "f-remote-gone"), "远端已删文件夹应清理");
    assert!(vault.folders.iter().any(|f| f.id == "f-local-keep"), "本地文件夹不得误删");
}

#[test]
fn review_fixes_sends_presence_ssh_guard_att_fallback_and_same_rev_softdel() {
    // P1-1：parse_sync_response 区分 sends 缺失 (None) 与空数组 (Some([]))，且 presence 控制缓存清理。
    let omitted_json = serde_json::json!({
        "profile": { "id": "p", "email": "a@b.c" },
        "folders": [],
        "ciphers": []
    })
    .to_string();
    let empty_json = serde_json::json!({
        "profile": { "id": "p", "email": "a@b.c" },
        "folders": [],
        "ciphers": [],
        "sends": []
    })
    .to_string();
    assert!(crate::bitwarden::models::parse_sync_response(&omitted_json).unwrap().sends.is_none());
    assert_eq!(
        crate::bitwarden::models::parse_sync_response(&empty_json).unwrap().sends.as_deref(),
        Some(&[][..])
    );

    let mut vault = vault_with_account();
    vault.sync_state.cached_cloud_sends.push(crate::model::SendItem {
        id: "send-1".into(),
        name: "stale".into(),
        text: SecretString::new("x"),
        mime: "text/plain".into(),
        notes: String::new(),
        password: None,
        max_accesses: None,
        accessed: 0,
        expires_at: None,
        disabled: false,
        created_at: ts(100),
    });
    let no_sends_field = DecryptedSync { has_full_snapshot: true, sends_from_remote: false, ..Default::default() };
    apply_sync(&mut vault, "local-acc", &no_sends_field);
    assert_eq!(vault.sync_state.cached_cloud_sends.len(), 1, "缺失 sends 字段不得清空缓存");
    let cleared_sends = DecryptedSync { has_full_snapshot: true, sends_from_remote: true, ..Default::default() };
    apply_sync(&mut vault, "local-acc", &cleared_sends);
    assert!(vault.sync_state.cached_cloud_sends.is_empty(), "显式空 sends 应清空缓存");

    // P1-2：远端 SSH private_key 为空且 revision 更新 → 保留本地私钥。
    let mut ssh_local = plain_item("ssh");
    ssh_local.id = "ssh-1".into();
    ssh_local.account_id = "local-acc".into();
    ssh_local.kind = crate::model::ItemKind::SshKey(crate::model::SshKeyData {
        private_key: SecretString::new("LOCAL-PRIVATE-KEY"),
        public_key: "ssh-ed25519 LOCALPUB user@host".into(),
        fingerprint: "SHA256:local".into(),
        ..Default::default()
    });
    vault.items.push(ssh_local);
    set_mapping_for(&mut vault, "local-acc", "ssh-1", "c-ssh", ts(100));
    let mut ssh_remote = plain_item("ssh-updated");
    ssh_remote.kind = crate::model::ItemKind::SshKey(crate::model::SshKeyData {
        private_key: SecretString::new(""),
        public_key: String::new(),
        fingerprint: String::new(),
        ..Default::default()
    });
    let ssh_sync = DecryptedSync {
        items: vec![ssh_remote],
        mappings: vec![CipherMapping {
            cipher_id: "c-ssh".into(),
            revision_date: ts(200),
            dirty: false,
        }],
        ..Default::default()
    };
    apply_sync(&mut vault, "local-acc", &ssh_sync);
    match &vault.item("ssh-1").unwrap().kind {
        crate::model::ItemKind::SshKey(s) => {
            assert_eq!(s.private_key.as_str(), "LOCAL-PRIVATE-KEY");
            assert_eq!(s.public_key, "ssh-ed25519 LOCALPUB user@host");
            assert_eq!(s.fingerprint, "SHA256:local");
        }
        other => panic!("期望 SshKey，实际 {other:?}"),
    }

    // P2-6：附件名解密失败生成占位并保留 ID。
    let key = test_key();
    let bad_att = [crate::bitwarden::dto_extra::AttachmentDto {
        id: "att-corrupt".into(),
        file_name: Some("not-valid-encstring".into()),
        key: None,
        size: Some(12),
        size_name: None,
        url: None,
    }];
    let decoded_atts = crate::bitwarden::sync_extra::decode_attachments(&key, Some(&bad_att));
    assert_eq!(decoded_atts.len(), 1);
    assert_eq!(decoded_atts[0].id, "att-corrupt");
    assert!(decoded_atts[0].name_fallback);

    // P2-10：同 revision 本地脏条目撞远端软删 → 走冲突不静默置删。
    let mut dirty_item = plain_item("dirty-same-rev");
    dirty_item.id = "dirty-sr".into();
    dirty_item.account_id = "local-acc".into();
    vault.items.push(dirty_item);
    set_mapping_for(&mut vault, "local-acc", "dirty-sr", "c-sr", ts(300));
    mark_dirty(&mut vault, "dirty-sr");
    let mut softdel_remote = plain_item("dirty-same-rev");
    softdel_remote.deleted = true;
    softdel_remote.deleted_at = Some(ts(300));
    let sr_sync = DecryptedSync {
        items: vec![softdel_remote],
        mappings: vec![CipherMapping {
            cipher_id: "c-sr".into(),
            revision_date: ts(300),
            dirty: false,
        }],
        ..Default::default()
    };
    let sr_report = apply_sync(&mut vault, "local-acc", &sr_sync);
    assert_eq!(sr_report.conflicted, 1);
    assert_eq!(sr_report.trashed, 0);
    assert!(!vault.item("dirty-sr").unwrap().deleted);
}

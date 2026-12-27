//! `bitwarden::client_extra` Wave 10.1 追加测试（自 `client_extra_tests`
//! 拆出，行数红线；父 tests 模块 helper 经 `use super::*` 可达）。
use super::*;

// ===== Wave 10.1：P1-7 Passkey 透传 / P1-8 组织协议 / P2 refresh 加固 =====

/// P1-7：本地 `passkeys` 为空但最近 sync 见过该条目的 `fido2Credentials` →
/// PUT 载荷**透传原始密文**（不清空远端 Passkeys）；P1-8：组织条目同时
/// 回传 sync 记录的 `collectionIds`。
#[test]
fn update_cipher_passes_through_synced_fido2_and_collections() {
    let passthrough = vec![crate::bitwarden::models::Fido2CredentialDto {
        credential_id: Some("2.remote-cred".to_owned()),
        rp_id: Some("2.remote-rp".to_owned()),
        key_type: Some("2.public-key".to_owned()),
        key_algorithm: Some("2.ECDSA".to_owned()),
        key_curve: Some("2.P-256".to_owned()),
        key_value: Some("2.key-value".to_owned()),
        rp_name: Some("2.rp-name-kept".to_owned()),
        user_handle: None,
        user_name: None,
        user_display_name: None,
        counter: Some("2.7".to_owned()),
        creation_date: None,
    }];
    let server = MockServer::start(
        move |request| {
            assert_eq!((request.method.as_str(), request.path.as_str()), ("PUT", "/api/ciphers/c-passthrough"));
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).expect("PUT 载荷 JSON");
            let list = body["login"]["fido2Credentials"]
                .as_array()
                .cloned()
                .expect("fido2Credentials 应透传");
            assert_eq!(list.len(), 1, "远端 Passkey 不得被清空: {body}");
            assert_eq!(list[0]["credentialId"].as_str(), Some("2.remote-cred"));
            assert_eq!(list[0]["rpName"].as_str(), Some("2.rp-name-kept"));
            // P1-8：collectionIds 回传。
            assert_eq!(
                body["collectionIds"],
                serde_json::json!(["col-1", "col-2"]),
                "组织条目更新应回传集合归属"
            );
            assert_eq!(body["organizationId"].as_str(), Some("org-p"));
            (
                "200 OK".to_owned(),
                r#"{ "id": "c-passthrough" }"#.to_owned(),
            )
        },
        1,
    );
    let mut client = session_client(&server.base_url, "at-pass", None);
    client.org_keys.insert("org-p".to_owned(), org_key());
    client.org_cipher_ids.insert("c-passthrough".to_owned(), "org-p".to_owned());
    client
        .cipher_collections
        .insert("c-passthrough".to_owned(), vec!["col-1".to_owned(), "col-2".to_owned()]);
    client.synced_fido2.insert("c-passthrough".to_owned(), passthrough);

    let item = base_item("透传条目");
    let skipped = client
        .update_cipher_with_passkeys_reported("c-passthrough", &item, &[])
        .expect("更新失败");
    assert_eq!(skipped, 0, "透传路径无本地跳过");
}

/// P1-8：组织条目创建走 `POST /api/ciphers/create` 的
/// `{"cipher": ..., "collectionIds": [...]}` 官方包装。
#[test]
fn create_cipher_in_org_wraps_with_collections() {
    let server = MockServer::start(
        move |request| {
            assert_eq!((request.method.as_str(), request.path.as_str()), ("POST", "/api/ciphers/create"));
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).expect("创建载荷 JSON");
            let cipher = body["cipher"].as_object().expect("cipher 包装缺失");
            assert!(cipher.contains_key("name"), "cipher 子对象应为完整载荷");
            assert_eq!(body["collectionIds"], serde_json::json!(["col-9"]));
            assert_eq!(cipher.get("organizationId"), Some(&serde_json::json!("org-c")));
            ("200 OK".to_owned(), r#"{ "id": "c-new-org" }"#.to_owned())
        },
        1,
    );
    let mut client = session_client(&server.base_url, "at-orgc", None);
    client.org_keys.insert("org-c".to_owned(), org_key());
    let id = client
        .create_cipher_in_org("org-c", &["col-9".to_owned()], &base_item("组织新条目"))
        .expect("创建失败");
    assert_eq!(id, "c-new-org");
}

/// P2：续期响应缺 / 空 `access_token` → 报错且不覆盖既有会话；
/// 新 `refresh_token` 缺失 → 保留旧值。
#[test]
fn refresh_login_rejects_empty_access_and_keeps_stale_refresh() {
    let server = MockServer::start(
        move |request| {
            assert_eq!(request.path, "/identity/connect/token");
            (
                "200 OK".to_owned(),
                r#"{ "access_token": "", "refresh_token": "" }"#.to_owned(),
            )
        },
        1,
    );
    let mut client = session_client(&server.base_url, "at-old", Some("rt-old"));
    let err = client.refresh_login().unwrap_err();
    assert!(err.to_string().contains("access_token"), "实际: {err:?}");
    // 半吊子续期不得覆盖既有会话。
    assert_eq!(client.access_token.as_ref().map(|t| t.as_str()), Some("at-old"));
    assert_eq!(client.refresh_token.as_ref().map(|t| t.as_str()), Some("rt-old"));

    // 新 refresh 缺失 → 旧值保留（部分服务器不轮换 refresh）。
    let server2 = MockServer::start(
        move |_request| {
            (
                "200 OK".to_owned(),
                r#"{ "access_token": "at-fresh" }"#.to_owned(),
            )
        },
        1,
    );
    let mut client2 = session_client(&server2.base_url, "at-old", Some("rt-keep"));
    client2.refresh_login().expect("access_token 非空应成功");
    assert_eq!(client2.access_token.as_ref().map(|t| t.as_str()), Some("at-fresh"));
    assert_eq!(
        client2.refresh_token.as_ref().map(|t| t.as_str()),
        Some("rt-keep"),
        "新 refresh 缺失应保留旧值"
    );
}

#[test]
fn sync_unwraps_profile_organizations_sha1_and_sha256_and_sends_client_version() {
    use sha2::Sha256;
    let mut rng = rand::rng();
    let private_key = rsa::PrivateKey::new(&mut rng, 2048).expect("RSA 测试密钥生成失败");
    let pub_key = private_key.to_public_key();
    let org1 = org_key();
    let org2 = UserKey::from_raw_64(&(120u8..184).collect::<Vec<u8>>()).expect("org2 key");
    let org2_item_key =
        UserKey::from_raw_64(&(160u8..224).collect::<Vec<u8>>()).expect("org2 item key");
    let org1_wrapped = crate::bitwarden::enc::rsa_public_wrap(&pub_key, &*org1.to_raw_64())
        .expect("SHA1 包装")
        .to_ciphertext();
    let org2_wrapped = EncString::Rsa2048OaepSha256B64 {
        data: pub_key
            .oaep_encrypt::<Sha256>(&*org2.to_raw_64())
            .expect("SHA256 包装"),
    }
    .to_ciphertext();
    let org2_item_wrapped = org2
        .encrypt(&*org2_item_key.to_raw_64())
        .expect("org2 cipher.key 包装")
        .to_ciphertext();
    let sync_body = serde_json::json!({
        "profile": {
            "id": "p-1",
            "email": "alice@example.com",
            "organizations": [
                { "id": "org-sha1", "key": org1_wrapped },
                { "id": "org-sha256", "key": org2_wrapped }
            ]
        },
        "folders": [],
        "ciphers": [
            {
                "id": "c-org1",
                "type": 1,
                "organizationId": "org-sha1",
                "name": org1.encrypt_str("Org SHA1").unwrap().to_ciphertext(),
                "login": { "username": org1.encrypt_str("u1").unwrap().to_ciphertext() }
            },
            {
                "id": "c-org2-keyed",
                "type": 1,
                "organizationId": "org-sha256",
                "key": org2_item_wrapped,
                "name": org2_item_key.encrypt_str("Org SHA256 Keyed").unwrap().to_ciphertext(),
                "login": { "username": org2_item_key.encrypt_str("u2").unwrap().to_ciphertext() }
            }
        ]
    })
    .to_string();

    let listener = TcpListener::bind("127.0.0.1:0").expect("回环绑定失败");
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept 失败");
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).expect("read 失败");
        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sync_body}",
            sync_body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        head
    });

    let mut client = session_client(&base_url, "at-sync", None);
    client.private_key = Some(private_key);
    let decrypted = client.sync().expect("sync 失败");
    let raw_head = handle.join().expect("server 线程 panic");
    let has_ver = raw_head.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("bitwarden-client-version") && v.trim() == "2025.1.0"
        })
    });
    assert!(has_ver, "应携带 Bitwarden-Client-Version 请求头: {raw_head}");
    assert_eq!(decrypted.skipped_ciphers, 0);
    assert_eq!(decrypted.items.len(), 2);
    assert_eq!(decrypted.items[0].username, "u1");
    assert_eq!(decrypted.items[1].username, "u2");
}

#[test]
fn sync_and_update_cipher_preserves_cipher_key_and_fido2_passthrough() {
    use base64::Engine as _;
    use p256::pkcs8::EncodePrivateKey as _;

    let user_key = test_key();
    let item_key = UserKey::from_raw_64(&(40u8..104).collect::<Vec<u8>>()).expect("item key");
    let wrapped_key = user_key
        .encrypt(&*item_key.to_raw_64())
        .expect("wrap item key")
        .to_ciphertext();
    let signing = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).expect("P-256");
    let pkcs8_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(signing.to_pkcs8_der().expect("PKCS#8").as_bytes());
    let sync_body = serde_json::json!({
        "profile": { "id": "p-1", "email": "alice@example.com" },
        "folders": [],
        "ciphers": [
            {
                "id": "c-keyed",
                "type": 1,
                "key": wrapped_key,
                "name": item_key.encrypt_str("GitHub Old").unwrap().to_ciphertext(),
                "login": {
                    "username": item_key.encrypt_str("old@example.com").unwrap().to_ciphertext(),
                    "password": item_key.encrypt_str("old-pw").unwrap().to_ciphertext(),
                    "uris": [{ "uri": item_key.encrypt_str("https://github.com").unwrap().to_ciphertext() }],
                    "fido2Credentials": [{
                        "credentialId": item_key.encrypt_str("b64.AQIDBA").unwrap().to_ciphertext(),
                        "rpId": item_key.encrypt_str("github.com").unwrap().to_ciphertext(),
                        "keyAlgorithm": item_key.encrypt_str("ECDSA").unwrap().to_ciphertext(),
                        "keyCurve": item_key.encrypt_str("P-256").unwrap().to_ciphertext(),
                        "keyValue": item_key.encrypt_str(&pkcs8_b64).unwrap().to_ciphertext(),
                        "counter": item_key.encrypt_str("5").unwrap().to_ciphertext()
                    }]
                }
            }
        ]
    })
    .to_string();
    let expected_key = wrapped_key.clone();
    let server = MockServer::start(
        move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/sync") => ("200 OK".to_owned(), sync_body.clone()),
            ("PUT", "/api/ciphers/c-keyed") => {
                let put: serde_json::Value =
                    serde_json::from_slice(&req.body).expect("PUT JSON");
                assert_eq!(put["key"].as_str(), Some(expected_key.as_str()));
                assert_eq!(put["login"]["fido2Credentials"].as_array().map(Vec::len), Some(1));
                ("200 OK".to_owned(), r#"{ "id": "c-keyed" }"#.to_owned())
            }
            other => panic!("unexpected request: {other:?}"),
        },
        2,
    );

    let mut client = session_client(&server.base_url, "at-k", None);
    let initial = client.sync().expect("sync 失败");
    assert_eq!(initial.items.len(), 1);
    assert_eq!(initial.passkeys.len(), 1);
    assert_eq!(client.synced_cipher_keys.get("c-keyed").map(String::as_str), Some(wrapped_key.as_str()));

    let mut updated = base_item("GitHub New");
    updated.username = "dwdcth@163.com".to_owned();
    updated.password = SecretString::new("new-pw");
    updated.urls = vec!["https://github.com/login".to_owned()];
    client.update_cipher("c-keyed", &updated).expect("update_cipher 失败");

    let recorded = server.requests.lock().unwrap();
    let mut put_cipher: serde_json::Value =
        serde_json::from_slice(&recorded[1].body).expect("PUT body JSON");
    put_cipher["id"] = serde_json::json!("c-keyed");
    let roundtrip_json = serde_json::json!({
        "profile": { "id": "p-1", "email": "alice@example.com" },
        "folders": [],
        "ciphers": [put_cipher]
    })
    .to_string();
    let roundtrip_resp = parse_sync_response(&roundtrip_json).expect("roundtrip parse");
    let roundtrip = decrypt_sync(&roundtrip_resp, &user_key, &std::collections::BTreeMap::new());
    assert_eq!(roundtrip.skipped_ciphers, 0);
    assert_eq!(roundtrip.items.len(), 1);
    assert_eq!(roundtrip.items[0].name, "GitHub New");
    assert_eq!(roundtrip.items[0].username, "dwdcth@163.com");
    assert_eq!(roundtrip.items[0].password.as_str(), "new-pw");
    assert_eq!(roundtrip.passkeys.len(), 1);
    assert_eq!(roundtrip.passkeys[0].rp_id, "github.com");
    assert_eq!(roundtrip.passkeys[0].sign_count, 5);
}

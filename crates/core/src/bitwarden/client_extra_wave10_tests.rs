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

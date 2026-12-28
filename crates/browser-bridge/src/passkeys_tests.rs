//! `browser-bridge::passkeys` 内联测试（拆分自 `passkeys.rs` 以满足行数上限；
//! `#[path]` 挂载为 `passkeys::tests`，`use super::*` 语义不变）。
use super::*;

fn payload_register() -> PasskeysPayload {
    PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        user_name: Some("alice".to_owned()),
        user_display_name: Some("Alice".to_owned()),
        user_id: Some(B64.encode(b"user-handle-1")),
        challenge: Some(B64.encode(b"challenge-1")),
        alg: None,
        ..PasskeysPayload::default()
    }
}

#[test]
fn register_then_assert_roundtrip_es256_and_eddsa() {
    let mut store = Vec::new();
    let reg = register_into(&mut store, &payload_register()).unwrap();
    assert!(!reg.credential_id.is_empty());
    assert!(reg.attestation_object.is_some());
    assert!(reg.client_data_json.is_some());
    assert_eq!(store.len(), 1);
    assert_eq!(store[0].alg, PasskeyAlg::Es256);
    assert_eq!(store[0].rp_id, "example.com");
    let client_data = B64
        .decode(reg.client_data_json.as_deref().unwrap())
        .unwrap();
    let cd: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
    assert_eq!(cd["type"], "webauthn.create");
    assert_eq!(cd["origin"], "https://example.com");
    assert_eq!(cd["challenge"], B64.encode(b"challenge-1"));

    // EdDSA（alg -8）。
    let mut ed_req = payload_register();
    ed_req.alg = Some(-8);
    ed_req.user_name = Some("bob".to_owned());
    let reg_ed = register_into(&mut store, &ed_req).unwrap();
    assert_eq!(store[1].alg, PasskeyAlg::EdDsa);
    assert_ne!(reg_ed.credential_id, reg.credential_id);

    // 断言：按 credentialIds 精确过滤。
    let mut get_req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        challenge: Some(B64.encode(b"challenge-2")),
        credential_ids: Some(vec![reg.credential_id.clone()]),
        ..PasskeysPayload::default()
    };
    let got = assert_from(&mut store, &get_req).unwrap();
    assert_eq!(got.sign_count, Some(1));
    assert_eq!(store[0].sign_count, 1);
    assert_eq!(store[1].sign_count, 0);
    let auth_data = B64.decode(got.authenticator_data.as_deref().unwrap()).unwrap();
    let client_data = B64.decode(got.client_data_json.as_deref().unwrap()).unwrap();
    let sig = B64.decode(got.signature.as_deref().unwrap()).unwrap();
    let client_json = String::from_utf8(client_data).unwrap();
    assert!(
        keyvault_core::passkeys::verify_assertion(
            &store[0],
            &auth_data,
            &client_json,
            &sig
        ),
        "断言签名应可被 COSE 公钥独立验证"
    );

    // 再断言一次 → sign_count 2。
    get_req.challenge = Some(B64.encode(b"challenge-3"));
    let got2 = assert_from(&mut store, &get_req).unwrap();
    assert_eq!(got2.sign_count, Some(2));
    assert_eq!(store[0].sign_count, 2);

    // EdDSA 断言。
    get_req.credential_ids = Some(vec![reg_ed.credential_id.clone()]);
    let got_ed = assert_from(&mut store, &get_req).unwrap();
    assert_eq!(got_ed.sign_count, Some(1));
    assert_eq!(store[1].sign_count, 1);
    let ed_auth = B64.decode(got_ed.authenticator_data.as_deref().unwrap()).unwrap();
    let ed_cd = String::from_utf8(
        B64.decode(got_ed.client_data_json.as_deref().unwrap()).unwrap(),
    )
    .unwrap();
    let ed_sig = B64.decode(got_ed.signature.as_deref().unwrap()).unwrap();
    assert_eq!(ed_sig.len(), 64);
    assert!(keyvault_core::passkeys::verify_assertion(
        &store[1],
        &ed_auth,
        &ed_cd,
        &ed_sig
    ));
}

#[test]
fn assert_errors() {
    let mut store = Vec::new();
    register_into(&mut store, &payload_register()).unwrap();
    // 缺 url。
    let req = PasskeysPayload {
        rp_id: Some("example.com".to_owned()),
        ..PasskeysPayload::default()
    };
    assert!(assert_from(&mut store, &req).unwrap_err().contains("url"));
    // 缺 rpId：按 WebAuthn 规范从 https://example.com 推导为 example.com 并成功。
    let req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        ..PasskeysPayload::default()
    };
    assert!(assert_from(&mut store, &req).is_ok());
    // 非安全上下文且缺 rpId → 仍应拒绝。
    let req = PasskeysPayload {
        url: Some("http://example.com".to_owned()),
        ..PasskeysPayload::default()
    };
    assert!(assert_from(&mut store, &req).unwrap_err().contains("安全上下文"));
    // 跨域 rp_id。
    let req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("evil.com".to_owned()),
        ..PasskeysPayload::default()
    };
    assert!(!assert_from(&mut store, &req).is_ok());
    // 无匹配凭据。
    let req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        credential_ids: Some(vec!["no-such-cred".to_owned()]),
        ..PasskeysPayload::default()
    };
    assert_eq!(assert_from(&mut store, &req).unwrap_err(), "no matching credential");
    // 空 credential_ids = 全部（取首条）。
    let req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        ..PasskeysPayload::default()
    };
    assert!(assert_from(&mut store, &req).is_ok());
}

#[test]
fn register_defaults_and_errors() {
    // 缺 url → Err。
    let mut store = Vec::new();
    assert!(register_into(&mut store, &PasskeysPayload::default()).is_err());
    // rp_id 缺省取 origin host；user 字段缺省回退 "user"；user_id 随机 16B。
    let req = PasskeysPayload {
        url: Some("https://Sub.Example.com:8443/login".to_owned()),
        ..PasskeysPayload::default()
    };
    let resp = register_into(&mut store, &req).unwrap();
    assert!(!resp.credential_id.is_empty());
    assert_eq!(store[0].rp_id, "sub.example.com");
    assert_eq!(store[0].user_name, "user");
    assert_eq!(store[0].user_display_name, "user");
    assert_eq!(store[0].user_id.len(), 16);
    // 非法 userId base64 → Err。
    let req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        user_id: Some("!!!not-base64".to_owned()),
        ..PasskeysPayload::default()
    };
    assert!(register_into(&mut store, &req).unwrap_err().contains("userId"));
}

#[test]
fn attestation_object_is_none_fmt_cbor() {
    use keyvault_core::passkeys::ciborium::{self, Value};
    let att = attestation_object(&[1, 2, 3]).unwrap();
    let bytes = B64.decode(att).unwrap();
    let value: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
    let Value::Map(entries) = value else {
        panic!("attestationObject 应为 CBOR map");
    };
    let mut fmt = None;
    let mut auth_data = None;
    let mut att_stmt_empty = false;
    for (k, v) in entries {
        if let Value::Text(name) = k {
            match name.as_str() {
                "fmt" => fmt = v.as_text().map(str::to_owned),
                "authData" => auth_data = v.as_bytes().cloned(),
                "attStmt" => att_stmt_empty = matches!(v, Value::Map(ref m) if m.is_empty()),
                _ => {}
            }
        }
    }
    assert_eq!(fmt.as_deref(), Some("none"));
    assert!(att_stmt_empty);
    assert_eq!(auth_data.as_deref(), Some(&[1_u8, 2, 3][..]));
}

#[test]
fn client_data_json_shape() {
    let raw = client_data_json_for("webauthn.get", "Y2hhbGxlbmdl", "https://example.com");
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["type"], "webauthn.get");
    assert_eq!(v["challenge"], "Y2hhbGxlbmdl");
    assert_eq!(v["origin"], "https://example.com");
    assert_eq!(v["crossOrigin"], false);
    assert!(!raw.contains(' '), "应为紧凑 JSON");
}

#[test]
fn exclude_credentials_multi_alg_and_error_codes() {
    let mut store = Vec::new();
    let reg = register_into(&mut store, &payload_register()).unwrap();
    let excluded_req = PasskeysPayload {
        exclude_credentials: Some(vec![reg.credential_id.clone()]),
        ..payload_register()
    };
    let err = register_into(&mut store, &excluded_req).unwrap_err();
    assert_eq!(error_code_for_message(&err), ERR_PASSKEYS_CREDENTIAL_IS_EXCLUDED);

    // 多算法协商：[-257 (RS256), -8 (EdDSA)] 应选 EdDSA。
    let multi_alg = PasskeysPayload {
        algorithms: Some(vec![-257, -8]),
        alg: Some(-257),
        ..payload_register()
    };
    let reg_ed = register_into(&mut store, &multi_alg).unwrap();
    assert_eq!(reg_ed.public_key_algorithm, Some(-8));
    assert_eq!(store[1].alg, PasskeyAlg::EdDsa);

    // 无支持算法 → 错误码 29。
    let unsupported = PasskeysPayload {
        algorithms: Some(vec![-257]),
        alg: Some(-257),
        ..payload_register()
    };
    let err = register_into(&mut store, &unsupported).unwrap_err();
    assert_eq!(error_code_for_message(&err), ERR_PASSKEYS_NO_SUPPORTED_ALGORITHMS);

    // 常见错误码映射。
    assert_eq!(error_code_for_message("no matching credential"), ERR_PASSKEYS_NO_LOGINS_FOUND);
    assert_eq!(error_code_for_message("rp_id 与 origin 不匹配: a vs b"), ERR_PASSKEYS_DOMAIN_RPID_MISMATCH);
    assert_eq!(error_code_for_message("request canceled"), ERR_PASSKEYS_REQUEST_CANCELED);
    assert_eq!(error_code_for_message("用户取消了登录"), ERR_PASSKEYS_REQUEST_CANCELED);
}

#[test]
fn validate_matching_and_select_second_credential() {
    let mut store = Vec::new();
    let mut req1 = payload_register();
    req1.user_name = Some("alice".to_owned());
    let first_rp = validate_register_request(&store, &req1).expect("register valid");
    assert_eq!(first_rp, "example.com");
    let reg1 = register_into(&mut store, &req1).unwrap();

    let excluded = PasskeysPayload {
        exclude_credentials: Some(vec![reg1.credential_id.clone()]),
        ..req1.clone()
    };
    assert_eq!(
        validate_register_request(&store, &excluded).unwrap_err(),
        "credential is excluded"
    );

    let mut req2 = payload_register();
    req2.user_name = Some("bob".to_owned());
    req2.alg = Some(-8);
    let _reg2 = register_into(&mut store, &req2).unwrap();

    let get_req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        challenge: Some(B64.encode(b"select-2nd")),
        ..PasskeysPayload::default()
    };
    let (rp_id, matches) = matching_credentials(&store, &get_req).expect("match ok");
    assert_eq!(rp_id, "example.com");
    assert_eq!(matches.len(), 2);

    let second_id = matches[1].id.clone();
    let resp = assert_with_credential(&mut store, &get_req, Some(&second_id)).expect("assert 2nd");
    assert_eq!(resp.sign_count, Some(1));
    assert_eq!(store[0].sign_count, 0);
    assert_eq!(store[1].sign_count, 1);
}

/// 官方 2.7.10 线请求解析：顶层 `publicKey` 对象 + origin /
/// relatedOrigins；旧 `passkeys` 嵌套形态兜底。
#[test]
fn payload_from_message_prefers_official_shape() {
    use crate::protocol::InnerMessage;
    let inner: InnerMessage = serde_json::from_str(
        r#"{
            "action": "passkeys-register",
            "origin": "https://example.com",
            "relatedOrigins": ["https://sub.example.com"],
            "groupName": "Example Group",
            "keys": [{"id": "kvid-1", "key": "perm-key-b64"}],
            "publicKey": {
                "challenge": "Y2hhbGxlbmdl",
                "rp": {"id": "example.com", "name": "Example"},
                "user": {"id": "dXNlci0x", "name": "alice", "displayName": "Alice"},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "allowCredentials": [{"type": "public-key", "id": "cGFzc2tleQ"}]
            }
        }"#,
    )
    .unwrap();
    let payload = payload_from_message(&inner);
    assert_eq!(payload.url.as_deref(), Some("https://example.com"));
    // rpId 兼取两形态：get 的 `publicKey.rpId` 与 register 的 `publicKey.rp.id`。
    assert_eq!(payload.rp_id.as_deref(), Some("example.com"));
    assert_eq!(payload.rp_name.as_deref(), Some("Example"));
    assert_eq!(payload.user_name.as_deref(), Some("alice"));
    assert_eq!(payload.user_display_name.as_deref(), Some("Alice"));
    assert_eq!(payload.user_id.as_deref(), Some("dXNlci0x"));
    assert_eq!(payload.challenge.as_deref(), Some("Y2hhbGxlbmdl"));
    assert_eq!(payload.alg, Some(-7));
    assert_eq!(
        payload.credential_ids.as_deref(),
        Some(&["cGFzc2tleQ".to_owned()][..])
    );
    assert_eq!(
        payload.related_origins.as_deref(),
        Some(&["https://sub.example.com".to_owned()][..])
    );

    // get（RequestOptions）形态：rpId 为 publicKey 直属字段。
    let get_shape: InnerMessage = serde_json::from_str(
        r#"{"action": "passkeys-get", "origin": "https://example.com",
            "publicKey": {"challenge": "Y2hh", "rpId": "example.com",
                "userVerification": "preferred"}}"#,
    )
    .unwrap();
    let payload = payload_from_message(&get_shape);
    assert_eq!(payload.url.as_deref(), Some("https://example.com"));
    assert_eq!(payload.rp_id.as_deref(), Some("example.com"));
    assert_eq!(payload.challenge.as_deref(), Some("Y2hh"));
    assert!(payload.credential_ids.is_none(), "空 allowCredentials 不构成过滤");

    // 旧嵌套形态兜底（无 publicKey 字段）。
    let legacy: InnerMessage = serde_json::from_str(
        r#"{"action": "passkeys-get",
            "passkeys": {"url": "https://example.com", "rpId": "example.com"}}"#,
    )
    .unwrap();
    let payload = payload_from_message(&legacy);
    assert_eq!(payload.url.as_deref(), Some("https://example.com"));
    assert_eq!(payload.rp_id.as_deref(), Some("example.com"));

    // publicKey 非对象（如字符串）→ 视同缺省走旧形态兜底。
    let bad: InnerMessage =
        serde_json::from_str(r#"{"action": "passkeys-get", "publicKey": "not-an-object"}"#)
            .unwrap();
    assert!(payload_from_message(&bad).url.is_none());
}

/// 响应转换：`id` / `rawId` 为 base64url，`type == "public-key"`，
/// 内层 response 按有无携带字段增减。
#[test]
fn public_key_credential_json_shape() {
    let mut store = Vec::new();
    let reg = register_into(&mut store, &payload_register()).unwrap();
    let cred = public_key_credential_json(&reg);
    let expected_raw = URL_SAFE_NO_PAD.encode(store[0].id.as_bytes());
    assert_eq!(cred["id"], serde_json::json!(expected_raw));
    assert_eq!(cred["rawId"], serde_json::json!(expected_raw));
    assert_eq!(cred["type"], "public-key");
    assert!(!expected_raw.contains('+') && !expected_raw.contains('/') && !expected_raw.contains('='));
    let inner = &cred["response"];
    for field in ["attestationObject", "clientDataJSON", "authenticatorData", "publicKey"] {
        let val = inner[field].as_str().unwrap();
        assert!(!val.contains('+') && !val.contains('/') && !val.contains('='), "{field} 应为 base64url: {val}");
    }
    assert_eq!(inner["publicKeyAlgorithm"], serde_json::json!(-7));
    assert_eq!(cred["authenticatorAttachment"], serde_json::json!("platform"));
    assert!(cred["clientExtensionResults"].is_object());
    assert!(inner["clientExtensionResults"].is_object());
    assert!(inner.get("signature").is_none());
    assert!(inner.get("userHandle").is_none());

    // 认证响应：authenticatorData / signature / userHandle 携带，
    // attestationObject 缺席。
    let get_req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        challenge: Some(B64.encode(b"challenge-2")),
        ..PasskeysPayload::default()
    };
    let got = assert_from(&mut store, &get_req).unwrap();
    let cred = public_key_credential_json(&got);
    assert_eq!(cred["type"], "public-key");
    let inner = &cred["response"];
    for field in ["authenticatorData", "clientDataJSON", "signature", "userHandle"] {
        let val = inner[field].as_str().unwrap();
        assert!(!val.contains('+') && !val.contains('/') && !val.contains('='), "{field} 应为 base64url: {val}");
    }
    assert!(inner.get("attestationObject").is_none());
}

/// relatedOrigins 候选匹配：主 origin 不匹配但候选命中 → 放行。
#[test]
fn related_origins_enable_cross_origin_assert() {
    let mut store = Vec::new();
    register_into(&mut store, &payload_register()).unwrap();
    // 主 origin 与 rp_id 完全不匹配，但候选 origin 命中 → 放行。
    let req = PasskeysPayload {
        url: Some("https://other.org".to_owned()),
        rp_id: Some("example.com".to_owned()),
        related_origins: Some(vec!["https://example.com".to_owned()]),
        ..PasskeysPayload::default()
    };
    assert!(assert_from(&mut store, &req).is_ok(), "候选 origin 命中应放行");
    // 无候选时同请求必须拒绝。
    let req = PasskeysPayload {
        url: Some("https://other.org".to_owned()),
        rp_id: Some("example.com".to_owned()),
        ..PasskeysPayload::default()
    };
    assert!(assert_from(&mut store, &req).is_err(), "无候选且不匹配应拒绝");
}

/// 官方线 allowCredentials 的 base64url id 也能命中凭据。
#[test]
fn allow_credentials_base64url_id_matches() {
    let mut store = Vec::new();
    let reg = register_into(&mut store, &payload_register()).unwrap();
    // 标准形态（response.credentialId 是 base64）转 base64url 后过滤。
    let raw = B64.decode(&reg.credential_id).unwrap();
    let b64url = URL_SAFE_NO_PAD.encode(raw);
    let req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        credential_ids: Some(vec![b64url]),
        ..PasskeysPayload::default()
    };
    assert!(assert_from(&mut store, &req).is_ok(), "base64url id 应命中");
}

/// 携带非空 `raw_id`（Bitwarden `"b64."` / UUID 解码字节）时，
/// 断言匹配与响应编解码均使用 `wire_id()`。
#[test]
fn assert_uses_wire_id_for_matching_and_response() {
    let raw = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    let mut cred = generate(
        PasskeyAlg::Es256,
        "example.com",
        "alice",
        "Alice",
        b"handle".to_vec(),
    )
    .expect("generate");
    cred.id = format!("b64.{}", URL_SAFE_NO_PAD.encode(&raw));
    cred.raw_id = raw.clone();

    let mut store = vec![cred];
    let req = PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        challenge: Some(B64.encode(b"chal-raw")),
        credential_ids: Some(vec![URL_SAFE_NO_PAD.encode(&raw)]),
        ..PasskeysPayload::default()
    };
    let got = assert_from(&mut store, &req).expect("应按 wire_id 匹配");
    assert_eq!(got.credential_id, B64.encode(&raw));
    let json = public_key_credential_json(&got);
    assert_eq!(json["id"], URL_SAFE_NO_PAD.encode(&raw));
    assert_eq!(json["rawId"], URL_SAFE_NO_PAD.encode(&raw));
}

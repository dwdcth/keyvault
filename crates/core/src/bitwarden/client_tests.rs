//! `bitwarden::client` 内联测试（Wave 8 起拆分为独立文件，行数红线；
//! `#[path]` 挂载为 `client::tests`，`use super::*` 语义不变——子模块
//! 可直接访问 `BitwardenClient` 私有字段注入会话态）。
use crate::model::VaultItem;
use super::*;
use crate::bitwarden::models::{
    CIPHER_TYPE_CARD, CIPHER_TYPE_LOGIN, CIPHER_TYPE_NOTE, CIPHER_TYPE_SSH_KEY,
};
use crate::model::{CustomField, LoginData};
use chrono::{DateTime, Utc};

fn test_key() -> UserKey {
    UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("测试密钥构造失败")
}

fn login_item() -> VaultItem {
    VaultItem {
        id: "item-1".to_owned(),
        account_id: "local-acc".to_owned(),
        name: "GitHub 中文条目".to_owned(),
        username: "alice@example.com".to_owned(),
        password: crate::model::SecretString::new("p@ss!中文"),
        urls: vec!["https://github.com".to_owned(), String::new()],
        totp: Some(crate::totp::parse_otpauth(
            "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
        ).expect("TOTP 解析失败")),
        notes: "中文备注".to_owned(),
        tags: vec![],
        fields: vec![CustomField::default()],
        attachments: vec![],
        kind: crate::model::ItemKind::Login(LoginData::default()),
        folder_id: Some("f-remote".to_owned()),
        favorite: true,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: DateTime::<Utc>::UNIX_EPOCH,
        updated_at: DateTime::<Utc>::UNIX_EPOCH,
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    }
}

/// 解回明文（与 cipher_request_payload 对偶，供断言）。
fn decrypt_field(key: &UserKey, raw: &str) -> String {
    let enc = EncString::parse(raw).expect("EncString 解析失败");
    key.decrypt_str(&enc).expect("解密失败")
}

#[test]
fn two_factor_provider_values() {
    assert_eq!(TwoFactorProvider::Authenticator.as_u8(), 0);
    assert_eq!(TwoFactorProvider::Email.as_u8(), 1);
    assert_eq!(TwoFactorProvider::from_u8(0), Some(TwoFactorProvider::Authenticator));
    assert_eq!(TwoFactorProvider::from_u8(1), Some(TwoFactorProvider::Email));
    assert_eq!(TwoFactorProvider::from_u8(2), None);
}

#[test]
fn parse_two_factor_prompt_variants() {
    // 数组形态（0/1 都在）：优先 Authenticator。
    let body = r#"{"TwoFactorProviders":[0,1],"error":"TwoFactor required"}"#;
    let prompt = parse_two_factor_prompt(body, "alice@example.com").expect("应解析出提示");
    assert_eq!(prompt.provider, TwoFactorProvider::Authenticator);
    assert_eq!(prompt.email_hint.as_deref(), Some("alice@example.com"));
    // 只有 Email（1）→ Email。
    let body = r#"{"TwoFactorProviders":[1]}"#;
    let prompt = parse_two_factor_prompt(body, "a@b.c").expect("应解析出提示");
    assert_eq!(prompt.provider, TwoFactorProvider::Email);
    // 对象键形态（官方部分版本）。
    let body = r#"{"TwoFactorProviders":{"0":null,"1":"x@y.z"}}"#;
    let prompt = parse_two_factor_prompt(body, "a@b.c").expect("对象键形态应解析");
    assert_eq!(prompt.provider, TwoFactorProvider::Authenticator);
    // 非 2FA 错误（密码错 invalid_grant）→ None。
    assert!(parse_two_factor_prompt(r#"{"error":"invalid_grant"}"#, "a@b.c").is_none());
    // 空提供方列表 → None。
    assert!(parse_two_factor_prompt(r#"{"TwoFactorProviders":[]}"#, "a@b.c").is_none());
    // 非 JSON → None。
    assert!(parse_two_factor_prompt("not json", "a@b.c").is_none());
}

#[test]
fn token_response_parses_official_and_alias_shapes() {
    // 官方形态：snake access_token / refresh_token + 大写 Key / PrivateKey。
    let official = r#"{
        "access_token": "at-1",
        "refresh_token": "rt-1",
        "Key": "2.abc|def|ghi",
        "PrivateKey": "2.jkl|mno|pqr"
    }"#;
    let token: TokenResponse = serde_json::from_str(official).expect("官方形态解析失败");
    assert_eq!(token.access_token, "at-1");
    assert_eq!(token.refresh_token.as_deref(), Some("rt-1"));
    assert_eq!(token.key.as_deref(), Some("2.abc|def|ghi"));
    assert_eq!(token.private_key.as_deref(), Some("2.jkl|mno|pqr"));
    // camelCase 变体（accessToken）。
    let alias = r#"{ "accessToken": "at-2" }"#;
    let token: TokenResponse = serde_json::from_str(alias).expect("别名形态解析失败");
    assert_eq!(token.access_token, "at-2");
    assert_eq!(token.refresh_token, None);
    assert_eq!(token.key, None);
    assert_eq!(token.private_key, None);
}

#[test]
fn cipher_request_payload_encrypts_all_fields() {
    let key = test_key();
    let item = login_item();
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("载荷构造失败");
    // 明文字段全部加密（可解回）。
    assert_eq!(payload.cipher_type, CIPHER_TYPE_LOGIN);
    assert_eq!(decrypt_field(&key, &payload.name), "GitHub 中文条目");
    assert_eq!(
        payload.notes.as_deref().map(|raw| decrypt_field(&key, raw)),
        Some("中文备注".to_owned())
    );
    let login = payload.login.as_ref().expect("登录载荷缺失");
    assert_eq!(
        login.username.as_deref().map(|raw| decrypt_field(&key, raw)),
        Some("alice@example.com".to_owned())
    );
    assert_eq!(
        login.password.as_deref().map(|raw| decrypt_field(&key, raw)),
        Some("p@ss!中文".to_owned())
    );
    // totp 重加密为 otpauth URI。
    let totp_raw = login.totp.as_deref().expect("totp 缺失");
    let totp_uri = decrypt_field(&key, totp_raw);
    assert!(totp_uri.starts_with("otpauth://totp/"));
    assert!(totp_uri.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
    // uris：非空 URL 全部上传（空串过滤）。
    let uris = login.uris.as_ref().expect("uris 缺失");
    assert_eq!(uris.len(), 1);
    assert_eq!(decrypt_field(&key, &uris[0].uri), "https://github.com");
    assert!(payload.favorite);
    assert_eq!(payload.folder_id.as_deref(), Some("f-remote"));
    // JSON 形态：`"type"`/`"folderId"` 字段名 + null 空值。
    let json = serde_json::to_string(&payload).expect("序列化失败");
    assert!(json.contains(r#""type":1"#), "JSON: {json}");
    assert!(json.contains(r#""folderId":"f-remote""#));
    assert!(json.contains(r#""uris":[{"uri":"2."#));
}

#[test]
fn cipher_request_payload_nulls_for_empty_values() {
    let key = test_key();
    let mut item = login_item();
    item.username = String::new();
    item.password = crate::model::SecretString::default();
    item.notes = String::new();
    item.urls = vec![String::new()];
    item.totp = None;
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("载荷构造失败");
    assert_eq!(payload.notes, None);
    let login = payload.login.as_ref().expect("登录载荷缺失");
    assert_eq!(login.username, None);
    assert_eq!(login.password, None);
    assert_eq!(login.totp, None);
    assert!(login.uris.is_none());
    // 空 null 值序列化为显式 null。
    let json = serde_json::to_string(&payload).expect("序列化失败");
    assert!(json.contains(r#""notes":null"#), "JSON: {json}");
    assert!(json.contains(r#""username":null"#));
    assert!(json.contains(r#""uris":null"#));
}

#[test]
fn cipher_request_payload_non_login_kinds() {
    let key = test_key();
    let mut item = login_item();
    item.kind = crate::model::ItemKind::Note;
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("载荷构造失败");
    assert_eq!(payload.cipher_type, CIPHER_TYPE_NOTE);
    assert!(payload.login.is_none());
    // 卡 / 身份占位（无登录载荷；Wave 10 起载荷子对象由 client_extra 编码，
    // 专项断言见 client_extra_tests）。
    item.kind = crate::model::ItemKind::Card(crate::model::CardData::default());
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("载荷构造失败");
    assert_eq!(payload.cipher_type, CIPHER_TYPE_CARD);
    assert!(payload.login.is_none());
    // SSH 密钥（type 5，Wave 10 建模）→ 正常产出载荷。
    item.kind = crate::model::ItemKind::SshKey(crate::model::SshKeyData::default());
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("载荷构造失败");
    assert_eq!(payload.cipher_type, CIPHER_TYPE_SSH_KEY);
    assert!(payload.login.is_none());
    assert!(payload.ssh_key.is_some());
    // 环境变量 / 新本地类型：编码为 SecureNote (type 2) + kv:type 字段。
    item.kind = crate::model::ItemKind::Env(crate::model::EnvData::default());
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("Env 应编码为 SecureNote");
    assert_eq!(payload.cipher_type, CIPHER_TYPE_NOTE);
    assert!(payload.secure_note.is_some());
    item.kind = crate::model::ItemKind::GpgKey(crate::model::GpgKeyData::default());
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("GpgKey 应编码为 SecureNote");
    assert_eq!(payload.cipher_type, CIPHER_TYPE_NOTE);
    assert!(payload.secure_note.is_some());
}

#[test]
fn cipher_write_response_parses_id_and_alias() {
    // 写回响应只解析 id（revisionDate 不解析：映射推进由上层近似处理）。
    let text = r#"{ "id": "cipher-uuid-1", "revisionDate": "2026-05-05T00:00:00.000Z" }"#;
    let parsed: CipherWriteResponse = serde_json::from_str(text).expect("解析失败");
    assert_eq!(parsed.id, "cipher-uuid-1");
    // uuid 别名形态。
    let text = r#"{ "uuid": "cipher-uuid-2" }"#;
    let parsed: CipherWriteResponse = serde_json::from_str(text).expect("解析失败");
    assert_eq!(parsed.id, "cipher-uuid-2");
}

#[test]
fn bitwarden_client_new_base_url() {
    let mut client = BitwardenClient::new("http://127.0.0.1:38080/").expect("客户端构造失败");
    // 会话初始为空；base 尾部 `/` 归一。
    assert_eq!(client.transport.prelogin_url(), "http://127.0.0.1:38080/identity/accounts/prelogin");
    assert_eq!(client.transport.legacy_prelogin_url(), "http://127.0.0.1:38080/api/accounts/prelogin");
    assert!(client.sync().is_err(), "未登录应报错");
}

#[test]
fn prelogin_falls_back_to_legacy_api_on_404_and_parses_pascal_case() {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = std::thread::spawn(move || {
        let mut paths = Vec::new();
        for (status, body) in [
            ("404 Not Found", "{}"),
            (
                "200 OK",
                r#"{"Kdf":0,"KdfIterations":600000,"KdfMemory":null,"KdfParallelism":null}"#,
            ),
        ] {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0_u8; 1024];
            let n = stream.read(&mut buf).expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or_default().to_owned();
            paths.push(first);
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
        }
        paths
    });
    let client = BitwardenClient::new(format!("http://127.0.0.1:{port}")).expect("client");
    let kdf = client.prelogin("User@Example.com").expect("fallback prelogin ok");
    assert_eq!(kdf.kdf, 0);
    assert_eq!(kdf.iterations, 600_000);
    let paths = handle.join().expect("join");
    assert!(paths[0].starts_with("POST /identity/accounts/prelogin "));
    assert!(paths[1].starts_with("POST /api/accounts/prelogin "));
}

#[test]
fn device_metadata_helpers_are_stable_and_valid() {
    let a = device_identifier("https://vault.example.com/", "User@Example.com");
    let b = device_identifier("https://vault.example.com", "user@example.com");
    assert_eq!(a, b);
    assert!(uuid::Uuid::parse_str(&a).is_ok());
    assert_eq!(auth_email_header(" User@Example.com "), "dXNlckBleGFtcGxlLmNvbQ");
}

/// P0-11：仅当存在组织密钥时才要求 RSA `private_key`——
/// 无组织账户缺 `PrivateKey` 也能 sync；有组织密钥而无 RSA 私钥 → 明确报错。
#[test]
fn sync_requires_private_key_only_when_org_keys_exist() {
    // 单请求回环 mock：读完请求头后回一个 JSON。
    fn spawn_sync_mock(status_line: &'static str, body: impl Into<String>) -> String {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("回环端口绑定失败");
        let port = listener.local_addr().expect("获取回环地址失败").port();
        let body = body.into();
        std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut sink = [0_u8; 1024];
            let _ = stream.read(&mut sink);
            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        });
        format!("http://127.0.0.1:{port}")
    }

    // 无组织：token + user_key 在、RSA 私钥缺 → sync 成功（空载荷）。
    let base = spawn_sync_mock(
        "200 OK",
        r#"{"profile":{"id":"p1","email":"a@b.c","name":"A"},"folders":[],"ciphers":[],"organizations":[],"collections":[]}"#,
    );
    let mut client = BitwardenClient::new(&base).expect("客户端构造失败");
    client.access_token = Some(SecretString::new("token"));
    client.user_key = Some(test_key());
    assert!(client.private_key.is_none(), "测试前提：无 RSA 私钥");
    let decrypted = client.sync().expect("无组织时不应要求 RSA 私钥");
    assert!(decrypted.items.is_empty());

    // 有组织密钥：RSA 私钥缺 → 报错文案含「RSA」（`4.` 形态为单段 base64）。
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let org_key = format!("4.{}", B64.encode(b"wrapped-org-key-bytes"));
    let body = format!(
        r#"{{"profile":{{"id":"p1","email":"a@b.c","name":"A"}},"folders":[],"ciphers":[],"organizations":[{{"id":"o1","key":"{org_key}"}}],"collections":[]}}"#
    );
    let base = spawn_sync_mock("200 OK", &body);
    let mut client = BitwardenClient::new(&base).expect("客户端构造失败");
    client.access_token = Some(SecretString::new("token"));
    client.user_key = Some(test_key());
    let err = client.sync().unwrap_err();
    assert!(
        err.to_string().contains("RSA"),
        "错误应指向缺失的 RSA 私钥，实际: {err:?}"
    );
}

/// P0-11：会话 token 以 `SecretString` 承载（Debug 遮蔽，明文不外泄）。
#[test]
fn session_tokens_are_secret_string_masked() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    // 形态合法的 `2.` EncString（iv 16 字节 | data | mac 32 字节）。
    let enc_string =
        format!("2.{}|{}|{}", B64.encode([0_u8; 16]), B64.encode(b"data"), B64.encode([0_u8; 32]));
    let secrets = LoginSecrets {
        access_token: SecretString::new("at-secret-value"),
        refresh_token: Some(SecretString::new("rt-secret-value")),
        protected_key: EncString::parse(&enc_string).expect("EncString 构造失败"),
        protected_private_key: None,
    };
    let debug = format!("{secrets:?}");
    assert!(!debug.contains("at-secret-value"), "Debug 不得泄露 access_token: {debug}");
    assert!(!debug.contains("rt-secret-value"), "Debug 不得泄露 refresh_token: {debug}");
    assert_eq!(secrets.access_token.as_str(), "at-secret-value");
}

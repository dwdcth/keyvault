//! `bitwarden::client_extra` 内联测试（`#[path]` 挂载为
//! `client_extra::tests`，可访问 `BitwardenClient` 的 `pub(crate)` 会话态）。
//!
//! 全部走本地 `TcpListener` 假服务器回环（绝不依赖外网），覆盖：
//! 2FA TOTP/Email 回调重试、`send-email-login`、`refresh_token` 续期与
//! sync 401 自动续期、Card/Identity/SshKey/fields/history/match 全字段
//! 加密往返、组织条目写回守卫、文件夹 CRUD / 回收站还原与永久删除、
//! Passkey ES256 反向编码往返与非 ES256 跳过守卫。
//! （Sends 相关测试在 `send_extra_tests.rs`。）
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rsa::pkcs8::EncodePrivateKey;

use crate::bitwarden::client_extra::{cipher_request_payload, encode_fido2_credentials};
use crate::bitwarden::models::parse_sync_response;
use crate::bitwarden::sync::decrypt_sync;
use crate::bitwarden::{
    BitwardenClient, EncString, KdfType, MasterKey, PreloginResponse, TwoFactorCallback,
    TwoFactorPrompt, TwoFactorProvider, UserKey,
};
use crate::model::{
    CardData, CustomField, FieldKind, IdentityData, ItemKind, LoginData, PasswordHistoryEntry,
    SecretString, SshKeyData, VaultItem,
};
use crate::passkeys::PasskeyAlg;
use crate::CoreError;

// ===== 回环 mock 服务器（raw body 保留字节） =====

/// mock 服务器记录的一个请求。
#[derive(Clone)]
struct Recorded {
    method: String,
    path: String,
    body: Vec<u8>,
    bearer: Option<String>,
    #[allow(dead_code)]
    content_type: Option<String>,
}

impl Recorded {
    /// body 的 UTF-8 有损视图（JSON / form 断言用）。
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// 回环假服务器：按 `handler` 顺序应答恰好 `expected` 个请求并记录。
struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

impl MockServer {
    fn start<H>(handler: H, expected: usize) -> Self
    where
        H: Fn(&Recorded) -> (String, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("回环端口绑定失败");
        let base_url = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("获取回环地址失败").port()
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        std::thread::spawn(move || {
            for _ in 0..expected {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let request = read_request(&mut stream);
                recorded.lock().expect("mock 请求锁损坏").push(request.clone());
                let (status, body) = handler(&request);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
            }
        });
        MockServer { base_url, requests }
    }
}

/// 读一个完整 HTTP 请求（头部 + `Content-Length` 定长 body，保留原始字节）。
fn read_request(stream: &mut TcpStream) -> Recorded {
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 4096];
    let head_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos + 4);
        }
        match stream.read(&mut chunk) {
            Ok(0) => break None,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break None,
        }
    };
    let Some(head_end) = head_end else {
        return Recorded {
            method: String::new(),
            path: String::new(),
            body: Vec::new(),
            bearer: None,
            content_type: None,
        };
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let content_length: usize = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse().ok())
        .unwrap_or(0);
    while raw.len() < head_end + content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    raw.truncate(head_end + content_length);
    let body = raw[head_end..].to_vec();
    let request_line = head.lines().next().unwrap_or_default().to_owned();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let header = |name: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim().to_owned())
    };
    Recorded {
        method,
        path: path.split('?').next().unwrap_or_default().to_owned(),
        body,
        bearer: header("authorization"),
        content_type: header("content-type"),
    }
}

// ===== 会话 / 登录素材 =====

fn test_key() -> UserKey {
    UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("测试密钥构造失败")
}

fn org_key() -> UserKey {
    UserKey::from_raw_64(&(100u8..164).collect::<Vec<u8>>()).expect("组织密钥构造失败")
}

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct horse 主密码";

fn pbkdf2_kdf() -> PreloginResponse {
    PreloginResponse {
        kdf: KdfType::PBKDF2_SHA256.0,
        iterations: 100_000,
        memory: None,
        parallelism: None,
    }
}

/// 登录素材：prelogin / token 响应（与客户端共享同一条派生链）。
fn login_fixtures() -> (String, String) {
    let kdf = pbkdf2_kdf();
    let user_key = test_key();
    let mut rng = rand::rng();
    let private_key = rsa::PrivateKey::new(&mut rng, 2048).expect("RSA 测试密钥生成失败");
    let der = private_key.to_pkcs8_der().expect("PKCS#8 编码失败");
    let master = MasterKey::derive(EMAIL, PASSWORD, &kdf).expect("测试 master 派生失败");
    let protected_key = master
        .stretch()
        .encrypt(&(0u8..64).collect::<Vec<u8>>())
        .expect("Key 字段加密失败")
        .to_ciphertext();
    let protected_private = user_key.encrypt(der.as_bytes()).expect("PrivateKey 加密失败");
    let prelogin = r#"{ "kdf": 0, "iterations": 100000 }"#.to_owned();
    let token = serde_json::json!({
        "access_token": "at-login",
        "refresh_token": "rt-login",
        "Key": protected_key,
        "PrivateKey": protected_private.to_ciphertext(),
    })
    .to_string();
    (prelogin, token)
}

/// 静态验证码回调。
struct FixedCode {
    code: &'static str,
}

impl TwoFactorCallback for FixedCode {
    fn obtain(&self, _prompt: &TwoFactorPrompt) -> Result<String, CoreError> {
        Ok(self.code.to_owned())
    }
}

/// 捕获提示的回调（断言 provider / email_hint）。
struct CapturingCode {
    code: &'static str,
    seen: Mutex<Vec<(TwoFactorProvider, Option<String>)>>,
}

impl TwoFactorCallback for CapturingCode {
    fn obtain(&self, prompt: &TwoFactorPrompt) -> Result<String, CoreError> {
        self.seen
            .lock()
            .expect("捕获锁损坏")
            .push((prompt.provider, prompt.email_hint.clone()));
        Ok(self.code.to_owned())
    }
}

// ===== 2FA 登录 =====

#[test]
fn login_two_factor_totp_retry_via_callback() {
    let (prelogin, token) = login_fixtures();
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/identity/accounts/prelogin") => ("200 OK".to_owned(), prelogin.clone()),
            ("POST", "/identity/connect/token") => {
                let body = request.text();
                if body.contains("twoFactorToken=654321") {
                    ("200 OK".to_owned(), token.clone())
                } else {
                    (
                        "400 Bad Request".to_owned(),
                        r#"{"TwoFactorProviders":[0],"error":"TwoFactor required"}"#.to_owned(),
                    )
                }
            }
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        3,
    );
    let mut client = BitwardenClient::new(&server.base_url).expect("客户端构造失败");
    let kdf = client.prelogin(EMAIL).expect("prelogin 失败");
    client
        .login_with_password(EMAIL, PASSWORD, &kdf, Some(&FixedCode { code: "654321" }))
        .expect("带 2FA 回调登录应成功");
    let requests = server.requests.lock().expect("mock 请求锁损坏");
    let token_requests: Vec<&Recorded> = requests
        .iter()
        .filter(|r| r.path == "/identity/connect/token")
        .collect();
    assert_eq!(token_requests.len(), 2, "应恰好两次 token 请求");
    let retry = token_requests[1].text();
    assert!(retry.contains("twoFactorToken=654321"), "重试表单: {retry}");
    assert!(retry.contains("twoFactorProvider=0"), "Authenticator 线值: {retry}");
}

#[test]
fn login_two_factor_email_prompt_and_wrong_code_rejected() {
    let (prelogin, _token) = login_fixtures();
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/identity/accounts/prelogin") => ("200 OK".to_owned(), prelogin.clone()),
            ("POST", "/identity/connect/token") => (
                "400 Bad Request".to_owned(),
                r#"{"TwoFactorProviders":[1],"error":"TwoFactor required"}"#.to_owned(),
            ),
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        3,
    );
    let callback = CapturingCode {
        code: "000000",
        seen: Mutex::new(Vec::new()),
    };
    let mut client = BitwardenClient::new(&server.base_url).expect("客户端构造失败");
    let kdf = client.prelogin(EMAIL).expect("prelogin 失败");
    let err = client
        .login_with_password(EMAIL, PASSWORD, &kdf, Some(&callback))
        .expect_err("错误验证码应被拒绝");
    assert!(err.to_string().contains("两步验证码不正确"), "实际: {err:?}");
    let seen = callback.seen.lock().expect("捕获锁损坏");
    assert_eq!(
        seen[0],
        (TwoFactorProvider::Email, Some(EMAIL.to_owned())),
        "Email 提供方 + 邮箱提示"
    );
}

#[test]
fn request_email_2fa_code_posts_master_hash() {
    let server = MockServer::start(move |_request| ("200 OK".to_owned(), "{}".to_owned()), 1);
    let client = BitwardenClient::new(&server.base_url).expect("客户端构造失败");
    let kdf = pbkdf2_kdf();
    client
        .request_email_2fa_code(EMAIL, PASSWORD, &kdf)
        .expect("重发验证码邮件应成功");
    let requests = server.requests.lock().expect("mock 请求锁损坏");
    let request = &requests[0];
    assert_eq!(request.method, "POST");
    // P0-5：官方端点为 api 域 /api/two-factor/send-email-login。
    assert_eq!(request.path, "/api/two-factor/send-email-login");
    let body: serde_json::Value = serde_json::from_str(&request.text()).expect("JSON 载荷");
    assert_eq!(body["email"].as_str(), Some(EMAIL));
    // P0-5：携带稳定 deviceIdentifier（与登录路径同派生）。
    let device_id = body["deviceIdentifier"].as_str().expect("缺 deviceIdentifier");
    assert!(
        uuid::Uuid::parse_str(device_id).is_ok(),
        "deviceIdentifier 应为 UUID 形态: {device_id}"
    );
    // masterPasswordHash 与登录派生同参（本地重算比对）。
    let master = MasterKey::derive(EMAIL, PASSWORD, &kdf).expect("派生失败");
    assert_eq!(
        body["masterPasswordHash"].as_str(),
        Some(master.auth_hash_b64(PASSWORD).as_str())
    );
}

// ===== refresh_token =====

/// 注入会话（免登录）：token + 用户密钥。
fn session_client(base_url: &str, access: &str, refresh: Option<&str>) -> BitwardenClient {
    let mut client = BitwardenClient::new(base_url).expect("客户端构造失败");
    client.access_token = Some(SecretString::new(access));
    client.refresh_token = refresh.map(SecretString::new);
    client.user_key = Some(test_key());
    client
}

#[test]
fn refresh_login_rotates_tokens() {
    let server = MockServer::start(
        move |request| {
            assert_eq!(request.path, "/identity/connect/token");
            let body = request.text();
            assert!(
                body.contains("grant_type=refresh_token"),
                "续期表单应带 grant_type=refresh_token: {body}"
            );
            assert!(body.contains("refresh_token=rt-1"), "表单: {body}");
            (
                "200 OK".to_owned(),
                r#"{ "access_token": "at-2", "refresh_token": "rt-2" }"#.to_owned(),
            )
        },
        1,
    );
    let mut client = session_client(&server.base_url, "at-1", Some("rt-1"));
    client.refresh_login().expect("续期失败");
    assert_eq!(client.require_token().expect("会话令牌"), "at-2");
    assert!(
        client.refresh_token.as_ref().is_some_and(|t| t.as_str() == "rt-2"),
        "轮换后的 refresh_token 应更新"
    );
    // 缺 refresh_token → 明确报错。
    client.refresh_token = None;
    let err = client.refresh_login().unwrap_err();
    assert!(err.to_string().contains("refresh_token"), "实际: {err:?}");
}

#[test]
fn sync_auto_refreshes_once_on_401() {
    let sync_body = r#"{"profile":{"id":"p1","email":"alice@example.com"},
        "folders":[],"ciphers":[],"organizations":[],"collections":[]}"#
        .to_owned();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_for_handler = Arc::clone(&calls);
    let sync_body_for_handler = sync_body;
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/identity/connect/token") => {
                ("200 OK".to_owned(), r#"{ "access_token": "at-new" }"#.to_owned())
            }
            ("GET", "/api/sync") => {
                let seen = calls_for_handler.fetch_add(1, Ordering::SeqCst);
                if seen == 0 {
                    ("401 Unauthorized".to_owned(), r#"{"error":"expired"}"#.to_owned())
                } else {
                    ("200 OK".to_owned(), sync_body_for_handler.clone())
                }
            }
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        3,
    );
    let mut client = session_client(&server.base_url, "at-expired", Some("rt-1"));
    let decrypted = client.sync().expect("401 后应自动续期并重试成功");
    assert!(decrypted.items.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 2, "sync 恰好请求两次");
    let requests = server.requests.lock().expect("mock 请求锁损坏");
    assert_eq!(
        requests[2].bearer.as_deref(),
        Some("Bearer at-new"),
        "重试应携带续期后的令牌"
    );
}

// ===== 全字段往返（Card / Identity / SshKey / fields / history / match） =====

fn base_item(name: &str) -> VaultItem {
    VaultItem {
        id: "item-1".to_owned(),
        account_id: "local-acc".to_owned(),
        name: name.to_owned(),
        username: "alice".to_owned(),
        password: SecretString::new("p@ss 中文"),
        urls: vec!["https://github.com".to_owned()],
        totp: None,
        notes: "备注".to_owned(),
        tags: vec![],
        fields: vec![],
        attachments: vec![],
        kind: ItemKind::Login(LoginData::default()),
        folder_id: None,
        favorite: false,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: DateTime::<Utc>::UNIX_EPOCH,
        updated_at: DateTime::<Utc>::UNIX_EPOCH,
        reprompt: false,
        archived_at: None,
        password_history: vec![],
        uri_match_modes: Default::default(),
        custom_icon: None,
    }
}

fn decrypt_to_string(key: &UserKey, raw: &str) -> String {
    key.decrypt_str(&EncString::parse(raw).expect("密文解析失败"))
        .expect("解密失败")
}

#[test]
fn cipher_payload_roundtrip_card_fields_history_match_reprompt() {
    let key = test_key();
    let mut item = base_item("全能登录条目");
    item.reprompt = true;
    item.archived_at = Some(DateTime::from_timestamp(1_850_000_000, 0).expect("时间戳非法"));
    item.uri_match_modes.insert("https://github.com".to_owned(), 2);
    item.fields = vec![
        CustomField {
            label: "恢复码".to_owned(),
            value: SecretString::new("A1B2C3"),
            hidden: true,
            kind: FieldKind::Hidden,
        },
        CustomField {
            label: "主邮箱".to_owned(),
            value: SecretString::new("a@b.c"),
            hidden: false,
            kind: FieldKind::Text,
        },
        CustomField {
            label: "自动提交".to_owned(),
            value: SecretString::new("true"),
            hidden: false,
            kind: FieldKind::Boolean,
        },
        CustomField {
            label: "密码引用".to_owned(),
            value: SecretString::default(),
            hidden: false,
            kind: FieldKind::Linked(2),
        },
    ];
    item.password_history = vec![PasswordHistoryEntry {
        password: SecretString::new("旧密码中文"),
        changed_at: DateTime::from_timestamp(1_700_000_000, 0).expect("时间戳非法"),
    }];
    let (payload, _skipped) = cipher_request_payload(&key, &item, &[], None).expect("载荷构造失败");
    assert_eq!(payload.cipher_type, 1);
    assert_eq!(payload.reprompt, Some(1));
    assert_eq!(payload.archived_date, item.archived_at);
    // fields：四种类型线值 + LinkedId。
    let fields = payload.fields.as_ref().expect("fields 缺失");
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[0].field_type, Some(1)); // Hidden
    assert_eq!(decrypt_to_string(&key, fields[0].name.as_deref().unwrap()), "恢复码");
    assert_eq!(decrypt_to_string(&key, fields[0].value.as_deref().unwrap()), "A1B2C3");
    assert_eq!(fields[1].field_type, Some(0)); // Text
    assert_eq!(fields[2].field_type, Some(2)); // Boolean
    assert_eq!(fields[3].field_type, Some(3)); // Linked
    assert_eq!(fields[3].linked_id, Some(2));
    // passwordHistory：cipher 顶层。
    let history = payload.password_history.as_ref().expect("passwordHistory 缺失");
    assert_eq!(decrypt_to_string(&key, history[0].password.as_deref().unwrap()), "旧密码中文");
    assert_eq!(history[0].last_used_date, Some(item.password_history[0].changed_at));
    // uris[].match 编码。
    let login = payload.login.as_ref().expect("login 缺失");
    let uris = login.uris.as_ref().expect("uris 缺失");
    assert_eq!(uris.len(), 1);
    assert_eq!(uris[0].match_type, Some(2));
    assert_eq!(decrypt_to_string(&key, &uris[0].uri), "https://github.com");
    // JSON 形态：passwordHistory 在顶层（不嵌在 login 内）。
    let json = serde_json::to_value(&payload).expect("序列化失败");
    assert!(
        json.get("passwordHistory").is_some(),
        "passwordHistory 应位于 cipher 顶层: {json}"
    );
    assert!(
        json["login"].get("passwordHistory").is_none(),
        "login 内不应再有 passwordHistory: {json}"
    );
    assert_eq!(json["fields"][0]["type"], 1);
    assert!(!json["login"]["uris"][0]["match"].is_null(), "uris[].match 应编码: {json}");

    // 反向：encode → decode 往返不丢字段（fields / history）。
    let decoded_fields =
        crate::bitwarden::sync_extra::decode_fields(&key, payload.fields.as_deref());
    assert_eq!(decoded_fields.len(), 4);
    assert_eq!(decoded_fields[0].effective_kind(), FieldKind::Hidden);
    assert_eq!(decoded_fields[0].value.as_str(), "A1B2C3");
    assert_eq!(decoded_fields[3].effective_kind(), FieldKind::Linked(2));
    let decoded_history = crate::bitwarden::sync_extra::decode_password_history(
        &key,
        payload.password_history.as_deref(),
    );
    assert_eq!(decoded_history.len(), 1);
    assert_eq!(decoded_history[0].password.as_str(), "旧密码中文");
}

#[test]
fn cipher_payload_roundtrip_card_identity_ssh_key() {
    let key = test_key();
    // 卡。
    let mut card_item = base_item("我的支付卡");
    let card_data = CardData {
        cardholder: "张三".to_owned(),
        number: SecretString::new("6222020000123456"),
        brand: "UnionPay".to_owned(),
        expiry_month: "08".to_owned(),
        expiry_year: "2031".to_owned(),
        cvv: SecretString::new("321"),
        from_month: "01".to_owned(),
        from_year: "2023".to_owned(),
    };
    card_item.kind = ItemKind::Card(card_data.clone());
    let (payload, _skipped) = cipher_request_payload(&key, &card_item, &[], None).expect("卡载荷构造失败");
    assert_eq!(payload.cipher_type, 3);
    let decoded = crate::bitwarden::sync_extra::decode_card(&key, payload.card.as_ref());
    // P2：startMonth / startYear 为本地专属槽位（官方网页端不识别，不上
    // 传），往返后为空——只校验其余字段不丢。
    let mut expect = card_data.clone();
    expect.from_month = String::new();
    expect.from_year = String::new();
    assert_eq!(decoded, expect);

    // 身份（full_name 尾部恰为 last_name → 拆分不重复；address 折入 address1）。
    let mut identity_item = base_item("我的身份");
    identity_item.kind = ItemKind::Identity(IdentityData {
        full_name: "San Zhang".to_owned(),
        email: "san@example.com".to_owned(),
        phone: "+8613800000000".to_owned(),
        address: "自由文本地址".to_owned(),
        document: String::new(),
        title: "Dr.".to_owned(),
        middle_name: "M".to_owned(),
        last_name: "Zhang".to_owned(),
        company: "Acme".to_owned(),
        ssn: SecretString::new("111-22-3333"),
        username: "szhang".to_owned(),
        passport_number: SecretString::new("E99"),
        license_number: SecretString::new("D88"),
        address1: String::new(),
        address2: String::new(),
        address3: String::new(),
        city: "北京".to_owned(),
        state: "BJ".to_owned(),
        postal_code: "100080".to_owned(),
        country: "CN".to_owned(),
    });
    let (payload, _skipped) = cipher_request_payload(&key, &identity_item, &[], None).expect("身份载荷构造失败");
    assert_eq!(payload.cipher_type, 4);
    let dto = payload.identity.as_ref().expect("identity 缺失");
    // 自由文本 address 折入 address1（address1 为空时）。
    assert_eq!(decrypt_to_string(&key, dto.address1.as_deref().unwrap()), "自由文本地址");
    let decoded = crate::bitwarden::sync_extra::decode_identity(&key, payload.identity.as_ref());
    assert_eq!(decoded.full_name, "San Zhang");
    assert_eq!(decoded.last_name, "Zhang");
    assert_eq!(decoded.ssn.as_str(), "111-22-3333");
    assert_eq!(decoded.city, "北京");

    // SSH（type 5，完整双向——不再跳过）。
    let mut ssh_item = base_item("跳板机密钥");
    ssh_item.kind = ItemKind::SshKey(SshKeyData {
        public_key: "ssh-ed25519 AAAAC3 test".to_owned(),
        private_key: SecretString::new("-----BEGIN OPENSSH PRIVATE KEY-----"),
        key_type: "ssh-ed25519".to_owned(),
        fingerprint: "SHA256:xyz".to_owned(),
        comment: "本地注释".to_owned(),
        certificate: String::new(),
    });
    let (payload, _skipped) = cipher_request_payload(&key, &ssh_item, &[], None).expect("SSH 载荷构造失败");
    assert_eq!(payload.cipher_type, 5);
    let decoded =
        crate::bitwarden::sync_extra::decode_ssh_key(&key, payload.ssh_key.as_ref())
            .expect("SSH 解码失败");
    assert_eq!(decoded.private_key.as_str(), "-----BEGIN OPENSSH PRIVATE KEY-----");
    assert_eq!(decoded.public_key, "ssh-ed25519 AAAAC3 test");
    assert_eq!(decoded.fingerprint, "SHA256:xyz");

    // 本地专属 5 类类型：编码为 SecureNote (type 2) + secureNote + kv:type 字段。
    for kind in [
        ItemKind::Env(crate::model::EnvData::default()),
        ItemKind::BankAccount(crate::model::BankAccountData::default()),
        ItemKind::DriversLicense(crate::model::DriversLicenseData::default()),
        ItemKind::Passport(crate::model::PassportData::default()),
        ItemKind::GpgKey(crate::model::GpgKeyData::default()),
    ] {
        let mut item = base_item("本地扩展条目");
        item.kind = kind;
        let (p, _) = cipher_request_payload(&key, &item, &[], None).expect("应编码为 SecureNote");
        assert_eq!(p.cipher_type, 2);
        assert!(p.secure_note.is_some());
    }
}

// ===== 组织条目写回守卫 =====

#[test]
fn update_cipher_uses_org_key_and_guards_missing_org_key() {
    let server = MockServer::start(
        move |request| {
            assert_eq!(request.method, "PUT");
            assert_eq!(request.path, "/api/ciphers/cipher-org");
            let body: serde_json::Value =
                serde_json::from_slice(&request.body).expect("PUT 载荷 JSON");
            assert_eq!(body["organizationId"].as_str(), Some("org-1"));
            // 密文每次加密 IV 随机——以**组织密钥**解密回明文比对（既验证
            // 加密方、又验证载荷语义）。
            let name_raw = body["name"].as_str().expect("name 缺失");
            let name_plain = org_key()
                .decrypt_str(&EncString::parse(name_raw).expect("密文解析失败"))
                .expect("组织密钥应能解密 name");
            assert_eq!(name_plain, "组织共享条目");
            (
                "200 OK".to_owned(),
                r#"{ "id": "cipher-org", "revisionDate": "2026-07-01T00:00:00.000Z" }"#.to_owned(),
            )
        },
        1,
    );
    let mut client = session_client(&server.base_url, "at-org", None);
    client.org_keys.insert("org-1".to_owned(), org_key());
    client.org_cipher_ids.insert("cipher-org".to_owned(), "org-1".to_owned());
    let item = base_item("组织共享条目");
    client.update_cipher("cipher-org", &item).expect("组织条目更新失败");

    // 归属已知但组织密钥缺失 → 拒绝（防用户密钥覆盖远端）。
    client.org_keys.clear();
    let err = client.update_cipher("cipher-org", &item).expect_err("应拒绝");
    assert!(
        err.to_string().contains("组织") && err.to_string().contains("拒绝"),
        "实际: {err:?}"
    );
}

// ===== 文件夹 CRUD / 回收站 =====

#[test]
fn folder_crud_restore_and_purge_roundtrip() {
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/api/folders") => {
                let body: serde_json::Value =
                    serde_json::from_slice(&request.body).expect("创建载荷 JSON");
                // 密文 IV 随机——解密回明文比对。
                let name_raw = body["name"].as_str().expect("name 缺失");
                let name_plain = test_key()
                    .decrypt_str(&EncString::parse(name_raw).expect("密文解析失败"))
                    .expect("用户密钥应能解密文件夹名");
                assert_eq!(name_plain, "新文件夹");
                ("200 OK".to_owned(), r#"{ "id": "folder-1" }"#.to_owned())
            }
            ("PUT", "/api/folders/folder-1") => {
                ("200 OK".to_owned(), r#"{ "id": "folder-1" }"#.to_owned())
            }
            ("DELETE", "/api/folders/folder-1") => ("200 OK".to_owned(), "{}".to_owned()),
            ("PUT", "/api/ciphers/c-1/restore") => ("200 OK".to_owned(), "{}".to_owned()),
            ("DELETE", "/api/ciphers/c-1") => ("200 OK".to_owned(), "{}".to_owned()),
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        5,
    );
    let client = session_client(&server.base_url, "at-folder", None);
    let id = client.create_folder("新文件夹").expect("创建文件夹失败");
    assert_eq!(id, "folder-1");
    client.rename_folder("folder-1", "改名后").expect("重命名失败");
    client.delete_folder("folder-1").expect("删除文件夹失败");
    client.restore_cipher("c-1").expect("还原失败");
    client.purge_cipher("c-1").expect("永久删除失败");
    let requests = server.requests.lock().expect("mock 请求锁损坏");
    let paths: Vec<String> =
        requests.iter().map(|r| format!("{} {}", r.method, r.path)).collect();
    assert_eq!(
        paths,
        [
            "POST /api/folders".to_owned(),
            "PUT /api/folders/folder-1".to_owned(),
            "DELETE /api/folders/folder-1".to_owned(),
            "PUT /api/ciphers/c-1/restore".to_owned(),
            "DELETE /api/ciphers/c-1".to_owned(),
        ]
    );
    assert!(requests.iter().all(|r| r.bearer.as_deref() == Some("Bearer at-folder")));
}

// ===== Passkey 反向编码（P1-22） =====

#[test]
fn fido2_credentials_roundtrip_es256_and_eddsa_skipped() {
    let es = crate::passkeys::generate(PasskeyAlg::Es256, "github.com", "alice", "Alice W", b"user-handle-9".to_vec()).expect("生成 ES256 凭据失败");
    let ed = crate::passkeys::generate(PasskeyAlg::EdDsa, "ed.example.com", "bob", "Bob", b"bob-handle".to_vec()).expect("生成 EdDSA 凭据失败");
    let key = test_key();
    let (encoded, skipped) = encode_fido2_credentials(&key, &[es.clone(), ed]).expect("编码失败");
    assert_eq!(skipped, 0, "ES256 与 EdDSA 均应编码");
    let dtos = encoded.expect("ES256 与 EdDSA 应编码");
    assert_eq!(dtos.len(), 2);

    // 反向：编码产物进 sync 响应 → decrypt_sync 还原回 PasskeyCredential。
    let enc = |plain: &str| key.encrypt_str(plain).expect("加密失败").to_ciphertext();
    let dto_value = |dto: &crate::bitwarden::models::Fido2CredentialDto| {
        serde_json::json!({
            "credentialId": dto.credential_id,
            "keyType": dto.key_type,
            "keyAlgorithm": dto.key_algorithm,
            "keyCurve": dto.key_curve,
            "keyValue": dto.key_value,
            "rpId": dto.rp_id,
            "userHandle": dto.user_handle,
            "userName": dto.user_name,
            "userDisplayName": dto.user_display_name,
            "counter": dto.counter,
            "creationDate": dto.creation_date.map(|d| d.to_rfc3339()),
        })
    };
    let json = serde_json::json!({
        "profile": { "id": "p-1", "email": "alice@example.com" },
        "folders": [],
        "ciphers": [{
            "id": "c-pk", "type": 1,
            "name": enc("带 Passkey 的登录"),
            "login": {
                "username": enc("alice"),
                "uris": [{ "uri": enc("https://github.com") }],
                "fido2Credentials": [dto_value(&dtos[0])],
            },
        }],
        "organizations": [],
        "collections": []
    })
    .to_string();
    let response = parse_sync_response(&json).expect("sync 响应解析失败");
    let decrypted = decrypt_sync(&response, &key, &std::collections::BTreeMap::new());
    assert_eq!(decrypted.passkeys.len(), 1);
    let round = &decrypted.passkeys[0];
    assert_eq!(round.rp_id, es.rp_id);
    assert_eq!(round.user_name, es.user_name);
    assert_eq!(round.user_display_name, es.user_display_name);
    assert_eq!(round.user_id, es.user_id);
    assert_eq!(round.sign_count, es.sign_count);
    assert_eq!(round.alg, PasskeyAlg::Es256);
    // 私钥可用（签名 / 验签闭环）。
    let auth_data = crate::passkeys::authenticator_data("github.com", 1, None);
    let client_json = r#"{"type":"webauthn.get","challenge":"rt"}"#;
    let sig = crate::passkeys::sign_assertion(round, &auth_data, client_json).expect("签名失败");
    assert!(crate::passkeys::verify_assertion(round, &auth_data, client_json, &sig));

    // 空列表 → (None, 0)；坏私钥 → 跳过计数。
    assert!(encode_fido2_credentials(&key, &[]).expect("空编码失败").0.is_none());
    let mut broken = es.clone();
    broken.private_key = SecretString::new("不是 PEM");
    let (_, skipped) = encode_fido2_credentials(&key, &[broken]).expect("编码失败");
    assert_eq!(skipped, 1, "坏私钥应跳过");
}


// Wave 10.1 追加测试整体拆分至子模块文件（行数红线；`use super::*`
// 经父 tests 模块可达全部 helper——子模块可见祖先私有项）。
#[path = "client_extra_wave10_tests.rs"]
mod wave10;

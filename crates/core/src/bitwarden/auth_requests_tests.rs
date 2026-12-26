//! `bitwarden::auth_requests` 回环测试（`#[path]` 挂载为 `auth_requests::tests`）。
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use rsa::pkcs8::EncodePublicKey as _;

use super::*;
use crate::bitwarden::enc::{EncString, UserKey, rsa_private_decrypt};
use crate::model::SecretString;

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    bearer: Option<String>,
    body: Vec<u8>,
}

impl Recorded {
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("请求体应为合法 JSON")
    }
}

struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

impl MockServer {
    fn start<H>(handler: H, expected: usize) -> Self
    where
        H: Fn(&Recorded) -> (&'static str, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("回环端口绑定失败");
        let base_url = format!(
            "http://127.0.0.1:{}",
            listener.local_addr().expect("地址读取失败").port()
        );
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        std::thread::spawn(move || {
            for _ in 0..expected {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let req = read_http_request(&mut stream);
                let (status, resp_body) = handler(&req);
                recorded
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(req);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Both);
            }
        });
        Self { base_url, requests }
    }

    fn take(&self) -> Vec<Recorded> {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn read_http_request(stream: &mut TcpStream) -> Recorded {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 2048];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => panic!("EOF before HTTP headers completed"),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
            Err(e) => panic!("read header failed: {e}"),
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.lines();
    let start_line = lines.next().unwrap_or_default();
    let mut parts = start_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut content_len = 0_usize;
    let mut bearer = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let val = val.trim();
            if key == "content-length" {
                content_len = val.parse::<usize>().unwrap_or(0);
            } else if key == "authorization" {
                bearer = val.strip_prefix("Bearer ").map(str::to_owned);
            }
        }
    }
    while buf.len() < header_end + content_len {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => panic!("read body failed: {e}"),
        }
    }
    let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();
    Recorded {
        method,
        path,
        bearer,
        body,
    }
}

fn logged_in_client(base_url: &str, raw_key: &[u8; 64]) -> BitwardenClient {
    let mut client = BitwardenClient::new(base_url).expect("客户端构建失败");
    client.access_token = Some(SecretString::new("bw-access-token"));
    client.user_key = Some(UserKey::from_raw_64(raw_key).expect("UserKey 构造失败"));
    client.device_id = Some("11111111-2222-4333-8444-555555555555".to_owned());
    client
}

fn generate_rsa_pair(bits: usize) -> (rsa::PrivateKey, String) {
    let mut rng = rand::rng();
    let priv_key = rsa::PrivateKey::new(&mut rng, bits).expect("RSA 密钥生成失败");
    let spki = priv_key
        .to_public_key()
        .to_public_key_der()
        .expect("SPKI DER 编码失败");
    (priv_key, B64.encode(spki.as_bytes()))
}

#[test]
fn list_auth_requests_parses_envelope_and_filters_pending() {
    let body = r#"{
        "object": "list",
        "data": [
            {
                "id": "req-pending",
                "publicKey": "AQID",
                "requestDeviceType": "Chrome Extension",
                "requestIpAddress": "203.0.113.10",
                "requestAccessCode": "alpha-bravo-charlie",
                "creationDate": "2026-12-26T10:00:00Z",
                "responseDate": null,
                "requestApproved": null,
                "origin": "https://vault.example.com"
            },
            {
                "id": "req-approved",
                "publicKey": "BAUG",
                "requestDeviceType": "iOS",
                "responseDate": "2026-12-26T10:01:00Z",
                "requestApproved": true
            },
            {
                "id": "req-denied",
                "publicKey": "BwgJ",
                "requestApproved": false
            }
        ]
    }"#;
    let server = MockServer::start(move |_| ("200 OK", body.to_owned()), 1);
    let raw_key = [7_u8; 64];
    let client = logged_in_client(&server.base_url, &raw_key);

    let all = list_auth_requests(&client).expect("list 应成功");
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].id, "req-pending");
    assert_eq!(all[0].request_device_type.as_deref(), Some("Chrome Extension"));
    assert_eq!(all[0].request_ip_address.as_deref(), Some("203.0.113.10"));
    assert_eq!(all[0].request_access_code.as_deref(), Some("alpha-bravo-charlie"));
    assert_eq!(all[0].origin.as_deref(), Some("https://vault.example.com"));

    let pending: Vec<_> = all.into_iter().filter(AuthRequestDto::is_pending).collect();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, "req-pending");

    let recorded = server.take();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].method, "GET");
    assert_eq!(recorded[0].path, "/api/auth-requests");
    assert_eq!(recorded[0].bearer.as_deref(), Some("bw-access-token"));
}

#[test]
fn list_auth_requests_tolerates_bare_array_and_rejects_bad_shape() {
    let bare = r#"[{"id":"req-1","publicKey":"AQID"}]"#;
    let server = MockServer::start(move |_| ("200 OK", bare.to_owned()), 1);
    let client = logged_in_client(&server.base_url, &[1_u8; 64]);
    let items = list_auth_requests(&client).expect("裸数组应兼容");
    assert_eq!(items.len(), 1);
    assert!(items[0].is_pending());

    let bad = MockServer::start(|_| ("200 OK", r#"{"object":"list"}"#.to_owned()), 1);
    let bad_client = logged_in_client(&bad.base_url, &[1_u8; 64]);
    let err = list_auth_requests(&bad_client).unwrap_err();
    assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");
}

#[test]
fn auth_request_fingerprint_is_deterministic_and_rejects_bad_base64() {
    let fp1 = auth_request_fingerprint("AQIDBA==").expect("合法 base64");
    let fp2 = auth_request_fingerprint("  AQIDBA== \n").expect("忽略首尾空白");
    let fp3 = auth_request_fingerprint("BAUGBw==").expect("不同输入");
    assert_eq!(fp1, fp2);
    assert_ne!(fp1, fp3);
    // SHA-256 = 32B = 64 hex 字符 = 16 组 4 位大写 hex（含 15 个空格）。
    let groups: Vec<&str> = fp1.split(' ').collect();
    assert_eq!(groups.len(), 16, "指纹: {fp1}");
    assert!(groups.iter().all(|g| {
        g.len() == 4
            && g.chars()
                .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
    }));
    for bad in ["", "   ", "!!!not-base64!!!"] {
        let err = auth_request_fingerprint(bad).unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "{bad:?} 实际: {err:?}");
    }
}

#[test]
fn respond_auth_request_approve_wraps_user_key_for_rsa_private_key() {
    let (priv_key, pub_b64) = generate_rsa_pair(2048);
    let raw_key: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1));
    let server = MockServer::start(|_| ("200 OK", "{}".to_owned()), 1);
    let client = logged_in_client(&server.base_url, &raw_key);

    respond_auth_request(&client, "req-approve-1", &pub_b64, true).expect("批准应成功");

    let recorded = server.take();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].method, "PUT");
    assert_eq!(recorded[0].path, "/api/auth-requests/req-approve-1");
    assert_eq!(recorded[0].bearer.as_deref(), Some("bw-access-token"));

    let json = recorded[0].json();
    assert_eq!(json.get("requestApproved"), Some(&serde_json::json!(true)));
    assert_eq!(json.get("masterPasswordHash"), Some(&serde_json::Value::Null));
    assert_eq!(
        json.get("deviceIdentifier"),
        Some(&serde_json::json!("11111111-2222-4333-8444-555555555555"))
    );
    let key_ct = json
        .get("key")
        .and_then(serde_json::Value::as_str)
        .expect("批准请求必须包含 key 字符串");
    assert!(key_ct.starts_with("4."), "应为 4. RSA-OAEP 形态: {key_ct}");
    let enc = EncString::parse(key_ct).expect("EncString 解析失败");
    let decrypted = rsa_private_decrypt(&priv_key, &enc).expect("RSA 解包失败");
    assert_eq!(decrypted.as_slice(), &raw_key[..], "解包后应与原 64B UserKey 完全一致");
}

#[test]
fn respond_auth_request_deny_sends_null_key() {
    let server = MockServer::start(|_| ("200 OK", "{}".to_owned()), 1);
    let client = logged_in_client(&server.base_url, &[9_u8; 64]);

    respond_auth_request(&client, "req-deny-1", "", false).expect("拒绝应成功");

    let recorded = server.take();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].method, "PUT");
    assert_eq!(recorded[0].path, "/api/auth-requests/req-deny-1");

    let json = recorded[0].json();
    assert_eq!(json.get("requestApproved"), Some(&serde_json::json!(false)));
    assert_eq!(json.get("key"), Some(&serde_json::Value::Null));
    assert_eq!(json.get("masterPasswordHash"), Some(&serde_json::Value::Null));
    assert_eq!(
        json.get("deviceIdentifier"),
        Some(&serde_json::json!("11111111-2222-4333-8444-555555555555"))
    );
}

#[test]
fn respond_auth_request_rejects_traversal_and_invalid_ids() {
    let client = logged_in_client("http://127.0.0.1:1", &[0_u8; 64]);
    for bad in [
        "",
        "   ",
        "../evil",
        "a/b",
        "a\\b",
        "req?admin=1",
        "req#frag",
        "req..id",
        "%2e%2e",
        " leading",
        "has space",
        "ctrl\nchar",
    ] {
        let err = respond_auth_request(&client, bad, "", false).unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "{bad:?} 实际: {err:?}");
    }
}

#[test]
fn auth_requests_validate_session_and_rsa_key_strength() {
    let bare = BitwardenClient::new("http://127.0.0.1:1").expect("客户端构建失败");
    assert!(list_auth_requests(&bare).is_err(), "缺 token 应拒绝 list");
    assert!(respond_auth_request(&bare, "req-1", "", false).is_err(), "缺 token 应拒绝 deny");

    let mut no_key = BitwardenClient::new("http://127.0.0.1:1").expect("客户端构建失败");
    no_key.access_token = Some(SecretString::new("tok"));
    assert!(
        respond_auth_request(&no_key, "req-1", "AQID", true).is_err(),
        "缺 user_key 应拒绝 approve"
    );

    let with_key = logged_in_client("http://127.0.0.1:1", &[2_u8; 64]);
    let (_, weak_pub_b64) = generate_rsa_pair(1024);
    let err = respond_auth_request(&with_key, "req-1", &weak_pub_b64, true).unwrap_err();
    assert!(matches!(err, CoreError::Crypto(_)), "弱 RSA 公钥应拒绝: {err:?}");
    let err = respond_auth_request(&with_key, "req-1", &B64.encode(b"not-spki"), true).unwrap_err();
    assert!(matches!(err, CoreError::Crypto(_)), "非法 SPKI 应拒绝: {err:?}");
}

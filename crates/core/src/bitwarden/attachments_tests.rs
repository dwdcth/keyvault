use std::io::Write as _;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use super::*;
use crate::bitwarden::enc::{EncString, UserKey};

fn test_key(seed: u8) -> UserKey {
    let raw: Vec<u8> = (0u8..64).map(|i| seed.wrapping_add(i)).collect();
    UserKey::from_raw_64(&raw).expect("user key")
}

struct RecordedReq {
    method: String,
    path: String,
    auth: Option<String>,
    _body: Vec<u8>,
}

fn read_http_req(stream: &mut std::net::TcpStream) -> RecordedReq {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = stream.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = header_end
            && buf.len() >= end + content_len
        {
            break;
        }
    }
    let end = header_end.unwrap_or(buf.len());
    let head = String::from_utf8_lossy(&buf[..end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let auth = lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case("authorization").then(|| v.trim().to_owned())
    });
    let _body = buf[end..].to_vec();
    RecordedReq { method, path, auth, _body }
}

fn spawn_server<F>(count: usize, handler: F) -> (String, Arc<Mutex<Vec<RecordedReq>>>)
where
    F: Fn(&RecordedReq) -> (String, &'static str, Vec<u8>) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&recorded);
    thread::spawn(move || {
        for _ in 0..count {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let req = read_http_req(&mut stream);
            let (status, ctype, body) = handler(&req);
            rec_clone.lock().unwrap().push(req);
            let header = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(&body);
        }
    });
    (format!("http://{addr}"), recorded)
}

fn authed_client(base_url: &str, key: UserKey) -> BitwardenClient {
    let mut c = BitwardenClient::new(base_url).expect("client");
    c.access_token = Some(crate::model::SecretString::new("tok-secret"));
    c.user_key = Some(key);
    c
}

#[test]
fn enc_buffer_roundtrip_mac_check_and_legacy_cbc() {
    let key = test_key(1);
    let plain = b"hello bitwarden attachment binary payload";
    let enc = encrypt_enc_buffer(&key, plain).expect("encrypt");
    assert_eq!(enc[0], ENC_BUF_CBC_HMAC);
    assert_eq!(decrypt_enc_buffer(&key, &enc).expect("decrypt"), plain);

    let mut tampered = enc.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert!(decrypt_enc_buffer(&key, &tampered).is_err(), "篡改密文应验签失败");

    // 0x00 旧版无 MAC 附件解密。
    let EncString::Aes256CbcHmacSha256B64 { iv, data, .. } = key.encrypt(plain).unwrap() else {
        panic!("expected 2.");
    };
    let mut legacy = vec![ENC_BUF_CBC_ONLY];
    legacy.extend_from_slice(&iv);
    legacy.extend_from_slice(&data);
    assert_eq!(decrypt_enc_buffer(&key, &legacy).expect("legacy decrypt"), plain);
}

#[test]
fn download_attachment_respects_origin_bearer_and_external_key() {
    let user_key = test_key(10);
    let att_key = test_key(80);
    let enc_att_key = user_key.encrypt(&*att_key.to_raw_64()).unwrap().to_ciphertext();
    let enc_body = encrypt_enc_buffer(&att_key, b"ext-secret").unwrap();

    // 外部服务器：绝不应收到 Authorization 头。
    let (ext_url, ext_reqs) = spawn_server(1, move |_req| {
        ("200 OK".into(), "application/octet-stream", enc_body.clone())
    });
    let same_body = encrypt_enc_buffer(&user_key, b"same-secret").unwrap();
    let (base_url, base_reqs) = spawn_server(1, move |_req| {
        ("200 OK".into(), "application/octet-stream", same_body.clone())
    });

    let client = authed_client(&base_url, user_key);
    let ext_att = RemoteAttachment {
        id: "a-ext".into(),
        name: "ext.bin".into(),
        size_bytes: 10,
        key_enc: Some(enc_att_key),
        url: Some(format!("{ext_url}/blob?sas=1")),
        name_fallback: false,
    };
    assert_eq!(client.download_attachment("c-1", &ext_att).unwrap(), b"ext-secret");
    assert!(ext_reqs.lock().unwrap()[0].auth.is_none(), "跨源下载绝不泄漏 Bearer");

    let same_att = RemoteAttachment {
        id: "a-same".into(),
        name: "same.bin".into(),
        size_bytes: 11,
        key_enc: None,
        url: Some("/attachments/c-1/a-same".into()),
        name_fallback: false,
    };
    assert_eq!(client.download_attachment("c-1", &same_att).unwrap(), b"same-secret");
    assert_eq!(base_reqs.lock().unwrap()[0].auth.as_deref(), Some("Bearer tok-secret"));
}

#[test]
fn upload_v2_direct_azure_v1_fallback_and_delete() {
    let key = test_key(5);
    // v2 Direct
    let (url_direct, reqs_direct) = spawn_server(2, |req| {
        if req.path.ends_with("/attachment/v2") {
            let body = serde_json::json!({ "attachmentId": "att-d1", "fileUploadType": 0 }).to_string();
            ("200 OK".into(), "application/json", body.into_bytes())
        } else {
            ("200 OK".into(), "application/json", b"{}".to_vec())
        }
    });
    let client = authed_client(&url_direct, key.clone());
    assert_eq!(client.upload_attachment("c-1", "a.txt", b"direct-data").unwrap(), "att-d1");
    assert!(reqs_direct.lock().unwrap()[1].path.ends_with("/attachment/att-d1"));

    // v2 Azure
    let (az_url, az_reqs) = spawn_server(1, |_| ("201 Created".into(), "text/plain", Vec::new()));
    let az_target = format!("{az_url}/upload?sas=xyz");
    let (url_az, _) = spawn_server(1, move |_| {
        let body = serde_json::json!({
            "attachmentId": "att-az1",
            "fileUploadType": 1,
            "url": az_target,
        }).to_string();
        ("200 OK".into(), "application/json", body.into_bytes())
    });
    let client_az = authed_client(&url_az, key.clone());
    assert_eq!(client_az.upload_attachment("c-1", "b.txt", b"azure-data").unwrap(), "att-az1");
    assert!(az_reqs.lock().unwrap()[0].auth.is_none(), "Azure 直传绝不泄漏 Bearer");

    // v1 回退（集合差分，新增项位于数组首位而非末尾）+ DELETE 404 幂等
    let (url_v1, _) = spawn_server(4, |req| {
        if req.method == "POST" && req.path.ends_with("/attachment/v2") {
            ("404 Not Found".into(), "text/plain", b"no v2".to_vec())
        } else if req.method == "GET" && req.path.ends_with("/api/ciphers/c-1") {
            let body = serde_json::json!({ "attachments": [{ "id": "att-old" }] }).to_string();
            ("200 OK".into(), "application/json", body.into_bytes())
        } else if req.method == "POST" && req.path.ends_with("/attachment") {
            let body = serde_json::json!({
                "attachments": [{ "id": "att-v1" }, { "id": "att-old" }]
            })
            .to_string();
            ("200 OK".into(), "application/json", body.into_bytes())
        } else {
            ("404 Not Found".into(), "text/plain", Vec::new())
        }
    });
    let client_v1 = authed_client(&url_v1, key.clone());
    assert_eq!(client_v1.upload_attachment("c-1", "c.txt", b"legacy-data").unwrap(), "att-v1");
    assert!(client_v1.delete_attachment("c-1", "att-v1").is_ok(), "DELETE 404 幂等成功");

    // v2 init 成功但内容上传失败 → 尽力 DELETE 清理远端孤儿附件
    let (url_orphan, orphan_reqs) = spawn_server(3, |req| {
        if req.method == "POST" && req.path.ends_with("/attachment/v2") {
            let body = serde_json::json!({ "attachmentId": "att-orphan", "fileUploadType": 0 }).to_string();
            ("200 OK".into(), "application/json", body.into_bytes())
        } else if req.method == "POST" && req.path.ends_with("/attachment/att-orphan") {
            ("500 Internal Server Error".into(), "text/plain", b"boom".to_vec())
        } else {
            ("200 OK".into(), "application/json", b"{}".to_vec())
        }
    });
    let client_orphan = authed_client(&url_orphan, key.clone());
    assert!(client_orphan.upload_attachment("c-1", "d.txt", b"fail-data").is_err());
    let reqs = orphan_reqs.lock().unwrap();
    assert!(
        reqs.iter().any(|r| r.method == "DELETE" && r.path.ends_with("/attachment/att-orphan")),
        "v2 内容上传失败应尽力清理远端孤儿附件"
    );

    // 流式体积上限校验（Content-Length 超限与 chunked 无 Content-Length 超限均拒绝）
    let big_plain = vec![b'x'; 8192];
    let big_enc = encrypt_enc_buffer(&key, &big_plain).unwrap();
    let (url_cl, _) = spawn_server(1, move |_| {
        ("200 OK".into(), "application/octet-stream", big_enc.clone())
    });
    let client_cl = authed_client(&url_cl, key.clone());
    let cl_att = RemoteAttachment {
        id: "a-big".into(),
        name: "big.bin".into(),
        size_bytes: 1,
        key_enc: None,
        url: Some("/attachments/c-1/a-big".into()),
        name_fallback: false,
    };
    assert!(client_cl.download_attachment_with_limit("c-1", &cl_att, 1024).is_err());

    let chunk_enc = encrypt_enc_buffer(&key, &big_plain).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind chunked");
    let addr = listener.local_addr().expect("addr");
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = read_http_req(&mut stream);
            let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(format!("{:x}\r\n", chunk_enc.len()).as_bytes());
            let _ = stream.write_all(&chunk_enc);
            let _ = stream.write_all(b"\r\n0\r\n\r\n");
        }
    });
    let client_chunk = authed_client(&format!("http://{addr}"), key);
    let chunk_att = RemoteAttachment {
        id: "a-chunk".into(),
        name: "chunk.bin".into(),
        size_bytes: 1,
        key_enc: None,
        url: Some("/attachments/c-1/a-chunk".into()),
        name_fallback: false,
    };
    assert!(client_chunk.download_attachment_with_limit("c-1", &chunk_att, 1024).is_err());
}

#[test]
fn ed25519_passkey_encode_and_decode_roundtrip() {
    let key = test_key(33);
    let ed = crate::passkeys::generate(
        crate::passkeys::PasskeyAlg::EdDsa,
        "example.com",
        "alice",
        "Alice",
        b"ed-uid".to_vec(),
    )
    .expect("generate ed25519");
    let (encoded, skipped) = crate::bitwarden::encode_fido2_credentials(&key, std::slice::from_ref(&ed)).expect("encode");
    assert_eq!(skipped, 0);
    let dto = &encoded.expect("some")[0];
    let decoded = crate::bitwarden::fido2_encode::decrypt_fido2_credential(dto, &key).expect("decode");
    assert_eq!(decoded.alg, crate::passkeys::PasskeyAlg::EdDsa);
    assert_eq!(decoded.rp_id, ed.rp_id);
    assert_eq!(decoded.user_name, ed.user_name);
    assert_eq!(decoded.cose_public_key, ed.cose_public_key);
    let auth_data = crate::passkeys::authenticator_data("example.com", 1, None);
    let client_json = r#"{"type":"webauthn.get","challenge":"ed-rt"}"#;
    let sig = crate::passkeys::sign_assertion(&decoded, &auth_data, client_json).expect("sign");
    assert!(crate::passkeys::verify_assertion(&decoded, &auth_data, client_json, &sig));
}

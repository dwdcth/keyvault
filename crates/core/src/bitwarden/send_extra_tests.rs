//! `bitwarden::send_extra` 内联测试（`#[path]` 挂载为 `send_extra::tests`）。
//!
//! 回环 mock 覆盖：`hideEmail` 透传创建、PUT 编辑（Send key 解包 + 同 key
//! 重加密 + 既有口令密文透传）、removePassword、文件 Send（`/file/v2` +
//! multipart 直传的边界 / 部件 / 字节完整性）。
use std::io::{Read as _, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chrono::DateTime;
use rsa::pkcs8::EncodePrivateKey;

use crate::bitwarden::models::HttpTransport;
use crate::bitwarden::send_extra::{
    create_remote_file_send, create_remote_send_opts, edit_remote_send, edit_remote_send_ex,
    remove_remote_send_password,
};
use crate::bitwarden::{
    BitwardenClient, EncString, UserKey, parse_private_key, rsa_public_wrap,
};
use crate::model::{SecretString, SendItem};

// ===== 回环 mock（与 client_extra_tests 同构；raw body 保留字节） =====

#[derive(Clone)]
struct Recorded {
    method: String,
    path: String,
    raw_target: String,
    body: Vec<u8>,
    bearer: Option<String>,
    content_type: Option<String>,
    ms_blob_type: Option<String>,
}

impl Recorded {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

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
            raw_target: String::new(),
            body: Vec::new(),
            bearer: None,
            content_type: None,
            ms_blob_type: None,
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
    let raw_target = parts.next().unwrap_or_default().to_owned();
    let header = |name: &str| {
        head.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim().to_owned())
    };
    Recorded {
        method,
        path: raw_target.split('?').next().unwrap_or_default().to_owned(),
        raw_target,
        body,
        bearer: header("authorization"),
        content_type: header("content-type"),
        ms_blob_type: header("x-ms-blob-type"),
    }
}

// ===== 会话素材 =====

fn test_key() -> UserKey {
    UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("测试密钥构造失败")
}

/// 带 RSA 私钥的会话（Sends 动作需要 send_session 三元组）。
fn send_session_client(base_url: &str) -> BitwardenClient {
    let mut client = BitwardenClient::new(base_url).expect("客户端构造失败");
    client.access_token = Some(SecretString::new("at-send"));
    client.user_key = Some(test_key());
    let mut rng = rand::rng();
    let private_key = rsa::PrivateKey::new(&mut rng, 2048).expect("RSA 测试密钥生成失败");
    let der = private_key.to_pkcs8_der().expect("PKCS#8 编码失败");
    client.private_key = Some(parse_private_key(der.as_bytes()).expect("RSA 私钥解析失败"));
    client
}

fn send_draft() -> SendItem {
    SendItem {
        id: "draft-1".to_owned(),
        name: "分享文本".to_owned(),
        text: SecretString::new("正文机密中文"),
        mime: "text/plain".to_owned(),
        notes: "附注".to_owned(),
        password: Some(SecretString::new("send-pw")),
        max_accesses: Some(3),
        accessed: 0,
        expires_at: Some(DateTime::from_timestamp(1_900_000_000, 0).expect("时间戳非法")),
        created_at: DateTime::from_timestamp(1_800_000_000, 0).expect("时间戳非法"),
        disabled: false,
    }
}

#[test]
fn sends_create_passthrough_hide_email() {
    let server = MockServer::start(
        move |_request| {
            (
                "200 OK".to_owned(),
                r#"{ "id": "send-1", "accessId": "access-1" }"#.to_owned(),
            )
        },
        2, // 两次 create（hideEmail true / false 各一次）
    );
    let mut client = send_session_client("http://127.0.0.1:1");
    client.transport = HttpTransport::new(&server.base_url);
    let link = create_remote_send_opts(&mut client, &send_draft(), true).expect("创建失败");
    assert!(link.url.starts_with(&format!("{}/#/send/access-1/", server.base_url)));
    let requests = server.requests.lock().expect("mock 请求锁损坏");
    let body: serde_json::Value =
        serde_json::from_str(&requests[0].text()).expect("创建载荷 JSON");
    assert_eq!(body["hideEmail"], serde_json::Value::Bool(true), "hideEmail 应透传");
    assert_eq!(requests[0].bearer.as_deref(), Some("Bearer at-send"));
    // P0-2 线协议：`disabled`（非 deactivated）+ 必填 `deletionDate` +
    // 顶层 `password`（text 载荷不再携带口令）。
    assert_eq!(body["disabled"], serde_json::Value::Bool(false));
    assert!(body["deletionDate"].as_str().is_some(), "deletionDate 必填");
    assert!(body["password"].as_str().is_some_and(|s| s.starts_with("2.")));
    assert!(body["text"].get("password").is_none(), "口令不得留在 text 载荷");
    assert!(body.get("deactivated").is_none(), "不应再上传 deactivated 字段");
    // `sends::create_remote_send`（冻结签名）与 hide_email=false 等价路径。
    drop(requests);
    let link = create_remote_send_opts(&mut client, &send_draft(), false).expect("创建失败");
    assert!(link.url.contains("/#/send/access-1/"));
}

#[test]
fn sends_edit_puts_with_send_key_and_remove_password() {
    // 服务器侧：预置 Send key（4. 包装）+ 既有口令密文（Send key 加密）。
    let (client, private_key) = {
        let client = send_session_client("http://127.0.0.1:1");
        let pk = client.private_key.clone().expect("会话 RSA 私钥");
        (client, pk)
    };
    let send_key = UserKey::from_raw_64(&(7_u8..71).collect::<Vec<u8>>()).expect("Send key");
    let kept_password = send_key
        .encrypt_str("旧口令保留")
        .expect("口令加密失败")
        .to_ciphertext();
    let wrapped_key =
        rsa_public_wrap(&private_key.to_public_key(), &(7_u8..71).collect::<Vec<u8>>())
            .expect("Send key 包装失败")
            .to_ciphertext();
    let list_body = serde_json::json!({"object": "list", "data": [{
        "id": "send-9",
        "accessId": "access-9",
        "key": wrapped_key,
        "name": "2.旧名",
        "password": kept_password.clone(),
        "deletionDate": "2030-01-01T00:00:00+00:00",
        "text": { "text": "2.旧正文" },
    }]})
    .to_string();
    let put_bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let put_bodies_for_handler = Arc::clone(&put_bodies);
    let list_body_for_handler = list_body;
    let remove_password_hits = Arc::new(AtomicUsize::new(0));
    let remove_hits_for_handler = Arc::clone(&remove_password_hits);
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/api/sends") => ("200 OK".to_owned(), list_body_for_handler.clone()),
            ("PUT", "/api/sends/send-9") => {
                put_bodies_for_handler
                    .lock()
                    .expect("PUT 记录锁损坏")
                    .push(request.body.clone());
                ("200 OK".to_owned(), r#"{ "id": "send-9" }"#.to_owned())
            }
            ("PUT", "/api/sends/send-9/remove-password") => {
                remove_hits_for_handler.fetch_add(1, Ordering::SeqCst);
                ("200 OK".to_owned(), "{}".to_owned())
            }
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        4, // GET + PUT 编辑 + PUT 移除口令 + GET（send-missing 编辑定位）
    );
    let mut client = client;
    client.transport = HttpTransport::new(&server.base_url);

    edit_remote_send(
        &client,
        "send-9",
        "新名称",
        "新附注",
        "新正文",
        None, // 保留既有口令
        Some(5),
        None,
        false,
        true, // hideEmail
    )
    .expect("编辑失败");
    let bodies = put_bodies.lock().expect("PUT 记录锁损坏");
    let put: serde_json::Value = serde_json::from_slice(&bodies[0]).expect("PUT 载荷 JSON");
    assert_eq!(put["hideEmail"], serde_json::Value::Bool(true));
    assert_eq!(put["maxAccessCount"].as_u64(), Some(5));
    // 字段以解包出的 Send key 重加密（服务器侧同 key 可解回）。
    let dec = |raw: &str| {
        send_key
            .decrypt_str(&EncString::parse(raw).expect("密文解析失败"))
            .expect("Send key 解密失败")
    };
    assert_eq!(dec(put["name"].as_str().expect("name 缺失")), "新名称");
    assert_eq!(dec(put["text"]["text"].as_str().expect("text 缺失")), "新正文");
    // P0-2：口令移至顶层 `password`（None → 原密文透传；text 载荷不再带）。
    assert_eq!(put["password"].as_str(), Some(kept_password.as_str()));
    assert!(put["text"].get("password").is_none(), "text.password 不应再上传");
    // P0-2：`disabled` 字段名 + 必填 `deletionDate`（原值透传）。
    assert_eq!(put["disabled"], serde_json::Value::Bool(false));
    assert_eq!(
        put["deletionDate"].as_str(),
        Some("2030-01-01T00:00:00+00:00")
    );
    drop(bodies);

    remove_remote_send_password(&client, "send-9").expect("移除口令失败");
    assert_eq!(remove_password_hits.load(Ordering::SeqCst), 1);

    // 不存在的 Send → 明确报错。
    let err = edit_remote_send(
        &client,
        "send-missing",
        "n",
        "",
        "t",
        None,
        None,
        None,
        false,
        false,
    )
    .expect_err("应报不存在");
    assert!(err.to_string().contains("不存在"), "实际: {err:?}");
}

#[test]
fn sends_file_v2_multipart_roundtrip() {
    let (client, _) = {
        let client = send_session_client("http://127.0.0.1:1");
        let pk = client.private_key.clone().expect("会话 RSA 私钥");
        (client, pk)
    };
    let uploaded: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let uploaded_for_handler = Arc::clone(&uploaded);
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            // P0-2：官方 v2 响应形态（sendResponse 嵌套 + file.id）。
            ("POST", "/api/sends/file/v2") => (
                "200 OK".to_owned(),
                r#"{ "object": "send-fileUpload", "url": null, "fileUploadType": 0,
                     "sendResponse": { "id": "send-f", "accessId": "access-f",
                       "file": { "id": "file-1" } } }"#
                    .to_owned(),
            ),
            ("POST", "/api/sends/send-f/file/file-1") => {
                uploaded_for_handler
                    .lock()
                    .expect("上传记录锁损坏")
                    .push(request.clone());
                ("200 OK".to_owned(), "{}".to_owned())
            }
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        2,
    );
    let mut client = client;
    client.transport = HttpTransport::new(&server.base_url);
    let file_bytes: Vec<u8> = (0_u16..300).map(|i| (i % 251) as u8).collect();
    let link = create_remote_file_send(
        &mut client,
        "文件分享",
        "机密数据.bin",
        file_bytes.clone(),
        "文件附注",
        Some("file-pw"),
        Some(2),
        None,
        false,
        true,
    )
    .expect("文件 Send 创建失败");
    // 分享链接：base/#/send/access-f/{86 字符 Send key}。
    assert!(link.url.starts_with(&format!("{}/#/send/access-f/", server.base_url)));
    let key_part = link.url.rsplit('/').next().expect("链接尾段");
    assert_eq!(key_part.len(), 86);
    assert!(!key_part.contains('+') && !key_part.contains('/') && !key_part.contains('='));

    // v2 载荷：type=1 / file.fileName / hideEmail / disabled / deletionDate / 顶层口令。
    let requests = server.requests.lock().expect("mock 请求锁损坏");
    let v2: serde_json::Value = serde_json::from_str(&requests[0].text()).expect("v2 载荷 JSON");
    assert_eq!(v2["type"].as_u64(), Some(1));
    assert!(v2["file"]["fileName"].as_str().is_some_and(|s| s.starts_with("2.")));
    assert_eq!(v2["hideEmail"], serde_json::Value::Bool(true));
    assert_eq!(v2["disabled"], serde_json::Value::Bool(false));
    assert!(v2["deletionDate"].as_str().is_some(), "deletionDate 必填");
    assert!(v2["key"].as_str().is_some_and(|s| s.starts_with("4.")));
    // P0-2：口令上传到顶层 password（Send key 加密，绝不静默丢弃）。
    // Send key 从分享链接尾段解出（b64url 86 字符 → 64B）。
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
    use base64::Engine as _;
    let send_key_raw = B64_URL.decode(key_part).expect("Send key 解码失败");
    let send_key = UserKey::from_raw_64(&send_key_raw).expect("Send key 构造失败");
    let dec = |raw: &str| {
        send_key
            .decrypt_str(&EncString::parse(raw).expect("密文解析失败"))
            .expect("Send key 解密失败")
    };
    assert_eq!(
        dec(v2["password"].as_str().expect("顶层口令缺失")),
        "file-pw"
    );
    drop(requests);

    // multipart 直传断言。
    let uploads = uploaded.lock().expect("上传记录锁损坏");
    let upload = &uploads[0];
    assert_eq!(upload.method, "POST");
    assert_eq!(upload.path, "/api/sends/send-f/file/file-1");
    let content_type = upload.content_type.as_deref().expect("缺 Content-Type");
    assert!(
        content_type.starts_with("multipart/form-data; boundary="),
        "{content_type}"
    );
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .expect("boundary 前缀");
    let body = &upload.body;
    let text_head = String::from_utf8_lossy(&body[..body.len().min(1024)]);
    assert!(text_head.contains("name=\"data\""), "应有 data 部件: {text_head}");
    assert!(text_head.contains("name=\"file\"; filename=\"机密数据.bin\""));
    assert!(
        body.windows(boundary.len() + 4).any(|w| w == format!("--{boundary}--").as_bytes()),
        "应有终止边界"
    );
    let data_json_start = text_head.find('{').expect("data JSON 起点");
    let data_json_end = text_head[data_json_start..]
        .find('}')
        .map(|i| data_json_start + i + 1)
        .expect("data JSON 终点");
    let data: serde_json::Value =
        serde_json::from_str(&text_head[data_json_start..data_json_end]).expect("data JSON");
    assert_eq!(data["id"].as_str(), Some("file-1"), "必须使用服务端返回的 file.id");
    assert_eq!(data["size"].as_u64(), Some(300), "size 为加密前明文大小");
    assert!(data["sizeName"].as_str().is_some_and(|s| s.ends_with('B')));

    // P0-2 E2EE：file 部件是 EncBuffer 密文（0x02 || iv || mac || ct），
    // 明文字节绝不出现；用链接 Send key 解密回环等于原文件。
    let marker = b"Content-Type: application/octet-stream\r\n\r\n";
    let payload_start = body
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("file 部件起点")
        + marker.len();
    let tail_marker = format!("\r\n--{boundary}--");
    let payload_end = payload_start
        + body[payload_start..]
            .windows(tail_marker.len())
            .position(|w| w == tail_marker.as_bytes())
            .expect("file 部件终点");
    let enc_buffer = &body[payload_start..payload_end];
    assert_eq!(enc_buffer[0], 0x02, "EncBuffer 头部类型字节");
    // PKCS7 填充：300 % 16 == 12 → 补 4 字节 → 304 密文块。
    assert_eq!(enc_buffer.len(), 1 + 16 + 32 + 304, "iv(16)+mac(32)+ct(304)");
    assert!(
        !body.windows(file_bytes.len()).any(|w| w == file_bytes.as_slice()),
        "明文字节绝不得出现在 multipart body"
    );
    let iv: [u8; 16] = enc_buffer[1..17].try_into().expect("iv 长度");
    let mac: [u8; 32] = enc_buffer[17..49].try_into().expect("mac 长度");
    let sealed = EncString::Aes256CbcHmacSha256B64 {
        iv,
        data: enc_buffer[49..].to_vec(),
        mac,
    };
    assert_eq!(
        send_key.decrypt(&sealed).expect("EncBuffer 解密失败"),
        file_bytes,
        "EncBuffer 密文用链接 Send key 应解回原文件"
    );
}

/// P0-2：multipart `filename` 的 CRLF / 引号注入清洗——含 `\r` / `\n` /
/// `"` / `\` 的文件名剥离换行并转义引号反斜杠，头部分隔结构不被拆开。
#[test]
fn sends_file_filename_injection_sanitized() {
    let (client, _) = {
        let client = send_session_client("http://127.0.0.1:1");
        let pk = client.private_key.clone().expect("会话 RSA 私钥");
        (client, pk)
    };
    let uploaded: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let uploaded_for_handler = Arc::clone(&uploaded);
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/api/sends/file/v2") => (
                "200 OK".to_owned(),
                r#"{ "fileUploadType": 0,
                     "sendResponse": { "id": "s-x", "accessId": "a-x",
                       "file": { "id": "f-x" } } }"#
                    .to_owned(),
            ),
            ("POST", "/api/sends/s-x/file/f-x") => {
                uploaded_for_handler
                    .lock()
                    .expect("上传记录锁损坏")
                    .push(request.clone());
                ("200 OK".to_owned(), "{}".to_owned())
            }
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        2,
    );
    let mut client = client;
    client.transport = HttpTransport::new(&server.base_url);
    create_remote_file_send(
        &mut client,
        "注入测试",
        "evil\".exe\r\nX-Injected: 1\r\n",
        vec![1, 2, 3, 4],
        "",
        None,
        None,
        None,
        false,
        false,
    )
    .expect("创建失败");
    let uploads = uploaded.lock().expect("上传记录锁损坏");
    let head = String::from_utf8_lossy(&uploads[0].body);
    let disposition_line = head
        .lines()
        .find(|line| line.contains("filename="))
        .expect("filename 头缺失");
    // CR/LF 被剥离：整行只此一行，不再派生出注入头。
    assert!(
        !head.contains("X-Injected"),
        "CRLF 注入头不得出现: {head}"
    );
    assert!(
        disposition_line.contains("filename=\"evil\\\".exe\""),
        "引号应转义、换行应剥离: {disposition_line}"
    );
}

/// Azure 直传形态（fileUploadType=1）：`PUT` 至预签名 SAS URL、携带
/// `x-ms-blob-type: BlockBlob`、不泄漏 Bearer 头，并上传完整 EncBuffer 密文。
#[test]
fn sends_file_azure_upload_puts_enc_buffer() {
    let client = send_session_client("http://127.0.0.1:1");
    let uploaded: Arc<Mutex<Vec<Recorded>>> = Arc::new(Mutex::new(Vec::new()));
    let uploaded_for_handler = Arc::clone(&uploaded);
    let url_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let url_for_handler = Arc::clone(&url_holder);
    let server = MockServer::start(
        move |request| match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/api/sends/file/v2") => {
                let sas = url_for_handler.lock().expect("url 锁").clone();
                (
                    "200 OK".to_owned(),
                    serde_json::json!({
                        "fileUploadType": 1,
                        "url": sas,
                        "sendResponse": { "id": "send-az", "accessId": "access-az" }
                    })
                    .to_string(),
                )
            }
            ("PUT", "/blob/upload") => {
                uploaded_for_handler
                    .lock()
                    .expect("上传记录锁损坏")
                    .push(request.clone());
                ("201 Created".to_owned(), String::new())
            }
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        2,
    );
    *url_holder.lock().expect("url 锁") = format!("{}/blob/upload?sig=sas-1", server.base_url);
    let mut client = client;
    client.transport = HttpTransport::new(&server.base_url);
    let file_bytes: Vec<u8> = (0_u8..120).map(|i| i.wrapping_mul(3)).collect();
    let link = create_remote_file_send(
        &mut client,
        "Azure 名称",
        "azure.bin",
        file_bytes.clone(),
        "",
        None,
        None,
        None,
        false,
        false,
    )
    .expect("Azure 文件 Send 失败");
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL};
    let send_key_raw = B64_URL
        .decode(link.url.rsplit('/').next().expect("key 尾段"))
        .expect("Send key 解码");
    let send_key = UserKey::from_raw_64(&send_key_raw).expect("Send key 构造");
    let uploads = uploaded.lock().expect("上传记录锁损坏");
    let put = &uploads[0];
    assert_eq!(put.method, "PUT");
    assert_eq!(put.raw_target, "/blob/upload?sig=sas-1");
    assert_eq!(put.ms_blob_type.as_deref(), Some("BlockBlob"));
    assert_eq!(put.content_type.as_deref(), Some("application/octet-stream"));
    assert!(put.bearer.is_none(), "不得向 Azure SAS URL 泄漏 Bearer 头");
    let buf = &put.body;
    assert_eq!(buf[0], 0x02);
    assert!(!buf.windows(file_bytes.len()).any(|w| w == file_bytes.as_slice()));
    let sealed = EncString::Aes256CbcHmacSha256B64 {
        iv: buf[1..17].try_into().expect("iv"),
        data: buf[49..].to_vec(),
        mac: buf[17..49].try_into().expect("mac"),
    };
    assert_eq!(send_key.decrypt(&sealed).expect("EncBuffer 解密"), file_bytes);
}

/// Azure 直传负向校验：缺 url / 非回环 http / 非 http 协议 / 非 2xx 均报错。
#[test]
fn sends_file_azure_upload_rejects_bad_url_and_status() {
    let client = send_session_client("http://127.0.0.1:1");
    let step = Arc::new(AtomicUsize::new(0));
    let step_h = Arc::clone(&step);
    let base_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let base_h = Arc::clone(&base_holder);
    let server = MockServer::start(
        move |req| match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/api/sends/file/v2") => {
                let body = match step_h.fetch_add(1, Ordering::SeqCst) {
                    0 => r#"{"fileUploadType":1,"sendResponse":{"id":"s","accessId":"a"}}"#.to_owned(),
                    1 => r#"{"fileUploadType":1,"url":"http://blob.example.com/sas","sendResponse":{"id":"s","accessId":"a"}}"#.to_owned(),
                    2 => r#"{"fileUploadType":1,"url":"file:///etc/passwd","sendResponse":{"id":"s","accessId":"a"}}"#.to_owned(),
                    _ => serde_json::json!({
                        "fileUploadType": 1,
                        "url": format!("{}/fail", *base_h.lock().expect("base 锁")),
                        "sendResponse": { "id": "s", "accessId": "a" }
                    })
                    .to_string(),
                };
                ("200 OK".to_owned(), body)
            }
            ("PUT", "/fail") => ("403 Forbidden".to_owned(), "denied".to_owned()),
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        5,
    );
    *base_holder.lock().expect("base 锁") = server.base_url.clone();
    let mut client = client;
    client.transport = HttpTransport::new(&server.base_url);
    for expected in ["缺少 url", "非回环 HTTP", "不支持的 Azure", "HTTP 403"] {
        let err = create_remote_file_send(&mut client, "n", "a.bin", vec![1, 2], "", None, None, None, false, false)
            .expect_err("应拒绝非法 Azure 直传");
        assert!(err.to_string().contains(expected), "期望含 {expected}，实际: {err}");
    }
}

/// `edit_remote_send_ex`：文件 Send 元信息编辑（保留 `file` 描述符与过期时间），
/// Text Send `new_text=None` 保留原正文 / `expires_at=Some(None)` 清空过期时间 /
/// `new_text=Some(...)` + 远期过期时间重加密并钳位 `deletionDate`。
#[test]
fn sends_edit_ex_file_and_optional_text_and_expiry() {
    let client = send_session_client("http://127.0.0.1:1");
    let pk = client.private_key.clone().expect("会话 RSA 私钥");
    let send_key_raw: Vec<u8> = (11_u8..75).collect();
    let send_key = UserKey::from_raw_64(&send_key_raw).expect("Send key");
    let wrapped_key = rsa_public_wrap(&pk.to_public_key(), &send_key_raw)
        .expect("wrap")
        .to_ciphertext();
    let orig_text = send_key.encrypt_str("原始正文").expect("enc").to_ciphertext();
    let kept_pw = send_key.encrypt_str("原口令").expect("enc").to_ciphertext();
    let orig_file = serde_json::json!({
        "id": "f-1",
        "fileName": send_key.encrypt_str("report.pdf").expect("enc").to_ciphertext(),
        "size": 42,
        "sizeName": "42 B",
    });
    let list_body = serde_json::json!({
        "object": "list",
        "data": [
            {
                "id": "send-f", "type": 1, "key": wrapped_key,
                "name": "2.旧文件名", "file": orig_file, "password": kept_pw,
                "expirationDate": "2030-06-01T00:00:00+00:00",
                "deletionDate": "2030-07-01T00:00:00+00:00",
            },
            {
                "id": "send-t", "type": 0, "key": wrapped_key,
                "name": "2.旧文本名", "text": { "text": orig_text, "hidden": true },
                "expirationDate": "2030-06-01T00:00:00+00:00",
                "deletionDate": "2030-07-01T00:00:00+00:00",
            },
        ]
    })
    .to_string();
    let puts: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let puts_h = Arc::clone(&puts);
    let server = MockServer::start(
        move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/api/sends") => ("200 OK".to_owned(), list_body.clone()),
            ("PUT", "/api/sends/send-f") | ("PUT", "/api/sends/send-t") => {
                puts_h.lock().expect("puts 锁").push(serde_json::from_slice(&req.body).expect("json"));
                ("200 OK".to_owned(), "{}".to_owned())
            }
            _ => ("404 Not Found".to_owned(), "{}".to_owned()),
        },
        6,
    );
    let mut client = client;
    client.transport = HttpTransport::new(&server.base_url);
    let dec = |raw: &str| send_key.decrypt_str(&EncString::parse(raw).expect("parse")).expect("dec");
    edit_remote_send_ex(&client, "send-f", "新文件标题", "注", None, None, Some(2), None, true, true)
        .expect("文件 Send 编辑失败");
    edit_remote_send_ex(&client, "send-t", "文本不变", "", None, None, None, Some(None), false, false)
        .expect("保留正文清空过期失败");
    let far_future = DateTime::from_timestamp(2_200_000_000, 0).expect("ts");
    edit_remote_send_ex(&client, "send-t", "文本更新", "", Some("更新正文"), None, None, Some(Some(far_future)), false, false)
        .expect("更新正文与过期失败");
    let puts = puts.lock().expect("puts 锁");
    assert_eq!(puts[0]["type"].as_u64(), Some(1));
    assert_eq!(puts[0]["file"], orig_file);
    assert!(puts[0].get("text").is_none());
    assert_eq!(dec(puts[0]["name"].as_str().expect("name")), "新文件标题");
    assert_eq!(puts[0]["password"].as_str(), Some(kept_pw.as_str()));
    assert_eq!(puts[0]["expirationDate"].as_str(), Some("2030-06-01T00:00:00+00:00"));
    assert_eq!(puts[0]["disabled"], serde_json::Value::Bool(true));
    assert_eq!(puts[1]["text"]["text"].as_str(), Some(orig_text.as_str()));
    assert_eq!(puts[1]["text"]["hidden"], serde_json::Value::Bool(true));
    assert!(puts[1]["expirationDate"].is_null());
    assert_eq!(dec(puts[2]["text"]["text"].as_str().expect("text")), "更新正文");
    assert_eq!(puts[2]["expirationDate"].as_str(), Some(far_future.to_rfc3339().as_str()));
    assert_eq!(puts[2]["deletionDate"].as_str(), Some(far_future.to_rfc3339().as_str()));
}

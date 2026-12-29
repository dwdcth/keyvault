//! `email_relay_extra` 的内联测试（经 `#[path]` 挂载为
//! `email_relay::extra::tests`；`use super::*` 语义与原内联模块一致）。

use super::*;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;

/// 测试构造器（新六家共用）。
#[cfg(test)]
fn test_config(provider: super::super::RelayProvider, base_url: &str) -> RelayConfig {
    RelayConfig {
        provider,
        base_url: base_url.to_owned(),
        api_key: crate::model::SecretString::new("kv-test-key"),
        timeout_secs: 5,
        account: "admin@example.test".into(),
        zone_id: "zone-123".into(),
        domain: "example.test".into(),
        local_part: String::new(),
        destination: "inbox@example.com".into(),
    }
}

/// 多请求顺序 mock：按序对每个请求回包 `(状态行, body)`，请求原文经
/// channel 回传（绑定 127.0.0.1 随机端口，绝不触碰真实外网）。
struct MockChain {
    base_url: String,
    requests: mpsc::Receiver<String>,
}

impl MockChain {
    fn start(responses: Vec<(&'static str, String)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
        let base_url = format!("http://{}", listener.local_addr().expect("读取回环地址"));
        let requests = spawn_mock(listener, responses);
        MockChain { base_url, requests }
    }
}

/// 在既有 listener 上按序回包，请求原文经 channel 回传。
fn spawn_mock(
    listener: TcpListener,
    responses: Vec<(&'static str, String)>,
) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for (status, body) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let request = read_request(&mut stream);
            tx.send(request).ok();
            let response = format!(
                "{status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    rx
}

/// 读到完整请求（头部 + Content-Length 指定的 body）为止。
fn read_request(stream: &mut TcpStream) -> String {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
            let content_length = headers
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= header_end + 4 + content_length {
                break;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn body_of(request: &str) -> &str {
    request.split("\r\n\r\n").nth(1).unwrap_or("")
}

fn recv(chain: &MockChain) -> String {
    chain
        .requests
        .recv_timeout(Duration::from_secs(5))
        .expect("应收到请求")
}

#[test]
fn fastmail_two_step_jmap() {
    // 先绑端口（apiUrl 需要回指 mock），再注入两段响应：
    // ① 会话：apiUrl + primaryAccounts[capability]；② MaskedEmail/set。
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
    let base = format!("http://{}", listener.local_addr().expect("读取回环地址"));
    let session_body = format!(
        r#"{{"apiUrl":"{base}/jmap/api","primaryAccounts":{{"https://www.fastmail.com/dev/maskedemail":"u123"}}}}"#
    );
    let set_body = r#"{"methodResponses":[["MaskedEmail/set",{"created":{"k1":{"id":"m1","email":"word.pair@slmail.test"}}},"c0"]]}"#;
    let requests = spawn_mock(
        listener,
        vec![
            ("HTTP/1.1 200 OK", session_body),
            ("HTTP/1.1 200 OK", set_body.to_owned()),
        ],
    );
    let chain = MockChain {
        base_url: base.clone(),
        requests,
    };
    let cfg = test_config(super::super::RelayProvider::Fastmail, &chain.base_url);
    let alias = create_alias(&cfg, Some("购物"), super::super::RelayProvider::Fastmail)
        .expect("创建失败");
    assert_eq!(alias, "word.pair@slmail.test");

    let session_req = recv(&chain);
    assert!(session_req.starts_with("GET /jmap/session HTTP/1.1"));
    assert!(
        session_req.to_ascii_lowercase().contains("authorization: bearer kv-test-key"),
        "Bearer 头: {session_req}"
    );
    let set_req = recv(&chain);
    assert!(set_req.starts_with("POST /jmap/api HTTP/1.1"), "{set_req}");
    let body = body_of(&set_req);
    assert!(body.contains(r#""MaskedEmail/set""#), "{body}");
    assert!(body.contains(r#""accountId":"u123""#), "{body}");
    assert!(body.contains(r#""forDomain":"example.test""#), "{body}");
    assert!(body.contains(r#""description":"购物""#), "{body}");
    assert!(body.contains(r#""state":"enabled""#), "{body}");
}

#[test]
fn forward_email_basic_auth_and_address_fallback() {
    let chain = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"{"name":"shop","domain":{"name":"example.test"},"recipients":["inbox@example.com"]}"#.to_owned(),
    )]);
    let provider = super::super::RelayProvider::ForwardEmail;
    let mut cfg = test_config(provider, &chain.base_url);
    cfg.local_part = "shop".into();
    let alias = create_alias(&cfg, None, provider).expect("创建失败");
    assert_eq!(alias, "shop@example.test");
    let request = recv(&chain);
    assert!(
        request.starts_with("POST /v1/domains/example.test/aliases HTTP/1.1"),
        "{request}"
    );
    assert!(
        request.to_ascii_lowercase().contains("authorization: basic "),
        "Basic 头: {request}"
    );
    assert!(body_of(&request).contains(r#""name":"shop""#));
}

#[test]
fn cloudflare_rule_shape_and_matcher_extract() {
    let chain = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"{"success":true,"result":{"id":"r1","matchers":[{"type":"literal","field":"to","value":"shop42@example.test"}]}}"#.to_owned(),
    )]);
    let provider = super::super::RelayProvider::Cloudflare;
    let mut cfg = test_config(provider, &chain.base_url);
    cfg.local_part = "shop42".into();
    let alias = create_alias(&cfg, Some("购物"), provider).expect("创建失败");
    assert_eq!(alias, "shop42@example.test");
    let request = recv(&chain);
    assert!(
        request.starts_with("POST /zones/zone-123/email/routing/rules HTTP/1.1"),
        "{request}"
    );
    let body = body_of(&request);
    assert!(body.contains(r#""value":"shop42@example.test""#), "{body}");
    assert!(body.contains(r#""type":"forward""#), "{body}");
    assert!(body.contains(r#""value":["inbox@example.com"]"#), "{body}");
    assert!(body.contains(r#""enabled":true"#), "{body}");
    // 本地部为空 → 随机生成（词+数字），请求体仍可解析校验。
    let chain2 = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"{"success":true,"result":{"matchers":[]}}"#.to_owned(),
    )]);
    let mut cfg2 = test_config(provider, &chain2.base_url);
    cfg2.local_part = String::new();
    let alias2 = create_alias(&cfg2, None, provider).expect("创建失败");
    assert!(alias2.ends_with("@example.test"), "随机本地部: {alias2}");
}

#[test]
fn improvmx_v4_shape() {
    let chain = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"{"alias":{"alias":"richard","forward":"inbox@example.com","id":"11"}}"#.to_owned(),
    )]);
    let provider = super::super::RelayProvider::ImprovMx;
    let mut cfg = test_config(provider, &chain.base_url);
    cfg.local_part = "richard".into();
    let alias = create_alias(&cfg, None, provider).expect("创建失败");
    assert_eq!(alias, "richard@example.test");
    let request = recv(&chain);
    assert!(
        request.starts_with("POST /domains/example.test/aliases HTTP/1.1"),
        "{request}"
    );
    assert!(
        request.to_ascii_lowercase().contains("authorization: basic "),
        "{request}"
    );
    let body = body_of(&request);
    assert!(body.contains(r#""alias":"richard""#), "{body}");
    assert!(body.contains(r#""forward":"inbox@example.com""#), "{body}");
}

#[test]
fn mailcow_x_api_key_and_constructed_address() {
    let chain = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"[{"type":"success","msg":["alias_saved"]}]"#.to_owned(),
    )]);
    let provider = super::super::RelayProvider::Mailcow;
    let mut cfg = test_config(provider, &chain.base_url);
    cfg.local_part = "shop".into();
    let alias = create_alias(&cfg, None, provider).expect("创建失败");
    assert_eq!(alias, "shop@example.test");
    let request = recv(&chain);
    assert!(
        request.starts_with("POST /api/v1/add/alias HTTP/1.1"),
        "{request}"
    );
    assert!(
        request.to_ascii_lowercase().contains("x-api-key: kv-test-key"),
        "{request}"
    );
    let body = body_of(&request);
    assert!(body.contains(r#""address":"shop@example.test""#), "{body}");
    assert!(body.contains(r#""goto":"inbox@example.com""#), "{body}");
    assert!(body.contains(r#""active":true"#), "{body}");
}

#[test]
fn migadu_basic_auth_and_address_field() {
    let chain = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"{"address":"demo@example.test","domain_name":"example.test","local_part":"demo"}"#.to_owned(),
    )]);
    let provider = super::super::RelayProvider::Migadu;
    let mut cfg = test_config(provider, &chain.base_url);
    cfg.local_part = "demo".into();
    let alias = create_alias(&cfg, None, provider).expect("创建失败");
    assert_eq!(alias, "demo@example.test");
    let request = recv(&chain);
    assert!(
        request.starts_with("POST /domains/example.test/aliases HTTP/1.1"),
        "{request}"
    );
    let body = body_of(&request);
    assert!(body.contains(r#""local_part":"demo""#), "{body}");
    assert!(body.contains(r#""destinations":"inbox@example.com""#), "{body}");
    // Basic 头 = base64("admin@example.test:kv-test-key")。
    let expected = {
        use base64::Engine as _;
        format!(
            "authorization: basic {}",
            base64::engine::general_purpose::STANDARD
                .encode("admin@example.test:kv-test-key")
                .to_ascii_lowercase()
        )
    };
    assert!(
        request.to_ascii_lowercase().contains(&expected),
        "Basic 头不符: {request}"
    );
}

#[test]
fn missing_required_fields_rejected_without_request() {
    let provider = super::super::RelayProvider::Cloudflare;
    let mut cfg = test_config(provider, "http://127.0.0.1:9");
    cfg.zone_id = String::new();
    let err = create_alias(&cfg, None, provider).expect_err("缺 Zone ID 应报错");
    assert!(matches!(err, CoreError::Format(ref m) if m.contains("Zone ID")), "{err}");

    let provider = super::super::RelayProvider::Mailcow;
    let cfg = test_config(provider, "");
    // 自建服务且 base_url 为空 → Format。
    let err = create_alias(&cfg, None, provider).expect_err("缺基地址应报错");
    assert!(matches!(err, CoreError::Format(_)), "{err}");
}

/// P0-3：apiUrl 指向第三方域 → 拒绝（Bearer 绝不发往非同源地址）。
#[test]
fn fastmail_cross_origin_api_url_rejected() {
    let session_body = r#"{"apiUrl":"https://evil.example/jmap","primaryAccounts":{"https://www.fastmail.com/dev/maskedemail":"u1"}}"#.to_owned();
    let chain = MockChain::start(vec![("HTTP/1.1 200 OK", session_body)]);
    let cfg = test_config(super::super::RelayProvider::Fastmail, &chain.base_url);
    let err = create_alias(&cfg, None, super::super::RelayProvider::Fastmail)
        .expect_err("跨源 apiUrl 必须拒绝");
    assert!(err.to_string().contains("不同源"), "{err}");
    // 请求已发出的会话探测被消费（无第二请求——创建即失败）。
    let _ = recv(&chain);
}

/// P1-5：同 host 不同端口 / 不同 host 同端口都不算同源。
#[test]
fn fastmail_same_origin_checks_scheme_host_port() {
    // 端口不同 → 拒绝。
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
    let base = format!("http://{}", listener.local_addr().expect("地址"));
    let other = TcpListener::bind("127.0.0.1:0").expect("绑定另一回环端口");
    let other_base = format!("http://{}", other.local_addr().expect("地址"));
    let session_body = format!(
        r#"{{"apiUrl":"{other_base}/jmap/api","primaryAccounts":{{"https://www.fastmail.com/dev/maskedemail":"u1"}}}}"#
    );
    let requests = spawn_mock(listener, vec![("HTTP/1.1 200 OK", session_body)]);
    let chain = MockChain { base_url: base, requests };
    let cfg = test_config(super::super::RelayProvider::Fastmail, &chain.base_url);
    let err = create_alias(&cfg, None, super::super::RelayProvider::Fastmail)
        .expect_err("端口不同必须拒绝");
    assert!(err.to_string().contains("不同源"), "{err}");
    drop(other);
}

/// P1-5：非回环 base 强制 https（http + 公网域名 → Format）。
#[test]
fn non_loopback_http_base_rejected() {
    let provider = super::super::RelayProvider::Migadu;
    let cfg = test_config(provider, "http://api.migadu.example");
    let err = create_alias(&cfg, None, provider).expect_err("明文 http 公网必须拒绝");
    assert!(err.to_string().contains("https"), "{err}");
    // https 形态可过解析（后续请求走网络失败也应是网络错误而非校验错误）。
    let cfg = test_config(provider, "https://127.0.0.1:9");
    let err = create_alias(&cfg, None, provider).expect_err("回环 https 放行到网络层");
    assert!(!err.to_string().contains("https://（"), "{err}");
}

/// P1-5：domain / zone_id 路径段注入（`/` `?` `#` 空白 `..`）拒绝。
#[test]
fn path_segment_injection_rejected() {
    let provider = super::super::RelayProvider::Cloudflare;
    for evil in ["a/b", "a\\b", "a?b", "a#b", "a b", "a\tb", "..", "a..b"] {
        let mut cfg = test_config(provider, "http://127.0.0.1:9");
        cfg.domain = evil.to_owned();
        let err = create_alias(&cfg, None, provider).expect_err("注入 domain 必须拒绝");
        assert!(matches!(err, CoreError::Format(_)), "应在校验层拒绝：{err}");
    }
    let mut cfg = test_config(provider, "http://127.0.0.1:9");
    cfg.zone_id = "z/../../admin".to_owned();
    assert!(create_alias(&cfg, None, provider).is_err(), "注入 zone_id 必须拒绝");
}

/// P1-5：302 重定向不跟随（Policy::none）——凭据不跟着跳。
#[test]
fn cross_origin_redirect_not_followed() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
    let base_url = format!("http://{}", listener.local_addr().expect("地址"));
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut stream, &mut buf);
        let response = "HTTP/1.1 302 Found\r\nLocation: https://evil.example/v1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = std::io::Write::write_all(&mut stream, response.as_bytes());
    });
    let provider = super::super::RelayProvider::Mailcow;
    let cfg = test_config(provider, &base_url);
    let err = create_alias(&cfg, None, provider).expect_err("重定向必须当错误处理");
    assert!(err.to_string().contains("302"), "应报 302 而非跟随：{err}");
}

/// P1-5：Mailcow 结果数组识别 `danger` / `error` 元素。
#[test]
fn mailcow_danger_and_error_arrays_reported() {
    let chain = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"[{"type":"danger","msg":["object_exists"]},{"type":"success"}]"#.to_owned(),
    )]);
    let provider = super::super::RelayProvider::Mailcow;
    let cfg = test_config(provider, &chain.base_url);
    let err = create_alias(&cfg, None, provider).expect_err("danger 数组必须报错");
    assert!(err.to_string().contains("danger"), "{err}");

    let chain = MockChain::start(vec![(
        "HTTP/1.1 200 OK",
        r#"[{"type":"error","msg":"invalid domain"}]"#.to_owned(),
    )]);
    let cfg = test_config(provider, &chain.base_url);
    let err = create_alias(&cfg, None, provider).expect_err("error 数组必须报错");
    assert!(err.to_string().contains("invalid domain"), "{err}");
}

#[test]
fn stalwart_two_step_jmap_bearer() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
    let base = format!("http://{}", listener.local_addr().expect("读取回环地址"));
    let session_body = format!(
        r#"{{"apiUrl":"{base}/jmap/api","primaryAccounts":{{"urn:stalwart:jmap":"acc-1","urn:ietf:params:jmap:core":"acc-core"}}}}"#
    );
    let set_body = r#"{"methodResponses":[["x:MaskedEmail/set",{"created":{"k1":{"id":"m1","email":"mask1@example.test"}}},"c1"]]}"#;
    let requests = spawn_mock(
        listener,
        vec![
            ("HTTP/1.1 200 OK", session_body),
            ("HTTP/1.1 200 OK", set_body.to_owned()),
        ],
    );
    let chain = MockChain {
        base_url: base,
        requests,
    };
    let mut cfg = test_config(super::super::RelayProvider::Stalwart, &chain.base_url);
    cfg.account = String::new();
    let alias = create_alias(&cfg, Some("购物"), super::super::RelayProvider::Stalwart)
        .expect("创建失败");
    assert_eq!(alias, "mask1@example.test");

    let session_req = recv(&chain);
    assert!(session_req.starts_with("GET /.well-known/jmap HTTP/1.1"), "{session_req}");
    assert!(
        session_req.to_ascii_lowercase().contains("authorization: bearer kv-test-key"),
        "Bearer 头: {session_req}"
    );
    let set_req = recv(&chain);
    assert!(set_req.starts_with("POST /jmap/api HTTP/1.1"), "{set_req}");
    let body = body_of(&set_req);
    assert!(body.contains(r#""urn:stalwart:jmap""#), "{body}");
    assert!(body.contains(r#""x:MaskedEmail/set""#), "{body}");
    assert!(body.contains(r#""accountId":"acc-1""#), "{body}");
    assert!(body.contains(r#""forDomain":"example.test""#), "{body}");
    assert!(body.contains(r#""description":"购物""#), "{body}");
    assert!(body.contains(r#""c1""#), "{body}");
}

#[test]
fn stalwart_basic_auth_core_fallback_and_omit_optionals() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
    let base = format!("http://{}", listener.local_addr().expect("读取回环地址"));
    let session_body = format!(
        r#"{{"apiUrl":"{base}/jmap","primaryAccounts":{{"urn:ietf:params:jmap:core":"acc-core"}}}}"#
    );
    let set_body = r#"{"methodResponses":[["x:MaskedEmail/set",{"created":{"k1":{"email":"mask2@example.test"}}},"c1"]]}"#;
    let requests = spawn_mock(
        listener,
        vec![
            ("HTTP/1.1 200 OK", session_body),
            ("HTTP/1.1 200 OK", set_body.to_owned()),
        ],
    );
    let chain = MockChain {
        base_url: base,
        requests,
    };
    let mut cfg = test_config(super::super::RelayProvider::Stalwart, &chain.base_url);
    cfg.domain = String::new();
    let alias = create_alias(&cfg, None, super::super::RelayProvider::Stalwart)
        .expect("创建失败");
    assert_eq!(alias, "mask2@example.test");

    let session_req = recv(&chain);
    assert!(
        session_req.to_ascii_lowercase().contains("authorization: basic "),
        "应使用 Basic 头: {session_req}"
    );
    let set_req = recv(&chain);
    let body = body_of(&set_req);
    assert!(body.contains(r#""accountId":"acc-core""#), "{body}");
    assert!(!body.contains("forDomain"), "空 domain 应省略: {body}");
    assert!(!body.contains("description"), "None label 应省略: {body}");
}

#[test]
fn stalwart_not_created_and_cross_origin_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
    let base = format!("http://{}", listener.local_addr().expect("读取回环地址"));
    let session_body = format!(
        r#"{{"apiUrl":"{base}/jmap","primaryAccounts":{{"urn:stalwart:jmap":"acc-1"}}}}"#
    );
    let set_body = r#"{"methodResponses":[["x:MaskedEmail/set",{"notCreated":{"k1":{"type":"forbidden","description":"quota exceeded"}}},"c1"]]}"#;
    let requests = spawn_mock(
        listener,
        vec![
            ("HTTP/1.1 200 OK", session_body),
            ("HTTP/1.1 200 OK", set_body.to_owned()),
        ],
    );
    let chain = MockChain {
        base_url: base,
        requests,
    };
    let cfg = test_config(super::super::RelayProvider::Stalwart, &chain.base_url);
    let err = create_alias(&cfg, None, super::super::RelayProvider::Stalwart)
        .expect_err("notCreated 应报错");
    assert!(err.to_string().contains("quota exceeded"), "{err}");

    let evil_session = r#"{"apiUrl":"https://evil.example/jmap","primaryAccounts":{"urn:stalwart:jmap":"acc-1"}}"#.to_owned();
    let chain2 = MockChain::start(vec![("HTTP/1.1 200 OK", evil_session)]);
    let cfg2 = test_config(super::super::RelayProvider::Stalwart, &chain2.base_url);
    let err2 = create_alias(&cfg2, None, super::super::RelayProvider::Stalwart)
        .expect_err("跨源 apiUrl 应拒绝");
    assert!(err2.to_string().contains("不同源"), "{err2}");
}

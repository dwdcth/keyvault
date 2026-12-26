//! `watchtower_extra` 的内联测试（经 `#[path]` 挂载为
//! `watchtower::extra::tests`；`use super::*` 语义与原内联模块一致）。

use super::*;
use tempfile::tempdir;

// 注：以下 fixture 为**按上游真实结构手工构造的最小样本**（字段名与层级
// 与 2026-12 实拉的 v4/totp.json、supported.json、breaches.json 一致），
// 绝非编造的域名清单——域名均为 example.test 保留域。

#[test]
fn parse_2fa_directory_v4_map() {
    // v4 形态：域名 → { methods: [...] }（实测样本字段名）。
    let json = r#"{
        "zoom.us": {"methods": ["sms", "totp"]},
        "www.example.test": {"methods": ["totp"]},
        "sms-only.test": {"methods": ["sms", "email"]},
        "no-methods.test": {},
        "example.test": {"methods": ["u2f", "totp"]}
    }"#;
    let index = parse_2fa_directory(json).expect("解析失败");
    assert_eq!(index.source, "2fa.directory");
    // 仅 totp 站点计入；www. 前缀归一后与裸域名键合一。
    let expect: BTreeSet<String> =
        ["example.test", "zoom.us"].iter().map(|s| s.to_string()).collect();
    assert_eq!(index.domains, expect, "sms-only / 无 methods 站点不收录");
}

#[test]
fn parse_2fa_directory_v3_pairs() {
    // v3 形态：[名称, {domain, tfa}] 数组。
    let json = r#"[
        ["101domain", {"domain": "101domain.test", "tfa": ["totp"]}],
        ["BadShape", {"domain": 42}],
        ["SmsOnly", {"domain": "sms.test", "tfa": ["sms"]}],
        ["NoDomain", {"tfa": ["totp"]}]
    ]"#;
    let index = parse_2fa_directory(json).expect("解析失败");
    let expect: BTreeSet<String> = ["101domain.test"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(index.domains, expect);
}

#[test]
fn parse_2fa_directory_rejects_non_object_non_array() {
    assert!(matches!(
        parse_2fa_directory("\"just a string\""),
        Err(CoreError::Format(_))
    ));
    assert!(matches!(
        parse_2fa_directory("not json"),
        Err(CoreError::Json(_))
    ));
}

#[test]
fn parse_passkeys_directory_keeps_passwordless_only() {
    let json = r#"{
        "a.test": {"passwordless": "allowed", "mfa": "allowed"},
        "b.test": {"passwordless": "required"},
        "c.test": {"mfa": "allowed"},
        "d.test": {"passwordless": "bogus-value"},
        "e.test": {}
    }"#;
    let index = parse_passkeys_directory(json).expect("解析失败");
    let expect: BTreeSet<String> = ["a.test", "b.test"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(index.domains, expect);
    assert_eq!(index.source, "passkeys.directory");
    assert!(matches!(
        parse_passkeys_directory("[]"),
        Err(CoreError::Format(_))
    ));
}

#[test]
fn parse_hibp_breaches_groups_by_domain_sorted() {
    // 字段名对齐实测：Name/Domain/BreachDate/PwnCount/IsRetired/IsFabricated。
    let json = r#"[
        {"Name":"Later","Domain":"Example.test","BreachDate":"2020-01-01","PwnCount":200},
        {"Name":"Earlier","Domain":"example.test","BreachDate":"2015-06-01","PwnCount":100},
        {"Name":"NoDomain","Domain":""},
        {"Name":"Retired","Domain":"r.test","BreachDate":"2019-01-01","IsRetired":true},
        {"Name":"Fake","Domain":"f.test","BreachDate":"2019-01-01","IsFabricated":true},
        {"Name":"NoCount","Domain":"n.test"}
    ]"#;
    let index = parse_hibp_breaches(json).expect("解析失败");
    assert_eq!(index.by_domain.len(), 2, "仅 example.test 与 n.test");
    let list = index.by_domain.get("example.test").expect("域名归一小写");
    assert_eq!(list.len(), 2);
    // 组内按日期升序（latest = 末位）。
    assert_eq!(list[0].name, "Earlier");
    assert_eq!(list[1].name, "Later");
    assert_eq!(index.latest("example.test").unwrap().name, "Later");
    assert_eq!(index.latest("example.test").unwrap().pwn_count, 200);
    let n = index.by_domain.get("n.test").expect("缺计数条目保留");
    assert_eq!(n[0].pwn_count, 0);
    assert_eq!(n[0].date, None);
}

#[test]
fn host_in_index_matches_self_subdomain_and_www() {
    let index: BTreeSet<String> = ["example.test"].iter().map(|s| s.to_string()).collect();
    assert!(host_in_index(&index, "example.test"));
    assert!(host_in_index(&index, "WWW.Example.Test"));
    assert!(host_in_index(&index, "a.b.example.test"));
    assert!(!host_in_index(&index, "badexample.test"));
    assert!(!host_in_index(&index, "example.test.evil.com"));
}

#[test]
fn url_host_parses_and_lowercases() {
    assert_eq!(url_host("https://Example.COM/path"), Some("example.com".into()));
    assert_eq!(url_host("not a url"), None);
    assert_eq!(url_host(""), None);
}

#[test]
fn cache_roundtrip_and_meta() {
    let dir = tempdir().expect("tempdir");
    let dir = dir.path();
    assert!(load_tfa_index(dir).is_none());
    assert_eq!(load_meta(dir), DirectoryMeta::default());

    let mut index = parse_2fa_directory(r#"{"x.test":{"methods":["totp"]}}"#)
        .expect("解析失败");
    index.fetched_at = Utc::now();
    save_domain_index(
        dir,
        &index,
        TFA_INDEX_FILE,
        IndexStamp {
            fetched_at: index.fetched_at,
            count: index.domains.len(),
        },
    )
    .expect("保存失败");
    let loaded = load_tfa_index(dir).expect("回读失败");
    assert_eq!(loaded, index);
    let meta = load_meta(dir);
    assert_eq!(meta.tfa.map(|s| s.count), Some(1));

    let mut breaches = parse_hibp_breaches(
        r#"[{"Name":"N","Domain":"y.test","BreachDate":"2024-01-01","PwnCount":9}]"#,
    )
    .expect("解析失败");
    breaches.fetched_at = Utc::now();
    save_breach_index(dir, &breaches).expect("保存失败");
    assert_eq!(load_breach_index(dir).expect("回读失败"), breaches);
    assert_eq!(load_meta(dir).breaches.map(|s| s.count), Some(1));
}

#[test]
fn update_summary_and_all_ok() {
    let ok = DirectoryUpdate {
        tfa: Ok(10),
        passkeys: Ok(5),
        breaches: Ok(3),
    };
    assert!(ok.all_ok());
    assert!(ok.summary().contains("2FA 目录 10 条"));
    let partial = DirectoryUpdate {
        tfa: Ok(10),
        passkeys: Err("网络超时".into()),
        breaches: Ok(3),
    };
    assert!(!partial.all_ok());
    assert!(partial.summary().contains("Passkey 目录 失败：网络超时"));
}

/// 回环 HTTP mock：接受一个请求，回自定义原始响应字节，请求原文经
/// channel 回传（仅供 P1-8 头部 / 限额测试使用）。
fn serve_once(raw_response: String) -> (String, std::sync::mpsc::Receiver<String>) {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
    let url = format!("http://{}", listener.local_addr().expect("地址"));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        // 读到头部结束即回包（GET 请求无 body）。
        loop {
            if buf.windows(4).position(|w| w == b"\r\n\r\n").is_some() {
                break;
            }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                Err(_) => break,
            }
        }
        tx.send(String::from_utf8_lossy(&buf).into_owned()).ok();
        let _ = stream.write_all(raw_response.as_bytes());
        let _ = stream.flush();
    });
    (url, rx)
}

/// P1-8：HIBP 鉴权头用 `hibp-api-key`（非 Bearer），且必带 User-Agent。
#[test]
fn fetch_json_sends_hibp_key_header_and_user_agent() {
    let body = r#"{"ok":true}"#.to_owned();
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (url, rx) = serve_once(raw);
    let text = fetch_json_limited(&url, Some("kv-hibp-key"), 1024).expect("拉取成功");
    assert_eq!(text, body);
    let request = rx.recv_timeout(std::time::Duration::from_secs(5)).expect("请求原文");
    let lowered = request.to_ascii_lowercase();
    assert!(
        lowered.contains("hibp-api-key: kv-hibp-key"),
        "必须用 hibp-api-key 专用头: {request}"
    );
    assert!(
        lowered.contains("user-agent: keyvault/"),
        "HIBP 强制要求 User-Agent: {request}"
    );
    assert!(
        !lowered.contains("authorization:"),
        "鉴权绝不能再走 Bearer: {request}"
    );
}

/// P1-8：chunked 传输（无 Content-Length）超限同样拒绝——take(max+1) 封顶。
#[test]
fn fetch_json_limits_chunked_body_without_content_length() {
    // chunked 编码 8 KiB body，max 1 KiB → 必须报「过大」而非全量读入。
    let payload = "x".repeat(8 * 1024);
    let raw = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
        payload.len(),
        payload
    );
    let (url, _rx) = serve_once(raw);
    let err = fetch_json_limited(&url, None, 1024).expect_err("chunked 超限必须拒绝");
    assert!(err.to_string().contains("过大"), "{err}");
}

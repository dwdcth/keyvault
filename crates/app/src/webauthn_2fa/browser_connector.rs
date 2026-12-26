//! 跨平台浏览器连接器（默认 WebAuthn 2FA 后端，零新增依赖）。
//!
//! 工作流：
//! 1. 绑定 `127.0.0.1:0` 临时回环端口，生成 32 字节随机 `state` 防 CSRF；
//! 2. 构造 `{web_vault_origin}/webauthn-connector.html?data=<base64>&parent=<origin>&v=2`
//!    并通过系统默认浏览器打开（支持 USB FIDO2 安全密钥、本机生物识别及手机扫码 `caBLEv2`）；
//! 3. 接收 `/callback`（GET 查询串或 POST 表单/JSON），常数时间比对 `state`，
//!    返回 `data` / `token` 断言载荷并展示中文完成页。

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use url::Url;

use super::{WebAuthn2faError, WebAuthn2faProvider, WebAuthn2faRequest};

const MAX_REQ_BYTES: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 32 * 1024;
const ACCEPT_POLL: Duration = Duration::from_millis(50);
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// 跨平台浏览器连接器实现。
pub struct BrowserConnectorProvider;

impl WebAuthn2faProvider for BrowserConnectorProvider {
    fn name(&self) -> &'static str {
        "browser-connector"
    }

    fn obtain_assertion(
        &self,
        req: &WebAuthn2faRequest,
        cancel: &AtomicBool,
    ) -> Result<String, WebAuthn2faError> {
        obtain_with_opener(req, cancel, |url| {
            if !crate::views::vault::detail::is_safe_external_url(url) {
                return Err(std::io::Error::new(ErrorKind::InvalidInput, "验证地址不安全"));
            }
            crate::views::vault::detail::spawn_browser_default(url)
        })
    }
}

fn obtain_with_opener<F>(
    req: &WebAuthn2faRequest,
    cancel: &AtomicBool,
    open_browser: F,
) -> Result<String, WebAuthn2faError>
where
    F: FnOnce(&str) -> std::io::Result<()>,
{
    if cancel.load(Ordering::Acquire) {
        return Err(WebAuthn2faError::Cancelled);
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| WebAuthn2faError::Failed(format!("绑定本地回调端口失败：{e}")))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| WebAuthn2faError::Failed(format!("设置回调端口非阻塞失败：{e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| WebAuthn2faError::Failed(format!("获取回调端口失败：{e}")))?
        .port();

    let state = random_state_token();
    let origin = map_web_vault_origin(&req.base_url)?;
    let connector_url = build_connector_url(&req.base_url, port, &state, &req.challenge)?;
    open_browser(&connector_url)
        .map_err(|e| WebAuthn2faError::Failed(format!("打开系统浏览器失败：{e}")))?;

    let deadline = Instant::now() + req.timeout;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(WebAuthn2faError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(WebAuthn2faError::Failed("等待浏览器 WebAuthn 回调超时".to_owned()));
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Some(outcome) = handle_connection(&mut stream, &origin, &state, cancel, deadline) {
                    if cancel.load(Ordering::Acquire) {
                        return Err(WebAuthn2faError::Cancelled);
                    }
                    return outcome;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                std::thread::sleep(ACCEPT_POLL);
            }
            Err(e) => {
                return Err(WebAuthn2faError::Failed(format!("接收回调连接失败：{e}")));
            }
        }
    }
}

/// 解析并将 Bitwarden API / Identity 地址映射为 Web Vault 连接器基准地址。
fn map_web_vault_origin(base_url: &str) -> Result<String, WebAuthn2faError> {
    let parsed = Url::parse(base_url.trim())
        .map_err(|e| WebAuthn2faError::Failed(format!("服务器地址无效：{e}")))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(WebAuthn2faError::Failed("服务器地址仅支持无凭据的 http/https".to_owned()));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| WebAuthn2faError::Failed("服务器地址缺少主机名".to_owned()))?;
    let host_lc = host.to_ascii_lowercase();
    let is_loopback = matches!(host_lc.as_str(), "127.0.0.1" | "localhost" | "[::1]");
    if parsed.scheme() == "http" && !is_loopback {
        return Err(WebAuthn2faError::Failed("非回环服务器地址必须使用 https".to_owned()));
    }
    let default_port = parsed.port().is_none_or(|p| p == 443);
    match (parsed.scheme(), host_lc.as_str(), default_port) {
        ("https", "api.bitwarden.com" | "identity.bitwarden.com", true) => {
            Ok("https://vault.bitwarden.com".to_owned())
        }
        ("https", "api.bitwarden.eu" | "identity.bitwarden.eu", true) => {
            Ok("https://vault.bitwarden.eu".to_owned())
        }
        _ => {
            let mut origin = format!("{}://{host}", parsed.scheme());
            if let Some(port) = parsed.port() {
                origin.push_str(&format!(":{port}"));
            }
            let path = parsed.path().trim_end_matches('/');
            if !path.is_empty() && path != "/" {
                origin.push_str(path);
            }
            Ok(origin)
        }
    }
}

/// 构造 Bitwarden 桌面端 `webauthn-connector.html` 跳转链接。
pub fn build_connector_url(
    base_url: &str,
    port: u16,
    state: &str,
    challenge: &serde_json::Value,
) -> Result<String, WebAuthn2faError> {
    let origin = map_web_vault_origin(base_url)?;
    let callback_origin = format!("http://127.0.0.1:{port}");
    let callback_uri = format!("{callback_origin}/callback?state={}", percent_encode(state));
    let challenge_str = serde_json::to_string(challenge)
        .map_err(|e| WebAuthn2faError::Failed(format!("序列化 WebAuthn 挑战失败：{e}")))?;
    let wrapper = serde_json::json!({
        "callbackUri": callback_uri,
        "data": challenge_str,
        "btnText": "验证安全密钥 / 手机通行密钥",
        "btnReturnText": "返回 KeyVault",
    });
    let wrapper_json = serde_json::to_vec(&wrapper)
        .map_err(|e| WebAuthn2faError::Failed(format!("序列化连接器参数失败：{e}")))?;
    let b64_data = base64_encode(&wrapper_json, false, true);
    Ok(format!(
        "{origin}/webauthn-connector.html?data={}&parent={}&v=2",
        percent_encode(&b64_data),
        percent_encode(&callback_origin),
    ))
}

fn handle_connection(
    stream: &mut TcpStream,
    allowed_origin: &str,
    expected_state: &str,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Option<Result<String, WebAuthn2faError>> {
    let _ = stream.set_nonblocking(false);
    let cors_origin = Url::parse(allowed_origin).ok().map(|u| u.origin().ascii_serialization());
    let req = match read_http_request(stream, MAX_REQ_BYTES, cancel, deadline) {
        Ok(r) => r,
        Err(ReadReqError::TooLarge) => {
            write_http_html(stream, "413 Payload Too Large", "请求过大", "回调载荷超出安全上限。", cors_origin.as_deref());
            return None;
        }
        Err(ReadReqError::ChunkedUnsupported) => {
            write_http_html(stream, "400 Bad Request", "不支持的分块编码", "请使用 Content-Length 发送回调。", cors_origin.as_deref());
            return None;
        }
        Err(ReadReqError::Cancelled) => return Some(Err(WebAuthn2faError::Cancelled)),
        Err(ReadReqError::Io) => return None,
    };

    let (method, target, body) = parse_request_parts(&req)?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path == "/favicon.ico" {
        let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        return None;
    }
    if path != "/callback" {
        write_http_html(stream, "404 Not Found", "未找到路径", "请使用 KeyVault 打开的验证链接。", cors_origin.as_deref());
        return None;
    }
    if method.eq_ignore_ascii_case("OPTIONS") {
        let acao = cors_origin.as_deref().unwrap_or("null");
        let resp = format!(
            "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: {acao}\r\n\
             Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
             Access-Control-Allow-Headers: Content-Type\r\n\
             Access-Control-Max-Age: 60\r\nConnection: close\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes());
        return None;
    }

    let mut state: Option<String> = None;
    let mut token: Option<String> = None;
    let mut error_msg: Option<String> = None;

    for (k, v) in parse_kv_pairs(query) {
        assign_param(&k, v, &mut state, &mut token, &mut error_msg);
    }
    if method.eq_ignore_ascii_case("POST") && !body.trim().is_empty() {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(body)
            && let Some(obj) = json.as_object()
        {
            if !obj.contains_key("data") && !obj.contains_key("token") && obj.contains_key("id") && obj.contains_key("response") {
                token = Some(body.trim().to_owned());
            } else {
                for (k, v) in obj {
                    let val = match v {
                        serde_json::Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    assign_param(k, val, &mut state, &mut token, &mut error_msg);
                }
            }
        } else {
            for (k, v) in parse_kv_pairs(body) {
                assign_param(&k, v, &mut state, &mut token, &mut error_msg);
            }
        }
    }

    let got_state = state.unwrap_or_default();
    if !constant_time_eq_bytes(got_state.as_bytes(), expected_state.as_bytes()) {
        write_http_html(stream, "403 Forbidden", "校验失败", "会话状态不匹配，请求已拒绝。", cors_origin.as_deref());
        return None;
    }
    if let Some(err) = error_msg {
        let safe = html_escape(&err);
        write_http_html(stream, "400 Bad Request", "验证失败", &safe, cors_origin.as_deref());
        return Some(Err(WebAuthn2faError::Failed(format!("浏览器返回错误：{err}"))));
    }
    match token.filter(|t| !t.trim().is_empty() && t.len() <= MAX_TOKEN_BYTES) {
        Some(t) => {
            write_http_html(
                stream,
                "200 OK",
                "验证已完成",
                "已收到安全密钥断言，请关闭本标签页并返回 KeyVault。",
                cors_origin.as_deref(),
            );
            Some(Ok(t))
        }
        None => {
            write_http_html(stream, "400 Bad Request", "缺少断言数据", "未收到有效的 WebAuthn 响应。", cors_origin.as_deref());
            None
        }
    }
}

fn assign_param(
    key: &str,
    val: String,
    state: &mut Option<String>,
    token: &mut Option<String>,
    error_msg: &mut Option<String>,
) {
    match key {
        "state" => *state = Some(val),
        "data" | "token" if !val.is_empty() => *token = Some(val),
        "error" | "error_description" if !val.is_empty() => *error_msg = Some(val),
        _ => {}
    }
}

enum ReadReqError {
    TooLarge,
    ChunkedUnsupported,
    Cancelled,
    Io,
}

fn read_http_request(
    stream: &mut TcpStream,
    max_bytes: usize,
    cancel: &AtomicBool,
    overall_deadline: Instant,
) -> Result<String, ReadReqError> {
    let conn_deadline = (Instant::now() + STREAM_READ_TIMEOUT).min(overall_deadline);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len: Option<usize> = None;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(ReadReqError::Cancelled);
        }
        let rem = conn_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ReadReqError::Io);
        }
        let _ = stream.set_read_timeout(Some(rem.min(Duration::from_millis(100))));
        let n = match stream.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                continue;
            }
            Err(_) => return Err(ReadReqError::Io),
        };
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_bytes {
            return Err(ReadReqError::TooLarge);
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&buf[..pos]);
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    if key.eq_ignore_ascii_case("transfer-encoding")
                        && v.to_ascii_lowercase().contains("chunked")
                    {
                        return Err(ReadReqError::ChunkedUnsupported);
                    }
                    if key.eq_ignore_ascii_case("content-length") {
                        let len = v.trim().parse::<usize>().map_err(|_| ReadReqError::TooLarge)?;
                        if (pos + 4).saturating_add(len) > max_bytes {
                            return Err(ReadReqError::TooLarge);
                        }
                        content_len = Some(len);
                    }
                }
            }
        }
        if let Some(he) = header_end {
            match content_len {
                Some(len) if buf.len() >= he.saturating_add(len) => break,
                None if !buf.starts_with(b"POST ") => break,
                _ => {}
            }
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn parse_request_parts(raw: &str) -> Option<(&str, &str, &str)> {
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let first_line = head.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    Some((method, target, body))
}

fn parse_kv_pairs(input: &str) -> Vec<(String, String)> {
    input
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect()
}

fn write_http_html(
    stream: &mut TcpStream,
    status: &str,
    title: &str,
    message: &str,
    cors_origin: Option<&str>,
) {
    let body = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <title>{title}</title></head><body style=\"font-family:system-ui,sans-serif;\
         padding:48px;text-align:center\"><h2>{title}</h2><p>{message}</p></body></html>"
    );
    let acao = cors_origin
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\n"))
        .unwrap_or_default();
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         {acao}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_state_token() -> String {
    // 两个 UUIDv4（getrandom CSPRNG）拼接得 32 字节随机 state（244 位有效熵）。
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    raw[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    base64_encode(&raw, true, false)
}

fn base64_encode(input: &[u8], url_safe: bool, padded: bool) -> String {
    let table: &[u8; 64] = if url_safe {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(table[((n >> 18) & 0x3f) as usize] as char);
        out.push(table[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(table[((n >> 6) & 0x3f) as usize] as char);
        } else if padded {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(table[(n & 0x3f) as usize] as char);
        } else if padded {
            out.push('=');
        }
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc;

    fn extract_callback_uri(connector_url: &str) -> Url {
        let parsed = Url::parse(connector_url).expect("url");
        let b64 = parsed
            .query_pairs()
            .find(|(k, _)| k == "data")
            .expect("data param")
            .1
            .into_owned();
        let decoded = base64_decode_test(&b64);
        let json: serde_json::Value = serde_json::from_slice(&decoded).expect("wrapper json");
        Url::parse(json["callbackUri"].as_str().expect("callbackUri")).expect("callback url")
    }

    fn base64_decode_test(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let bytes: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
        let val = |b: u8| match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad b64 byte: {b}"),
        };
        for chunk in bytes.chunks(4) {
            let n = (u32::from(val(chunk[0])) << 18)
                | (u32::from(val(chunk[1])) << 12)
                | (u32::from(chunk.get(2).copied().map(val).unwrap_or(0)) << 6)
                | u32::from(chunk.get(3).copied().map(val).unwrap_or(0));
            out.push((n >> 16) as u8);
            if chunk.len() > 2 {
                out.push((n >> 8) as u8);
            }
            if chunk.len() > 3 {
                out.push(n as u8);
            }
        }
        out
    }

    fn send_raw(port: u16, req: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
        stream.write_all(req.as_bytes()).expect("write");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read");
        resp
    }

    #[test]
    fn connector_url_maps_official_api_origins() {
        let u = build_connector_url(
            "https://api.bitwarden.com",
            45678,
            "st-1",
            &serde_json::json!({"challenge": "abc"}),
        )
        .expect("url");
        assert!(u.starts_with("https://vault.bitwarden.com/webauthn-connector.html?"));
        let eu = build_connector_url(
            "https://api.bitwarden.eu",
            45678,
            "st-1",
            &serde_json::json!({"challenge": "abc"}),
        )
        .expect("eu url");
        assert!(eu.starts_with("https://vault.bitwarden.eu/webauthn-connector.html?"));
        let id_map = build_connector_url(
            "https://identity.bitwarden.com",
            45678,
            "st-1",
            &serde_json::json!({"challenge": "abc"}),
        )
        .expect("identity map");
        assert!(id_map.starts_with("https://vault.bitwarden.com/webauthn-connector.html?"));
        let sub = build_connector_url(
            "https://example.net/vault/",
            45678,
            "st-1",
            &serde_json::json!({"challenge": "abc"}),
        )
        .expect("subpath");
        assert!(sub.starts_with("https://example.net/vault/webauthn-connector.html?"));
        assert!(build_connector_url("http://example.net", 1, "s", &serde_json::json!({})).is_err());
        assert!(build_connector_url("file:///etc/passwd", 1, "s", &serde_json::json!({})).is_err());
    }

    #[test]
    fn options_cors_chunked_and_raw_json_post_work() {
        let req = WebAuthn2faRequest {
            base_url: "https://api.bitwarden.com".to_owned(),
            challenge: serde_json::json!({"challenge": "c3"}),
            timeout: Duration::from_secs(5),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let (url_tx, url_rx) = mpsc::channel();
        let cancel_bg = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            obtain_with_opener(&req, &cancel_bg, |url| {
                let _ = url_tx.send(url.to_owned());
                Ok(())
            })
        });
        let url = url_rx.recv_timeout(Duration::from_secs(2)).expect("url");
        let cb = extract_callback_uri(&url);
        let port = cb.port().expect("port");
        let state = cb.query_pairs().find(|(k, _)| k == "state").expect("state").1.into_owned();

        let opts = send_raw(port, "OPTIONS /callback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(opts.starts_with("HTTP/1.1 204"));
        assert!(opts.contains("Access-Control-Allow-Origin: https://vault.bitwarden.com"));

        let chunked = send_raw(
            port,
            "POST /callback HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        assert!(chunked.starts_with("HTTP/1.1 400"));

        let assertion = r#"{"id":"raw1","response":{"clientDataJSON":"abc"}}"#;
        let post = format!(
            "POST /callback?state={} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            percent_encode(&state),
            assertion.len(),
            assertion
        );
        let ok = send_raw(port, &post);
        assert!(ok.starts_with("HTTP/1.1 200"));
        assert_eq!(handle.join().expect("join").expect("raw assertion"), assertion);
    }

    #[test]
    fn loopback_rejects_bad_state_and_oversized_then_accepts_valid_callback() {
        let req = WebAuthn2faRequest {
            base_url: "https://api.bitwarden.com".to_owned(),
            challenge: serde_json::json!({"challenge": "c1"}),
            timeout: Duration::from_secs(5),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let (url_tx, url_rx) = mpsc::channel();
        let cancel_bg = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            obtain_with_opener(&req, &cancel_bg, |url| {
                let _ = url_tx.send(url.to_owned());
                Ok(())
            })
        });
        let url = url_rx.recv_timeout(Duration::from_secs(2)).expect("url");
        let cb = extract_callback_uri(&url);
        let port = cb.port().expect("port");
        let state = cb.query_pairs().find(|(k, _)| k == "state").expect("state").1.into_owned();

        let bad = send_raw(port, "GET /callback?state=wrong&data=tok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(bad.starts_with("HTTP/1.1 403"));

        let huge_req = format!(
            "POST /callback HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
            MAX_REQ_BYTES + 10
        );
        let too_big = send_raw(port, &huge_req);
        assert!(too_big.starts_with("HTTP/1.1 413"));

        let ok_req = format!(
            "GET /callback?state={}&data=%7B%22id%22%3A%22cred1%22%7D HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            percent_encode(&state)
        );
        let ok = send_raw(port, &ok_req);
        assert!(ok.starts_with("HTTP/1.1 200"));
        assert_eq!(handle.join().expect("join").expect("token"), r#"{"id":"cred1"}"#);
    }

    #[test]
    fn cancel_flag_aborts_wait_promptly() {
        let req = WebAuthn2faRequest {
            base_url: "https://vault.example.net".to_owned(),
            challenge: serde_json::json!({"challenge": "c2"}),
            timeout: Duration::from_secs(10),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let start = Instant::now();
        let handle = std::thread::spawn(move || obtain_with_opener(&req, &cancel_bg, |_| Ok(())));
        std::thread::sleep(Duration::from_millis(80));
        cancel.store(true, Ordering::Release);
        let res = handle.join().expect("join");
        assert_eq!(res, Err(WebAuthn2faError::Cancelled));
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

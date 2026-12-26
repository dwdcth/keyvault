//! 邮箱别名转发适配器：SimpleLogin / Addy.io / Firefox Relay / DuckDuckGo
//! （Wave 4 四家）+ Fastmail / Forward Email / Cloudflare / ImprovMX /
//! Mailcow / Migadu（Wave 10 Track C 六家，实现在 [`extra`]；Stalwart 无
//! 公开简洁别名 REST，见 [`RelayProvider::Stalwart`] 注记）。
//!
//! 契约见 `lib.rs`「email_relay」节：`base_url` 为空走 [`default_base_url`]；
//! HTTP 走 `reqwest::blocking` + `timeout`；非 2xx → `Err(Format)`；网络 /
//! 解析失败 → `Err(Other)`。单测用本地 `TcpListener` mock HTTP 服务，
//! 绝不访问真实外网。
//!
//! 新六家的请求形状均按各家公开文档 2026-12 实测核验（见 `email_relay_extra.rs`
//! 头注与测试），**严禁凭印象编造**。

#[path = "email_relay_extra.rs"]
pub mod extra;

use std::time::Duration;

use crate::error::CoreError;
use crate::model::SecretString;

/// 转发服务商。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayProvider {
    /// SimpleLogin。
    #[default]
    SimpleLogin,
    /// Addy.io（原 AnonAddy）。
    AddyIo,
    /// Firefox Relay。
    FirefoxRelay,
    /// DuckDuckGo Email Protection。
    DuckDuckGo,
    /// Fastmail（JMAP MaskedEmail 扩展；Wave 10）。
    Fastmail,
    /// Forward Email（REST `/v1/domains/{domain}/aliases`；Wave 10）。
    ForwardEmail,
    /// Cloudflare Email Routing（zone 路由规则；Wave 10）。
    Cloudflare,
    /// ImprovMX（REST v4；Wave 10）。
    ImprovMx,
    /// Mailcow（自建 `/api/v1/add/alias`；Wave 10）。
    Mailcow,
    /// Migadu（REST v1；Wave 10）。
    Migadu,
    /// Stalwart（Wave 10）。**暂不支持创建**：Stalwart 无公开简洁的单目的
    /// 别名 REST 端点——别名是账户 `aliases` 设置字段，须经管理 API
    /// 读-改-写（鉴权与合并语义复杂，且无官方别名 CRUD 端点文档），
    /// 见 Track C 报告注记。
    Stalwart,
}

impl RelayProvider {
    /// 从持久化名解析（大小写不敏感；未知 → `None`）。
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "simplelogin" => Some(Self::SimpleLogin),
            "addy" | "addyio" | "anonaddy" => Some(Self::AddyIo),
            "firefox" | "firefoxrelay" => Some(Self::FirefoxRelay),
            "duck" | "duckduckgo" => Some(Self::DuckDuckGo),
            "fastmail" => Some(Self::Fastmail),
            "forwardemail" | "forward-email" | "forward" => Some(Self::ForwardEmail),
            "cloudflare" => Some(Self::Cloudflare),
            "improvmx" => Some(Self::ImprovMx),
            "mailcow" => Some(Self::Mailcow),
            "migadu" => Some(Self::Migadu),
            "stalwart" => Some(Self::Stalwart),
            _ => None,
        }
    }

    /// 中文显示名。
    pub const fn label(self) -> &'static str {
        match self {
            Self::SimpleLogin => "SimpleLogin",
            Self::AddyIo => "Addy.io",
            Self::FirefoxRelay => "Firefox Relay",
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Fastmail => "Fastmail",
            Self::ForwardEmail => "Forward Email",
            Self::Cloudflare => "Cloudflare",
            Self::ImprovMx => "ImprovMX",
            Self::Mailcow => "Mailcow",
            Self::Migadu => "Migadu",
            Self::Stalwart => "Stalwart",
        }
    }
}

/// 服务商默认 API 端点（自建服务返回空串，要求显式填写 `base_url`）。
pub fn default_base_url(provider: RelayProvider) -> &'static str {
    match provider {
        RelayProvider::SimpleLogin => "https://app.simplelogin.io",
        RelayProvider::AddyIo => "https://app.addy.io",
        RelayProvider::FirefoxRelay => "https://relay.firefox.com",
        RelayProvider::DuckDuckGo => "https://quack.duckduckgo.com",
        RelayProvider::Migadu => "https://api.migadu.com/v1",
        RelayProvider::Fastmail => "https://api.fastmail.com",
        RelayProvider::ForwardEmail => "https://api.forwardemail.net",
        RelayProvider::Cloudflare => "https://api.cloudflare.com/client/v4",
        RelayProvider::ImprovMx => "https://api.improvmx.com/v4",
        // Mailcow / Stalwart 为自建服务：无官方默认端点。
        RelayProvider::Mailcow | RelayProvider::Stalwart => "",
    }
}

/// 一次别名创建请求的全部参数。
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// 服务商。
    pub provider: RelayProvider,
    /// API 基地址（空串 → [`default_base_url`]；测试指向本地 mock）。
    pub base_url: String,
    /// API Key / Token（内存驻留，Drop 擦除）。
    pub api_key: SecretString,
    /// HTTP 超时秒数。
    pub timeout_secs: u64,
    /// Basic 认证用户名（Wave 10）：Migadu 为账户邮箱（密码为 API key）。
    pub account: String,
    /// Cloudflare Zone ID（Wave 10，Cloudflare 必填）。
    pub zone_id: String,
    /// 自有域名（Wave 10：ForwardEmail / Cloudflare / ImprovMX / Mailcow /
    /// Migadu 必填）。
    pub domain: String,
    /// 期望的别名本地部（空 = 服务端随机 / 我方生成随机词）。
    pub local_part: String,
    /// 转发目标邮箱（Wave 10：Cloudflare / ImprovMX / Mailcow / Migadu 必填）。
    pub destination: String,
}

/// 在转发服务创建一个新邮箱别名，成功返回别名地址。
///
/// `label` 为可选备注（部分服务作为别名描述 / note 上报）。非 2xx →
/// `Err(Format)` 含状态码；网络 / JSON 解析失败 → `Err(Other)`；响应缺少
/// 别名地址字段 → `Err(Format)`。Wave 10 新六家与 Stalwart 注记见 [`extra`]。
pub fn create_alias(cfg: &RelayConfig, label: Option<&str>) -> Result<String, CoreError> {
    if cfg.provider == RelayProvider::Stalwart {
        return Err(CoreError::Format(
            "Stalwart 暂不支持：无公开简洁的别名创建 REST API（需经管理 API 读改写账户 aliases 设置）".into(),
        ));
    }
    match cfg.provider {
        RelayProvider::SimpleLogin
        | RelayProvider::AddyIo
        | RelayProvider::FirefoxRelay
        | RelayProvider::DuckDuckGo => create_alias_classic(cfg, label),
        other => extra::create_alias(cfg, label, other),
    }
}

/// Wave 4 四家的原有实现（路径 / 请求体 / 响应字段不变）。
fn create_alias_classic(cfg: &RelayConfig, label: Option<&str>) -> Result<String, CoreError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
        .build()
        .map_err(|e| CoreError::Other(e.to_string()))?;
    let response = client
        .post(request_url(cfg))
        .bearer_auth(cfg.api_key.as_str())
        .json(&request_body(cfg.provider, label))
        .send()
        .map_err(|e| CoreError::Other(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(CoreError::Format(format!("转发服务返回 HTTP {status}")));
    }
    let json: serde_json::Value = response
        .json()
        .map_err(|e| CoreError::Other(e.to_string()))?;
    extract_address(cfg.provider, &json)
        .ok_or_else(|| CoreError::Format("转发服务响应缺少别名地址字段".to_owned()))
}

/// 实际请求 URL：`base_url` 为空 → 默认端点；否则去尾部 '/' 拼服务商路径。
fn request_url(cfg: &RelayConfig) -> String {
    let base = if cfg.base_url.trim().is_empty() {
        default_base_url(cfg.provider).to_owned()
    } else {
        cfg.base_url.trim_end_matches('/').to_owned()
    };
    let path = match cfg.provider {
        RelayProvider::SimpleLogin => "/api/alias/new",
        RelayProvider::AddyIo => "/api/v1/aliases",
        RelayProvider::FirefoxRelay => "/api/v1/relayaddresses",
        RelayProvider::DuckDuckGo => "/email/addresses",
        // 新六家与 Stalwart 由 `extra::create_alias` 处理，不会走到本函数。
        _ => "",
    };
    format!("{base}{path}")
}

/// 各服务商的请求体（label 缺省时省略对应键）。
fn request_body(provider: RelayProvider, label: Option<&str>) -> serde_json::Value {
    match (provider, label) {
        (RelayProvider::SimpleLogin, Some(label)) => serde_json::json!({ "note": label }),
        (RelayProvider::SimpleLogin, None) => serde_json::json!({}),
        (RelayProvider::AddyIo, Some(label)) => serde_json::json!({ "description": label }),
        (RelayProvider::AddyIo, None) => serde_json::json!({}),
        (RelayProvider::FirefoxRelay, Some(label)) => {
            serde_json::json!({ "enabled": true, "description": label })
        }
        (RelayProvider::FirefoxRelay, None) => serde_json::json!({ "enabled": true }),
        (RelayProvider::DuckDuckGo, _) => serde_json::json!({}),
        // 新六家与 Stalwart 由 `extra::create_alias` 处理，不会走到本函数。
        _ => serde_json::json!({}),
    }
}

/// 从响应 JSON 提取别名地址（字段缺失 / 非字符串 → `None`）。
fn extract_address(provider: RelayProvider, json: &serde_json::Value) -> Option<String> {
    let field = match provider {
        RelayProvider::SimpleLogin => json.get("alias"),
        RelayProvider::AddyIo => json.get("data").and_then(|d| d.get("email")),
        RelayProvider::FirefoxRelay => json.get("full_address").or_else(|| json.get("address")),
        RelayProvider::DuckDuckGo => json.get("address"),
        // 新六家与 Stalwart 由 `extra::create_alias` 处理，不会走到本函数。
        _ => None,
    };
    field.and_then(|v| v.as_str()).map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::Duration;

    /// 在回环地址起一个一次性 mock HTTP 服务：收一条完整请求（含 body）后
    /// 通过 channel 回传原始请求文本，再写回 `status_line` + `body` 的手写响应。
    /// 返回 (base_url, 请求接收端)。
    fn spawn_mock(status_line: &'static str, body: &'static str) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
        let addr = listener.local_addr().expect("读取回环地址");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("接受连接");
            let request = read_request(&mut stream);
            tx.send(request).ok();
            write_response(&mut stream, status_line, body);
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });
        (format!("http://{addr}"), rx)
    }

    /// 读到完整请求（头部 + Content-Length 指定的 body）为止。
    fn read_request(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .ok();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(header_end) = buf
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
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

    /// 写回手写 HTTP 响应（Content-Length 与 body 精确一致）。
    fn write_response(stream: &mut TcpStream, status_line: &str, body: &str) {
        let response = format!(
            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).ok();
        stream.flush().ok();
    }

    /// 测试配置（timeout 收紧到 5s）。
    fn cfg(provider: RelayProvider, base_url: String) -> RelayConfig {
        RelayConfig {
            provider,
            base_url,
            api_key: SecretString::new("kv-test-key"),
            timeout_secs: 5,
            account: String::new(),
            zone_id: String::new(),
            domain: String::new(),
            local_part: String::new(),
            destination: String::new(),
        }
    }

    /// 取请求 body 部分（首个空行之后）。
    fn request_body_of(request: &str) -> &str {
        request.split("\r\n\r\n").nth(1).unwrap_or("")
    }

    /// 断言鉴权头存在（reqwest 头名小写）。
    fn assert_bearer(request: &str) {
        assert!(
            request
                .to_ascii_lowercase()
                .contains("authorization: bearer kv-test-key"),
            "Authorization 头不符: {request}"
        );
    }

    #[test]
    fn provider_parse_and_defaults() {
        assert_eq!(RelayProvider::parse("simplelogin"), Some(RelayProvider::SimpleLogin));
        assert_eq!(RelayProvider::parse("AddyIO"), Some(RelayProvider::AddyIo));
        assert_eq!(RelayProvider::parse("anonaddy"), Some(RelayProvider::AddyIo));
        assert_eq!(RelayProvider::parse("Firefox"), Some(RelayProvider::FirefoxRelay));
        assert_eq!(RelayProvider::parse("duck"), Some(RelayProvider::DuckDuckGo));
        // Wave 10 六家 + Stalwart 注记项。
        assert_eq!(RelayProvider::parse("fastmail"), Some(RelayProvider::Fastmail));
        assert_eq!(RelayProvider::parse("forward-email"), Some(RelayProvider::ForwardEmail));
        assert_eq!(RelayProvider::parse("cloudflare"), Some(RelayProvider::Cloudflare));
        assert_eq!(RelayProvider::parse("improvmx"), Some(RelayProvider::ImprovMx));
        assert_eq!(RelayProvider::parse("mailcow"), Some(RelayProvider::Mailcow));
        assert_eq!(RelayProvider::parse("migadu"), Some(RelayProvider::Migadu));
        assert_eq!(RelayProvider::parse("stalwart"), Some(RelayProvider::Stalwart));
        assert_eq!(RelayProvider::parse("unknown"), None);
        assert!(default_base_url(RelayProvider::SimpleLogin).starts_with("https://"));
        assert!(default_base_url(RelayProvider::Fastmail).starts_with("https://"));
        assert_eq!(default_base_url(RelayProvider::Mailcow), "");
    }

    /// Stalwart 无公开简洁别名 REST → 明确报错而非静默失败。
    #[test]
    fn stalwart_rejects_with_documented_reason() {
        let err = create_alias(&cfg(RelayProvider::Stalwart, String::new()), None)
            .expect_err("Stalwart 应拒绝");
        assert!(
            matches!(err, CoreError::Format(ref msg) if msg.contains("Stalwart")),
            "错误应说明原因: {err}"
        );
    }

    /// base_url 为空走默认端点；自定义 base 去尾部 '/'（纯字符串拼接断言，不发网络请求）。
    #[test]
    fn empty_base_url_uses_default_endpoint() {
        assert_eq!(
            request_url(&cfg(RelayProvider::SimpleLogin, String::new())),
            "https://app.simplelogin.io/api/alias/new"
        );
        assert_eq!(
            request_url(&cfg(RelayProvider::AddyIo, String::new())),
            "https://app.addy.io/api/v1/aliases"
        );
        assert_eq!(
            request_url(&cfg(RelayProvider::FirefoxRelay, "   ".to_owned())),
            "https://relay.firefox.com/api/v1/relayaddresses"
        );
        assert_eq!(
            request_url(&cfg(RelayProvider::DuckDuckGo, String::new())),
            "https://quack.duckduckgo.com/email/addresses"
        );
        // 尾部斜杠剥离。
        assert_eq!(
            request_url(&cfg(
                RelayProvider::SimpleLogin,
                "http://127.0.0.1:9/".to_owned()
            )),
            "http://127.0.0.1:9/api/alias/new"
        );
    }

    #[test]
    fn simplelogin_success() {
        let (base, rx) = spawn_mock("HTTP/1.1 200 OK", r#"{"alias":"shop.xkcd@sl.example"}"#);
        let alias = create_alias(&cfg(RelayProvider::SimpleLogin, base), Some("shopping"))
            .expect("应创建成功");
        assert_eq!(alias, "shop.xkcd@sl.example");
        let request = rx.recv_timeout(Duration::from_secs(5)).expect("应收到请求");
        assert!(
            request.starts_with("POST /api/alias/new HTTP/1.1"),
            "请求行不符: {request}"
        );
        assert_bearer(&request);
        assert!(
            request.contains(r#""note":"shopping""#),
            "请求体应含 note: {request}"
        );
    }

    #[test]
    fn simplelogin_http_500() {
        let (base, _rx) = spawn_mock("HTTP/1.1 500 Internal Server Error", "boom");
        let err = create_alias(&cfg(RelayProvider::SimpleLogin, base), Some("x"))
            .expect_err("非 2xx 应报错");
        match err {
            CoreError::Format(msg) => assert!(msg.contains("500"), "错误信息应含状态码: {msg}"),
            other => panic!("应为 Format 错误，实际 {other:?}"),
        }
    }

    #[test]
    fn addyio_success_without_label() {
        let (base, rx) =
            spawn_mock("HTTP/1.1 201 Created", r#"{"data":{"email":"anon@addy.example"}}"#);
        let alias = create_alias(&cfg(RelayProvider::AddyIo, base), None).expect("应创建成功");
        assert_eq!(alias, "anon@addy.example");
        let request = rx.recv_timeout(Duration::from_secs(5)).expect("应收到请求");
        assert!(
            request.starts_with("POST /api/v1/aliases HTTP/1.1"),
            "请求行不符: {request}"
        );
        assert_bearer(&request);
        // label None → 空 JSON 对象体。
        assert_eq!(request_body_of(&request), "{}");
    }

    #[test]
    fn addyio_http_500() {
        let (base, _rx) = spawn_mock("HTTP/1.1 500 Internal Server Error", "err");
        let err = create_alias(&cfg(RelayProvider::AddyIo, base), Some("x"))
            .expect_err("非 2xx 应报错");
        match err {
            CoreError::Format(msg) => assert!(msg.contains("500"), "错误信息应含状态码: {msg}"),
            other => panic!("应为 Format 错误，实际 {other:?}"),
        }
    }

    #[test]
    fn firefox_relay_success_with_label() {
        let (base, rx) = spawn_mock(
            "HTTP/1.1 200 OK",
            r#"{"full_address":"ff1234@mozmail.example"}"#,
        );
        let alias = create_alias(&cfg(RelayProvider::FirefoxRelay, base), Some("shopping"))
            .expect("应创建成功");
        assert_eq!(alias, "ff1234@mozmail.example");
        let request = rx.recv_timeout(Duration::from_secs(5)).expect("应收到请求");
        assert!(
            request.starts_with("POST /api/v1/relayaddresses HTTP/1.1"),
            "请求行不符: {request}"
        );
        assert_bearer(&request);
        // enabled 恒为 true + description 带 label（键序由 serde_json 决定，分别断言）。
        let body = request_body_of(&request);
        assert!(body.contains(r#""enabled":true"#), "体应含 enabled: {body}");
        assert!(
            body.contains(r#""description":"shopping""#),
            "体应含 description: {body}"
        );
    }

    #[test]
    fn firefox_relay_falls_back_to_address_field() {
        // full_address 缺失 → 回退 address。
        let (base, _rx) = spawn_mock("HTTP/1.1 200 OK", r#"{"address":"fb99@mozmail.example"}"#);
        let alias = create_alias(&cfg(RelayProvider::FirefoxRelay, base), None)
            .expect("回退 address 应成功");
        assert_eq!(alias, "fb99@mozmail.example");
    }

    #[test]
    fn firefox_relay_http_500() {
        let (base, _rx) = spawn_mock("HTTP/1.1 503 Service Unavailable", "down");
        let err = create_alias(&cfg(RelayProvider::FirefoxRelay, base), None)
            .expect_err("非 2xx 应报错");
        match err {
            CoreError::Format(msg) => assert!(msg.contains("503"), "错误信息应含状态码: {msg}"),
            other => panic!("应为 Format 错误，实际 {other:?}"),
        }
    }

    #[test]
    fn duckduckgo_success() {
        let (base, rx) = spawn_mock("HTTP/1.1 200 OK", r#"{"address":"x7f@duck.example"}"#);
        let alias =
            create_alias(&cfg(RelayProvider::DuckDuckGo, base), Some("ignored")).expect("应创建成功");
        assert_eq!(alias, "x7f@duck.example");
        let request = rx.recv_timeout(Duration::from_secs(5)).expect("应收到请求");
        assert!(
            request.starts_with("POST /email/addresses HTTP/1.1"),
            "请求行不符: {request}"
        );
        assert_bearer(&request);
        // label 不参与 DuckDuckGo 请求体。
        assert_eq!(request_body_of(&request), "{}");
    }

    #[test]
    fn duckduckgo_http_500() {
        let (base, _rx) = spawn_mock("HTTP/1.1 500 Internal Server Error", "err");
        let err = create_alias(&cfg(RelayProvider::DuckDuckGo, base), None)
            .expect_err("非 2xx 应报错");
        match err {
            CoreError::Format(msg) => assert!(msg.contains("500"), "错误信息应含状态码: {msg}"),
            other => panic!("应为 Format 错误，实际 {other:?}"),
        }
    }

    #[test]
    fn missing_or_nonstring_address_field_is_format_error() {
        // 2xx 但缺字段。
        let (base, _rx) = spawn_mock("HTTP/1.1 200 OK", r#"{"foo":1}"#);
        let err = create_alias(&cfg(RelayProvider::SimpleLogin, base), None)
            .expect_err("缺 alias 字段应报错");
        assert!(matches!(err, CoreError::Format(_)));
        // 字段非字符串。
        let (base, _rx) = spawn_mock("HTTP/1.1 200 OK", r#"{"alias":42}"#);
        let err = create_alias(&cfg(RelayProvider::SimpleLogin, base), None)
            .expect_err("alias 非字符串应报错");
        assert!(matches!(err, CoreError::Format(_)));
        // Addy.io data 层缺失。
        let (base, _rx) = spawn_mock("HTTP/1.1 200 OK", r#"{"data":{}}"#);
        let err = create_alias(&cfg(RelayProvider::AddyIo, base), None)
            .expect_err("data.email 缺失应报错");
        assert!(matches!(err, CoreError::Format(_)));
    }
}

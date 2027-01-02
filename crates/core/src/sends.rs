//! Bitwarden Sends 真实 API（Text Send：创建 / 列表 / 删除 / 分享链接）。
//!
//! 依托 [`crate::bitwarden`] 客户端的 HTTP 层（`client.rs` 的 `/api/sends`
//! 端点方法）与密钥会话，UI 层「安全发送」页消费（`crates/app/src/views/sends.rs`）：
//!
//! - [`share_link`]：`{web vault 基地址}/#/send/{accessId}/{Send key 的
//!   b64url 无填充}`。**Send key 只在创建端可得**，链接即本地拼出
//!   （接收方凭 URL 中的 key 与服务器交换解密材料）；
//! - [`create_remote_send`]：随机 64B Send key → `UserKey::from_raw_64` →
//!   name / notes / text / password 以 **Send key** 对称加密（`2.` 形态）→
//!   Send key 以用户 RSA 公钥 OAEP-SHA1 包装（`4.` 形态，公钥从会话私钥
//!   `to_public_key()` 派生）→ `POST /api/sends`（camelCase 载荷）→
//!   回读 `{id, accessId}` → [`SendLink`]；
//! - [`list_remote_sends`]：`GET /api/sends` → 字段解密 → [`SendItem`]
//!   列表（`accessed` 取 `accessCount`）；
//! - [`delete_remote_send`]：`DELETE /api/sends/{id}`。
//!
//! ## 密文形态
//!
//! [`list_remote_sends`] 优先用会话 RSA 私钥解包 `key`（`4.` 形态）得到
//! Send key 后解密各字段；若 `key` 缺失或解包失败，则回退用户密钥以兼容
//! 旧版 mock 响应。Text Send（`type == 0`）与 File Send（`type == 1`）
//! 均纳入列表（File Send 映射为 `mime = "application/octet-stream"`，
//! `text = "[文件] <fileName>"` 及可选大小）。
//!
//! 无 Bitwarden 会话（未登录）：全部返回 [`CoreError::Other`]（含
//! 「未登录 Bitwarden 账户」），UI 层据此优雅回退本地草稿模式
//! （`crate::model::SendItem`，不崩溃、不报网络错误）。
//!
//! 测试纪律：本地 `TcpListener` 假服务器回环（prelogin → 登录 → create →
//! list → delete 全流程，服务器端解密断言密文形态与明文往返），绝不依赖真实外网。

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine as _};
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::bitwarden::{BitwardenClient, EncString, UserKey, rsa_private_decrypt};
use crate::error::CoreError;
use crate::model::{SecretString, SendItem};

// ===== 分享链接 =====

/// 云端 Send 的分享链接。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendLink {
    /// 分享链接（`{base}/#/send/{accessId}/{b64url_no_pad(send_key 64B)}`）。
    pub url: String,
}

/// 拼分享链接：`{base}/#/send/{accessId}/{b64url 无填充的 send_key}`。
///
/// `web_vault_base` 允许尾部 `/`（拼前归一）；`send_key` 为创建时的 64B
/// 随机材料（b64url 无填充 → 恰 86 字符）。
pub fn share_link(web_vault_base: &str, access_id: &str, send_key: &[u8]) -> String {
    format!(
        "{}/#/send/{}/{}",
        web_vault_base.trim_end_matches('/'),
        access_id,
        B64_URL.encode(send_key)
    )
}

// ===== 协议载荷（serde 模型） =====

/// `GET /api/sends` 数组元素（密文原文字段 + 明文计数字段；camelCase）。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendDto {
    /// Send UUID。
    id: String,
    /// 名称（EncString 密文）。
    name: String,
    /// 附注（EncString 密文）。
    #[serde(default)]
    notes: Option<String>,
    /// Send 类型（`0` = Text，`1` = File；缺省按 Text 处理）。
    #[serde(rename = "type", default)]
    kind: u8,
    /// 经用户 RSA 公钥包装的 Send key（`4.` 形态）。
    #[serde(default)]
    key: Option<String>,
    /// File Send 载荷（`type == 1`）。
    #[serde(default)]
    file: Option<FileSendDto>,
    /// Text Send 载荷（`text` / `password` 均为 EncString 密文）。
    #[serde(default)]
    text: Option<TextDto>,
    /// 最大访问次数。
    #[serde(default)]
    max_access_count: Option<u32>,
    /// 已访问次数（→ `SendItem::accessed`）。
    #[serde(default)]
    access_count: Option<u32>,
    /// 过期时间。
    #[serde(default)]
    expiration_date: Option<DateTime<Utc>>,
    /// 创建时间。
    #[serde(default)]
    creation_date: Option<DateTime<Utc>>,
    /// 是否停用（→ `SendItem::disabled`；官方响应名 `disabled`，旧形态
    /// `deactivated` 作 alias 兼容）。
    #[serde(default, alias = "deactivated")]
    disabled: bool,
    /// 顶层口令密文（Wave10 P0-2 官方位置；旧 `text.password` 回退）。
    #[serde(default)]
    password: Option<String>,
}

/// Text Send 载荷。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TextDto {
    /// 正文（EncString 密文）。
    #[serde(default)]
    text: Option<String>,
    /// 额外口令（EncString 密文）。
    #[serde(default)]
    password: Option<String>,
}

/// File Send 载荷。
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileSendDto {
    /// 文件名（EncString 密文）。
    #[serde(default)]
    file_name: Option<String>,
    /// 人类可读文件大小（如 `"1.2 MB"`）。
    #[serde(default)]
    size_name: Option<String>,
}

// ===== 云端动作 =====

/// 创建 Text Send 并返回分享链接（签名冻结契约）。
///
/// 载荷（camelCase）：`type: 0` / `name` / `notes`（Send key 加密，空 → null）/
/// `key`（Send key 的 `4.` RSA 包装）/ `text: {text, hidden: false, password?}`
/// （Send key 加密）/ `maxAccessCount` / `expirationDate`（RFC3339，可选）/
/// `deactivated`（取草稿停用位）/ `hideEmail: false`。
#[allow(clippy::needless_pass_by_ref_mut)] // 契约冻结签名：预留会话缓存写入路径
pub fn create_remote_send(client: &mut BitwardenClient, draft: &SendItem) -> Result<SendLink, CoreError> {
    // Wave10 审查修复 P0-2：线协议（disabled/deletionDate/顶层 password/
    // E2EE）已统一在 send_extra::create_remote_send_opts——此处纯委托。
    crate::bitwarden::send_extra::create_remote_send_opts(client, draft, false)
}

/// 拉取云端 Sends：`GET /api/sends` → RSA 解包 Send key（缺失或失败回退
/// 用户密钥）→ 解密 Text 与 File Sends。
///
/// 单条解密失败（密文损坏 / 缺正文或文件名）→ **静默跳过该条**（与 `sync`
/// 模块的脏数据隔离策略一致，不让一条脏数据毁掉整个列表）。
pub fn list_remote_sends(client: &BitwardenClient) -> Result<Vec<SendItem>, CoreError> {
    let (user_key, private_key, _) = client.send_session()?;
    let response = client.send_list()?;
    // P0-2：官方信封 `{"object":"list","data":[...]}`；旧裸数组形态兼容。
    let value: serde_json::Value = serde_json::from_str(&response).map_err(CoreError::from)?;
    let array = match value.get("data").and_then(serde_json::Value::as_array) {
        Some(items) => items.clone(),
        None => value
            .as_array()
            .cloned()
            .ok_or_else(|| CoreError::Format("GET /api/sends 响应非 list 信封或数组".into()))?,
    };
    Ok(decrypt_send_values(&array, user_key, Some(private_key)))
}

/// 解密 Sends 原始 JSON 数组（供 `list_remote_sends` 与主 `/api/sync` 共用）。
pub(crate) fn decrypt_send_values(
    array: &[serde_json::Value],
    user_key: &UserKey,
    private_key: Option<&rsa::PrivateKey>,
) -> Vec<SendItem> {
    let dtos: Vec<SendDto> = array
        .iter()
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();

    let mut sends = Vec::with_capacity(dtos.len());
    for dto in dtos {
        let key = match private_key {
            Some(pk) => decrypt_send_key(dto.key.as_deref(), pk, user_key),
            // 传入 None 会回退至 user_key 并跳过 RSA 包装的 Send key；持有 RSA 私钥的调用方应传 Some(pk)。
            None => std::borrow::Cow::Borrowed(user_key),
        };
        let Some(name) = decrypt_field(&key, &dto.name) else {
            continue;
        };
        let is_file = dto.kind == 1 || (dto.text.is_none() && dto.file.is_some());
        let (mime, text) = if is_file {
            let Some(file_dto) = dto.file.as_ref() else {
                continue;
            };
            let Some(file_name) = file_dto
                .file_name
                .as_deref()
                .and_then(|raw| decrypt_field(&key, raw))
            else {
                continue;
            };
            let size_name = file_dto
                .size_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let display = match size_name {
                Some(size) => format!("[文件] {file_name} ({size})"),
                None => format!("[文件] {file_name}"),
            };
            ("application/octet-stream".to_owned(), display)
        } else {
            let Some(text) = dto
                .text
                .as_ref()
                .and_then(|payload| payload.text.as_deref())
                .and_then(|raw| decrypt_field(&key, raw))
            else {
                // 正文解密失败 / 缺正文 → 跳过该条。
                continue;
            };
            ("text/plain".to_owned(), text)
        };
        // 口令：顶层 `password` 优先（官方位置），回退旧 `text.password`。
        let password = dto
            .password
            .as_deref()
            .or_else(|| dto.text.as_ref().and_then(|payload| payload.password.as_deref()))
            .and_then(|raw| decrypt_field(&key, raw))
            .map(SecretString::new);
        let notes = dto
            .notes
            .as_deref()
            .and_then(|raw| decrypt_field(&key, raw))
            .unwrap_or_default();
        sends.push(SendItem {
            id: dto.id,
            name,
            text: SecretString::new(text),
            mime,
            notes,
            password,
            max_accesses: dto.max_access_count,
            accessed: dto.access_count.unwrap_or(0),
            expires_at: dto.expiration_date,
            created_at: dto.creation_date.unwrap_or_else(Utc::now),
            disabled: dto.disabled,
        });
    }
    sends
}

/// 删除云端 Send：`DELETE /api/sends/{id}`。
pub fn delete_remote_send(client: &BitwardenClient, send_id: &str) -> Result<(), CoreError> {
    client.send_delete(send_id)
}

// ===== 内部辅助 =====

/// 解包 Send key（`4.` RSA-OAEP-SHA1 包装 → 64B `UserKey`）；缺失或解包失败
/// 时回退用户密钥（兼容以用户密钥直接加密字段的旧 mock 响应）。
fn decrypt_send_key<'a>(
    dto_key: Option<&str>,
    private_key: &rsa::PrivateKey,
    user_key: &'a UserKey,
) -> std::borrow::Cow<'a, UserKey> {
    let unwrapped = dto_key
        .and_then(|raw| EncString::parse(raw).ok())
        .and_then(|enc| rsa_private_decrypt(private_key, &enc).ok())
        .and_then(|raw| UserKey::from_raw_64(&raw).ok());
    match unwrapped {
        Some(send_key) => std::borrow::Cow::Owned(send_key),
        None => std::borrow::Cow::Borrowed(user_key),
    }
}

/// 解密单字段（`None` = 密文非法 / 解密失败信号，调用方按跳过处理）。
fn decrypt_field(key: &UserKey, raw: &str) -> Option<String> {
    let enc = EncString::parse(raw).ok()?;
    key.decrypt_str(&enc).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::{Arc, Mutex};

    use rsa::pkcs8::EncodePrivateKey;

    use crate::bitwarden::{
        KdfType, MasterKey, PreloginResponse, rsa_private_decrypt, rsa_public_wrap,
    };

    /// mock 服务器记录的一个请求（方法 / 路径 / 请求体 / Bearer 头）。
    #[derive(Debug, Clone)]
    struct Recorded {
        method: String,
        path: String,
        body: String,
        bearer: Option<String>,
    }

    /// 回环假服务器：按测试注入的 `handler` 顺序应答恰好 `expected` 个请求，
    /// 记录收到的每个请求。绝不依赖真实外网（绑定 `127.0.0.1` 随机端口）。
    struct MockServer {
        base_url: String,
        requests: Arc<Mutex<Vec<Recorded>>>,
    }

    impl MockServer {
        /// `handler`：请求 →（状态行， 响应体）。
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

    /// 读一个完整 HTTP 请求（头部 + `Content-Length` 定长 body；
    /// 对端提前关闭 → 各字段为空的记录）。
    fn read_request(stream: &mut TcpStream) -> Recorded {
        let mut raw: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 2048];
        // 头部结束位置（首个 `\r\n\r\n`）。
        let head_end = loop {
            if let Some(pos) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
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
                body: String::new(),
                bearer: None,
            };
        };
        let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
        // 头部之后补齐定长 body（POST 的 JSON 载荷）。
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
        let body = String::from_utf8_lossy(&raw[head_end..]).into_owned();
        let request_line = head.lines().next().unwrap_or_default().to_owned();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_owned();
        let path = parts.next().unwrap_or_default().to_owned();
        let bearer = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.trim().to_owned());
        Recorded { method, path, body, bearer }
    }

    /// 登录素材（mock 服务器与客户端共享同一派生路径：同 master → 同用户密钥）。
    struct LoginFixture {
        email: String,
        password: String,
        /// 客户端会话将持有的用户密钥原料（服务器侧字段加密同源）。
        user_key_raw: Vec<u8>,
        /// 客户端会话将持有的 RSA 私钥（`key` 字段解包钥匙）。
        private_key: rsa::PrivateKey,
    }

    /// 构造登录素材 + mock 登录响应（prelogin / token JSON）。
    fn login_fixture() -> (LoginFixture, String, String) {
        let user_key_raw: Vec<u8> = (0u8..64).collect();
        let user_key = UserKey::from_raw_64(&user_key_raw).expect("测试用户密钥构造失败");
        let mut rng = rand::rng();
        let private_key = rsa::PrivateKey::new(&mut rng, 2048).expect("RSA 测试密钥生成失败");
        let der = private_key.to_pkcs8_der().expect("PKCS#8 编码失败");
        let email = "sends@example.com";
        let password = "send-master-pw";
        // 服务器侧派生同一 master：Key 字段包用户密钥、PrivateKey 字段包 RSA DER。
        let kdf = PreloginResponse {
            kdf: KdfType::PBKDF2_SHA256.0,
            iterations: 100_000,
            memory: None,
            parallelism: None,
        };
        let master = MasterKey::derive(email, password, &kdf).expect("测试 master 派生失败");
        let protected_key = master
            .stretch()
            .encrypt(&user_key_raw)
            .expect("Key 字段加密失败")
            .to_ciphertext();
        let protected_private = user_key
            .encrypt(der.as_bytes())
            .expect("PrivateKey 字段加密失败")
            .to_ciphertext();
        let prelogin = r#"{ "kdf": 0, "iterations": 100000 }"#.to_owned();
        let token = serde_json::json!({
            "access_token": "at-send-1",
            "refresh_token": "rt-send-1",
            "Key": protected_key,
            "PrivateKey": protected_private,
        })
        .to_string();
        (
            LoginFixture {
                email: email.to_owned(),
                password: password.to_owned(),
                user_key_raw,
                private_key,
            },
            prelogin,
            token,
        )
    }

    /// 在 mock 服务器上完成 prelogin + 密码登录（无 2FA）。
    fn logged_in_client(base_url: &str, fixture: &LoginFixture) -> BitwardenClient {
        let mut client = BitwardenClient::new(base_url).expect("客户端构造失败");
        let kdf = client.prelogin(&fixture.email).expect("mock prelogin 失败");
        client
            .login_with_password(&fixture.email, &fixture.password, &kdf, None)
            .expect("mock 登录失败");
        client
    }

    /// 本地草稿 fixture（Text Send：中文名称 / 中文正文 / 额外口令 / 期限 / 次数上限）。
    fn send_draft() -> SendItem {
        SendItem {
            id: "draft-local-1".to_owned(),
            name: "分享密钥 GitHub Token".to_owned(),
            text: SecretString::new("ghp_中文正文secret123"),
            mime: "text/plain".to_owned(),
            notes: String::new(),
            password: Some(SecretString::new("send-extra-pw")),
            max_accesses: Some(3),
            accessed: 0,
            expires_at: Some(DateTime::from_timestamp(1_900_000_000, 0).expect("测试时间戳非法")),
            created_at: DateTime::from_timestamp(1_800_000_000, 0).expect("测试时间戳非法"),
            disabled: false,
        }
    }

    /// create → list → delete 回环：服务器端解包断言（`key` 为 `4.` 形态且
    /// 可解包 64B、字段以 Send key 加密往返明文）+ 客户端列表解密（用户密钥
    /// 形态）+ 脏数据隔离 + 全链路 Bearer 会话头。
    #[test]
    fn sends_roundtrip_create_list_delete() {
        let (fixture, prelogin, token) = login_fixture();
        let draft = send_draft();
        // 云端列表响应素材（字段密文 = **用户密钥**形态，见模块文档约定）。
        let user_key = UserKey::from_raw_64(&fixture.user_key_raw).expect("用户密钥构造失败");
        let enc_user = |plain: &str| {
            user_key.encrypt_str(plain).expect("服务器侧字段加密失败").to_ciphertext()
        };
        let list_body = serde_json::json!({
            "object": "list",
            "data": [
                {
                    "id": "send-uuid-1",
                    "accessId": "access-abc-1",
                    "name": enc_user("云端分享密钥"),
                    "notes": enc_user("云端附注"),
                    "text": { "text": enc_user("云端正文中文") },
                    "password": enc_user("云端口令"),
                    "maxAccessCount": 3,
                    "accessCount": 7,
                    "expirationDate": "2027-01-01T00:00:00+00:00",
                    "creationDate": "2026-01-01T00:00:00+00:00",
                    "disabled": false,
                },
                // 脏数据：名称密文非法 → 该条被跳过（不毁掉整个列表）。
                { "id": "send-bad", "name": "2.损坏的密文@@", "text": { "text": "x" } },
            ],
        })
        .to_string();
        let created_body = r#"{ "id": "send-uuid-1", "accessId": "access-abc-1" }"#.to_owned();

        let server = MockServer::start(
            move |request| match (request.method.as_str(), request.path.as_str()) {
                ("POST", "/identity/accounts/prelogin") => ("200 OK".to_owned(), prelogin.clone()),
                ("POST", "/identity/connect/token") => ("200 OK".to_owned(), token.clone()),
                ("POST", "/api/sends") => ("200 OK".to_owned(), created_body.clone()),
                ("GET", "/api/sends") => ("200 OK".to_owned(), list_body.clone()),
                ("DELETE", "/api/sends/send-uuid-1") => ("200 OK".to_owned(), "{}".to_owned()),
                _ => ("404 Not Found".to_owned(), "{}".to_owned()),
            },
            5, // prelogin + token + create + list + delete
        );

        let mut client = logged_in_client(&server.base_url, &fixture);

        // ---- create：响应链接（前缀 + 86 字符 b64url 无填充）----
        let link = create_remote_send(&mut client, &draft).expect("创建 Send 失败");
        let prefix = format!("{}/#/send/access-abc-1/", server.base_url);
        let key_b64 = link.url.strip_prefix(&prefix).expect("分享链接前缀非法");
        assert_eq!(key_b64.len(), 86, "64B Send key 的 b64url 无填充应恰为 86 字符");
        assert!(!key_b64.contains('+') && !key_b64.contains('/') && !key_b64.contains('='));

        // ---- create：服务器端载荷断言 ----
        let requests = server.requests.lock().expect("mock 请求锁损坏");
        let create = requests
            .iter()
            .find(|r| r.method == "POST" && r.path == "/api/sends")
            .expect("create 请求缺失");
        assert_eq!(create.bearer.as_deref(), Some("Bearer at-send-1"), "Sends 请求应带会话头");
        let payload: serde_json::Value =
            serde_json::from_str(&create.body).expect("create 载荷解析失败");
        assert_eq!(payload["type"].as_u64(), Some(0_u64));
        assert_eq!(payload["hideEmail"], serde_json::Value::Bool(false));
        assert_eq!(payload["disabled"], serde_json::Value::Bool(false));
        assert!(payload["deletionDate"].as_str().is_some(), "必填 deletionDate 缺失");
        assert_eq!(payload["maxAccessCount"].as_u64(), Some(3));
        assert_eq!(payload["text"]["hidden"], serde_json::Value::Bool(false));
        assert!(payload["expirationDate"].as_str().is_some(), "草稿带期限应上传 RFC3339");

        // `key`：4. 形态 + 同一 RSA 私钥可解包出 64B Send key。
        let key_raw = payload["key"].as_str().expect("key 字段缺失").to_owned();
        assert!(key_raw.starts_with("4."), "key 应为 4. 形态: {key_raw}");
        let wrapped = EncString::parse(&key_raw).expect("key 解析失败");
        let send_key_raw =
            rsa_private_decrypt(&fixture.private_key, &wrapped).expect("Send key 解包失败");
        assert_eq!(send_key_raw.len(), 64);
        assert_ne!(send_key_raw, fixture.user_key_raw, "Send key 应独立于用户密钥");
        let send_key = UserKey::from_raw_64(&send_key_raw).expect("Send key 构造失败");
        let dec = |raw: &str| {
            send_key
                .decrypt_str(&EncString::parse(raw).expect("密文解析失败"))
                .expect("Send key 解密失败")
        };
        assert_eq!(dec(payload["name"].as_str().expect("name 缺失")), draft.name);
        assert_eq!(
            dec(payload["text"]["text"].as_str().expect("text 缺失")),
            draft.text.as_str()
        );
        assert_eq!(
            dec(payload["password"].as_str().expect("顶层 password 缺失")),
            "send-extra-pw"
        );
        assert_eq!(payload["notes"], serde_json::Value::Null, "空附注应序列化为 null");
        drop(requests);

        // ---- list：用户密钥解密 + 计数 / 期限 / 状态字段映射 + 脏数据隔离 ----
        let sends = list_remote_sends(&client).expect("拉取云端 Sends 失败");
        let requests = server.requests.lock().expect("mock 请求锁损坏");
        let get = requests
            .iter()
            .find(|r| r.method == "GET" && r.path == "/api/sends")
            .expect("list 请求缺失");
        assert_eq!(get.bearer.as_deref(), Some("Bearer at-send-1"));
        drop(requests);
        assert_eq!(sends.len(), 1, "脏密文条目应被跳过：{sends:?}");
        let item = &sends[0];
        assert_eq!(item.id, "send-uuid-1");
        assert_eq!(item.name, "云端分享密钥");
        assert_eq!(item.text.as_str(), "云端正文中文");
        assert_eq!(item.notes, "云端附注");
        assert_eq!(item.password.as_ref().map(|pw| pw.as_str()), Some("云端口令"));
        assert_eq!(item.max_accesses, Some(3));
        assert_eq!(item.accessed, 7);
        assert!(!item.disabled);
        assert_eq!(
            item.expires_at.map(|at| at.to_rfc3339()),
            Some("2027-01-01T00:00:00+00:00".to_owned())
        );
        assert_eq!(item.created_at.to_rfc3339(), "2026-01-01T00:00:00+00:00");

        // ---- delete：路径 + 会话头 ----
        delete_remote_send(&client, "send-uuid-1").expect("删除云端 Send 失败");
        let requests = server.requests.lock().expect("mock 请求锁损坏");
        let delete = requests
            .iter()
            .find(|r| r.method == "DELETE" && r.path == "/api/sends/send-uuid-1")
            .expect("delete 请求缺失");
        assert_eq!(delete.bearer.as_deref(), Some("Bearer at-send-1"));
    }

    /// share_link 格式：`{base}/#/send/{accessId}/{b64url 无填充}`；
    /// base 尾部 `/` 归一；URL 安全字母表（无 `+` `/` `=`）；64B → 86 字符可往返。
    #[test]
    fn share_link_format_and_url_safe_alphabet() {
        let key: Vec<u8> = (0u8..64).collect();
        // 基本格式（与 URL 结构逐段断言）。
        assert_eq!(
            share_link("https://vault.bitwarden.com", "ACCESS123", &key),
            format!("https://vault.bitwarden.com/#/send/ACCESS123/{}", B64_URL.encode(&key))
        );
        // base 尾部 `/` 归一。
        assert_eq!(
            share_link("https://bw.example.com/", "A1", &key),
            format!("https://bw.example.com/#/send/A1/{}", B64_URL.encode(&key))
        );
        let url = share_link("https://bw.example.com", "A1", &key);
        let key_part = url.rsplit('/').next().expect("链接无尾段");
        assert_eq!(key_part.len(), 86);
        assert!(!key_part.contains('+') && !key_part.contains('/') && !key_part.contains('='));
        // b64url 往返：解码回原始字节。
        assert_eq!(B64_URL.decode(key_part).expect("b64url 解码失败"), key);
    }

    /// 未登录：create / list / delete 均返回 `Other`（含「未登录 Bitwarden
    /// 账户」），且不发出任何网络请求（UI 层据此回退本地草稿模式）。
    #[test]
    fn sends_without_session_report_not_logged_in() {
        let mut client = BitwardenClient::new("http://127.0.0.1:1").expect("客户端构造失败");
        let messages = [
            create_remote_send(&mut client, &send_draft())
                .unwrap_err()
                .to_string(),
            list_remote_sends(&client).unwrap_err().to_string(),
            delete_remote_send(&client, "any-send-id").unwrap_err().to_string(),
        ];
        for message in &messages {
            assert!(message.contains("未登录 Bitwarden 账户"), "实际: {message}");
        }
    }

    /// RSA `send_key` 解包 + File Send 纳入列表（含 `sizeName` 与缺省分支）。
    #[test]
    fn list_remote_sends_unwraps_rsa_key_and_includes_file_sends() {
        let (fixture, prelogin, token) = login_fixture();
        let text_key_raw: Vec<u8> = (20_u8..84).collect();
        let text_key = UserKey::from_raw_64(&text_key_raw).expect("text send key");
        let file_key_raw: Vec<u8> = (30_u8..94).collect();
        let file_key = UserKey::from_raw_64(&file_key_raw).expect("file send key");
        let wrap = |raw: &[u8]| {
            rsa_public_wrap(&fixture.private_key.to_public_key(), raw)
                .expect("rsa wrap")
                .to_ciphertext()
        };
        let enc = |key: &UserKey, plain: &str| {
            key.encrypt_str(plain).expect("encrypt").to_ciphertext()
        };
        let list_body = serde_json::json!({
            "object": "list",
            "data": [
                {
                    "id": "rsa-text-1", "type": 0, "key": wrap(&text_key_raw),
                    "name": enc(&text_key, "RSA 文本"),
                    "notes": enc(&text_key, "RSA 附注"),
                    "text": { "text": enc(&text_key, "独立密钥正文") },
                    "password": enc(&text_key, "独立口令"),
                },
                {
                    "id": "rsa-file-1", "type": 1, "key": wrap(&file_key_raw),
                    "name": enc(&file_key, "报告发送"),
                    "notes": enc(&file_key, "PDF 附注"),
                    "file": {
                        "fileName": enc(&file_key, "report.pdf"),
                        "sizeName": "1.5 MB",
                    },
                    "password": enc(&file_key, "文件口令"),
                },
                {
                    "id": "rsa-file-2", "type": 1, "key": wrap(&file_key_raw),
                    "name": enc(&file_key, "无大小发送"),
                    "file": { "fileName": enc(&file_key, "notes.txt") },
                },
            ],
        })
        .to_string();
        let server = MockServer::start(
            move |request| match (request.method.as_str(), request.path.as_str()) {
                ("POST", "/identity/accounts/prelogin") => ("200 OK".to_owned(), prelogin.clone()),
                ("POST", "/identity/connect/token") => ("200 OK".to_owned(), token.clone()),
                ("GET", "/api/sends") => ("200 OK".to_owned(), list_body.clone()),
                _ => ("404 Not Found".to_owned(), "{}".to_owned()),
            },
            3,
        );
        let client = logged_in_client(&server.base_url, &fixture);
        let sends = list_remote_sends(&client).expect("list_remote_sends 失败");
        assert_eq!(sends.len(), 3, "实际: {sends:?}");
        assert_eq!(sends[0].id, "rsa-text-1");
        assert_eq!(sends[0].mime, "text/plain");
        assert_eq!(sends[0].name, "RSA 文本");
        assert_eq!(sends[0].text.as_str(), "独立密钥正文");
        assert_eq!(sends[0].notes, "RSA 附注");
        assert_eq!(sends[0].password.as_ref().map(SecretString::as_str), Some("独立口令"));
        assert_eq!(sends[1].id, "rsa-file-1");
        assert_eq!(sends[1].mime, "application/octet-stream");
        assert_eq!(sends[1].name, "报告发送");
        assert_eq!(sends[1].text.as_str(), "[文件] report.pdf (1.5 MB)");
        assert_eq!(sends[1].notes, "PDF 附注");
        assert_eq!(sends[1].password.as_ref().map(SecretString::as_str), Some("文件口令"));
        assert_eq!(sends[2].id, "rsa-file-2");
        assert_eq!(sends[2].mime, "application/octet-stream");
        assert_eq!(sends[2].text.as_str(), "[文件] notes.txt");
    }
}
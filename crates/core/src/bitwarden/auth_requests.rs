//! Bitwarden 无密码登录审批（AuthRequests，Wave 10.5 Track 2D）。
//!
//! 协议端点（Clean-Room，对齐官方 API）：
//! - `GET {base}/api/auth-requests`（Bearer）：兼容 `{"object":"list","data":[...]}`
//!   信封与裸数组两种响应形态；
//! - `PUT {base}/api/auth-requests/{id}`（Bearer + JSON）：
//!   - 批准：`{"key":"4.<b64>","masterPasswordHash":null,"deviceIdentifier":"...","requestApproved":true}`
//!     （以请求端 SPKI RSA 公钥 OAEP-SHA1 包装当前会话 64B `UserKey`）；
//!   - 拒绝：`{"key":null,"masterPasswordHash":null,"deviceIdentifier":"...","requestApproved":false}`。
//!
//! 安全守卫：
//! - `request_id` 校验非空且不含 `/`、`\`、`?`、`#`、`%`、`..` 与控制/空白字符（防路径穿越）；
//! - 批准时校验请求公钥为 ≥2048 位合法 SPKI RSA 公钥；
//! - `UserKey` 原始字节经 `Zeroizing<[u8; 64]>` 承载并在包装后立即擦除。

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{DateTime, Utc};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::CoreError;

use super::client::{BitwardenClient, ensure_success, io_err};
use super::enc::rsa_public_wrap;

/// RSA 公钥最小模长（字节；256B = 2048 位，防弱密钥降级）。
const MIN_RSA_MODULUS_BYTES: usize = 256;

/// `GET /api/auth-requests` 单条请求模型（官方 camelCase 字段；可选字段默认 `None`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthRequestDto {
    /// 请求 ID（UUID）。
    #[serde(default)]
    pub id: String,
    /// 请求端生成的临时 RSA 公钥（base64 SPKI DER）。
    #[serde(default)]
    pub public_key: String,
    /// 请求设备类型（如 `"Chrome Extension"` / `"iOS"` / `"Desktop"`）。
    #[serde(default)]
    pub request_device_type: Option<String>,
    /// 请求端 IP 地址。
    #[serde(default)]
    pub request_ip_address: Option<String>,
    /// 请求端展示的接入码（用于带外核对）。
    #[serde(default)]
    pub request_access_code: Option<String>,
    /// 请求创建时间（ISO-8601）。
    #[serde(default)]
    pub creation_date: Option<DateTime<Utc>>,
    /// 响应时间（`None` 表示尚未响应）。
    #[serde(default)]
    pub response_date: Option<DateTime<Utc>>,
    /// 审批结果（`None` 待审批 / `Some(true)` 已批准 / `Some(false)` 已拒绝）。
    #[serde(default)]
    pub request_approved: Option<bool>,
    /// 请求来源站点 / 应用 URL。
    #[serde(default)]
    pub origin: Option<String>,
}

impl AuthRequestDto {
    /// 是否仍处于待审批状态（尚未响应且未写入批准/拒绝结果）。
    pub fn is_pending(&self) -> bool {
        self.response_date.is_none() && self.request_approved.is_none()
    }
}

/// `PUT /api/auth-requests/{id}` 请求体（显式保留 `null` 字段以对齐官方契约）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthRequestResponsePayload {
    key: Option<String>,
    master_password_hash: Option<String>,
    device_identifier: String,
    request_approved: bool,
}

/// 计算请求公钥的 SHA-256 指纹（完整 32B，大写十六进制每 4 字符空格分组）。
///
/// 入参为 base64 编码的 SPKI DER；首尾空白自动忽略，空串或非法 base64 返回 [`CoreError::Format`]。
pub fn auth_request_fingerprint(public_key_b64: &str) -> Result<String, CoreError> {
    let der = decode_public_key_b64(public_key_b64)?;
    let digest = Sha256::digest(&der);
    let upper = hex::encode_upper(digest);
    let grouped = upper
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default())
        .collect::<Vec<_>>()
        .join(" ");
    Ok(grouped)
}

/// 拉取当前账户的登录审批请求列表（`GET {base_url}/api/auth-requests`）。
///
/// 兼容官方 `{"object":"list","data":[...]}` 信封与裸数组形态；
/// 返回服务端返回的全部记录，调用方可配合 [`AuthRequestDto::is_pending`] 过滤待审批项。
pub fn list_auth_requests(client: &BitwardenClient) -> Result<Vec<AuthRequestDto>, CoreError> {
    let token = client.require_token()?;
    let url = format!(
        "{}/api/auth-requests",
        client.transport.base_url.trim_end_matches('/')
    );
    let response = client
        .http
        .get(&url)
        .bearer_auth(token)
        .send()
        .map_err(io_err)?;
    let text = ensure_success("拉取登录请求", response)?;
    parse_auth_request_list(&text)
}

/// 批准或拒绝一条登录请求（`PUT {base_url}/api/auth-requests/{request_id}`）。
///
/// - `approve == true`：要求会话已持有 `access_token` 与 `user_key`，解码并校验
///   `public_key_b64` 为 ≥2048 位 SPKI RSA 公钥后，以 RSA-OAEP-SHA1（`4.` 形态）
///   包装 64B `UserKey` 随请求提交；
/// - `approve == false`：仅需 `access_token`，发送 `key: null` 与 `requestApproved: false`。
pub fn respond_auth_request(
    client: &BitwardenClient,
    request_id: &str,
    public_key_b64: &str,
    approve: bool,
) -> Result<(), CoreError> {
    let request_id = validate_request_id(request_id)?;
    let token = client.require_token()?;
    let key = if approve {
        let user_key = client.require_user_key()?;
        let pub_key = parse_request_public_key(public_key_b64)?;
        let raw_key = user_key.to_raw_64();
        Some(rsa_public_wrap(&pub_key, &raw_key[..])?.to_ciphertext())
    } else {
        None
    };
    let payload = AuthRequestResponsePayload {
        key,
        master_password_hash: None,
        device_identifier: client.auth_device_identifier(),
        request_approved: approve,
    };
    let url = format!(
        "{}/api/auth-requests/{request_id}",
        client.transport.base_url.trim_end_matches('/')
    );
    let response = client
        .http
        .put(&url)
        .bearer_auth(token)
        .json(&payload)
        .send()
        .map_err(io_err)?;
    let op = if approve {
        "批准登录请求"
    } else {
        "拒绝登录请求"
    };
    let _ = ensure_success(op, response)?;
    Ok(())
}

/// 校验 `request_id`（防路径穿越、查询注入、片段注入与编码绕过）。
fn validate_request_id(request_id: &str) -> Result<&str, CoreError> {
    let valid = !request_id.is_empty()
        && request_id.trim() == request_id
        && !request_id.contains(['/', '\\', '?', '#', '%'])
        && !request_id.contains("..")
        && !request_id
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace());
    if !valid {
        return Err(CoreError::Format(
            "AuthRequest ID 非法（包含路径穿越或禁用字符）".into(),
        ));
    }
    Ok(request_id)
}

/// base64 解码请求端公钥 DER（拒绝空串与空字节）。
fn decode_public_key_b64(public_key_b64: &str) -> Result<Vec<u8>, CoreError> {
    let trimmed = public_key_b64.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Format("AuthRequest 公钥为空".into()));
    }
    let der = B64
        .decode(trimmed)
        .map_err(|e| CoreError::Format(format!("AuthRequest 公钥 base64 解码失败: {e}")))?;
    if der.is_empty() {
        return Err(CoreError::Format("AuthRequest 公钥 DER 内容为空".into()));
    }
    Ok(der)
}

/// 解析并校验请求端 SPKI DER RSA 公钥（≥2048 位）。
fn parse_request_public_key(public_key_b64: &str) -> Result<rsa::PublicKey, CoreError> {
    let der = decode_public_key_b64(public_key_b64)?;
    let pub_key = rsa::PublicKey::from_public_key_der(&der)
        .map_err(|e| CoreError::Crypto(format!("AuthRequest SPKI RSA 公钥解析失败: {e}")))?;
    if pub_key.size() < MIN_RSA_MODULUS_BYTES {
        return Err(CoreError::Crypto(format!(
            "AuthRequest RSA 公钥强度不足（模长 {} 位，要求至少 2048 位）",
            pub_key.size() * 8
        )));
    }
    Ok(pub_key)
}

/// 解析 `GET /api/auth-requests` 响应（兼容 list 信封与裸数组）。
fn parse_auth_request_list(body: &str) -> Result<Vec<AuthRequestDto>, CoreError> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| CoreError::Format(format!("AuthRequest 列表 JSON 解析失败: {e}")))?;
    match value {
        serde_json::Value::Array(_) => serde_json::from_value(value)
            .map_err(|e| CoreError::Format(format!("AuthRequest 列表元素解析失败: {e}"))),
        serde_json::Value::Object(mut map) => match map.remove("data") {
            Some(serde_json::Value::Array(items)) => {
                serde_json::from_value(serde_json::Value::Array(items))
                    .map_err(|e| CoreError::Format(format!("AuthRequest 列表元素解析失败: {e}")))
            }
            Some(serde_json::Value::Null) => Ok(Vec::new()),
            _ => Err(CoreError::Format(
                "GET /api/auth-requests 响应缺少 data 数组".into(),
            )),
        },
        _ => Err(CoreError::Format(
            "GET /api/auth-requests 响应非 list 信封或数组".into(),
        )),
    }
}

#[cfg(test)]
#[path = "auth_requests_tests.rs"]
mod tests;

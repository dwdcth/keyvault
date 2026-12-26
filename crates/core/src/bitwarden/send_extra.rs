//! Wave 10 Track A：Sends 增强（P1-21，自 `client_extra.rs` 拆出，行数红线）。
//!
//! - **hideEmail 透传创建**：[`create_remote_send_opts`]（与
//!   `sends::create_remote_send` 同构外加 `hide_email` 开关，原函数保持冻结）；
//! - **PUT 编辑**：[`edit_remote_send`]（GET 列表解包原 Send key → 新字段
//!   同 key 重加密 → `PUT /api/sends/{id}`；口令 `None` = 保留既有密文）；
//! - **removePassword**：[`remove_remote_send_password`]；
//! - **文件 Send**：[`create_remote_file_send`]——`POST /api/sends/file/v2`
//!   加 multipart 直传（reqwest 未启 `multipart` feature，按 RFC 7578 手工
//!   拼装字节流）。Azure 直传形态 `fileUploadType=1` 明确不支持。
//!
//! Wave 10.1 P0-2 线协议对齐（官方 SendRequest 形态）：
//! - 停用位字段名是顶层 **`disabled`**（非 `deactivated`——后者是响应侧
//!   字段名）；
//! - **`deletionDate` 必填**（ISO-8601；缺省 now+7d，且不早于
//!   `expirationDate`）；
//! - 访问口令在**顶层 `password`**（Send key 加密；清空口令调
//!   `PUT /api/sends/{id}/remove-password`）；
//! - `GET /api/sends` 响应兼容 `{"object":"list","data":[...]}` 信封与
//!   裸数组两种形态；
//! - `POST /api/sends/file/v2` 响应按官方
//!   `{fileUploadType, url, sendResponse: {id, accessId, file: {id}}}` 解析
//!   （兼容旧扁平形态），文件上传用服务端返回的 `sendResponse.file.id`；
//! - **文件内容 E2EE**：上传前用 Send key 按官方二进制 EncBuffer 形态
//!   `0x02 || iv(16) || mac(32) || aes256_cbc_pkcs7(ct)` 加密，
//!   严禁明文字节出网；
//! - multipart `filename` 自首个 CR/LF 截断并转义 `\` / `"`（防头注入）。

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine as _};
use chrono::{DateTime, Duration, Utc};
use rand::RngExt;
use serde::Deserialize;

use crate::error::CoreError;
use crate::model::SendItem;

use super::client::{BitwardenClient, ensure_success, io_err};
use super::enc::{EncString, UserKey, rsa_private_decrypt, rsa_public_wrap};
use crate::sends::SendLink;

// ===== Sends 传输层（私有方法，供本模块高层动作复用） =====

impl BitwardenClient {
    /// 编辑云端 Send：`PUT /api/sends/{id}`（Bearer + JSON 载荷）→ 响应文本。
    fn send_update(&self, send_id: &str, payload: &serde_json::Value) -> Result<String, CoreError> {
        let url = self.transport.send_url(send_id);
        self.send_request("编辑 Send", reqwest::Method::PUT, url, Some(payload))
    }

    /// 移除云端 Send 的访问口令：`PUT /api/sends/{id}/remove-password`。
    fn send_remove_password(&self, send_id: &str) -> Result<(), CoreError> {
        let url = self.transport.send_remove_password_url(send_id);
        self.send_request("移除 Send 口令", reqwest::Method::PUT, url, None).map(|_| ())
    }

    /// 文件 Send 两步创建之第一步：`POST /api/sends/file/v2` → 响应文本。
    fn send_file_v2(&self, payload: &serde_json::Value) -> Result<String, CoreError> {
        let url = self.transport.send_file_v2_url();
        self.send_request("创建文件 Send", reqwest::Method::POST, url, Some(payload))
    }

    /// 文件直传（第二步）：`POST /api/sends/{send_id}/file/{file_id}`
    /// multipart/form-data（`data` = 文件元信息 JSON，`file` = 字节流）。
    ///
    /// boundary 取随机 UUID 字节序列，不会出现在文件内容中。
    fn send_file_upload(
        &self,
        send_id: &str,
        file_id: &str,
        data_json: &str,
        file_name: &str,
        file_bytes: Vec<u8>,
    ) -> Result<(), CoreError> {
        let boundary =
            format!("keyvault-send-{}", B64_URL.encode(uuid::Uuid::new_v4().as_bytes()));
        let mut body: Vec<u8> = Vec::new();
        let part = |body: &mut Vec<u8>, disposition: &str, headers: &[(&str, &str)], bytes: &[u8]| {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; {disposition}\r\n").as_bytes(),
            );
            for (name, value) in headers {
                body.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
            }
            body.extend_from_slice(b"\r\n");
            body.extend_from_slice(bytes);
            body.extend_from_slice(b"\r\n");
        };
        part(
            &mut body,
            r#"name="data""#,
            &[("Content-Type", "application/json")],
            data_json.as_bytes(),
        );
        part(
            &mut body,
            &format!(r#"name="file"; filename="{file_name}""#),
            &[("Content-Type", "application/octet-stream")],
            &file_bytes,
        );
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

        let token = self.require_token()?;
        let response = self
            .http
            .post(self.transport.send_file_upload_url(send_id, file_id))
            .bearer_auth(token)
            .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
            .body(body)
            .send()
            .map_err(io_err)?;
        let _ = ensure_success("上传 Send 文件", response)?;
        Ok(())
    }
}

// ===== Sends 高层动作（P1-21） =====

/// Send 的文件类型官方数值：`1` = File Send。
const SEND_TYPE_FILE: u8 = 1;

/// `POST /api/sends`（含 file/v2）响应的定位字段。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendAccessResponse {
    access_id: String,
}

/// `POST /api/sends/file/v2` 响应（官方形态
/// `{fileUploadType, url, sendResponse: {id, accessId, file: {id}}}`；
/// 旧扁平形态 `{id, accessId, fileUploadType, fileId?}` 兼容）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendFileV2Response {
    /// `0` = 直传（本实现支持）、`1` = Azure Blob 预签名直传（不支持）。
    file_upload_type: Option<i32>,
    #[allow(dead_code)]
    url: Option<String>,
    /// 官方嵌套形态：服务端已建好的 Send 与文件槽位。
    send_response: Option<SendFileUploadInner>,
    /// 扁平兼容形态（旧 Vaultwarden）的定位字段。
    id: Option<String>,
    #[allow(dead_code)]
    access_id: Option<String>,
    file_id: Option<String>,
}

/// v2 响应的 `sendResponse`（`{id, accessId, file: {id}}`）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendFileUploadInner {
    id: String,
    access_id: String,
    file: Option<SendFileSlot>,
}

/// `sendResponse.file`（`{id}`）。
#[derive(Debug, Deserialize)]
struct SendFileSlot {
    id: String,
}

impl SendFileV2Response {
    /// 服务端 Send UUID（嵌套优先，扁平回退）。
    fn send_id(&self) -> Result<&str, CoreError> {
        self.send_response
            .as_ref()
            .map(|inner| inner.id.as_str())
            .or(self.id.as_deref())
            .ok_or_else(|| CoreError::Format("file/v2 响应缺少 send id".into()))
    }

    /// 分享链接的 accessId（嵌套优先，扁平回退）。
    fn access_id(&self) -> Result<&str, CoreError> {
        self.send_response
            .as_ref()
            .map(|inner| inner.access_id.as_str())
            .or(self.access_id.as_deref())
            .ok_or_else(|| CoreError::Format("file/v2 响应缺少 accessId".into()))
    }

    /// 服务端分配的文件槽位 ID（P0-2：必须使用服务端返回值——`data` 部件
    /// 的 `id` 与直传路径都取它；缺失 → 明确报错而非本地编造）。
    fn file_id(&self) -> Result<&str, CoreError> {
        self.send_response
            .as_ref()
            .and_then(|inner| inner.file.as_ref().map(|file| file.id.as_str()))
            .or(self.file_id.as_deref())
            .ok_or_else(|| {
                CoreError::Format("file/v2 响应缺少 file.id（无法定位文件槽位）".into())
            })
    }
}

/// 官方二进制 EncBuffer 头部类型：AES-256-CBC + HMAC-SHA256（`0x02`）。
const ENC_BUFFER_TYPE_AESCBC256_HMACSHA256: u8 = 0x02;

/// Send 文件内容的 E2EE 加密（官方 EncBuffer 形态，P0-2）：
/// `0x02 || iv(16) || mac(32) || aes256_cbc_pkcs7(ct)`——复用
/// [`UserKey::encrypt`]（同一 AES-256-CBC-PKCS7 + HMAC-SHA256 计算）重新
/// 按二进制布局拼装；**明文字节绝不直接出网**。
pub(crate) fn send_file_enc_buffer(
    send_key: &UserKey,
    plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    match send_key.encrypt(plaintext)? {
        EncString::Aes256CbcHmacSha256B64 { iv, data, mac } => {
            let mut out = Vec::with_capacity(1 + 16 + 32 + data.len());
            out.push(ENC_BUFFER_TYPE_AESCBC256_HMACSHA256);
            out.extend_from_slice(&iv);
            out.extend_from_slice(&mac);
            out.extend_from_slice(&data);
            Ok(out)
        }
        // UserKey::encrypt 恒产出 2. 形态；此分支仅为类型穷尽。
        _ => Err(CoreError::Crypto("Send 文件加密形态异常（期望 2. 形态）".into())),
    }
}

/// multipart `filename` 清洗（P0-2，防头注入）：自首个 CR / LF 截断——其后
/// 内容视为潜在注入头区，不再保留为文件名；转义 `\` 与 `"`（RFC 7578
/// quoted-string 语义）。
fn sanitize_multipart_filename(name: &str) -> String {
    let name = name.split(['\r', '\n']).next().unwrap_or("");
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    out
}

/// 创建文件 Send 并直传文件字节（P1-21）：
///
/// 1. 随机 64B Send key（RSA 公钥包装入 `key`，文件名以 Send key 加密）；
/// 2. **文件内容以 Send key 按 EncBuffer 二进制形态加密**（P0-2，上传密文）；
/// 3. `POST /api/sends/file/v2` → `{fileUploadType, sendResponse: {...}}`；
/// 4. `fileUploadType == 0` → multipart 直传（`data` 元信息 + `file` 密文）；
///    Azure 直传（`1`）暂不支持（明确报错，不静默降级）；
/// 5. 返回分享链接（Send key 仅创建端可得）。
///
/// 口令（`password`）：非空时以 Send key 加密上传到**顶层 `password` 槽**
/// （P0-2：绝不静默丢弃）。
#[allow(clippy::too_many_arguments)]
pub fn create_remote_file_send(
    client: &mut BitwardenClient,
    name: &str,
    file_name: &str,
    file_bytes: Vec<u8>,
    notes: &str,
    password: Option<&str>,
    max_accesses: Option<u32>,
    expires_at: Option<DateTime<Utc>>,
    disabled: bool,
    hide_email: bool,
) -> Result<SendLink, CoreError> {
    let (_, private_key, base_url) = client.send_session()?;
    if file_bytes.is_empty() {
        return Err(CoreError::Other("文件内容为空，无法创建文件 Send".into()));
    }
    let mut send_key_raw = [0_u8; 64];
    rand::rng().fill(&mut send_key_raw);
    let send_key = UserKey::from_raw_64(&send_key_raw)?;

    // E2EE：文件明文 → EncBuffer 密文（服务端与传输链路都见不到明文）。
    let encrypted_bytes = send_file_enc_buffer(&send_key, &file_bytes)?;
    let payload = serde_json::json!({
        "type": SEND_TYPE_FILE,
        "name": send_key.encrypt_str(name)?.to_ciphertext(),
        "notes": optional_encrypt_str(&send_key, notes)?,
        "key": rsa_public_wrap(&private_key.to_public_key(), &send_key_raw)?.to_ciphertext(),
        "file": { "fileName": send_key.encrypt_str(file_name)?.to_ciphertext() },
        "password": encrypt_send_password(&send_key, password)?,
        "maxAccessCount": max_accesses,
        "expirationDate": expires_at.map(|at| at.to_rfc3339()),
        "deletionDate": deletion_date_of(expires_at),
        "disabled": disabled,
        "hideEmail": hide_email,
    });
    let response = client.send_file_v2(&payload)?;
    let created: SendFileV2Response = serde_json::from_str(&response).map_err(CoreError::from)?;
    if created.file_upload_type.unwrap_or(0) != 0 {
        return Err(CoreError::Other(
            "服务器要求 Azure Blob 直传（fileUploadType=1），暂不支持该文件上传方式".into(),
        ));
    }
    // P0-2：必须使用服务端返回的 file.id（data 部件与直传路径共用）。
    let file_id = created.file_id()?.to_owned();
    let send_id = created.send_id()?.to_owned();
    let data_json = serde_json::json!({
        "id": file_id,
        "fileName": send_key.encrypt_str(file_name)?.to_ciphertext(),
        // size 为加密前明文大小（官方 SendFileData 语义）。
        "size": file_bytes.len(),
        "sizeName": human_size(file_bytes.len()),
    })
    .to_string();
    client.send_file_upload(
        &send_id,
        &file_id,
        &data_json,
        &sanitize_multipart_filename(file_name),
        encrypted_bytes,
    )?;
    Ok(SendLink {
        url: crate::sends::share_link(base_url, created.access_id()?, &send_key_raw),
    })
}

/// Text Send 载荷（Send key 加密各字段；`hideEmail` 透传）。
///
/// P0-2 线协议：`disabled`（非 `deactivated`）、必填 `deletionDate`、
/// 口令在顶层 `password`（`text` 载荷不再携带口令）。
fn text_send_payload(
    send_key: &UserKey,
    draft: &SendItem,
    hide_email: bool,
) -> Result<serde_json::Value, CoreError> {
    let name = send_key.encrypt_str(&draft.name)?.to_ciphertext();
    let notes = optional_encrypt_str(send_key, &draft.notes)?;
    let text = send_key.encrypt_str(draft.text.as_str())?.to_ciphertext();
    let password =
        encrypt_send_password(send_key, draft.password.as_ref().map(crate::model::SecretString::as_str))?;
    Ok(serde_json::json!({
        "type": 0,
        "name": name,
        "notes": notes,
        "text": { "text": text, "hidden": false },
        "password": password,
        "maxAccessCount": draft.max_accesses,
        "expirationDate": draft.expires_at.map(|at| at.to_rfc3339()),
        "deletionDate": deletion_date_of(draft.expires_at),
        "disabled": draft.disabled,
        "hideEmail": hide_email,
    }))
}

/// Send 访问口令加密：非空 → Send key `2.` 形态密文；空 / `None` → `None`
/// （官方顶层 `password` 槽；清空口令应改调 `remove-password` 端点）。
fn encrypt_send_password(
    send_key: &UserKey,
    password: Option<&str>,
) -> Result<Option<String>, CoreError> {
    match password.filter(|pw| !pw.is_empty()) {
        Some(pw) => Ok(Some(send_key.encrypt_str(pw)?.to_ciphertext())),
        None => Ok(None),
    }
}

/// 官方必填 `deletionDate`：缺省 now+7d；不早于 `expirationDate`
/// （官方客户端同款 clamp——删除时间必须晚于过期时间）。
fn deletion_date_of(expires_at: Option<DateTime<Utc>>) -> String {
    let mut deletion = Utc::now() + Duration::days(7);
    if let Some(expires_at) = expires_at && deletion < expires_at {
        deletion = expires_at;
    }
    deletion.to_rfc3339()
}

/// 空字符串 → `None`，否则加密为 EncString 协议字符串（`2.` 形态）。
fn optional_encrypt_str(key: &UserKey, value: &str) -> Result<Option<String>, CoreError> {
    (!value.is_empty())
        .then(|| key.encrypt_str(value).map(|enc| enc.to_ciphertext()))
        .transpose()
}

/// 创建 Text Send（`hideEmail` 可透传；签名与 `sends::create_remote_send`
/// 一致外加该开关——原函数保持冻结兼容）。
#[allow(clippy::needless_pass_by_ref_mut)] // 与冻结的 create_remote_send 签名保持同构
pub fn create_remote_send_opts(
    client: &mut BitwardenClient,
    draft: &SendItem,
    hide_email: bool,
) -> Result<SendLink, CoreError> {
    let (_, private_key, base_url) = client.send_session()?;
    let mut send_key_raw = [0_u8; 64];
    rand::rng().fill(&mut send_key_raw);
    let send_key = UserKey::from_raw_64(&send_key_raw)?;
    let mut payload = text_send_payload(&send_key, draft, hide_email)?;
    let wrapped = rsa_public_wrap(&private_key.to_public_key(), &send_key_raw)?.to_ciphertext();
    if let Some(map) = payload.as_object_mut() {
        map.insert("key".to_owned(), serde_json::Value::String(wrapped));
    }
    let response = client.send_create(&payload)?;
    let created: SendAccessResponse = serde_json::from_str(&response).map_err(CoreError::from)?;
    Ok(SendLink {
        url: crate::sends::share_link(base_url, &created.access_id, &send_key_raw),
    })
}

/// 编辑云端 Text Send：解包原 Send key → 新字段以同 key 重加密 → `PUT`。
///
/// - `new_password`：`None` = 保留既有口令密文（原样透传）；`Some(pw)` =
///   设置新口令（空串视为清除——配合 [`remove_remote_send_password`] 的
///   官方端点更稳妥，两者都可用）；
/// - `hide_email`：透传 `hideEmail`；
/// - 文件 Send（载荷带 `file`）不支持编辑 → 明确拒绝。
///
/// P0-2：`GET /api/sends` 兼容 `{"object":"list","data":[...]}` 信封与裸
/// 数组；既有口令密文从顶层 `password` 读（回退旧 `text.password` 形态）；
/// `deletionDate` 从原 Send 透传（缺省 now+7d 且 clamp 到 `expirationDate`）。
#[allow(clippy::too_many_arguments)]
pub fn edit_remote_send(
    client: &BitwardenClient,
    send_id: &str,
    name: &str,
    notes: &str,
    text: &str,
    new_password: Option<&str>,
    max_accesses: Option<u32>,
    expires_at: Option<DateTime<Utc>>,
    disabled: bool,
    hide_email: bool,
) -> Result<(), CoreError> {
    let (_, private_key, _) = client.send_session()?;
    // 拉取列表，按 id 在 JSON 层直接定位（send_list 的 DTO 定义归属
    // `sends` 模块，此处只取 key / file / password / deletionDate 字段）。
    let list = client.send_list()?;
    let list_value: serde_json::Value = serde_json::from_str(&list).map_err(CoreError::from)?;
    // P0-2：官方信封 `{"object":"list","data":[...]}`；旧裸数组形态兼容。
    let array = match list_value.get("data").and_then(serde_json::Value::as_array) {
        Some(items) => items.as_slice(),
        None => list_value
            .as_array()
            .ok_or_else(|| CoreError::Format("GET /api/sends 响应非 list 信封或数组".into()))?,
    };
    let source = array
        .iter()
        .find(|item| item.get("id").and_then(serde_json::Value::as_str) == Some(send_id))
        .ok_or_else(|| CoreError::Other(format!("云端不存在 Send {send_id}")))?;
    if source.get("file").is_some_and(|f| !f.is_null()) {
        return Err(CoreError::Other("暂不支持编辑文件类型的 Send（请删除后重建）".into()));
    }
    let key_raw = source
        .get("key")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CoreError::Other("云端 Send 缺少 key 字段（无法解包 Send key）".into()))?;
    let wrapped = EncString::parse(key_raw)?;
    let send_key_raw = rsa_private_decrypt(private_key, &wrapped)?;
    let send_key = UserKey::from_raw_64(&send_key_raw)?;

    // 既有口令密文：顶层 password 优先，回退旧 text.password 形态。
    let kept_password = source
        .get("password")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            source
                .pointer("/text/password")
                .and_then(serde_json::Value::as_str)
        })
        .map(str::to_owned);
    let password = match new_password {
        Some(pw) if !pw.is_empty() => Some(send_key.encrypt_str(pw)?.to_ciphertext()),
        Some(_) => None,
        None => kept_password,
    };
    // deletionDate：原值透传；缺省 / 早于新过期时间时重算（必填字段）。
    let deletion_date = source
        .get("deletionDate")
        .and_then(serde_json::Value::as_str)
        .and_then(|raw| chrono::DateTime::parse_from_rfc3339(raw).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .filter(|deletion| expires_at.is_none_or(|expires| *deletion >= expires))
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| deletion_date_of(expires_at));
    let payload = serde_json::json!({
        "type": 0,
        "name": send_key.encrypt_str(name)?.to_ciphertext(),
        "notes": optional_encrypt_str(&send_key, notes)?,
        "key": key_raw,
        "text": {
            "text": send_key.encrypt_str(text)?.to_ciphertext(),
            "hidden": false,
        },
        "password": password,
        "maxAccessCount": max_accesses,
        "expirationDate": expires_at.map(|at| at.to_rfc3339()),
        "deletionDate": deletion_date,
        "disabled": disabled,
        "hideEmail": hide_email,
    });
    let _ = client.send_update(send_id, &payload)?;
    Ok(())
}

/// 移除云端 Send 的访问口令：`PUT /api/sends/{id}/remove-password`。
pub fn remove_remote_send_password(client: &BitwardenClient, send_id: &str) -> Result<(), CoreError> {
    client.send_session()?;
    client.send_remove_password(send_id)
}

/// 字节数的人性化展示（`1.2 MB` 形态；Sends 文件元信息 `sizeName`）。
fn human_size(bytes: usize) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0_usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

// 内联测试拆分至独立文件（行数红线；`#[path]` 挂载为 `send_extra::tests`）。
#[cfg(test)]
#[path = "send_extra_tests.rs"]
mod tests;

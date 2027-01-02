//! Bitwarden 附件二进制 EncBuffer 加解密与 HTTP 下载 / 上传（v2 + v1 回退）/ 删除。
//!
//! 安全红线：
//! - 跨源下载 / Azure Blob SAS 直传使用独立无凭据 HTTP 客户端，**绝不透传 Bearer 头**；
//! - 临时明文与随机附件密钥以 `Zeroizing` 保护，出作用域自动擦除；
//! - multipart `filename` 清洗 CR/LF 与 `\` / `"`，防头注入。

use std::collections::HashSet;
use std::io::Read as _;
use std::time::Duration;

use rand::RngExt;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::CoreError;

use super::client::{BitwardenClient, ensure_success, io_err};
use super::dto_extra::RemoteAttachment;
use super::enc::{EncString, UserKey};

const ENC_BUF_CBC_ONLY: u8 = 0x00;
const ENC_BUF_CBC_HMAC: u8 = 0x02;
/// Bitwarden 官方附件体积上限缓冲（默认 550 MiB）。
pub const DEFAULT_MAX_ATTACHMENT_BYTES: u64 = 550 * 1024 * 1024;
const ENC_BUF_OVERHEAD_BYTES: u64 = 4096;

/// 加密二进制载荷为官方 EncBuffer `0x02 || iv(16) || mac(32) || aes256_cbc_pkcs7(ct)`。
pub fn encrypt_enc_buffer(key: &UserKey, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    match key.encrypt(plaintext)? {
        EncString::Aes256CbcHmacSha256B64 { iv, data, mac } => {
            let mut out = Vec::with_capacity(1 + 16 + 32 + data.len());
            out.push(ENC_BUF_CBC_HMAC);
            out.extend_from_slice(&iv);
            out.extend_from_slice(&mac);
            out.extend_from_slice(&data);
            Ok(out)
        }
        _ => Err(CoreError::Crypto("附件加密形态异常（期望 2. 形态）".into())),
    }
}

/// 解密官方二进制 EncBuffer（支持 `0x02` HMAC 现行形态与 `0x00` 旧版无 MAC 形态）。
pub fn decrypt_enc_buffer(key: &UserKey, buf: &[u8]) -> Result<Vec<u8>, CoreError> {
    let Some((&enc_type, rest)) = buf.split_first() else {
        return Err(CoreError::Crypto("附件密文为空".into()));
    };
    match enc_type {
        ENC_BUF_CBC_HMAC => {
            if rest.len() < 16 + 32 + 16 {
                return Err(CoreError::Crypto("附件 EncBuffer(0x02) 长度非法".into()));
            }
            let iv: [u8; 16] = rest[..16].try_into().map_err(|_| CoreError::Crypto("IV 长度非法".into()))?;
            let mac: [u8; 32] = rest[16..48].try_into().map_err(|_| CoreError::Crypto("MAC 长度非法".into()))?;
            let data = rest[48..].to_vec();
            key.decrypt(&EncString::Aes256CbcHmacSha256B64 { iv, data, mac })
        }
        ENC_BUF_CBC_ONLY => {
            if rest.len() < 16 + 16 {
                return Err(CoreError::Crypto("附件 EncBuffer(0x00) 长度非法".into()));
            }
            let iv: [u8; 16] = rest[..16].try_into().map_err(|_| CoreError::Crypto("IV 长度非法".into()))?;
            key.decrypt_legacy_cbc(&iv, &rest[16..])
        }
        other => Err(CoreError::Crypto(format!("不支持的附件 EncBuffer 类型: {other}"))),
    }
}

fn sanitize_filename(name: &str) -> String {
    let clean = name.split(['\r', '\n']).next().unwrap_or("");
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(c),
        }
    }
    if out.is_empty() { "data".to_owned() } else { out }
}

fn resolve_download_url(base_url: &str, raw: &str) -> Result<url::Url, CoreError> {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        url::Url::parse(trimmed).map_err(|e| CoreError::Format(format!("附件下载 URL 非法: {e}")))
    } else {
        let base = format!("{}/", base_url.trim_end_matches('/'));
        let parsed_base = url::Url::parse(&base)
            .map_err(|e| CoreError::Format(format!("服务器基地址非法: {e}")))?;
        parsed_base
            .join(trimmed.trim_start_matches('/'))
            .map_err(|e| CoreError::Format(format!("附件相对 URL 拼接失败: {e}")))
    }
}

fn is_same_origin(base_url: &str, target: &url::Url) -> bool {
    let Ok(base) = url::Url::parse(base_url) else {
        return false;
    };
    base.scheme() == target.scheme()
        && base.host_str() == target.host_str()
        && base.port_or_known_default() == target.port_or_known_default()
}

fn validate_external_url(url: &url::Url) -> Result<(), CoreError> {
    match url.scheme() {
        "https" if url.has_host() => Ok(()),
        #[cfg(test)]
        "http" if matches!(url.host_str(), Some("127.0.0.1") | Some("localhost")) => Ok(()),
        other => Err(CoreError::Other(format!(
            "拒绝向不安全的外部附件地址发请求（scheme={other}）"
        ))),
    }
}

fn build_transfer_http(validate_redirects: bool) -> Result<reqwest::blocking::Client, CoreError> {
    let mut builder = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .timeout(Duration::from_secs(1800));
    if validate_redirects {
        builder = builder.redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.error("too many redirects");
            }
            match validate_external_url(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(e) => attempt.error(e),
            }
        }));
    }
    builder.build().map_err(io_err)
}

fn unwrap_attachment_key(cipher_key: &UserKey, key_enc: &str) -> Result<UserKey, CoreError> {
    let enc = EncString::parse(key_enc)?;
    let raw = Zeroizing::new(cipher_key.decrypt(&enc)?);
    if raw.len() == 64 {
        UserKey::from_raw_64(&raw)
    } else if raw.len() == 32 {
        // 极老版本 32B 仅 enc_key 形态：填充 mac_key=0 供 `0x00` 附件解密。
        let mut padded = Zeroizing::new([0u8; 64]);
        padded[..32].copy_from_slice(&raw);
        UserKey::from_raw_64(&*padded)
    } else {
        Err(CoreError::Crypto(format!("附件密钥长度非法: {} 字节", raw.len())))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentMetaResponse {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AttachmentV2Response {
    #[serde(default)]
    attachment_id: Option<String>,
    #[serde(default)]
    file_upload_type: Option<i32>,
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherAttachmentsOnly {
    #[serde(default)]
    attachments: Vec<super::dto_extra::AttachmentDto>,
}

impl BitwardenClient {
    /// 获取 cipher 当前生效的对称密钥（个人/组织密钥 → 可选解包条目级 `cipher.key`）。
    pub(crate) fn cipher_effective_key(&self, cipher_id: &str) -> Result<UserKey, CoreError> {
        let base_key = match self.org_cipher_ids.get(cipher_id) {
            Some(org_id) => self.org_keys.get(org_id).ok_or_else(|| {
                CoreError::Other(format!("组织 {org_id} 的密钥未解包，无法加解密附件"))
            })?,
            None => self.require_user_key()?,
        };
        match self.synced_cipher_keys.get(cipher_id) {
            Some(wrapped_key) => {
                let enc = EncString::parse(wrapped_key)?;
                let raw = Zeroizing::new(base_key.decrypt(&enc)?);
                UserKey::from_raw_64(&raw)
            }
            None => Ok(base_key.clone()),
        }
    }

    fn fetch_attachment_meta(
        &self,
        cipher_id: &str,
        attachment_id: &str,
    ) -> Result<AttachmentMetaResponse, CoreError> {
        let token = self.require_token()?;
        let response = self
            .http
            .get(self.transport.cipher_attachment_url(cipher_id, attachment_id))
            .bearer_auth(token)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("获取附件元数据", response)?;
        serde_json::from_str(&text).map_err(CoreError::from)
    }

    fn download_raw_bytes(
        &self,
        raw_url: &str,
        max_bytes: u64,
    ) -> Result<Result<Vec<u8>, u16>, CoreError> {
        let target = resolve_download_url(&self.transport.base_url, raw_url)?;
        let resp = if is_same_origin(&self.transport.base_url, &target) {
            let token = self.require_token()?;
            let http = build_transfer_http(false)?;
            http.get(target).bearer_auth(token).send().map_err(io_err)?
        } else {
            validate_external_url(&target)?;
            let ext_http = build_transfer_http(true)?;
            ext_http.get(target).send().map_err(io_err)?
        };
        let status = resp.status().as_u16();
        if !resp.status().is_success() {
            return Ok(Err(status));
        }
        let wire_limit = max_bytes.saturating_add(ENC_BUF_OVERHEAD_BYTES);
        if let Some(len) = resp.content_length()
            && len > wire_limit
        {
            return Err(CoreError::Other("附件体积超出上限".into()));
        }
        let mut buf = Vec::new();
        resp.take(wire_limit.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(CoreError::Io)?;
        if buf.len() as u64 > wire_limit {
            return Err(CoreError::Other("附件体积超出上限".into()));
        }
        Ok(Ok(buf))
    }

    /// 下载并解密 Bitwarden 附件明文字节（使用默认上限）。
    pub fn download_attachment(
        &self,
        cipher_id: &str,
        att: &RemoteAttachment,
    ) -> Result<Vec<u8>, CoreError> {
        self.download_attachment_with_limit(cipher_id, att, DEFAULT_MAX_ATTACHMENT_BYTES)
    }

    /// 下载并解密 Bitwarden 附件明文字节，按 `max_bytes` 实施流式与解密后双重上限校验。
    pub fn download_attachment_with_limit(
        &self,
        cipher_id: &str,
        att: &RemoteAttachment,
        max_bytes: u64,
    ) -> Result<Vec<u8>, CoreError> {
        let mut url = att.url.clone();
        let mut key_enc = att.key_enc.clone();
        if url.as_deref().map(str::trim).is_none_or(str::is_empty) {
            let fresh = self.fetch_attachment_meta(cipher_id, &att.id)?;
            url = fresh.url.or(url);
            key_enc = fresh.key.or(key_enc);
        }
        let first_url = url
            .as_deref()
            .ok_or_else(|| CoreError::Format("附件缺少下载 URL".into()))?;
        let encrypted = match self.download_raw_bytes(first_url, max_bytes)? {
            Ok(bytes) => bytes,
            Err(status @ (401 | 403 | 404)) => {
                // 预签名 URL 可能过期，刷新一次元数据重试。
                let fresh = self.fetch_attachment_meta(cipher_id, &att.id)?;
                if let Some(k) = fresh.key {
                    key_enc = Some(k);
                }
                let retry_url = fresh.url.ok_or_else(|| {
                    CoreError::Other(format!("下载附件失败: HTTP {status}，且刷新元数据未返回 URL"))
                })?;
                match self.download_raw_bytes(&retry_url, max_bytes)? {
                    Ok(bytes) => bytes,
                    Err(code) => {
                        return Err(CoreError::Other(format!("下载附件失败: HTTP {code}")));
                    }
                }
            }
            Err(status) => {
                return Err(CoreError::Other(format!("下载附件失败: HTTP {status}")));
            }
        };

        let cipher_key = self.cipher_effective_key(cipher_id)?;
        let att_key = match key_enc.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_k) => unwrap_attachment_key(&cipher_key, raw_k)?,
            None => cipher_key,
        };
        let plain = decrypt_enc_buffer(&att_key, &encrypted)?;
        if plain.len() as u64 > max_bytes {
            return Err(CoreError::Other("附件体积超出上限".into()));
        }
        Ok(plain)
    }

    /// 加密并上传附件至 Bitwarden（优先 v2 Direct/Azure，404/405 自动回退旧版 v1）。
    pub fn upload_attachment(
        &self,
        cipher_id: &str,
        file_name: &str,
        plaintext: &[u8],
    ) -> Result<String, CoreError> {
        let cipher_key = self.cipher_effective_key(cipher_id)?;
        let mut att_key_raw = Zeroizing::new([0u8; 64]);
        rand::rng().fill(&mut *att_key_raw);
        let att_key = UserKey::from_raw_64(&*att_key_raw)?;
        let key_enc = cipher_key.encrypt(&*att_key_raw)?.to_ciphertext();
        let file_name_enc = cipher_key.encrypt_str(file_name)?.to_ciphertext();
        let enc_buf = encrypt_enc_buffer(&att_key, plaintext)?;

        let v2_body = serde_json::json!({
            "fileName": file_name_enc,
            "key": key_enc,
            "fileSize": enc_buf.len(),
        });
        let token = self.require_token()?;
        let v2_resp = self
            .http
            .post(self.transport.cipher_attachment_v2_url(cipher_id))
            .bearer_auth(token)
            .json(&v2_body)
            .send()
            .map_err(io_err)?;
        let status = v2_resp.status().as_u16();
        if status == 404 || status == 405 {
            return self.upload_attachment_legacy(cipher_id, &file_name_enc, &key_enc, enc_buf);
        }
        let v2_text = ensure_success("初始化附件上传", v2_resp)?;
        let created: AttachmentV2Response = serde_json::from_str(&v2_text).map_err(CoreError::from)?;
        let attachment_id = created
            .attachment_id
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| CoreError::Format("附件 v2 响应缺少 attachmentId".into()))?;
        let upload_res: Result<(), CoreError> = match created.file_upload_type.unwrap_or(0) {
            0 => {
                let boundary = format!("keyvault-att-{}", uuid::Uuid::new_v4());
                let mut body = Vec::new();
                body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                body.extend_from_slice(
                    format!(
                        "Content-Disposition: form-data; name=\"data\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                        sanitize_filename(file_name)
                    )
                    .as_bytes(),
                );
                body.extend_from_slice(&enc_buf);
                body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
                let transfer = build_transfer_http(false)?;
                let resp = transfer
                    .post(self.transport.cipher_attachment_url(cipher_id, &attachment_id))
                    .bearer_auth(token)
                    .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
                    .body(body)
                    .send()
                    .map_err(io_err)?;
                ensure_success("上传附件内容", resp).map(|_| ())
            }
            1 => {
                let upload_url = created
                    .url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| CoreError::Format("Azure 附件上传响应缺少 url".into()))?;
                let parsed = resolve_download_url(&self.transport.base_url, upload_url)?;
                validate_external_url(&parsed)?;
                let ext_http = build_transfer_http(true)?;
                let resp = ext_http
                    .put(parsed)
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("Content-Type", "application/octet-stream")
                    .body(enc_buf)
                    .send()
                    .map_err(io_err)?;
                ensure_success("Azure Blob 上传附件", resp).map(|_| ())
            }
            other => Err(CoreError::Other(format!(
                "不支持的附件上传方式: fileUploadType={other}"
            ))),
        };
        if let Err(err) = upload_res {
            // 内容上传失败时尽力删除远端已初始化的孤儿附件记录。
            let _ = self.delete_attachment(cipher_id, &attachment_id);
            return Err(err);
        }
        Ok(attachment_id)
    }

    fn upload_attachment_legacy(
        &self,
        cipher_id: &str,
        file_name_enc: &str,
        key_enc: &str,
        enc_buf: Vec<u8>,
    ) -> Result<String, CoreError> {
        let token = self.require_token()?;
        let before_ids: HashSet<String> = self
            .http
            .get(self.transport.cipher_url(Some(cipher_id)))
            .bearer_auth(token)
            .send()
            .ok()
            .filter(|r| r.status().is_success())
            .and_then(|r| r.text().ok())
            .and_then(|text| serde_json::from_str::<CipherAttachmentsOnly>(&text).ok())
            .map(|parsed| parsed.attachments.into_iter().map(|a| a.id).collect())
            .unwrap_or_default();
        let boundary = format!("keyvault-att-legacy-{}", uuid::Uuid::new_v4());
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Disposition: form-data; name=\"key\"\r\n\r\n");
        body.extend_from_slice(key_enc.as_bytes());
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"data\"; filename=\"{}\"\r\nContent-Type: application/octet-stream\r\n\r\n",
                sanitize_filename(file_name_enc)
            )
            .as_bytes(),
        );
        body.extend_from_slice(&enc_buf);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let transfer = build_transfer_http(false)?;
        let resp = transfer
            .post(self.transport.cipher_attachment_legacy_url(cipher_id))
            .bearer_auth(token)
            .header("Content-Type", format!("multipart/form-data; boundary={boundary}"))
            .body(body)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("上传附件(v1)", resp)?;
        let parsed: CipherAttachmentsOnly = serde_json::from_str(&text).map_err(CoreError::from)?;
        parsed
            .attachments
            .iter()
            .find(|a| !before_ids.contains(&a.id))
            .or_else(|| parsed.attachments.last())
            .map(|a| a.id.clone())
            .ok_or_else(|| CoreError::Format("旧版附件上传响应未包含附件 ID".into()))
    }

    /// 删除远端 Bitwarden 附件（404 视为已删除幂等成功）。
    pub fn delete_attachment(&self, cipher_id: &str, attachment_id: &str) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let resp = self
            .http
            .delete(self.transport.cipher_attachment_url(cipher_id, attachment_id))
            .bearer_auth(token)
            .send()
            .map_err(io_err)?;
        if resp.status().as_u16() == 404 {
            return Ok(());
        }
        let _ = ensure_success("删除附件", resp)?;
        Ok(())
    }
}

#[cfg(test)]
#[path = "attachments_tests.rs"]
mod tests;

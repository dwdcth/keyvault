//! S3 兼容对象存储传输（AWS Signature Version 4，纯 `hmac 0.13` + `sha2 0.11`）。
//! 支持 AWS S3 / R2 / B2 / MinIO / OSS / COS；Secret Access Key 绝不进入日志或错误文本。

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use hmac::{KeyInit, Mac};
use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::{Method, StatusCode, header};
use sha2::Sha256;
use url::Url;
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::model::{RemoteSyncConfig, SecretString};

use super::{extract_etag, reqwest_err, sha256_hex};

/// 默认 S3 区域（配置留空时回退）。
pub(crate) const DEFAULT_S3_REGION: &str = "us-east-1";

/// SigV4 签名结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigV4Headers {
    pub authorization: String,
    pub amz_date: String,
    pub payload_hash: String,
}

/// 生效区域（空串回退 `us-east-1`）。
pub(crate) fn effective_region(region: &str) -> &str {
    let trimmed = region.trim();
    if trimmed.is_empty() { DEFAULT_S3_REGION } else { trimmed }
}

fn s3_credentials(cfg: &RemoteSyncConfig) -> Result<(&str, &str), CoreError> {
    let ak = cfg.username.trim();
    if ak.is_empty() {
        return Err(CoreError::Format("请输入 S3 Access Key ID".into()));
    }
    let sk = cfg
        .password
        .as_ref()
        .map(SecretString::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CoreError::Format("请输入 S3 Secret Access Key".into()))?;
    Ok((ak, sk))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], CoreError> {
    let mut mac = hmac::Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| CoreError::Crypto("HMAC 密钥长度非法".into()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

const fn is_unreserved(b: u8) -> bool { b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') }

const fn hex_val(b: u8) -> Option<u8> {
    match b { b'0'..=b'9' => Some(b - b'0'), b'a'..=b'f' => Some(b - b'a' + 10), b'A'..=b'F' => Some(b - b'A' + 10), _ => None }
}

fn encode_rfc3986_bytes(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if is_unreserved(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

/// 编码单个路径段（先解开合法 `%XX` 防止二次编码）。
fn encode_uri_segment(seg: &str, out: &mut String) {
    let bytes = seg.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            decoded.push((hi << 4) | lo);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    encode_rfc3986_bytes(&decoded, out);
}

/// 规范化 URI 路径（保留 `/` 分隔符，各段按 RFC 3986 编码）。
pub(crate) fn encode_canonical_uri(path: &str) -> String {
    if path.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(path.len() + 8);
    for (idx, seg) in path.split('/').enumerate() {
        if idx > 0 {
            out.push('/');
        }
        encode_uri_segment(seg, &mut out);
    }
    if out.is_empty() { "/".to_owned() } else { out }
}

/// 规范化查询串（RFC 3986 编码并按字典序排列）。
pub(crate) fn encode_canonical_query(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            let (mut ek, mut ev) = (String::with_capacity(k.len()), String::with_capacity(v.len()));
            encode_rfc3986_bytes(k.as_bytes(), &mut ek);
            encode_rfc3986_bytes(v.as_bytes(), &mut ev);
            (ek, ev)
        })
        .collect();
    pairs.sort();
    pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

/// 生成 `AWS4-HMAC-SHA256` 签名请求头（确定性纯函数）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_request(
    method: &str,
    url: &Url,
    region: &str,
    access_key: &str,
    secret_key: &str,
    payload: &[u8],
    extra_headers: &[(&str, &str)],
    now: DateTime<Utc>,
) -> Result<SigV4Headers, CoreError> {
    let host_str = url.host_str().ok_or_else(|| CoreError::Format("S3 地址缺少主机名".into()))?;
    let host_header = url.port().map_or_else(|| host_str.to_owned(), |p| format!("{host_str}:{p}"));
    let region = effective_region(region);
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);

    let mut headers = BTreeMap::from([
        ("host".to_owned(), host_header),
        ("x-amz-content-sha256".to_owned(), payload_hash.clone()),
        ("x-amz-date".to_owned(), amz_date.clone()),
    ]);
    for &(name, value) in extra_headers {
        let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
        headers.insert(name.to_ascii_lowercase(), normalized);
    }

    let mut canonical_headers = String::new();
    let mut signed_keys = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        canonical_headers.push_str(&format!("{k}:{v}\n"));
        signed_keys.push(k.as_str());
    }
    let signed_headers = signed_keys.join(";");
    let canonical_req = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        encode_canonical_uri(url.path()),
        encode_canonical_query(url),
    );
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_req.as_bytes())
    );

    let k_secret = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256(&*k_date, region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256(&*k_region, b"s3")?);
    let k_signing = Zeroizing::new(hmac_sha256(&*k_service, b"aws4_request")?);
    let signature = hex::encode(hmac_sha256(&*k_signing, string_to_sign.as_bytes())?);

    Ok(SigV4Headers {
        authorization: format!(
            "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        ),
        amz_date,
        payload_hash,
    })
}

pub(crate) fn s3_status_error(action: &str, status: StatusCode) -> CoreError {
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        CoreError::Other(format!("S3 认证或权限失败（HTTP {}），请检查 Access Key、Secret Key 与 Region", status.as_u16()))
    } else {
        CoreError::Other(format!("{action}（HTTP {}）", status.as_u16()))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn send_signed(
    client: &Client, method: Method, url: &Url, cfg: &RemoteSyncConfig, payload: &[u8],
    extra: &[(&str, &str)], action: &str, customize: impl FnOnce(RequestBuilder) -> RequestBuilder,
) -> Result<Response, CoreError> {
    let (ak, sk) = s3_credentials(cfg)?;
    let sig = sign_request(method.as_str(), url, &cfg.region, ak, sk, payload, extra, Utc::now())?;
    let req = client
        .request(method, url.as_str())
        .header(header::AUTHORIZATION, sig.authorization)
        .header("x-amz-date", sig.amz_date)
        .header("x-amz-content-sha256", sig.payload_hash);
    customize(req).send().map_err(|e| reqwest_err(action, e, cfg))
}

/// `HEAD` 检查对象是否存在；`404` 返回 `Ok(None)`，存在返回 `Ok(Some(etag))`。
pub(crate) fn s3_head(client: &Client, url: &Url, cfg: &RemoteSyncConfig) -> Result<Option<Option<String>>, CoreError> {
    let resp = send_signed(client, Method::HEAD, url, cfg, b"", &[], "S3 连接失败", |r| r)?;
    if resp.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(s3_status_error("S3 连接失败", resp.status()));
    }
    Ok(Some(extract_etag(resp.headers())))
}

/// `GET` 拉取对象字节与 `ETag`；`404` 返回 `Ok(None)`。
pub(crate) fn s3_get(client: &Client, url: &Url, cfg: &RemoteSyncConfig) -> Result<Option<super::RemoteObject>, CoreError> {
    let resp = send_signed(client, Method::GET, url, cfg, b"", &[], "S3 拉取失败", |r| r)?;
    if resp.status() == StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !resp.status().is_success() {
        return Err(s3_status_error("S3 拉取失败", resp.status()));
    }
    let etag = extract_etag(resp.headers());
    let bytes = resp.bytes().map_err(|e| reqwest_err("S3 响应读取失败", e, cfg))?.to_vec();
    Ok(Some((bytes, etag)))
}

/// `PUT` 上传对象（支持 `CreateOnly` `If-None-Match: *`、`501` 回退、`If-Match`；`412` 报冲突）。
pub(crate) fn s3_put_cond(
    client: &Client,
    url: &Url,
    cfg: &RemoteSyncConfig,
    bytes: &[u8],
    cond: super::PutPrecondition<'_>,
) -> Result<Option<String>, CoreError> {
    let send_once = |c: super::PutPrecondition<'_>| -> Result<Response, CoreError> {
        let mut extra = vec![("content-type", "application/octet-stream")];
        let mut etag_val = None;
        let mut create_only = false;
        match c {
            super::PutPrecondition::CreateOnly => {
                extra.push(("if-none-match", "*"));
                create_only = true;
            }
            super::PutPrecondition::IfMatch(raw) => {
                if let Some((s, v)) = Some(raw.trim())
                    .filter(|s| !s.is_empty())
                    .and_then(|s| header::HeaderValue::from_str(s).ok().map(|v| (s, v)))
                {
                    extra.push(("if-match", s));
                    etag_val = Some(v);
                }
            }
            super::PutPrecondition::Unconditional => {}
        }
        send_signed(client, Method::PUT, url, cfg, bytes, &extra, "S3 上传失败", |mut r| {
            r = r.header(header::CONTENT_TYPE, "application/octet-stream");
            if create_only {
                r = r.header(header::IF_NONE_MATCH, "*");
            } else if let Some(val) = etag_val {
                r = r.header(header::IF_MATCH, val);
            }
            r.body(bytes.to_vec())
        })
    };
    let mut resp = send_once(cond)?;
    if cond == super::PutPrecondition::CreateOnly && resp.status() == StatusCode::NOT_IMPLEMENTED {
        resp = send_once(super::PutPrecondition::Unconditional)?;
    }
    if resp.status() == StatusCode::PRECONDITION_FAILED {
        return Err(CoreError::Conflict("远端 S3 对象已被其他设备更新（HTTP 412），请重新同步合并".into()));
    }
    if !resp.status().is_success() {
        return Err(s3_status_error("S3 上传失败", resp.status()));
    }
    let mut etag = extract_etag(resp.headers());
    if etag.is_none() && let Ok(Some(head_etag)) = s3_head(client, url, cfg) {
        etag = head_etag;
    }
    Ok(etag)
}

/// `PUT` 上传对象（兼容旧签名）。
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn s3_put(
    client: &Client,
    url: &Url,
    cfg: &RemoteSyncConfig,
    bytes: &[u8],
    if_match: Option<&str>,
) -> Result<Option<String>, CoreError> {
    let cond = if_match.map_or(super::PutPrecondition::Unconditional, super::PutPrecondition::IfMatch);
    s3_put_cond(client, url, cfg, bytes, cond)
}

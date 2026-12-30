//! 远端 `.kvres` 传输层：端点映射、HTTPS 防降级客户端、分块流式限长与 `PROPFIND` XML `getetag` 解析。

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use reqwest::blocking::{Client, Response};
use reqwest::{Method, StatusCode};

use crate::error::CoreError;
use crate::model::{RemoteSyncConfig, RemoteSyncKind};
use crate::respack;

use super::super::{
    PutPrecondition, apply_auth, build_http_client, check_dav_status, extract_etag, folder_get,
    folder_put, folder_put_cas, reqwest_err, s3, sha256_hex, validate_http_url, webdav_put_cond,
};

const RESPACK_HTTP_TIMEOUT_SECS: u64 = 120;
pub(super) const MAX_REMOTE_RESPACK_BYTES: usize = 256 * 1024 * 1024;
const MAX_PROPFIND_XML_BYTES: usize = 64 * 1024;

/// 推导与 `.kvlt` 主库同级的远端 `.kvres` 地址或路径。
pub fn respack_endpoint(kind: RemoteSyncKind, endpoint: &str) -> Result<String, CoreError> {
    let trimmed = endpoint.trim();
    match kind {
        RemoteSyncKind::Disabled => Err(CoreError::Other("请先选择同步方式".into())),
        RemoteSyncKind::Folder => {
            if trimmed.is_empty() {
                return Err(CoreError::Format("请先选择同步文件夹路径".into()));
            }
            Ok(respack::respack_path(Path::new(trimmed))
                .to_string_lossy()
                .into_owned())
        }
        RemoteSyncKind::WebDav | RemoteSyncKind::S3 => {
            let label = if kind == RemoteSyncKind::S3 { "S3" } else { "WebDAV" };
            let mut url = validate_http_url(trimmed, label)?;
            let path = url.path().to_owned();
            let next_path = if path.len() >= 5 && path[path.len() - 5..].eq_ignore_ascii_case(".kvlt")
            {
                format!("{}.kvres", &path[..path.len() - 5])
            } else {
                format!("{path}.kvres")
            };
            url.set_path(&next_path);
            Ok(url.into())
        }
    }
}

pub(super) fn check_upload_size_cap(bytes: &[u8], max_bytes: usize) -> Result<(), CoreError> {
    if bytes.len() > max_bytes {
        return Err(CoreError::Format(format!(
            "本地资源库 (.kvres) 超过 {} MiB 安全上限，已中止上传",
            max_bytes / (1024 * 1024)
        )));
    }
    Ok(())
}

/// 固定 64 KiB 分块流式读取响应体，严格限长且避免 `Vec::read_to_end` 倍增峰值翻倍。
pub(super) fn read_capped_bytes(
    mut resp: impl std::io::Read,
    content_length: Option<u64>,
    max_bytes: usize,
    action: &str,
    cfg: &RemoteSyncConfig,
) -> Result<Vec<u8>, CoreError> {
    let limit_err = || {
        CoreError::Format(format!(
            "远端资源库 (.kvres) 超过 {} MiB 安全上限",
            max_bytes / (1024 * 1024)
        ))
    };
    if let Some(len) = content_length
        && len > max_bytes as u64
    {
        return Err(limit_err());
    }
    let mut buf = Vec::new();
    if let Some(len) = content_length
        && len > 0
    {
        let cap = usize::try_from(len).unwrap_or(max_bytes).min(max_bytes);
        let _ = buf.try_reserve_exact(cap);
    }
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let n = resp.read(&mut chunk).map_err(|e| {
            let detail = super::super::sanitize_secret(
                &e.to_string(),
                cfg.password.as_ref().map(crate::model::SecretString::as_str),
            );
            CoreError::Io(std::io::Error::other(format!("{action}: {detail}")))
        })?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_bytes {
            return Err(limit_err());
        }
        buf.try_reserve(n)
            .map_err(|_| CoreError::Io(std::io::Error::other("内存不足，无法接收远端资源库")))?;
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn read_response_capped(
    resp: Response,
    max_bytes: usize,
    action: &str,
    cfg: &RemoteSyncConfig,
) -> Result<Vec<u8>, CoreError> {
    let content_len = resp.content_length();
    read_capped_bytes(resp, content_len, max_bytes, action, cfg)
}

/// 从 WebDAV `PROPFIND` XML 响应体提取 `getetag`（兼容任意命名空间前缀与实体转义）。
pub(crate) fn extract_propfind_etag(xml: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find("getetag") {
        let name_pos = search_from + rel;
        search_from = name_pos + "getetag".len();
        if name_pos == 0 {
            continue;
        }
        let prev = bytes[name_pos - 1];
        if prev != b'<' && prev != b':' {
            continue;
        }
        if prev == b':' {
            let tag_start = match lower[..name_pos].rfind('<') {
                Some(i) => i,
                None => continue,
            };
            if bytes.get(tag_start + 1) == Some(&b'/') {
                continue;
            }
            let prefix = &bytes[tag_start + 1..name_pos - 1];
            if prefix.is_empty()
                || !prefix
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                continue;
            }
        }
        let after = bytes.get(name_pos + "getetag".len()).copied();
        if !matches!(after, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            continue;
        }
        let open_end = match lower[name_pos..].find('>') {
            Some(i) => name_pos + i,
            None => continue,
        };
        if open_end > 0 && bytes[open_end - 1] == b'/' {
            continue;
        }
        let content_start = open_end + 1;
        let close_rel = match lower[content_start..].find("</") {
            Some(i) => i,
            None => continue,
        };
        let content_end = content_start + close_rel;
        let close_after = &lower[content_end + 2..];
        let close_end = match close_after.find('>') {
            Some(i) => i,
            None => continue,
        };
        let close_name = close_after[..close_end].trim();
        let local_close = close_name
            .rsplit_once(':')
            .map_or(close_name, |(_, l)| l);
        if local_close != "getetag" {
            continue;
        }
        let raw = xml[content_start..content_end]
            .trim()
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        if !raw.is_empty() {
            return Some(raw);
        }
    }
    None
}

pub(super) enum ResPackTransport {
    WebDav(Client, url::Url),
    S3(Client, url::Url),
    Folder(PathBuf),
}

impl ResPackTransport {
    pub(super) fn from_config(cfg: &RemoteSyncConfig) -> Result<Self, CoreError> {
        let ep = respack_endpoint(cfg.kind, &cfg.endpoint)?;
        match cfg.kind {
            RemoteSyncKind::Disabled => Err(CoreError::Other("请先选择同步方式".into())),
            RemoteSyncKind::Folder => Ok(Self::Folder(PathBuf::from(ep))),
            RemoteSyncKind::WebDav => {
                let url = url::Url::parse(&ep)
                    .map_err(|_| CoreError::Format("WebDAV 资源地址无效".into()))?;
                let client = build_http_client(RESPACK_HTTP_TIMEOUT_SECS, url.scheme() == "https")?;
                Ok(Self::WebDav(client, url))
            }
            RemoteSyncKind::S3 => {
                let url = url::Url::parse(&ep)
                    .map_err(|_| CoreError::Format("S3 资源地址无效".into()))?;
                let client = build_http_client(RESPACK_HTTP_TIMEOUT_SECS, url.scheme() == "https")?;
                Ok(Self::S3(client, url))
            }
        }
    }

    pub(super) fn head(&self, cfg: &RemoteSyncConfig) -> Result<Option<Option<String>>, CoreError> {
        match self {
            Self::S3(c, u) => s3::s3_head(c, u, cfg),
            Self::WebDav(c, u) => {
                let mut used_propfind = false;
                let mut resp = apply_auth(c.head(u.as_str()), cfg)
                    .send()
                    .map_err(|e| reqwest_err("WebDAV 资源 HEAD 失败", e, cfg))?;
                if matches!(
                    resp.status(),
                    StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
                ) {
                    used_propfind = true;
                    let propfind = Method::from_bytes(b"PROPFIND")
                        .map_err(|e| CoreError::Other(format!("构造 PROPFIND 方法失败: {e}")))?;
                    resp = apply_auth(c.request(propfind, u.as_str()).header("Depth", "0"), cfg)
                        .send()
                        .map_err(|e| reqwest_err("WebDAV 资源 PROPFIND 失败", e, cfg))?;
                }
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                check_dav_status(resp.status(), "WebDAV 资源检查失败")?;
                let mut etag = extract_etag(resp.headers());
                if etag.is_none() && used_propfind {
                    let mut xml_buf = Vec::new();
                    let _ = resp
                        .take(MAX_PROPFIND_XML_BYTES as u64)
                        .read_to_end(&mut xml_buf);
                    let xml = String::from_utf8_lossy(&xml_buf);
                    etag = extract_propfind_etag(&xml);
                }
                Ok(Some(etag))
            }
            Self::Folder(p) => match respack::sha256_file(p) {
                Ok(sha) => Ok(Some(Some(sha))),
                Err(CoreError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
        }
    }

    pub(super) fn get(&self, cfg: &RemoteSyncConfig) -> Result<Option<super::super::RemoteObject>, CoreError> {
        match self {
            Self::WebDav(c, u) => {
                let resp = apply_auth(c.get(u.as_str()), cfg)
                    .send()
                    .map_err(|e| reqwest_err("WebDAV 资源拉取失败", e, cfg))?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                check_dav_status(resp.status(), "WebDAV 资源拉取失败")?;
                let etag = extract_etag(resp.headers());
                let bytes =
                    read_response_capped(resp, MAX_REMOTE_RESPACK_BYTES, "WebDAV 资源读取失败", cfg)?;
                Ok(Some((bytes, etag)))
            }
            Self::S3(c, u) => {
                let resp = s3::send_signed(
                    c, Method::GET, u, cfg, b"", &[], "S3 资源拉取失败", |r| r,
                )?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    return Err(s3::s3_status_error("S3 资源拉取失败", resp.status()));
                }
                let etag = extract_etag(resp.headers());
                let bytes =
                    read_response_capped(resp, MAX_REMOTE_RESPACK_BYTES, "S3 资源读取失败", cfg)?;
                Ok(Some((bytes, etag)))
            }
            Self::Folder(p) => match fs::metadata(p) {
                Ok(meta) if meta.len() > MAX_REMOTE_RESPACK_BYTES as u64 => {
                    Err(CoreError::Format(format!(
                        "远端资源库 (.kvres) 超过 {} MiB 安全上限",
                        MAX_REMOTE_RESPACK_BYTES / (1024 * 1024)
                    )))
                }
                Ok(_) => Ok(folder_get(p)?.map(|b| {
                    let etag = sha256_hex(&b);
                    (b, Some(etag))
                })),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(CoreError::Io(e)),
            },
        }
    }

    pub(super) fn put(
        &self,
        cfg: &RemoteSyncConfig,
        bytes: &[u8],
        cond: PutPrecondition<'_>,
    ) -> Result<Option<String>, CoreError> {
        check_upload_size_cap(bytes, MAX_REMOTE_RESPACK_BYTES)?;
        match self {
            Self::WebDav(c, u) => webdav_put_cond(c, u, cfg, bytes, cond),
            Self::S3(c, u) => s3::s3_put_cond(c, u, cfg, bytes, cond),
            Self::Folder(p) => match cond {
                PutPrecondition::CreateOnly => folder_put_cas(p, bytes, None),
                PutPrecondition::IfMatch(s) => folder_put_cas(p, bytes, Some(s)),
                PutPrecondition::Unconditional => {
                    folder_put(p, bytes)?;
                    Ok(Some(sha256_hex(bytes)))
                }
            },
        }
    }
}

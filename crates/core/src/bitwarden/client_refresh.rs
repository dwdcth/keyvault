//! Wave A P0-1：`BitwardenClient` 会话 `refresh_token` 只读暴露、从持久化令牌
//! 恢复会话（免密码 + 2FA），以及通用 `retry_on_401` 续期重试辅助。
//!
//! 挂载点：`client_extra.rs` 的 `#[path = "client_refresh.rs"] mod client_refresh;`
//! （控 `client.rs` / `client_extra.rs` 行数红线）。
//!
//! 可复用点：`retry_on_401` 可直接包裹写回（`update_cipher` / `create_cipher`）、
//! 回收站（`trash_cipher` / `restore_cipher` / `purge_cipher`）、文件夹 CRUD
//! （`create_folder` / `rename_folder` / `delete_folder`）与 Sends 请求
//! （`send_create` / `send_list` / `send_delete`）。

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::model::SecretString;

use super::super::client::{BitwardenClient, device_identifier};
use super::super::enc::{UserKey, parse_private_key};

impl BitwardenClient {
    /// 只读访问当前会话的 `refresh_token`（用于加密持久化至 `.kvlt` 的
    /// `SyncAccountPrefs::bw_refresh_token`）。
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_ref().map(SecretString::as_str)
    }

    /// 当前客户端的服务器基地址（用于校验会话与账户端点一致）。
    pub fn base_url(&self) -> &str {
        &self.transport.base_url
    }

    /// 当当前会话尚未执行过 `/api/sync` 时，从持久化缓存灌入组织条目归属与集合 ID，
    /// 防止直接更新组织条目时误按个人密钥加密或丢 `collectionIds`。
    pub fn seed_org_metadata(
        &mut self,
        meta: &std::collections::BTreeMap<String, (String, Vec<String>)>,
    ) {
        if !self.org_cipher_ids.is_empty() || meta.is_empty() {
            return;
        }
        for (cipher_id, (org_id, cols)) in meta {
            if !org_id.is_empty() {
                self.org_cipher_ids.insert(cipher_id.clone(), org_id.clone());
            }
            if !cols.is_empty() {
                self.cipher_collections.insert(cipher_id.clone(), cols.clone());
            }
        }
    }

    /// 使用持久化 `refresh_token` 恢复会话并立即调用 [`Self::refresh_login`]
    /// 换取新的 `access_token`（免重输主密码与 2FA）。
    ///
    /// 安全约定：`refresh_token` 必须仅来自已加密的 `.kvlt` 保险库，绝不来自
    /// `config.toml` 或明文文件。`private_key_pem` 支持 PKCS#8 或 PKCS#1 PEM
    /// （内部去头尾 base64 解码并 `Zeroizing` 擦除临时 DER 缓冲）。
    pub fn restore_refresh_session(
        base_url: &str,
        email: &str,
        refresh_token: &str,
        user_key: UserKey,
        private_key_pem: Option<&str>,
    ) -> Result<Self, CoreError> {
        let refresh = refresh_token.trim();
        if refresh.is_empty() {
            return Err(CoreError::Other(
                "refresh_token 为空，无法恢复 Bitwarden 会话".into(),
            ));
        }
        let private_key = private_key_pem
            .map(str::trim)
            .filter(|pem| !pem.is_empty())
            .map(parse_private_key_pem)
            .transpose()?;
        let mut client = Self::new(base_url)?;
        client.refresh_token = Some(SecretString::new(refresh.to_owned()));
        client.user_key = Some(user_key);
        client.private_key = private_key;
        client.device_id = Some(device_identifier(base_url, email.trim()));
        client.refresh_login()?;
        Ok(client)
    }

    /// 执行一次请求；若错误表现为 HTTP 401 且当前会话持有 `refresh_token`，
    /// 则先调用 [`Self::refresh_login`] 续期并重试 `f(self)` 一次。
    pub fn retry_on_401<T>(
        &mut self,
        f: impl Fn(&Self) -> Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        let first = f(self);
        match first {
            Err(err) if is_http_401(&err) && self.refresh_token.is_some() => {
                self.refresh_login()?;
                f(self)
            }
            other => other,
        }
    }
}

/// 判定错误文本是否来自 Bitwarden HTTP 401 响应（与 `ensure_success` 格式对齐）。
fn is_http_401(err: &CoreError) -> bool {
    matches!(err, CoreError::Other(msg) if msg.contains("HTTP 401"))
}

/// 解析 PEM 文本（PKCS#8 / PKCS#1 通用；不依赖 `rsa` 额外的 `pem` feature）。
fn parse_private_key_pem(pem: &str) -> Result<rsa::PrivateKey, CoreError> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    if b64.is_empty() {
        return Err(CoreError::Crypto("RSA 私钥 PEM 内容为空".into()));
    }
    let der = Zeroizing::new(
        B64.decode(b64)
            .map_err(|e| CoreError::Format(format!("RSA 私钥 PEM base64 解码失败: {e}")))?,
    );
    parse_private_key(&der)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use crate::bitwarden::{BitwardenClient, UserKey};
    use crate::error::CoreError;
    use crate::model::SecretString;

    fn spawn_token_mock(access: &'static str, refresh: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let addr = listener.local_addr().expect("local addr");
        thread::spawn(move || {
            let Some(Ok(mut stream)) = listener.incoming().next() else {
                return;
            };
            let mut buf = [0_u8; 4096];
            let _ = stream.read(&mut buf);
            let body = format!(r#"{{"access_token":"{access}","refresh_token":"{refresh}"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        format!("http://{addr}")
    }

    #[test]
    fn restore_refresh_session_mints_access_and_rotates_token() {
        let user_key = UserKey::from_raw_64(&[7_u8; 64]).expect("user key");
        assert!(
            BitwardenClient::restore_refresh_session(
                "http://127.0.0.1:1",
                "u@example.com",
                "   ",
                user_key.clone(),
                None,
            )
            .is_err()
        );

        let url = spawn_token_mock("fresh-access", "rotated-refresh");
        let client = BitwardenClient::restore_refresh_session(
            &url,
            "u@example.com",
            "old-refresh",
            user_key,
            None,
        )
        .expect("restore should succeed");
        assert_eq!(client.refresh_token(), Some("rotated-refresh"));
        assert_eq!(client.base_url(), url);
        assert_eq!(client.require_token().expect("token"), "fresh-access");
    }

    #[test]
    fn retry_on_401_retries_once_and_skips_non_401() {
        let url = spawn_token_mock("new-tok", "new-ref");
        let mut client = BitwardenClient::new(&url).expect("client");
        client.refresh_token = Some(SecretString::new("old-ref"));
        let calls = AtomicUsize::new(0);
        let value = client
            .retry_on_401(|c| {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    Err(CoreError::Other("Bitwarden 更新条目 失败: HTTP 401: expired".into()))
                } else {
                    Ok(c.refresh_token().unwrap_or_default().to_owned())
                }
            })
            .expect("should refresh and retry");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(value, "new-ref");

        // HTTP 500 不应触发 refresh_login 重试。
        let non_401_calls = AtomicUsize::new(0);
        let err = client
            .retry_on_401(|_| -> Result<(), CoreError> {
                non_401_calls.fetch_add(1, Ordering::SeqCst);
                Err(CoreError::Other("Bitwarden 更新条目 失败: HTTP 500: boom".into()))
            })
            .expect_err("500 should fail directly");
        assert_eq!(non_401_calls.load(Ordering::SeqCst), 1);
        assert!(err.to_string().contains("HTTP 500"));

        // 无 refresh_token 时即使 401 也不重试。
        client.refresh_token = None;
        let no_ref_calls = AtomicUsize::new(0);
        assert!(
            client
                .retry_on_401(|_| -> Result<(), CoreError> {
                    no_ref_calls.fetch_add(1, Ordering::SeqCst);
                    Err(CoreError::Other("Bitwarden 更新条目 失败: HTTP 401: unauth".into()))
                })
                .is_err()
        );
        assert_eq!(no_ref_calls.load(Ordering::SeqCst), 1);
    }
}

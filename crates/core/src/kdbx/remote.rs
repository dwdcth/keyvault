//! 远端 `.kdbx` 同步传输（Wave A Track A4 / P1-23）：
//! 复用 `crate::remote_sync`（WebDAV GET/PUT）与 `crate::remote_sync_s3`（AWS SigV4
//! S3 GET/PUT），将远端 `.kdbx` 下载到 `0o600` 临时文件（`Drop` 自动清理）后
//! 执行 [`super::sync::sync_kdbx_account_full`]，并在双向同步且确有本地变更时
//! 携带 `If-Match`（ETag）安全回传。

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::blocking::Client;
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::model::{RemoteSyncConfig, RemoteSyncKind, SecretString, SyncMode, Vault};

use super::export_extra::ExportExtras;
use super::import::{AttachmentSink, KdbxImport};
use super::sync::{self, KdbxSyncOutcome, KdbxSyncState};

// 复用现有 S3 SigV4 实现（零重复签名代码、避免 clippy::duplicate_mod）。
use crate::remote_sync::s3;
use crate::remote_sync::sha256_hex;

const HTTP_TIMEOUT_SECS: u64 = 20;

/// 远端 KDBX 存储后端类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKdbxKind {
    /// 标准 WebDAV。
    WebDav,
    /// S3 兼容对象存储（AWS S3 / R2 / MinIO / OSS / COS）。
    S3,
}

/// 远端 KDBX 连接参数（口令经 [`SecretString`] 擦除，不进入日志或错误文本）。
#[derive(Debug, Clone)]
pub struct RemoteKdbxConfig {
    /// 存储后端。
    pub kind: RemoteKdbxKind,
    /// 远端完整 `.kdbx` 文件 URL。
    pub url: String,
    /// WebDAV 用户名或 S3 Access Key ID。
    pub username: String,
    /// WebDAV 密码或 S3 Secret Access Key。
    pub password: Option<SecretString>,
    /// S3 Region（WebDAV 忽略）。
    pub region: String,
}

impl RemoteKdbxConfig {
    /// 转换为 `remote_sync` 传输层配置结构。
    fn to_transport_config(&self) -> RemoteSyncConfig {
        RemoteSyncConfig {
            kind: match self.kind {
                RemoteKdbxKind::WebDav => RemoteSyncKind::WebDav,
                RemoteKdbxKind::S3 => RemoteSyncKind::S3,
            },
            endpoint: self.url.trim().to_owned(),
            username: self.username.trim().to_owned(),
            password: self.password.clone(),
            region: self.region.trim().to_owned(),
            ..RemoteSyncConfig::default()
        }
    }
}

/// 一次远端 KDBX 同步结果。
#[derive(Debug, Clone)]
pub struct RemoteKdbxOutcome {
    /// 本地同步引擎结果（变更状态、拉取数、更新数、冲突列表）。
    pub sync: KdbxSyncOutcome,
    /// 是否向远端执行了 PUT 上传。
    pub uploaded: bool,
    /// 最新远端 ETag（供下次 `If-Match` 校验）。
    pub etag: Option<String>,
    /// 同步结束时远端密文的 SHA-256 hex。
    pub remote_sha256: String,
}


fn build_client() -> Result<Client, CoreError> {
    Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build()
        .map_err(|e| CoreError::Io(std::io::Error::other(format!("HTTP 客户端初始化失败: {e}"))))
}

fn validate_kdbx_url(raw: &str, kind: RemoteKdbxKind) -> Result<url::Url, CoreError> {
    let label = match kind {
        RemoteKdbxKind::WebDav => "WebDAV",
        RemoteKdbxKind::S3 => "S3",
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Format(format!("请输入 {label} .kdbx 文件地址")));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| CoreError::Format(format!("{label} 地址格式无效")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CoreError::Format(format!("{label} 地址仅支持 http:// 或 https://")));
    }
    if !parsed.has_host() {
        return Err(CoreError::Format(format!("{label} 地址缺少主机名")));
    }
    if parsed.path().is_empty() || parsed.path().ends_with('/') {
        return Err(CoreError::Format(format!("{label} 地址应指向具体的 .kdbx 文件路径")));
    }
    Ok(parsed)
}

/// 临时 `.kdbx` 守卫：`Drop` 自动清理 `.kdbx` 与伴生 `.kvsync.json`。
struct TempKdbxGuard {
    path: PathBuf,
    sidecar: PathBuf,
}

impl TempKdbxGuard {
    fn create(bytes: &[u8]) -> Result<Self, CoreError> {
        let path = std::env::temp_dir().join(format!("keyvault-kdbx-remote-{}.kdbx", Vault::new_uuid()));
        let sidecar = sync::default_sidecar_path(&path);
        super::private_io::write_private(&path, bytes)?;
        Ok(Self { path, sidecar })
    }
}

impl Drop for TempKdbxGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_file(&self.sidecar);
    }
}

/// 生成远端 KDBX 的确定性本地 sidecar 路径（只存非敏感哈希/ETag/时间戳）。
pub fn remote_sidecar_path(vault_path: &Path, account_id: &str, url: &str) -> PathBuf {
    let mut hasher = Sha256::new();
    hasher.update(account_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(url.trim().as_bytes());
    let key = hex::encode(&hasher.finalize()[..8]);
    let base = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    base.join(format!("kdbx-remote-{key}.kvsync.json"))
}

fn seed_temp_sidecar(
    temp: &TempKdbxGuard,
    prev: Option<&KdbxSyncState>,
    before_sha: &str,
    remote_etag: Option<&str>,
) {
    let last_synced_at: Option<DateTime<Utc>> = prev.and_then(|s| s.last_synced_at);
    let unchanged = prev.is_some_and(|s| {
        s.remote_sha256.as_deref() == Some(before_sha)
            || (s.remote_sha256.is_none()
                && remote_etag.is_some()
                && s.remote_etag.as_deref() == remote_etag)
    });
    let seeded = if unchanged {
        sync::snapshot(&temp.path).map(|mut snap| {
            snap.last_synced_at = last_synced_at;
            snap.remote_etag = remote_etag.map(str::to_owned);
            snap.remote_sha256 = Some(before_sha.to_owned());
            snap
        })
    } else {
        last_synced_at.map(|ts| KdbxSyncState {
            mtime_secs: 0,
            mtime_nanos: 0,
            size: 0,
            last_synced_at: Some(ts),
            remote_etag: None,
            remote_sha256: None,
        })
    };
    if let Some(state) = seeded {
        let _ = sync::store_state(&temp.sidecar, &state);
    }
}

/// 端到端同步远端 `.kdbx`（下载 → `0o600` 临时文件 → 同步引擎 → 按需带 ETag 回传）。
#[allow(clippy::too_many_arguments)]
pub fn sync_remote_kdbx(
    remote: &RemoteKdbxConfig,
    password: &str,
    keyfile: Option<&Path>,
    vault: &Vault,
    account_id: &str,
    sync_mode: SyncMode,
    include_all_items: bool,
    sidecar: Option<&Path>,
    sink: Option<&AttachmentSink<'_>>,
    extras: Option<&ExportExtras<'_>>,
) -> Result<(RemoteKdbxOutcome, KdbxImport), CoreError> {
    let url = validate_kdbx_url(&remote.url, remote.kind)?;
    let transport_cfg = remote.to_transport_config();
    let client = build_client()?;

    let fetched = match remote.kind {
        RemoteKdbxKind::WebDav => crate::remote_sync::webdav_get(&client, &url, &transport_cfg)?,
        RemoteKdbxKind::S3 => s3::s3_get(&client, &url, &transport_cfg)?,
    };
    let Some((remote_bytes, remote_etag)) = fetched else {
        return Err(CoreError::Format("远端 .kdbx 文件不存在（HTTP 404）".into()));
    };
    let before_sha = sha256_hex(&remote_bytes);
    let temp = TempKdbxGuard::create(&remote_bytes)?;
    let prev_state = sidecar.and_then(sync::load_state);
    seed_temp_sidecar(&temp, prev_state.as_ref(), &before_sha, remote_etag.as_deref());

    let (mut outcome, mut pulled) = sync::sync_kdbx_account_full(
        &temp.path,
        password,
        keyfile,
        vault,
        account_id,
        sync_mode,
        include_all_items,
        Some(&temp.sidecar),
        sink,
        extras,
    )?;
    // 用远端 URL 文件名主干作为账户标签，而非临时 UUID 文件名。
    if let Some(stem) = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .and_then(|f| Path::new(f).file_stem())
    {
        pulled.label = stem.to_string_lossy().into_owned();
    }

    if sync_mode == SyncMode::ReadOnly || !outcome.modified {
        if sync_mode == SyncMode::Bidirectional
            && let Some(sc) = sidecar
        {
            let state = KdbxSyncState {
                size: remote_bytes.len() as u64,
                last_synced_at: sync::load_state(&temp.sidecar).and_then(|s| s.last_synced_at),
                remote_etag: remote_etag.clone(),
                remote_sha256: Some(before_sha.clone()),
                ..KdbxSyncState::default()
            };
            outcome.state_saved = sync::store_state(sc, &state).is_ok();
        }
        return Ok((
            RemoteKdbxOutcome {
                sync: outcome,
                uploaded: false,
                etag: remote_etag,
                remote_sha256: before_sha,
            },
            pulled,
        ));
    }

    let after_bytes = fs::read(&temp.path)?;
    let after_sha = sha256_hex(&after_bytes);
    let if_match = remote_etag
        .as_deref()
        .or_else(|| prev_state.as_ref().and_then(|s| s.remote_etag.as_deref()));
    let new_etag = match remote.kind {
        RemoteKdbxKind::WebDav => {
            crate::remote_sync::webdav_put(&client, &url, &transport_cfg, &after_bytes, if_match)?
        }
        RemoteKdbxKind::S3 => s3::s3_put(&client, &url, &transport_cfg, &after_bytes, if_match)?,
    };
    if let Some(sc) = sidecar {
        let state = KdbxSyncState {
            size: after_bytes.len() as u64,
            last_synced_at: sync::load_state(&temp.sidecar).and_then(|s| s.last_synced_at),
            remote_etag: new_etag.clone().or_else(|| remote_etag.clone()),
            remote_sha256: Some(after_sha.clone()),
            ..KdbxSyncState::default()
        };
        outcome.state_saved = sync::store_state(sc, &state).is_ok();
    }
    Ok((
        RemoteKdbxOutcome {
            sync: outcome,
            uploaded: true,
            etag: new_etag.or(remote_etag),
            remote_sha256: after_sha,
        },
        pulled,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use keepass::db::fields;
    use keepass::{Database, DatabaseKey};

    use crate::model::{ItemKind, LoginData, VaultItem};

    fn sample_kdbx_bytes(pw: &str, title: &str) -> Vec<u8> {
        let mut db = Database::new();
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, title);
            e.set_unprotected(fields::USERNAME, "remote-user");
            e.set_protected(fields::PASSWORD, "remote-pw");
        });
        let mut buf = Vec::new();
        db.save(&mut buf, DatabaseKey::new().with_password(pw)).expect("save");
        buf
    }

    fn read_http_request(stream: &mut std::net::TcpStream) -> (String, String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).expect("read");
            if n == 0 {
                break buf.len();
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_len = header_text
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = stream.read(&mut chunk).expect("read body");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let method = header_text.split_whitespace().next().unwrap_or_default().to_owned();
        (method, header_text, buf[header_end..header_end + content_len].to_vec())
    }

    #[test]
    fn webdav_sync_roundtrip_and_if_match() {
        let pw = "dav-pw-2026";
        let store = Arc::new(Mutex::new((sample_kdbx_bytes(pw, "RemoteEntry"), "\"etag-1\"".to_owned())));
        let saw_put = Arc::new(Mutex::new(Vec::<String>::new()));
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let store_srv = Arc::clone(&store);
        let put_srv = Arc::clone(&saw_put);
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let (method, headers, body) = read_http_request(&mut stream);
                match method.as_str() {
                    "GET" => {
                        let (bytes, etag) = store_srv.lock().unwrap().clone();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
                            bytes.len()
                        );
                        stream.write_all(resp.as_bytes()).unwrap();
                        stream.write_all(&bytes).unwrap();
                    }
                    "PUT" => {
                        put_srv.lock().unwrap().push(headers);
                        let mut guard = store_srv.lock().unwrap();
                        guard.0 = body;
                        guard.1 = "\"etag-2\"".to_owned();
                        let resp = "HTTP/1.1 204 No Content\r\nETag: \"etag-2\"\r\nConnection: close\r\n\r\n";
                        stream.write_all(resp.as_bytes()).unwrap();
                    }
                    _ => {
                        let _ = stream.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                }
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault.kvlt");
        let url = format!("http://{addr}/backup/team.kdbx");
        let cfg = RemoteKdbxConfig {
            kind: RemoteKdbxKind::WebDav,
            url: url.clone(),
            username: "u".to_owned(),
            password: Some(SecretString::new("p")),
            region: String::new(),
        };
        let sc = remote_sidecar_path(&vault_path, "acc", &url);
        let now = Utc::now();
        let vault = Vault {
            items: vec![VaultItem {
                id: "local-1".to_owned(),
                account_id: "acc".to_owned(),
                name: "LocalEntry".to_owned(),
                username: "local-user".to_owned(),
                password: SecretString::new("local-pw"),
                urls: Vec::new(),
                totp: None,
                notes: String::new(),
                tags: Vec::new(),
                fields: Vec::new(),
                attachments: Vec::new(),
                kind: ItemKind::Login(LoginData::default()),
                folder_id: None,
                favorite: false,
                deleted: false,
                deleted_at: None,
                expires_at: None,
                password_changed_at: None,
                created_at: now,
                updated_at: now,
                reprompt: false,
                archived_at: None,
                password_history: Vec::new(),
                uri_match_modes: Default::default(),
                custom_icon: None,
            }],
            ..Vault::default()
        };

        // ReadOnly: 拉取但不 PUT。
        let (ro, ro_pulled) = sync_remote_kdbx(
            &cfg, pw, None, &vault, "acc", SyncMode::ReadOnly, false, Some(&sc), None, None,
        )
        .expect("readonly sync");
        assert!(!ro.uploaded);
        assert_eq!(ro_pulled.items.len(), 1);
        assert_eq!(ro_pulled.label, "team");
        assert!(saw_put.lock().unwrap().is_empty());

        // Bidirectional: 上传合并后的数据库且携带 If-Match: "etag-1"。
        let (bi, _) = sync_remote_kdbx(
            &cfg, pw, None, &vault, "acc", SyncMode::Bidirectional, false, Some(&sc), None, None,
        )
        .expect("bidir sync");
        assert!(bi.uploaded);
        assert_eq!(bi.etag.as_deref(), Some("\"etag-2\""));
        let puts = saw_put.lock().unwrap();
        assert_eq!(puts.len(), 1);
        assert!(puts[0].to_ascii_lowercase().contains("if-match: \"etag-1\""));
        drop(puts);

        // 远端字节重新解密可同时看到 RemoteEntry 与 LocalEntry。
        let uploaded_bytes = store.lock().unwrap().0.clone();
        let reopened = Database::open(
            &mut uploaded_bytes.as_slice(),
            DatabaseKey::new().with_password(pw),
        )
        .expect("reopen uploaded");
        assert_eq!(reopened.num_entries(), 2);
        server.join().unwrap();
    }

    #[test]
    fn temp_kdbx_guard_cleans_up_on_drop() {
        let (kdbx, sidecar) = {
            let guard = TempKdbxGuard::create(b"secret").expect("create");
            fs::write(&guard.sidecar, b"{}").expect("sidecar");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(fs::metadata(&guard.path).unwrap().permissions().mode() & 0o777, 0o600);
            }
            (guard.path.clone(), guard.sidecar.clone())
        };
        assert!(!kdbx.exists());
        assert!(!sidecar.exists());
    }

    #[test]
    fn validate_kdbx_url_rejects_bad_inputs() {
        assert!(validate_kdbx_url("", RemoteKdbxKind::WebDav).is_err());
        assert!(validate_kdbx_url("ftp://a/b.kdbx", RemoteKdbxKind::WebDav).is_err());
        assert!(validate_kdbx_url("https://a/dir/", RemoteKdbxKind::S3).is_err());
        assert!(validate_kdbx_url("https://a/b.kdbx", RemoteKdbxKind::S3).is_ok());
    }
}

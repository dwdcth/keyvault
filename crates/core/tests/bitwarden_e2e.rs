//! Bitwarden 云端同步端到端测试：本地 `std::net::TcpListener` 假服务器回环。
//!
//! 全程零外网依赖（`http://127.0.0.1:{port}`），使用真实密钥派生链与真实
//! `EncString` / RSA-2048-OAEP-SHA1 加解密验证完整同步协议：
//! - prelogin（PBKDF2 / Argon2id）→ token → sync → 解密（含组织条目与单条脏数据跳过）
//! - 2FA 回调（正确码重试成功 + 错误码拒绝）
//! - 错误密码拒绝 / 低迭代 KDF 拒绝
//! - `apply_sync` 合并（新增 / 更新 / 冲突捕获 / 远端软删除）
//! - 冲突三分支：`keep_local` / `take_remote` / `keep_both`
//! - 写回推送：`create_cipher` / `update_cipher` / `trash_cipher`（服务器真实解密核对）

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use chrono::{DateTime, Utc};
use rand::RngExt;
use rsa::pkcs8::EncodePrivateKey;
use serde_json::{Value, json};

use keyvault_core::bitwarden::{
    BitwardenClient, KdfType, MasterKey, PreloginResponse, TwoFactorCallback, TwoFactorPrompt,
    TwoFactorProvider, UserKey, apply_sync, mark_dirty, parse_private_key,
    resolve_conflict_keep_both, resolve_conflict_keep_local, resolve_conflict_take_remote,
    rsa_public_wrap,
};
use keyvault_core::model::{Account, AccountKind, ItemKind, LoginData, SecretString, Vault, VaultItem};
use keyvault_core::totp::{parse_otpauth, to_otpauth_url};
use keyvault_core::CoreError;

const EMAIL: &str = "alice@example.com";
const PASSWORD: &str = "correct horse 主密码很长";
const TOTP_URI: &str = "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
const TOKEN: &str = "mock-access-token";
const ORG_ID: &str = "org-1";
const ACCOUNT_ID: &str = "acc-local";
const FOLDER_WORK: &str = "folder-work";
const CIPHER_BANK: &str = "cipher-bank";
const CIPHER_NOTE: &str = "cipher-note";
const CIPHER_ORG: &str = "cipher-org";

#[derive(Clone)]
struct ServerCipher {
    id: String,
    name: String,
    username: String,
    password: String,
    uri: Option<String>,
    totp: Option<String>,
    notes: String,
    favorite: bool,
    folder_id: Option<String>,
    is_note: bool,
    org: bool,
    corrupt_name: bool,
    revision_secs: i64,
    deleted: bool,
}

struct ServerState {
    prelogin: PreloginResponse,
    expected_auth: String,
    two_factor_code: Option<String>,
    user_key: UserKey,
    org_key: UserKey,
    protected_key: String,
    protected_private_key: String,
    org_key_wrapped: String,
    ciphers: Vec<ServerCipher>,
    clock: i64,
}

struct MockServer {
    port: u16,
    state: Arc<Mutex<ServerState>>,
}

impl MockServer {
    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn start(prelogin: PreloginResponse, two_factor_code: Option<&str>, ciphers: Vec<ServerCipher>) -> Self {
        let master = MasterKey::derive(EMAIL, PASSWORD, &prelogin).expect("master key");
        let expected_auth = master.auth_hash_b64(PASSWORD);
        let mut rng = rand::rng();
        let mut user_raw = [0u8; 64];
        rng.fill(&mut user_raw);
        let user_key = UserKey::from_raw_64(&user_raw).expect("user key");
        let mut org_raw = [0u8; 64];
        rng.fill(&mut org_raw);
        let org_key = UserKey::from_raw_64(&org_raw).expect("org key");
        let rsa_der = shared_rsa_der();
        let rsa_priv = parse_private_key(rsa_der).expect("rsa priv");

        let state = Arc::new(Mutex::new(ServerState {
            prelogin,
            expected_auth,
            two_factor_code: two_factor_code.map(str::to_owned),
            protected_key: master.stretch().encrypt(&user_raw).expect("wrap user key").to_ciphertext(),
            protected_private_key: user_key.encrypt(rsa_der).expect("wrap rsa priv").to_ciphertext(),
            org_key_wrapped: rsa_public_wrap(&rsa_priv.to_public_key(), &org_raw)
                .expect("wrap org key")
                .to_ciphertext(),
            user_key,
            org_key,
            ciphers,
            clock: 1_800_001_000,
        }));

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let shared = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                handle_conn(stream, &shared);
            }
        });
        Self { port, state }
    }
}

fn shared_rsa_der() -> &'static [u8] {
    static DER: OnceLock<Vec<u8>> = OnceLock::new();
    DER.get_or_init(|| {
        let mut rng = rand::rng();
        let key = rsa::PrivateKey::new(&mut rng, 2048).expect("rsa keygen");
        key.to_pkcs8_der().expect("pkcs8 der").as_bytes().to_vec()
    })
}

fn pbkdf2_kdf() -> PreloginResponse {
    PreloginResponse {
        kdf: KdfType::PBKDF2_SHA256.0,
        iterations: 100_000,
        memory: None,
        parallelism: None,
    }
}

fn argon2_kdf() -> PreloginResponse {
    PreloginResponse {
        kdf: KdfType::ARGON2ID.0,
        iterations: 3,
        memory: Some(64),
        parallelism: Some(4),
    }
}

fn ts(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).expect("timestamp")
}

fn default_ciphers() -> Vec<ServerCipher> {
    vec![
        ServerCipher {
            id: CIPHER_BANK.into(),
            name: "银行·社保".into(),
            username: EMAIL.into(),
            password: "P@ssw0rd!中文".into(),
            uri: Some("https://bank.example.com/login".into()),
            totp: Some(TOTP_URI.into()),
            notes: "工资卡备注".into(),
            favorite: true,
            folder_id: Some(FOLDER_WORK.into()),
            is_note: false,
            org: false,
            corrupt_name: false,
            revision_secs: 1_800_000_000,
            deleted: false,
        },
        ServerCipher {
            id: CIPHER_NOTE.into(),
            name: "服务器笔记".into(),
            username: String::new(),
            password: String::new(),
            uri: None,
            totp: None,
            notes: "ssh root@10.0.0.5".into(),
            favorite: false,
            folder_id: None,
            is_note: true,
            org: false,
            corrupt_name: false,
            revision_secs: 1_800_000_100,
            deleted: false,
        },
        ServerCipher {
            id: CIPHER_ORG.into(),
            name: "组织 VPN".into(),
            username: "vpn-alice".into(),
            password: "org-vpn-password".into(),
            uri: None,
            totp: None,
            notes: "共享网关".into(),
            favorite: false,
            folder_id: None,
            is_note: false,
            org: true,
            corrupt_name: false,
            revision_secs: 1_800_000_200,
            deleted: false,
        },
    ]
}

fn handle_conn(mut stream: TcpStream, state: &Arc<Mutex<ServerState>>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
            Err(_) => return,
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().split('?').next().unwrap_or_default().to_owned();
    let mut content_len = 0usize;
    let mut auth = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth = Some(v.trim().to_owned());
            }
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return,
        }
    }
    body.truncate(content_len);
    let body_str = String::from_utf8_lossy(&body).into_owned();

    let (status, resp_body) = route(state, &method, &path, auth.as_deref(), &body_str);
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn route(
    state: &Arc<Mutex<ServerState>>,
    method: &str,
    path: &str,
    auth: Option<&str>,
    body: &str,
) -> (&'static str, String) {
    let mut st = state.lock().expect("lock state");
    let ok_auth = || auth == Some(&format!("Bearer {TOKEN}"));
    match (method, path) {
        ("POST", "/identity/accounts/prelogin") => (
            "200 OK",
            serde_json::to_string(&st.prelogin).expect("prelogin json"),
        ),
        ("POST", "/identity/connect/token") => {
            let form = parse_form(body);
            // Vaultwarden / 官方服务端必填设备元数据（防回归）。
            assert!(form.contains_key("deviceType"), "缺少 deviceType");
            assert!(form.contains_key("deviceIdentifier"), "缺少 deviceIdentifier");
            assert!(form.contains_key("deviceName"), "缺少 deviceName");
            if let Some(expected_2fa) = st.two_factor_code.clone()
                && form.get("twoFactorToken").map(String::as_str) != Some(expected_2fa.as_str())
            {
                return (
                    "400 Bad Request",
                    json!({ "TwoFactorProviders": [0], "error": "TwoFactor required" }).to_string(),
                );
            }
            if form.get("username").map(String::as_str) != Some(EMAIL)
                || form.get("password").map(String::as_str) != Some(st.expected_auth.as_str())
            {
                return (
                    "400 Bad Request",
                    json!({ "error": "invalid_grant" }).to_string(),
                );
            }
            (
                "200 OK",
                json!({
                    "access_token": TOKEN,
                    "refresh_token": "mock-refresh",
                    "Key": st.protected_key,
                    "PrivateKey": st.protected_private_key,
                })
                .to_string(),
            )
        }
        ("GET", "/api/sync") if ok_auth() => ("200 OK", build_sync_json(&st).to_string()),
        ("POST", "/api/ciphers") if ok_auth() => handle_write(&mut st, None, body),
        // Wave 10.1 P0-4：软删除走 PUT /api/ciphers/{id}/delete；普通 PUT 为写回。
        ("PUT", p) if ok_auth() && p.starts_with("/api/ciphers/") => {
            let id = p.strip_prefix("/api/ciphers/").unwrap_or_default();
            if let Some(trashed_id) = id.strip_suffix("/delete") {
                st.clock += 60;
                let now = st.clock;
                if let Some(c) = st.ciphers.iter_mut().find(|c| c.id == trashed_id) {
                    c.deleted = true;
                    c.revision_secs = now;
                    ("200 OK", "{}".to_owned())
                } else {
                    ("404 Not Found", json!({ "error": "not found" }).to_string())
                }
            } else {
                handle_write(&mut st, Some(id), body)
            }
        }
        ("DELETE", p) if ok_auth() && p.starts_with("/api/ciphers/") => {
            let id = p.strip_prefix("/api/ciphers/").unwrap_or_default();
            st.clock += 60;
            let now = st.clock;
            if let Some(c) = st.ciphers.iter_mut().find(|c| c.id == id) {
                c.deleted = true;
                c.revision_secs = now;
                ("200 OK", "{}".to_owned())
            } else {
                ("404 Not Found", json!({ "error": "not found" }).to_string())
            }
        }
        _ if !ok_auth() && path.starts_with("/api/") => {
            ("401 Unauthorized", json!({ "error": "unauthorized" }).to_string())
        }
        _ => ("404 Not Found", json!({ "error": "not found" }).to_string()),
    }
}

fn handle_write(st: &mut ServerState, existing_id: Option<&str>, body: &str) -> (&'static str, String) {
    let dto: Value = serde_json::from_str(body).expect("cipher json");
    let dec = |val: Option<&Value>| -> String {
        let Some(s) = val.and_then(Value::as_str) else {
            return String::new();
        };
        let enc = keyvault_core::bitwarden::EncString::parse(s).expect("parse enc");
        st.user_key.decrypt_str(&enc).expect("decrypt field")
    };
    let name = dec(dto.get("name"));
    let notes = dec(dto.get("notes"));
    let login = dto.get("login");
    let username = login.map(|l| dec(l.get("username"))).unwrap_or_default();
    let password = login.map(|l| dec(l.get("password"))).unwrap_or_default();
    let totp = login.and_then(|l| l.get("totp")).map(|v| dec(Some(v))).filter(|s| !s.is_empty());
    let uri = login
        .and_then(|l| l.get("uris"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|u| u.get("uri"))
        .map(|v| dec(Some(v)))
        .filter(|s| !s.is_empty());

    st.clock += 60;
    let rev = st.clock;
    let id = existing_id.map(str::to_owned).unwrap_or_else(|| format!("created-{}", st.ciphers.len() + 1));
    let record = ServerCipher {
        id: id.clone(),
        name,
        username,
        password,
        uri,
        totp,
        notes,
        favorite: dto.get("favorite").and_then(Value::as_bool).unwrap_or(false),
        folder_id: dto.get("folderId").and_then(Value::as_str).map(str::to_owned),
        is_note: dto.get("type").and_then(Value::as_u64) == Some(2),
        org: false,
        corrupt_name: false,
        revision_secs: rev,
        deleted: false,
    };
    if let Some(target) = existing_id.and_then(|id| st.ciphers.iter_mut().find(|c| c.id == id)) {
        *target = record;
    } else {
        st.ciphers.push(record);
    }
    ("200 OK", json!({ "id": id, "revisionDate": ts(rev).to_rfc3339() }).to_string())
}

fn build_sync_json(st: &ServerState) -> Value {
    let enc_opt = |key: &UserKey, s: &str| -> Option<String> {
        (!s.is_empty()).then(|| key.encrypt_str(s).expect("enc").to_ciphertext())
    };
    let ciphers: Vec<Value> = st
        .ciphers
        .iter()
        .map(|c| {
            let key = if c.org { &st.org_key } else { &st.user_key };
            let name = if c.corrupt_name {
                "bad-enc@@".to_owned()
            } else {
                key.encrypt_str(&c.name).expect("enc name").to_ciphertext()
            };
            let login = if c.is_note {
                Value::Null
            } else {
                let uris = c.uri.as_deref().map(|u| {
                    json!([{ "uri": key.encrypt_str(u).expect("enc uri").to_ciphertext() }])
                });
                json!({
                    "username": enc_opt(key, &c.username),
                    "password": enc_opt(key, &c.password),
                    "totp": c.totp.as_deref().and_then(|t| enc_opt(key, t)),
                    "uris": uris,
                })
            };
            json!({
                "id": c.id,
                "type": if c.is_note { 2 } else { 1 },
                "name": name,
                "notes": enc_opt(key, &c.notes),
                "favorite": c.favorite,
                "folderId": c.folder_id,
                "organizationId": c.org.then_some(ORG_ID),
                "revisionDate": ts(c.revision_secs).to_rfc3339(),
                "deletedDate": c.deleted.then(|| ts(c.revision_secs).to_rfc3339()),
                "login": login,
            })
        })
        .collect();
    json!({
        "profile": { "id": "profile-1", "email": EMAIL },
        "folders": [{
            "id": FOLDER_WORK,
            "name": st.user_key.encrypt_str("工作").expect("enc folder").to_ciphertext()
        }],
        "ciphers": ciphers,
        "organizations": [{ "id": ORG_ID, "key": st.org_key_wrapped }],
        "collections": []
    })
}

fn parse_form(body: &str) -> BTreeMap<String, String> {
    body.split('&')
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((pct_decode(k), pct_decode(v)))
        })
        .collect()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else if b[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn sample_vault() -> Vault {
    Vault {
        accounts: vec![Account {
            id: ACCOUNT_ID.into(),
            label: "Bitwarden Mock".into(),
            kind: AccountKind::Bitwarden {
                server_url: "http://127.0.0.1".into(),
                email: EMAIL.into(),
            },
            color_seed: 0x3B63D6,
            locked: false,
            created_at: ts(1_800_000_000),
            updated_at: ts(1_800_000_000),
            last_sync_at: None,
        }],
        ..Vault::default()
    }
}

struct StaticTwoFactor {
    code: String,
    expect_auth: bool,
}

impl TwoFactorCallback for StaticTwoFactor {
    fn obtain(&self, prompt: &TwoFactorPrompt) -> Result<String, CoreError> {
        if self.expect_auth {
            assert_eq!(prompt.provider, TwoFactorProvider::Authenticator);
        }
        Ok(self.code.clone())
    }
}

fn login_client(
    base_url: &str,
    pw: &str,
    cb: Option<&dyn TwoFactorCallback>,
) -> Result<BitwardenClient, CoreError> {
    let mut client = BitwardenClient::new(base_url)?;
    let kdf = client.prelogin(EMAIL)?;
    client.login_with_password(EMAIL, pw, &kdf, cb)?;
    Ok(client)
}

#[test]
fn e2e_pbkdf2_sync_decrypt_org_and_writeback() {
    let server = MockServer::start(pbkdf2_kdf(), None, default_ciphers());
    let mut client = login_client(&server.base_url(), PASSWORD, None).expect("login");
    let remote = client.sync().expect("sync");
    assert_eq!(remote.items.len(), 3);

    let mut vault = sample_vault();
    let report = apply_sync(&mut vault, ACCOUNT_ID, &remote);
    assert_eq!(report.added, 3);
    assert!(report.conflicts.is_empty());

    let org_item = vault.items.iter().find(|i| i.name == "组织 VPN").expect("org item");
    assert_eq!(org_item.username, "vpn-alice");

    // create_cipher 回环验证服务器端真实解密
    let totp = parse_otpauth(TOTP_URI).expect("totp");
    let new_item = VaultItem {
        id: "local-new".into(),
        account_id: ACCOUNT_ID.into(),
        name: "新建中文条目".into(),
        username: "new@example.com".into(),
        password: SecretString::new("NewP@ss!中文"),
        urls: vec!["https://new.example.com".into()],
        totp: Some(totp.clone()),
        notes: "备注换行\n第二行".into(),
        favorite: true,
        folder_id: None,
        tags: vec![],
        fields: vec![],
        attachments: vec![],
        kind: ItemKind::Login(LoginData {
            app_hint: String::new(),
        }),
        created_at: ts(1_800_000_000),
        updated_at: ts(1_800_000_000),
        password_changed_at: None,
        expires_at: None,
        deleted: false,
        deleted_at: None,
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    };
    let created_id = client.create_cipher(&new_item).expect("create");
    {
        let st = server.state.lock().expect("lock");
        let saved = st.ciphers.iter().find(|c| c.id == created_id).expect("saved");
        assert_eq!(saved.name, "新建中文条目");
        assert_eq!(saved.password, "NewP@ss!中文");
        assert_eq!(saved.totp.as_deref(), Some(to_otpauth_url(&totp).as_str()));
    }

    // update_cipher + trash_cipher 回环
    let mut edited = new_item.clone();
    edited.name = "已更新名称".into();
    client.update_cipher(&created_id, &edited).expect("update");
    assert_eq!(
        server.state.lock().expect("lock").ciphers.iter().find(|c| c.id == created_id).expect("saved").name,
        "已更新名称"
    );
    client.trash_cipher(&created_id).expect("trash");
    assert!(server.state.lock().expect("lock").ciphers.iter().find(|c| c.id == created_id).expect("saved").deleted);
}

#[test]
fn e2e_argon2id_and_dirty_entry_skipped() {
    let mut ciphers = default_ciphers();
    ciphers.push(ServerCipher {
        id: "cipher-corrupt".into(),
        corrupt_name: true,
        ..ciphers[0].clone()
    });
    let server = MockServer::start(argon2_kdf(), None, ciphers);
    let mut client = login_client(&server.base_url(), PASSWORD, None).expect("argon2 login");
    let remote = client.sync().expect("sync");
    assert_eq!(remote.items.len(), 3);
}

#[test]
fn e2e_two_factor_success_and_wrong_code_rejected() {
    let server = MockServer::start(pbkdf2_kdf(), Some("123456"), default_ciphers());
    let ok_cb = StaticTwoFactor {
        code: "123456".into(),
        expect_auth: true,
    };
    assert!(login_client(&server.base_url(), PASSWORD, Some(&ok_cb)).is_ok());

    let bad_cb = StaticTwoFactor {
        code: "000000".into(),
        expect_auth: false,
    };
    assert!(login_client(&server.base_url(), PASSWORD, Some(&bad_cb)).is_err());
}

#[test]
fn e2e_wrong_password_and_weak_kdf_rejected() {
    let server = MockServer::start(pbkdf2_kdf(), None, default_ciphers());
    assert!(login_client(&server.base_url(), "wrong-password", None).is_err());

    server.state.lock().expect("lock").prelogin = PreloginResponse {
        kdf: KdfType::PBKDF2_SHA256.0,
        iterations: 1_000,
        memory: None,
        parallelism: None,
    };
    let err = login_client(&server.base_url(), PASSWORD, None).expect_err("weak kdf");
    assert!(matches!(err, CoreError::Crypto(_) | CoreError::Format(_)));
}

#[test]
fn e2e_conflict_detection_and_three_resolutions() {
    let server = MockServer::start(pbkdf2_kdf(), None, default_ciphers());
    let mut client = login_client(&server.base_url(), PASSWORD, None).expect("login");
    let first = client.sync().expect("first sync");
    let mut vault = sample_vault();
    apply_sync(&mut vault, ACCOUNT_ID, &first);

    let bank_id = vault.items.iter().find(|i| i.name == "银行·社保").expect("bank").id.clone();
    vault.item_mut(&bank_id).expect("bank mut").name = "本地改名".into();
    mark_dirty(&mut vault, &bank_id);

    {
        let mut st = server.state.lock().expect("lock");
        let c = st.ciphers.iter_mut().find(|c| c.id == CIPHER_BANK).expect("cipher");
        c.name = "云端改名".into();
        c.revision_secs += 300;
    }

    let second = client.sync().expect("second sync");
    let report = apply_sync(&mut vault, ACCOUNT_ID, &second);
    assert_eq!(report.conflicts.len(), 1);
    let pair = report.conflicts[0].clone();

    // 分支 1：keep_local
    let v1 = vault.clone();
    assert!(resolve_conflict_keep_local(&v1, &bank_id));
    assert!(v1.sync_state.mappings[&bank_id].dirty);
    assert_eq!(v1.item(&bank_id).expect("item").name, "本地改名");

    // 分支 2：take_remote
    let mut v2 = vault.clone();
    assert!(resolve_conflict_take_remote(&mut v2, &pair));
    assert!(!v2.sync_state.mappings[&bank_id].dirty);
    assert_eq!(v2.item(&bank_id).expect("item").name, "云端改名");

    // 分支 3：keep_both
    let mut v3 = vault;
    let copy_id = resolve_conflict_keep_both(&mut v3, &pair).expect("copy id");
    assert_eq!(v3.item(&bank_id).expect("orig").name, "云端改名");
    assert!(!v3.sync_state.mappings[&bank_id].dirty);
    assert!(v3.item(&copy_id).expect("copy").name.contains("本地冲突副本"));
    assert!(!v3.sync_state.mappings.contains_key(&copy_id));
}

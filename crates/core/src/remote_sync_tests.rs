//! `remote_sync` 与 `remote_sync_s3` 单元测试（含真实临时 `.kvlt` 与回环 mock 服务）。

use super::*;
use std::io::Read as _;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use base64::Engine as _;
use chrono::TimeZone;

use crate::crypto::{KdfParams, VaultCipher};
use crate::model::{
    Account, AccountKind, CustomField, Folder, ItemKind, LoginData, SyncAccountPrefs,
    TotpAlgorithm, TotpConfig, VaultItem,
};
use crate::passkeys::{PasskeyAlg, PasskeyCredential};
use crate::store;

const FAST_KDF: KdfParams = KdfParams { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 };

fn ts(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).expect("有效时间戳")
}

fn make_item(id: &str, name: &str, password: &str) -> VaultItem {
    VaultItem {
        id: id.to_owned(), account_id: "acc-1".to_owned(), name: name.to_owned(),
        username: "alice".to_owned(), password: SecretString::new(password),
        urls: vec!["https://example.com".to_owned()], totp: None, notes: "note".to_owned(),
        tags: vec!["work".to_owned()], fields: vec![], attachments: vec![],
        kind: ItemKind::Login(LoginData::default()), folder_id: Some("f-1".to_owned()),
        favorite: false, deleted: false, deleted_at: None, expires_at: None,
        password_changed_at: None, created_at: ts(1_700_000_000), updated_at: ts(1_700_000_000),
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    }
}

fn make_vault(items: Vec<VaultItem>) -> Vault {
    Vault {
        accounts: vec![Account {
            id: "acc-1".into(), label: "主账户".into(), kind: AccountKind::Local, color_seed: 0,
            locked: false, created_at: ts(1_700_000_000), updated_at: ts(1_700_000_000), last_sync_at: None,
        }],
        folders: vec![Folder { id: "f-1".into(), name: "工作".into(), parent_id: None }],
        items, sends: vec![], sync_state: Default::default(), passkeys: vec![], gen_history: vec![],
        resource_key: None,
    }
}

fn make_passkey(id: &str, sign_count: u32) -> PasskeyCredential {
    PasskeyCredential {
        id: id.into(), raw_id: id.as_bytes().to_vec(), rp_id: "example.com".into(),
        user_name: "alice".into(), user_display_name: "Alice".into(), user_id: vec![1, 2, 3],
        alg: PasskeyAlg::EdDsa, private_key: SecretString::new("c2VlZA=="),
        cose_public_key: vec![0xa0], sign_count, created_at: ts(1_700_000_000),
    }
}

#[test]
fn item_content_hash_sensitive_to_all_fields() {
    let base_item = make_item("i-1", "GitHub", "secret-1");
    let base_hash = item_content_hash(&base_item);
    assert_eq!(base_hash.len(), 64);
    assert_eq!(base_hash, item_content_hash(&base_item));

    let mut non_content = base_item.clone();
    non_content.id = "i-other".into();
    non_content.updated_at = ts(1_800_000_000);
    assert_eq!(item_content_hash(&non_content), base_hash);

    type ItemMutator = (&'static str, Box<dyn Fn(&mut VaultItem)>);
    let mutators: Vec<ItemMutator> = vec![
        ("name", Box::new(|i| i.name = "GitLab".into())),
        ("username", Box::new(|i| i.username = "bob".into())),
        ("password", Box::new(|i| i.password = SecretString::new("secret-2"))),
        ("urls", Box::new(|i| i.urls.push("https://sub.example.com".into()))),
        ("totp", Box::new(|i| {
            i.totp = Some(TotpConfig {
                algorithm: TotpAlgorithm::Sha1, digits: 6, period: 30,
                secret: SecretString::new("JBSWY3DPEHPK3PXP"), issuer: None, account_name: None,
            });
        })),
        ("notes", Box::new(|i| i.notes = "changed".into())),
        ("tags", Box::new(|i| i.tags.push("personal".into()))),
        ("fields", Box::new(|i| i.fields.push(CustomField { label: "pin".into(), value: SecretString::new("1234"), hidden: true, kind: Default::default() }))),
        ("attachments", Box::new(|i| i.attachments.push(crate::model::AttachmentMeta { id: "att-1".into(), name: "a.bin".into(), mime: "application/octet-stream".into(), size_bytes: 3 }))),
        ("custom_icon", Box::new(|i| i.custom_icon = Some("deadbeef".into()))),
        ("kind", Box::new(|i| i.kind = ItemKind::Note)),
        ("folder_id", Box::new(|i| i.folder_id = None)),
        ("favorite", Box::new(|i| i.favorite = true)),
        ("deleted", Box::new(|i| i.deleted = true)),
    ];
    for (field, mutate) in mutators {
        let mut copy = base_item.clone();
        mutate(&mut copy);
        assert_ne!(item_content_hash(&copy), base_hash, "字段 {field} 变更必须改变内容哈希");
    }
}

#[test]
fn merge_vaults_three_way_add_update_delete_and_conflict() {
    let base_unchanged = make_item("same", "Same", "p");
    let base_r_upd = make_item("r-upd", "Old", "p");
    let base_l_upd = make_item("l-upd", "Old", "p");
    let base_conflict = make_item("conflict", "Base", "p0");
    let base_r_del_clean = make_item("r-del-clean", "DropMe", "p");
    let base_r_del_dirty = make_item("r-del-dirty", "KeepMe", "p");
    let base_l_del_clean = make_item("l-del-clean", "DeletedLocally", "p");
    let base_l_del_dirty = make_item("l-del-dirty", "ResurrectMe", "p");
    let base_hashes = snapshot_item_hashes(&make_vault(vec![
        base_unchanged.clone(), base_r_upd.clone(), base_l_upd.clone(), base_conflict.clone(),
        base_r_del_clean.clone(), base_r_del_dirty.clone(), base_l_del_clean.clone(), base_l_del_dirty.clone(),
    ]));

    let mut local_l_upd = base_l_upd.clone();
    local_l_upd.notes = "local edit".into();
    let mut local_conflict = base_conflict.clone();
    local_conflict.password = SecretString::new("local-pw");
    let mut local_r_del_dirty = base_r_del_dirty.clone();
    local_r_del_dirty.notes = "modified locally".into();
    let mut local_no_base = make_item("no-base", "LocalNoBase", "1");
    local_no_base.notes = "A".into();
    let mut local = make_vault(vec![
        base_unchanged.clone(), base_r_upd.clone(), local_l_upd, local_conflict,
        base_r_del_clean, local_r_del_dirty, make_item("l-new", "LocalNew", "lp"), local_no_base,
    ]);
    local.passkeys = vec![make_passkey("pk-keep", 2), make_passkey("pk-tomb", 1)];
    local.sync_state.deleted_passkey_ids.insert("pk-tomb".into());
    local.sync_state.account_prefs.insert("bw".into(), SyncAccountPrefs {
        remember_password: true, auto_sync: true, auto_sync_interval_mins: 10,
        bidirectional: false, saved_password: Some(SecretString::new("keep-me")),
        bw_refresh_token: None,
    });
    local.sync_state.remote_sync = Some(RemoteSyncConfig {
        kind: RemoteSyncKind::Folder, endpoint: "/tmp/keep.kvlt".into(), ..Default::default()
    });

    let mut remote_r_upd = base_r_upd;
    remote_r_upd.notes = "remote edit".into();
    remote_r_upd.tags = vec!["synced".into()];
    let mut remote_conflict = base_conflict;
    remote_conflict.password = SecretString::new("remote-pw");
    remote_conflict.updated_at = ts(1_750_000_000);
    let mut remote_l_del_dirty = base_l_del_dirty;
    remote_l_del_dirty.notes = "remote edited".into();
    let mut remote_no_base = make_item("no-base", "RemoteNoBase", "2");
    remote_no_base.notes = "B".into();
    let mut remote = make_vault(vec![
        base_unchanged, remote_r_upd, base_l_upd, remote_conflict,
        base_l_del_clean, remote_l_del_dirty, make_item("r-new", "RemoteNew", "rp"), remote_no_base,
    ]);
    remote.folders.push(Folder { id: "f-remote".into(), name: "远端文件夹".into(), parent_id: None });
    remote.passkeys = vec![make_passkey("pk-keep", 9), make_passkey("pk-tomb", 99), make_passkey("pk-new", 1)];

    let outcome = merge_vaults(&mut local, &remote, &base_hashes);
    assert_eq!((outcome.added, outcome.updated, outcome.deleted, outcome.conflicts.len()), (2, 1, 1, 2));
    assert!(local.item("l-new").is_some() && local.item("r-new").is_some());
    assert!(local.item("l-del-clean").is_none() && local.item("l-del-dirty").is_some());
    assert!(local.item("r-del-clean").is_some_and(|i| i.deleted));
    assert!(local.item("r-del-dirty").is_some_and(|i| !i.deleted));
    assert_eq!(local.item("r-upd").unwrap().notes, "remote edit");
    assert_eq!(local.item("l-upd").unwrap().notes, "local edit");
    assert_eq!(local.item("conflict").unwrap().password.as_str(), "local-pw");
    let c = outcome.conflicts.iter().find(|c| c.local.id == "conflict").unwrap();
    assert!(c.mapping.dirty && c.mapping.cipher_id == "conflict" && c.remote_revision == ts(1_750_000_000));
    assert!(local.folders.iter().any(|f| f.id == "f-remote"));
    assert_eq!(local.passkeys.iter().find(|p| p.id == "pk-keep").unwrap().sign_count, 9);
    assert!(!local.passkeys.iter().any(|p| p.id == "pk-tomb"));
    assert!(local.passkeys.iter().any(|p| p.id == "pk-new"));
    assert!(local.sync_state.account_prefs.contains_key("bw"));
    assert_eq!(local.sync_state.remote_sync.as_ref().unwrap().endpoint, "/tmp/keep.kvlt");
}

#[test]
fn folder_sync_upload_download_and_divergent_conflict() {
    let dir = tempfile::tempdir().expect("创建临时目录");
    let local_path = dir.path().join("local.kvlt");
    let remote_path = dir.path().join("sync").join("remote.kvlt");
    let pw = "master-pw-123";
    let v0 = make_vault(vec![make_item("item-1", "GitHub", "pw-0")]);
    store::create_with_options(&local_path, pw, &v0, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let mut cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    assert!(test_connection(&RemoteSyncConfig::default()).is_err());
    assert!(test_connection(&cfg).unwrap().contains("尚无文件"));

    let r1 = run_remote_sync(&local_path, pw, &cfg).expect("首次上传");
    assert_eq!(r1.direction, SyncDirection::Uploaded);
    assert!(r1.uploaded && remote_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(&remote_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    cfg = r1.updated_config;
    assert_eq!(run_remote_sync(&local_path, pw, &cfg).unwrap().direction, SyncDirection::UpToDate);

    let mut vr = v0.clone();
    vr.items[0].password = SecretString::new("pw-remote-1");
    store::create_with_options(&remote_path, pw, &vr, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    let r3 = run_remote_sync(&local_path, pw, &cfg).expect("下载同步");
    assert_eq!((r3.direction, r3.updated), (SyncDirection::Downloaded, 1));
    let synced = r3.merged_vault.unwrap();
    assert_eq!(synced.items[0].password.as_str(), "pw-remote-1");
    store::open(&local_path).unwrap().relock(&synced, pw).unwrap();
    cfg = r3.updated_config;
    cfg.last_local_sha256 = Some(sha256_hex(&fs::read(&local_path).unwrap()));

    let mut vl = synced;
    vl.items[0].notes = "local-note".into();
    store::open(&local_path).unwrap().relock(&vl, pw).unwrap();
    let r4 = run_remote_sync(&local_path, pw, &cfg).expect("上传同步");
    assert_eq!(r4.direction, SyncDirection::Uploaded);
    assert!(r4.uploaded);
    cfg = r4.updated_config;

    let mut vl_div = vl.clone();
    vl_div.items[0].password = SecretString::new("pw-local-div");
    store::open(&local_path).unwrap().relock(&vl_div, pw).unwrap();
    let mut vr_div = vl;
    vr_div.items[0].password = SecretString::new("pw-remote-div");
    store::create_with_options(&remote_path, pw, &vr_div, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    let remote_before = fs::read(&remote_path).unwrap();
    let r5 = run_remote_sync(&local_path, pw, &cfg).expect("冲突检测");
    assert_eq!(r5.direction, SyncDirection::Conflict);
    assert!(!r5.uploaded && r5.conflicts.len() == 1);
    assert_eq!(fs::read(&remote_path).unwrap(), remote_before);
}

#[derive(Default)]
struct MockState {
    objects: BTreeMap<String, (Vec<u8>, u64)>,
    parent_ready: bool,
    propfind_405: bool,
    omit_put_etag: bool,
    force_401: bool,
    requests: Vec<(String, String, BTreeMap<String, String>)>,
}

struct MockServer {
    addr: std::net::SocketAddr,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockServer {
    fn start(parent_ready: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("绑定回环端口");
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(MockState { parent_ready, ..Default::default() }));
        let stop = Arc::new(AtomicBool::new(false));
        let (st, sp) = (Arc::clone(&state), Arc::clone(&stop));
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if sp.load(Ordering::SeqCst) { break; }
                if let Ok(mut stream) = incoming { handle_mock_conn(&mut stream, &st); }
            }
        });
        Self { addr, state, stop, handle: Some(handle) }
    }
    fn url(&self, path: &str) -> String { format!("http://{}{path}", self.addr) }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() { let _ = h.join(); }
    }
}

type HttpRequest = (String, String, BTreeMap<String, String>, Vec<u8>);

fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") { break pos; }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.lines();
    let req_line: Vec<_> = lines.next()?.split_whitespace().collect();
    if req_line.len() < 2 { return None; }
    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let len = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
    let body_start = end + 4;
    while buf.len() < body_start + len {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    Some((req_line[0].into(), req_line[1].into(), headers, buf[body_start..buf.len().min(body_start + len)].to_vec()))
}

fn write_http_resp(stream: &mut TcpStream, status: &str, etag: Option<&str>, body: &[u8]) {
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    if let Some(e) = etag { head.push_str(&format!("ETag: {e}\r\n")); }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !body.is_empty() { let _ = stream.write_all(body); }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

fn handle_mock_conn(stream: &mut TcpStream, state: &Arc<Mutex<MockState>>) {
    let Some((method, path, headers, body)) = read_http_request(stream) else { return; };
    let mut st = state.lock().unwrap();
    st.requests.push((method.clone(), path.clone(), headers.clone()));
    if st.force_401 { return write_http_resp(stream, "401 Unauthorized", None, b"denied"); }
    let key = path.split('?').next().unwrap_or(&path).to_owned();
    let cur = st.objects.get(&key).map(|(_, seq)| format!("\"v{seq}\""));
    match method.as_str() {
        "PROPFIND" if st.propfind_405 => write_http_resp(stream, "405 Method Not Allowed", None, b""),
        "PROPFIND" | "HEAD" => write_http_resp(stream, if cur.is_some() { "200 OK" } else { "404 Not Found" }, cur.as_deref(), b""),
        "MKCOL" => { st.parent_ready = true; write_http_resp(stream, "201 Created", None, b""); }
        "GET" => match st.objects.get(&key).map(|(b, _)| b.clone()) {
            Some(bytes) => write_http_resp(stream, "200 OK", cur.as_deref(), &bytes),
            None => write_http_resp(stream, "404 Not Found", None, b""),
        },
        "PUT" if !st.parent_ready => write_http_resp(stream, "404 Not Found", None, b""),
        "PUT" => {
            if headers.get("if-none-match").map(String::as_str) == Some("*") && cur.is_some() {
                return write_http_resp(stream, "412 Precondition Failed", cur.as_deref(), b"");
            }
            if let Some(exp) = headers.get("if-match") && cur.as_deref() != Some(exp.as_str()) {
                return write_http_resp(stream, "412 Precondition Failed", cur.as_deref(), b"");
            }
            let next_seq = st.objects.get(&key).map_or(1, |(_, seq)| seq + 1);
            let next = format!("\"v{next_seq}\"");
            st.objects.insert(key, (body, next_seq));
            write_http_resp(stream, "201 Created", (!st.omit_put_etag).then_some(next.as_str()), b"");
        }
        _ => write_http_resp(stream, "405 Method Not Allowed", None, b""),
    }
}

#[test]
fn webdav_loopback_sync_put_get_and_412_precondition() {
    let server = MockServer::start(false);
    let dir = tempfile::tempdir().unwrap();
    let local_path = dir.path().join("vault.kvlt");
    let pw = "dav-master";
    store::create_with_options(&local_path, pw, &make_vault(vec![make_item("1", "Mail", "p1")]), VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    let secret = "super-secret-dav-pw";
    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::WebDav, endpoint: server.url("/dav/nested/vault.kvlt"),
        username: "user".into(), password: Some(SecretString::new(secret)), ..Default::default()
    };
    assert!(test_connection(&cfg).unwrap().contains("尚无文件"));
    let r1 = run_remote_sync(&local_path, pw, &cfg).expect("首次 WebDAV 上传");
    assert_eq!(r1.direction, SyncDirection::Uploaded);
    assert_eq!(r1.updated_config.last_etag.as_deref(), Some("\"v1\""));
    let expected_auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("user:{secret}")));
    {
        let st = server.state.lock().unwrap();
        assert!(st.requests.iter().any(|(m, _, _)| m == "MKCOL"));
        assert!(st.requests.iter().all(|(_, _, h)| h.get("authorization").map(String::as_str) == Some(expected_auth.as_str())));
    }
    let cfg = r1.updated_config;
    assert_eq!(run_remote_sync(&local_path, pw, &cfg).unwrap().direction, SyncDirection::UpToDate);

    server.state.lock().unwrap().omit_put_etag = true;
    let url = validate_http_url(&cfg.endpoint, "WebDAV").unwrap();
    let (client, bytes) = (build_http_client(HTTP_TIMEOUT_SECS, false).unwrap(), fs::read(&local_path).unwrap());
    assert_eq!(webdav_put(&client, &url, &cfg, &bytes, Some("\"v1\"")).unwrap().as_deref(), Some("\"v2\""));
    server.state.lock().unwrap().objects.get_mut("/dav/nested/vault.kvlt").unwrap().1 = 9;
    let err = webdav_put(&client, &url, &cfg, &bytes, Some("\"v2\"")).unwrap_err();
    assert!(err.to_string().contains("412"), "实际错误: {err}");

    server.state.lock().unwrap().propfind_405 = true;
    assert!(test_connection(&cfg).unwrap().contains("已存在"));
    server.state.lock().unwrap().force_401 = true;
    let auth_err = test_connection(&cfg).unwrap_err().to_string();
    assert!(!auth_err.contains(secret), "错误消息泄露密码: {auth_err}");
}

#[test]
fn s3_sigv4_canonical_signing_deterministic_and_headers() {
    let url = url::Url::parse("https://s3.example.com/my-bucket/key%20vault+1.kvlt?z=1&a=hi%202").unwrap();
    let now = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
    assert_eq!(s3::encode_canonical_uri(url.path()), "/my-bucket/key%20vault%2B1.kvlt");
    assert_eq!(s3::encode_canonical_query(&url), "a=hi%202&z=1");
    let sig_a = s3::sign_request("GET", &url, "", "AKIDTEST", "SECRETKEY", b"", &[], now).unwrap();
    let sig_b = s3::sign_request("GET", &url, "us-east-1", "AKIDTEST", "SECRETKEY", b"", &[], now).unwrap();
    assert_eq!(sig_a, sig_b);
    assert_eq!(sig_a.amz_date, "20260102T030405Z");
    assert_eq!(sig_a.payload_hash, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert!(sig_a.authorization.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIDTEST/20260102/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
    ));
    let sig_put = s3::sign_request(
        "PUT", &url, "auto", "AKIDTEST", "SECRETKEY", b"payload",
        &[("content-type", "application/octet-stream"), ("if-match", "\"v1\"")], now,
    ).unwrap();
    assert!(sig_put.authorization.contains("Credential=AKIDTEST/20260102/auto/s3/aws4_request"));
    assert!(sig_put.authorization.contains("SignedHeaders=content-type;host;if-match;x-amz-content-sha256;x-amz-date"));
    assert_ne!(sig_put.payload_hash, sig_a.payload_hash);
}

#[test]
fn s3_loopback_sync_headers_and_412_conflict() {
    let server = MockServer::start(true);
    let dir = tempfile::tempdir().unwrap();
    let local_path = dir.path().join("vault.kvlt");
    let pw = "s3-master";
    store::create_with_options(&local_path, pw, &make_vault(vec![make_item("1", "Cloud", "p1")]), VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    let sk = "very-secret-s3-access-key";
    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::S3, endpoint: server.url("/bucket/vault.kvlt"),
        username: "AKIAEXAMPLE".into(), password: Some(SecretString::new(sk)), region: "auto".into(),
        ..Default::default()
    };
    assert!(test_connection(&cfg).unwrap().contains("尚无文件"));
    let r1 = run_remote_sync(&local_path, pw, &cfg).expect("首次 S3 上传");
    assert_eq!((r1.direction, r1.updated_config.last_etag.as_deref()), (SyncDirection::Uploaded, Some("\"v1\"")));
    assert!(test_connection(&r1.updated_config).unwrap().contains("已存在"));

    let st_reqs = server.state.lock().unwrap().requests.clone();
    for m in ["HEAD", "GET", "PUT"] { assert!(st_reqs.iter().any(|(rm, _, _)| rm == m)); }
    for (_, _, h) in &st_reqs {
        assert!(h.get("authorization").map(String::as_str).unwrap_or("").starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/"));
        assert!(h.contains_key("x-amz-content-sha256") && h.contains_key("x-amz-date"));
    }

    let url = validate_http_url(&cfg.endpoint, "S3").unwrap();
    let (client, bytes) = (build_http_client(HTTP_TIMEOUT_SECS, false).unwrap(), fs::read(&local_path).unwrap());
    server.state.lock().unwrap().objects.get_mut("/bucket/vault.kvlt").unwrap().1 = 5;
    let err = s3::s3_put(&client, &url, &cfg, &bytes, Some("\"v1\"")).unwrap_err().to_string();
    assert!(err.contains("412") && !err.contains(sk), "实际错误: {err}");
    server.state.lock().unwrap().force_401 = true;
    assert!(!test_connection(&cfg).unwrap_err().to_string().contains(sk));
}

#[test]
fn folder_put_cas_rejects_initial_upload_race() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("remote.kvlt");
    fs::write(&target, b"existing-from-device-a").unwrap();
    let err = folder_put_cas(&target, b"race-from-device-b", None).unwrap_err();
    assert!(err.to_string().contains("CAS"), "实际错误: {err}");
    assert_eq!(fs::read(&target).unwrap(), b"existing-from-device-a");
}

#[test]
fn folder_put_cas_rejects_stale_etag_and_preserves_remote() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("remote.kvlt");
    let v1 = b"version-1";
    let v2 = b"version-2-from-device-a";
    let sha1 = folder_put_cas(&target, v1, None).unwrap().unwrap();
    assert_eq!(sha1, sha256_hex(v1));
    // 设备 A 在设备 B GET 之后更新了远端文件。
    let sha2 = folder_put_cas(&target, v2, Some(&sha1)).unwrap().unwrap();
    assert_eq!(sha2, sha256_hex(v2));
    // 设备 B 持过期 sha1 覆盖写必须被拒，远端保留 v2。
    let err = folder_put_cas(&target, b"stale-from-device-b", Some(&sha1)).unwrap_err();
    assert!(err.to_string().contains("CAS"), "实际错误: {err}");
    assert_eq!(fs::read(&target).unwrap(), v2);
}

#[test]
fn folder_put_cas_succeeds_with_matching_etag_and_run_remote_sync_tracks_sha() {
    let dir = tempfile::tempdir().unwrap();
    let local_path = dir.path().join("local.kvlt");
    let remote_path = dir.path().join("sync").join("vault.kvlt");
    let pw = "folder-cas-pw";
    store::create_with_options(
        &local_path,
        pw,
        &make_vault(vec![make_item("1", "Notes", "secret")]),
        VaultCipher::XChaCha20Poly1305,
        FAST_KDF,
    )
    .unwrap();
    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let r1 = run_remote_sync(&local_path, pw, &cfg).expect("首次文件夹上传");
    assert_eq!(r1.direction, SyncDirection::Uploaded);
    let expected_sha = sha256_hex(&fs::read(&remote_path).unwrap());
    assert_eq!(r1.updated_config.last_etag.as_deref(), Some(expected_sha.as_str()));

    let updated = b"version-2-cas-ok";
    let new_sha = folder_put_cas(&remote_path, updated, Some(&expected_sha))
        .unwrap()
        .unwrap();
    assert_eq!(new_sha, sha256_hex(updated));
    assert_eq!(fs::read(&remote_path).unwrap(), updated);
}

#[test]
fn webdav_and_s3_sync_respack_upload_head_fast_path_and_pull() {
    for (kind, base_path) in [
        (RemoteSyncKind::WebDav, "/dav/team/vault.kvlt"),
        (RemoteSyncKind::S3, "/bucket/team/vault.kvlt"),
    ] {
        let server = MockServer::start(kind == RemoteSyncKind::S3);
        let dev_a = tempfile::tempdir().unwrap();
        let dev_b = tempfile::tempdir().unwrap();
        let pw = "respack-sync-pw";
        let vp_a = dev_a.path().join("vault.kvlt");
        let vp_b = dev_b.path().join("vault.kvlt");

        let mut vault = make_vault(vec![make_item("item-1", "Docs", "pw")]);
        let (res_key, _) = vault.ensure_resource_key();
        let pack_a = crate::respack::ResPack::open_or_create(&crate::respack::respack_path(&vp_a), *res_key).unwrap();
        let att = crate::attachments::upload_pack(&pack_a, 1024 * 1024, "secret.txt", "text/plain", b"top-secret-att").unwrap();
        let icon_id = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        pack_a.put(&format!("{}{icon_id}", crate::respack::NS_CUSTOM_ICONS), b"png-icon").unwrap();
        vault.items[0].attachments.push(att.clone());
        vault.items[0].custom_icon = Some(icon_id.to_owned());
        store::create_with_options(&vp_a, pw, &vault, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

        let cfg = RemoteSyncConfig {
            kind,
            endpoint: server.url(base_path),
            username: "ak-user".into(),
            password: Some(SecretString::new("sk-pass")),
            region: "auto".into(),
            sync_resources: true,
            ..Default::default()
        };

        // 1. 设备 A 首次上传主库与资源库。
        let r1 = run_remote_sync_with_respack(&vp_a, pw, &cfg, Some(&pack_a)).unwrap();
        assert_eq!(r1.direction, SyncDirection::Uploaded);
        assert_eq!(r1.respack.state, respack_sync::ResPackSyncState::Uploaded);
        let res_path = base_path.replace(".kvlt", ".kvres");
        assert!(server.state.lock().unwrap().objects.contains_key(&res_path));

        // 2. 设备 A 二次同步命中 HEAD + ETag 0 字节快路径，不发 .kvres GET。
        server.state.lock().unwrap().requests.clear();
        let r2 = run_remote_sync_with_respack(&vp_a, pw, &r1.updated_config, Some(&pack_a)).unwrap();
        assert_eq!(r2.direction, SyncDirection::UpToDate);
        assert_eq!(r2.respack.state, respack_sync::ResPackSyncState::UpToDate);
        {
            let reqs = server.state.lock().unwrap().requests.clone();
            assert!(!reqs.iter().any(|(m, p, _)| m == "GET" && p.starts_with(&res_path)), "应命中 HEAD 快路径跳过 GET: {reqs:?}");
            assert!(reqs.iter().any(|(m, p, _)| (m == "HEAD" || m == "PROPFIND") && p.starts_with(&res_path)));
        }

        // 3. 全新设备 B 拉取主库与资源库并成功解密附件与图标。
        store::create_with_options(&vp_b, pw, &make_vault(vec![]), VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
        let r3 = run_remote_sync_with_respack(&vp_b, pw, &cfg, None).unwrap();
        assert_eq!(r3.respack.state, respack_sync::ResPackSyncState::Downloaded);
        let pulled_key = r3.respack.final_resource_key.expect("应返回资源密钥");
        let pack_b = crate::respack::ResPack::open_or_create(&crate::respack::respack_path(&vp_b), *pulled_key).unwrap();
        assert_eq!(
            pack_b.get(&format!("{}{}", crate::respack::NS_ATTACHMENTS, att.id)).unwrap().as_deref(),
            Some(b"top-secret-att".as_slice())
        );
        assert_eq!(
            pack_b.get(&format!("{}{icon_id}", crate::respack::NS_CUSTOM_ICONS)).unwrap().as_deref(),
            Some(b"png-icon".as_slice())
        );

        // 4. sync_resources = false 时跳过 .kvres。
        let mut no_res_cfg = r2.updated_config;
        no_res_cfg.sync_resources = false;
        let r4 = run_remote_sync_with_respack(&vp_a, pw, &no_res_cfg, Some(&pack_a)).unwrap();
        assert_eq!(r4.respack.state, respack_sync::ResPackSyncState::Skipped);
    }
}

#[test]
fn folder_sync_merges_respacks_with_distinct_keys_and_prunes_purged_attachment() {
    let dir = tempfile::tempdir().unwrap();
    let remote_dir = dir.path().join("sync");
    let vp_a = dir.path().join("a.kvlt");
    let vp_b = dir.path().join("b.kvlt");
    let remote_vp = remote_dir.join("vault.kvlt");
    let pw = "merge-res-pw";

    let mut va = make_vault(vec![make_item("item-1", "Shared", "p0")]);
    let (ka, _) = va.ensure_resource_key();
    let pack_a = crate::respack::ResPack::open_or_create(&crate::respack::respack_path(&vp_a), *ka).unwrap();
    let att_a = crate::attachments::upload_pack(&pack_a, 1024 * 1024, "a.txt", "text/plain", b"from-a").unwrap();
    va.items[0].attachments.push(att_a.clone());
    store::create_with_options(&vp_a, pw, &va, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_vp.to_string_lossy().into_owned(),
        sync_resources: true,
        ..Default::default()
    };
    let r_a1 = run_remote_sync_with_respack(&vp_a, pw, &cfg, Some(&pack_a)).unwrap();
    assert_eq!(r_a1.respack.state, respack_sync::ResPackSyncState::Uploaded);

    // 设备 B 独立生成不同的 resource_key 与新条目附件。
    let mut vb = make_vault(vec![make_item("item-2", "OnlyB", "pb")]);
    let (kb, _) = vb.ensure_resource_key();
    assert_ne!(ka, kb);
    let pack_b = crate::respack::ResPack::open_or_create(&crate::respack::respack_path(&vp_b), *kb).unwrap();
    let att_b = crate::attachments::upload_pack(&pack_b, 1024 * 1024, "b.txt", "text/plain", b"from-b").unwrap();
    vb.items[0].attachments.push(att_b.clone());
    store::create_with_options(&vp_b, pw, &vb, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let r_b = run_remote_sync_with_respack(&vp_b, pw, &cfg, Some(&pack_b)).unwrap();
    assert_eq!(r_b.direction, SyncDirection::Merged);
    assert_eq!(r_b.respack.state, respack_sync::ResPackSyncState::Merged);
    assert_eq!(r_b.respack.final_resource_key.as_deref(), Some(&*ka), "应收敛到远端密钥 ka");
    assert_eq!(
        pack_b.get(&format!("{}{}", crate::respack::NS_ATTACHMENTS, att_a.id)).unwrap().as_deref(),
        Some(b"from-a".as_slice())
    );
    assert_eq!(
        pack_b.get(&format!("{}{}", crate::respack::NS_ATTACHMENTS, att_b.id)).unwrap().as_deref(),
        Some(b"from-b".as_slice())
    );

    // 彻底删除 item-2 后再同步，孤儿附件 att_b 应被自动裁剪而 att_a 保留。
    let mut merged_v = r_b.merged_vault.unwrap();
    merged_v.items.retain(|i| i.id != "item-2");
    store::open(&vp_b).unwrap().relock(&merged_v, pw).unwrap();
    let r_b2 = run_remote_sync_with_respack(&vp_b, pw, &r_b.updated_config, Some(&pack_b)).unwrap();
    assert_eq!(r_b2.respack.state, respack_sync::ResPackSyncState::Merged);
    assert_eq!(pack_b.get(&format!("{}{}", crate::respack::NS_ATTACHMENTS, att_b.id)).unwrap(), None);
    assert_eq!(
        pack_b.get(&format!("{}{}", crate::respack::NS_ATTACHMENTS, att_a.id)).unwrap().as_deref(),
        Some(b"from-a".as_slice())
    );
}

#[test]
fn uptodate_resamples_legacy_base_item_hashes_preventing_conflict_storm() {
    let dir = tempfile::tempdir().unwrap();
    let local_path = dir.path().join("local.kvlt");
    let remote_path = dir.path().join("remote.kvlt");
    let pw = "legacy-hash-pw";

    let v0 = make_vault(vec![
        make_item("keep-edit", "KeepEdit", "pw-0"),
        make_item("del-remote", "DelRemote", "pw-del"),
    ]);
    store::create_with_options(&local_path, pw, &v0, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    fs::copy(&local_path, &remote_path).unwrap();
    let same_sha = sha256_hex(&fs::read(&local_path).unwrap());

    // 模拟老版本保存的旧哈希基线（与当前 CanonicalItemContent 哈希完全不同）。
    let mut legacy_base = BTreeMap::new();
    legacy_base.insert("keep-edit".to_owned(), "0".repeat(64));
    legacy_base.insert("del-remote".to_owned(), "1".repeat(64));
    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_path.to_string_lossy().into_owned(),
        last_local_sha256: Some(same_sha.clone()),
        last_remote_sha256: Some(same_sha.clone()),
        last_etag: Some(same_sha),
        base_item_hashes: legacy_base,
        sync_resources: false,
        ..Default::default()
    };

    // 1. UpToDate 同步必须无条件重采样为当前内容哈希。
    let r1 = run_remote_sync(&local_path, pw, &cfg).unwrap();
    assert_eq!(r1.direction, SyncDirection::UpToDate);
    assert_eq!(r1.updated_config.base_item_hashes, snapshot_item_hashes(&v0));

    // 2. 随后远端修改 keep-edit 并删除 del-remote，本地新增 local-new；不得误报冲突或复活已删项。
    let mut vr = v0.clone();
    vr.items[0].password = SecretString::new("pw-remote-new");
    vr.items.retain(|i| i.id != "del-remote");
    store::create_with_options(&remote_path, pw, &vr, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let mut vl = v0;
    vl.items.push(make_item("local-new", "LocalNew", "pw-local"));
    store::create_with_options(&local_path, pw, &vl, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let r2 = run_remote_sync(&local_path, pw, &r1.updated_config).unwrap();
    assert_eq!(r2.direction, SyncDirection::Merged);
    assert!(r2.conflicts.is_empty(), "升级重采样后不得触发冲突风暴: {:?}", r2.conflicts);
    let merged = r2.merged_vault.unwrap();
    let keep = merged.items.iter().find(|i| i.id == "keep-edit").unwrap();
    assert_eq!(keep.password.as_str(), "pw-remote-new");
    let del = merged.items.iter().find(|i| i.id == "del-remote").unwrap();
    assert!(del.deleted, "远端已删条目不得复活");
    assert!(merged.items.iter().any(|i| i.id == "local-new"));
}

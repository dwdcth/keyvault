//! `remote_sync_respack` 回归测试套件（覆盖审查全部 P0 / P1 / P2 场景）。

use super::*;
use std::io::{Cursor, Write as _};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::attachments;
use crate::crypto::{KdfParams, VaultCipher};
use crate::model::{
    Account, AccountKind, ItemKind, LoginData, RemoteSyncConfig, RemoteSyncKind, SecretString,
    Vault, VaultItem,
};
use crate::remote_sync::{SyncDirection, run_remote_sync_with_respack};
use crate::store;

const FAST_KDF: KdfParams = KdfParams { m_kib: 8 * 1024, t_cost: 1, p_cost: 1 };

fn make_item(id: &str, name: &str) -> VaultItem {
    let now = Utc::now();
    VaultItem {
        id: id.to_owned(), account_id: "acc-1".to_owned(), name: name.to_owned(),
        username: "u".to_owned(), password: SecretString::new("p"), urls: vec![], totp: None,
        notes: String::new(), tags: vec![], fields: vec![], attachments: vec![],
        kind: ItemKind::Login(LoginData::default()), folder_id: None, favorite: false,
        deleted: false, deleted_at: None, expires_at: None, password_changed_at: None,
        created_at: now, updated_at: now, reprompt: false, archived_at: None,
        password_history: Vec::new(), uri_match_modes: Default::default(), custom_icon: None,
    }
}

fn make_vault(items: Vec<VaultItem>) -> Vault {
    let now = Utc::now();
    Vault {
        accounts: vec![Account {
            id: "acc-1".into(), label: "主账户".into(), kind: AccountKind::Local, color_seed: 0,
            locked: false, created_at: now, updated_at: now, last_sync_at: None,
        }],
        folders: vec![], items, sends: vec![], sync_state: Default::default(),
        passkeys: vec![], gen_history: vec![], resource_key: None,
    }
}

#[test]
fn derives_respack_endpoints_across_backends() {
    assert_eq!(respack_endpoint(RemoteSyncKind::Folder, "/sync/vault.kvlt").unwrap(), "/sync/vault.kvres");
    assert_eq!(
        respack_endpoint(RemoteSyncKind::WebDav, "https://dav.example.com/dir/vault.kvlt?a=1").unwrap(),
        "https://dav.example.com/dir/vault.kvres?a=1"
    );
    assert_eq!(
        respack_endpoint(RemoteSyncKind::S3, "https://s3.example.com/bkt/custom.KVLT").unwrap(),
        "https://s3.example.com/bkt/custom.kvres"
    );
    assert_eq!(
        respack_endpoint(RemoteSyncKind::S3, "https://s3.example.com/bkt/myvault").unwrap(),
        "https://s3.example.com/bkt/myvault.kvres"
    );
}

#[test]
fn extract_propfind_etag_handles_namespaces_and_entities() {
    let xml = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:propstat><d:prop><d:getetagfoo>&quot;wrong&quot;</d:getetagfoo><D:getetag>&quot;abc-123&quot;</D:getetag></d:prop></d:propstat></d:response></d:multistatus>"#;
    assert_eq!(extract_propfind_etag(xml).as_deref(), Some("\"abc-123\""));
    assert_eq!(extract_propfind_etag("<prop><getetag>\"plain\"</getetag></prop>").as_deref(), Some("\"plain\""));
    assert_eq!(extract_propfind_etag("<prop><d:getetag/></prop>"), None);
}

#[test]
fn is_cas_conflict_matches_only_structured_conflict_variant() {
    assert!(is_cas_conflict(&CoreError::Conflict("412".into())));
    assert!(!is_cas_conflict(&CoreError::Other("/tmp/path-412/file.kvres".into())));
    assert!(!is_cas_conflict(&CoreError::Other("CAS 冲突".into())));
}

#[test]
fn size_caps_and_https_only_client_enforce_safety() {
    let cfg = RemoteSyncConfig::default();
    let ok = read_capped_bytes(Cursor::new(b"hello".to_vec()), None, 10, "read", &cfg).unwrap();
    assert_eq!(ok, b"hello");
    // 无 Content-Length 的超限流必须在超过上限时拒绝。
    let err = read_capped_bytes(Cursor::new(vec![0u8; 2048]), None, 1024, "read", &cfg).unwrap_err();
    assert!(err.to_string().contains("上限"), "实际错误: {err}");
    // 上传对称校验拒收超限负载。
    let up_err = check_upload_size_cap(&vec![0u8; 1025], 1024).unwrap_err();
    assert!(up_err.to_string().contains("上限"), "实际错误: {up_err}");
    // https_only 客户端拒绝明文 http 请求（防 https -> http 重定向降级）。
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = build_http_client(5, true).unwrap();
    let req_err = client.get(format!("http://{addr}/vault.kvres")).send().unwrap_err();
    assert!(!req_err.to_string().is_empty());
}

#[test]
fn key_convergence_when_remote_has_no_respack_reencrypts_and_decrypts_across_devices() {
    // P0-2：A 仅有 .kvlt (KA)，B 独立建库有 .kvlt (KB) + .kvres (KB)；B 同步后远端 .kvres 必须用 KA 重加密。
    let dir = tempfile::tempdir().unwrap();
    let remote_vp = dir.path().join("sync/vault.kvlt");
    let vp_a = dir.path().join("a.kvlt");
    let vp_b = dir.path().join("b.kvlt");
    let pw = "conv-no-remote-res";

    let mut va = make_vault(vec![make_item("a-1", "FromA")]);
    let (ka, _) = va.ensure_resource_key();
    store::create_with_options(&vp_a, pw, &va, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_vp.to_string_lossy().into_owned(),
        sync_resources: true,
        ..Default::default()
    };
    let r_a1 = run_remote_sync_with_respack(&vp_a, pw, &cfg, None).unwrap();
    assert_eq!(r_a1.direction, SyncDirection::Uploaded);
    assert!(!respack::respack_path(&remote_vp).exists());

    let mut vb = make_vault(vec![make_item("b-1", "FromB")]);
    let (kb, _) = vb.ensure_resource_key();
    assert_ne!(*ka, *kb);
    let pack_b = ResPack::open_or_create(&respack::respack_path(&vp_b), *kb).unwrap();
    let att_b = attachments::upload_pack(&pack_b, 1024 * 1024, "b.txt", "text/plain", b"secret-from-b").unwrap();
    vb.items[0].attachments.push(att_b.clone());
    store::create_with_options(&vp_b, pw, &vb, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let r_b = run_remote_sync_with_respack(&vp_b, pw, &cfg, Some(&pack_b)).unwrap();
    assert_eq!(r_b.direction, SyncDirection::Merged);
    assert_eq!(r_b.respack.warning, None);
    assert_eq!(r_b.respack.state, ResPackSyncState::Merged);
    assert_eq!(r_b.respack.final_resource_key.as_deref(), Some(&*ka));

    // 本地 .kvlt 持久化后重新打开的 pack_b 与远端 .kvres 都必须能用 KA 解密。
    let merged_vb = r_b.merged_vault.unwrap();
    assert_eq!(merged_vb.resource_key_bytes().as_deref(), Some(&*ka));
    let remote_pack = ResPack::open_or_create(&respack::respack_path(&remote_vp), *ka).unwrap();
    let vpath = format!("{NS_ATTACHMENTS}{}", att_b.id);
    assert_eq!(remote_pack.get(&vpath).unwrap().as_deref(), Some(b"secret-from-b".as_slice()));
    assert_eq!(pack_b.get(&vpath).unwrap().as_deref(), Some(b"secret-from-b".as_slice()));
}

#[test]
fn concurrent_write_during_sync_is_preserved_without_silent_overwrite() {
    // P0-1 & 新 P2-1：active_pack=Some 与 None 两条安装路径均必须校验快照 SHA / session_gen。
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("vault.kvlt");
    let mut v = make_vault(vec![make_item("i1", "Item")]);
    let (k, _) = v.ensure_resource_key();
    let pack = ResPack::open_or_create(&respack::respack_path(&vp), *k).unwrap();
    let att_old = attachments::upload_pack(&pack, 1024 * 1024, "old.txt", "text/plain", b"old").unwrap();
    v.items[0].attachments.push(att_old);
    let snap = pack.snapshot_capped(MAX_REMOTE_RESPACK_BYTES).unwrap();
    let snap_sha = respack::sha256_file(pack.path()).unwrap();
    let new_att = attachments::upload_pack(&pack, 1024 * 1024, "new.txt", "text/plain", b"keep-me").unwrap();
    let live_bytes = fs::read(pack.path()).unwrap();
    let session_gen = AtomicU64::new(7);

    // 1. active_pack=Some：write_seq / SHA 不匹配拒绝覆盖。
    let err = install_local_respack(
        pack.path(),
        Some(&pack),
        &live_bytes,
        &k,
        InstallGuard {
            expected_sha: Some(snap_sha.as_str()),
            expected_epoch: snap.epoch,
            expected_write_seq: snap.write_seq,
            session_gen: Some((&session_gen, 7)),
        },
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Conflict(_)));
    assert_eq!(
        pack.get(&format!("{NS_ATTACHMENTS}{}", new_att.id)).unwrap().as_deref(),
        Some(b"keep-me".as_slice())
    );

    // 2. active_pack=None：磁盘 SHA 变更拒绝覆盖。
    let err_disk = install_local_respack(
        pack.path(),
        None,
        &live_bytes,
        &k,
        InstallGuard {
            expected_sha: Some(snap_sha.as_str()),
            expected_epoch: 0,
            expected_write_seq: 0,
            session_gen: Some((&session_gen, 7)),
        },
    )
    .unwrap_err();
    assert!(matches!(err_disk, CoreError::Conflict(_)));

    // 3. active_pack=None：session_gen 已变更即使 SHA 匹配也拒绝覆盖。
    let fresh_sha = respack::sha256_file(pack.path()).unwrap();
    session_gen.store(8, Ordering::Release);
    let err_gen = install_local_respack(
        pack.path(),
        None,
        &live_bytes,
        &k,
        InstallGuard {
            expected_sha: Some(fresh_sha.as_str()),
            expected_epoch: 0,
            expected_write_seq: 0,
            session_gen: Some((&session_gen, 7)),
        },
    )
    .unwrap_err();
    assert!(matches!(err_gen, CoreError::Conflict(_)));
}

struct CasMockState {
    objects: BTreeMap<String, (Vec<u8>, u64)>,
    fail_put_412_once: bool,
    return_501_on_if_none_match: bool,
    injected_on_412: Option<(String, Vec<u8>)>,
    res_puts: usize,
    saw_if_none_match: bool,
}

struct CasMockServer {
    addr: std::net::SocketAddr,
    state: Arc<Mutex<CasMockState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl CasMockServer {
    fn start(fail_put_412_once: bool, injected: Option<(String, Vec<u8>)>) -> Self {
        Self::start_opts(fail_put_412_once, false, injected)
    }

    fn start_opts(
        fail_put_412_once: bool,
        return_501_on_if_none_match: bool,
        injected: Option<(String, Vec<u8>)>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(CasMockState {
            objects: BTreeMap::new(),
            fail_put_412_once,
            return_501_on_if_none_match,
            injected_on_412: injected,
            res_puts: 0,
            saw_if_none_match: false,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (st, sp) = (Arc::clone(&state), Arc::clone(&stop));
        let handle = thread::spawn(move || {
            for inc in listener.incoming() {
                if sp.load(Ordering::SeqCst) { break; }
                let Ok(mut stream) = inc else { continue };
                let Some((method, path, headers, body)) = read_req(&mut stream) else { continue };
                let mut s = st.lock().unwrap();
                let key = path.split('?').next().unwrap_or(&path).to_owned();
                let cur = s.objects.get(&key).map(|(_, seq)| format!("\"v{seq}\""));
                match method.as_str() {
                    "HEAD" | "PROPFIND" => write_resp(&mut stream, if cur.is_some() { "200 OK" } else { "404 Not Found" }, cur.as_deref(), b""),
                    "GET" => match s.objects.get(&key).map(|(b, _)| b.clone()) {
                        Some(b) => write_resp(&mut stream, "200 OK", cur.as_deref(), &b),
                        None => write_resp(&mut stream, "404 Not Found", None, b""),
                    },
                    "PUT" => {
                        let has_inm = headers.get("if-none-match").map(String::as_str) == Some("*");
                        if has_inm {
                            s.saw_if_none_match = true;
                            if s.return_501_on_if_none_match {
                                write_resp(&mut stream, "501 Not Implemented", None, b"");
                                continue;
                            }
                            if cur.is_some() {
                                write_resp(&mut stream, "412 Precondition Failed", cur.as_deref(), b"");
                                continue;
                            }
                        }
                        if key.ends_with(".kvres") {
                            s.res_puts += 1;
                            if s.fail_put_412_once {
                                s.fail_put_412_once = false;
                                if let Some((inj_key, inj_bytes)) = s.injected_on_412.take() {
                                    let seq = s.objects.get(&inj_key).map_or(1, |(_, n)| n + 1);
                                    s.objects.insert(inj_key, (inj_bytes, seq));
                                }
                                write_resp(&mut stream, "412 Precondition Failed", None, b"");
                                continue;
                            }
                        }
                        let seq = s.objects.get(&key).map_or(1, |(_, n)| n + 1);
                        let etag = format!("\"v{seq}\"");
                        s.objects.insert(key, (body, seq));
                        write_resp(&mut stream, "201 Created", Some(&etag), b"");
                    }
                    _ => write_resp(&mut stream, "405 Method Not Allowed", None, b""),
                }
            }
        });
        Self { addr, state, stop, handle: Some(handle) }
    }
    fn url(&self, p: &str) -> String { format!("http://{}{p}", self.addr) }
}

impl Drop for CasMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() { let _ = h.join(); }
    }
}

type MockHttpReq = (String, String, BTreeMap<String, String>, Vec<u8>);

fn read_req(stream: &mut TcpStream) -> Option<MockHttpReq> {
    use std::io::Read as _;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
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

fn write_resp(stream: &mut TcpStream, status: &str, etag: Option<&str>, body: &[u8]) {
    let mut head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    if let Some(e) = etag { head.push_str(&format!("ETag: {e}\r\n")); }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    if !body.is_empty() { let _ = stream.write_all(body); }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

#[test]
fn respack_put_retries_once_on_412_cas_conflict_and_converges() {
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("vault.kvlt");
    let other_path = dir.path().join("other.kvres");
    let pw = "cas-retry-pw";

    let mut v = make_vault(vec![make_item("i1", "One")]);
    let (k, _) = v.ensure_resource_key();
    let pack = ResPack::open_or_create(&respack::respack_path(&vp), *k).unwrap();
    let att_local = attachments::upload_pack(&pack, 1024 * 1024, "l.txt", "text/plain", b"local-data").unwrap();
    v.items[0].attachments.push(att_local.clone());
    let other_pack = ResPack::open_or_create(&other_path, *k).unwrap();
    let att_remote = attachments::upload_pack(&other_pack, 1024 * 1024, "r.txt", "text/plain", b"remote-data").unwrap();
    v.items[0].attachments.push(att_remote.clone());
    store::create_with_options(&vp, pw, &v, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let server = CasMockServer::start(true, Some(("/dav/vault.kvres".into(), fs::read(&other_path).unwrap())));
    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::WebDav,
        endpoint: server.url("/dav/vault.kvlt"),
        username: "u".into(),
        password: Some(SecretString::new("p")),
        sync_resources: true,
        ..Default::default()
    };
    let rep = run_remote_sync_with_respack(&vp, pw, &cfg, Some(&pack)).unwrap();
    assert_eq!(rep.respack.warning, None);
    assert_eq!(rep.respack.state, ResPackSyncState::Merged);
    assert_eq!(server.state.lock().unwrap().res_puts, 2, "412 后必须恰好重试 1 次");
    assert_eq!(pack.get(&format!("{NS_ATTACHMENTS}{}", att_local.id)).unwrap().as_deref(), Some(b"local-data".as_slice()));
    assert_eq!(pack.get(&format!("{NS_ATTACHMENTS}{}", att_remote.id)).unwrap().as_deref(), Some(b"remote-data".as_slice()));
}

#[test]
fn corrupt_remote_respack_warns_without_rolling_back_vault_and_heals_corrupt_local() {
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("vault.kvlt");
    let remote_vp = dir.path().join("sync/vault.kvlt");
    fs::create_dir_all(remote_vp.parent().unwrap()).unwrap();
    let pw = "corrupt-test-pw";

    let mut v = make_vault(vec![make_item("i1", "One")]);
    let (k, _) = v.ensure_resource_key();
    let pack = ResPack::open_or_create(&respack::respack_path(&vp), *k).unwrap();
    let att = attachments::upload_pack(&pack, 1024 * 1024, "a.txt", "text/plain", b"good").unwrap();
    v.items[0].attachments.push(att.clone());
    store::create_with_options(&vp, pw, &v, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    // 远端放入损坏 .kvres：主库仍应上传成功，资源库仅返回 warning。
    fs::write(respack::respack_path(&remote_vp), b"garbage-not-kvres").unwrap();
    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_vp.to_string_lossy().into_owned(),
        sync_resources: true,
        ..Default::default()
    };
    let r1 = run_remote_sync_with_respack(&vp, pw, &cfg, Some(&pack)).unwrap();
    assert_eq!(r1.direction, SyncDirection::Uploaded);
    assert!(r1.respack.warning.as_deref().is_some_and(|w| w.contains("解密失败")));

    // 反向（P1-2a/P1-6/新 P2-5）：本地 .kvres 损坏但远端是合法 final_key 包 → 自动修复并明确返回告警。
    let valid_remote_bytes = fs::read(pack.path()).unwrap();
    fs::write(respack::respack_path(&remote_vp), &valid_remote_bytes).unwrap();
    let broken_local = dir.path().join("broken_local.kvlt");
    store::create_with_options(&broken_local, pw, &v, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    fs::write(respack::respack_path(&broken_local), b"corrupt-local-kvres").unwrap();
    let r2 = run_remote_sync_with_respack(&broken_local, pw, &cfg, None).unwrap();
    assert!(
        r2.respack.warning.as_deref().is_some_and(|w| w.contains("自动修复")),
        "自愈丢弃不可解本地包必须提示用户: {:?}",
        r2.respack.warning
    );
    let healed = ResPack::open_or_create(&respack::respack_path(&broken_local), *k).unwrap();
    assert_eq!(healed.get(&format!("{NS_ATTACHMENTS}{}", att.id)).unwrap().as_deref(), Some(b"good".as_slice()));
    let r3 = run_remote_sync_with_respack(&broken_local, pw, &r2.updated_config, Some(&healed)).unwrap();
    assert_eq!(r3.respack.warning, None);
    assert_eq!(r3.respack.state, ResPackSyncState::UpToDate);
}

#[test]
fn first_upload_prunes_orphan_attachment_secret_and_create_only_if_none_match_works() {
    let dir = tempfile::tempdir().unwrap();
    let vp = dir.path().join("vault.kvlt");
    let remote_vp = dir.path().join("sync/vault.kvlt");
    let other_path = dir.path().join("other.kvres");
    let pw = "orphan-inm-pw";

    // 新 P2-2：远端从未有包，但本地 .kvres 含有未引用孤儿附件密文 → 首传前必须裁剪且仅上传存活密文。
    let mut v = make_vault(vec![make_item("i1", "Item")]);
    let (k, _) = v.ensure_resource_key();
    let pack = ResPack::open_or_create(&respack::respack_path(&vp), *k).unwrap();
    let att_live = attachments::upload_pack(&pack, 1024 * 1024, "live.txt", "text/plain", b"live-secret").unwrap();
    let att_orphan = attachments::upload_pack(&pack, 1024 * 1024, "gone.txt", "text/plain", b"orphan-secret").unwrap();
    v.items[0].attachments.push(att_live.clone());
    store::create_with_options(&vp, pw, &v, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let folder_cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_vp.to_string_lossy().into_owned(),
        sync_resources: true,
        ..Default::default()
    };
    let r_prune = run_remote_sync_with_respack(&vp, pw, &folder_cfg, Some(&pack)).unwrap();
    assert_eq!(r_prune.respack.state, ResPackSyncState::Merged);
    assert_eq!(pack.get(&format!("{NS_ATTACHMENTS}{}", att_orphan.id)).unwrap(), None);
    let remote_pack = ResPack::open_or_create(&respack::respack_path(&remote_vp), *k).unwrap();
    assert_eq!(remote_pack.get(&format!("{NS_ATTACHMENTS}{}", att_orphan.id)).unwrap(), None);
    assert_eq!(remote_pack.get(&format!("{NS_ATTACHMENTS}{}", att_live.id)).unwrap().as_deref(), Some(b"live-secret".as_slice()));

    // 新 P2-3：首传 WebDAV 携带 If-None-Match: *，且服务端返回 501 时兼容回退无条件 PUT。
    let server = CasMockServer::start_opts(false, true, None);
    let dav_cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::WebDav,
        endpoint: server.url("/dav/vault.kvlt"),
        username: "u".into(),
        password: Some(SecretString::new("p")),
        sync_resources: true,
        ..Default::default()
    };
    let rep_501 = run_remote_sync_with_respack(&vp, pw, &dav_cfg, Some(&pack)).unwrap();
    assert_eq!(rep_501.direction, SyncDirection::Uploaded);
    assert_eq!(rep_501.respack.state, ResPackSyncState::Uploaded);
    assert!(server.state.lock().unwrap().saw_if_none_match, "首传必须发送 If-None-Match: *");

    // 另一设备先创建 .kvres 时，If-None-Match: * 触发 412 后自动重拉合并。
    let other_pack = ResPack::open_or_create(&other_path, *k).unwrap();
    let att_other = attachments::upload_pack(&other_pack, 1024 * 1024, "r.txt", "text/plain", b"from-other").unwrap();
    v.items[0].attachments.push(att_other.clone());
    store::create_with_options(&vp, pw, &v, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();
    let race_server = CasMockServer::start(true, Some(("/dav/vault.kvres".into(), fs::read(&other_path).unwrap())));
    let race_cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::WebDav,
        endpoint: race_server.url("/dav/vault.kvlt"),
        username: "u".into(),
        password: Some(SecretString::new("p")),
        sync_resources: true,
        ..Default::default()
    };
    let rep_race = run_remote_sync_with_respack(&vp, pw, &race_cfg, Some(&pack)).unwrap();
    assert_eq!(rep_race.respack.warning, None);
    assert!(race_server.state.lock().unwrap().saw_if_none_match);
    assert_eq!(pack.get(&format!("{NS_ATTACHMENTS}{}", att_other.id)).unwrap().as_deref(), Some(b"from-other".as_slice()));
}

#[test]
fn local_missing_distinct_key_empty_prune_external_404_missing_key_and_ttl() {
    let dir = tempfile::tempdir().unwrap();
    let remote_vp = dir.path().join("sync/vault.kvlt");
    let vp_a = dir.path().join("a.kvlt");
    let vp_b = dir.path().join("b.kvlt");
    let pw = "edge-respack-pw";

    let mut va = make_vault(vec![make_item("i1", "Item")]);
    let (ka, _) = va.ensure_resource_key();
    let pack_a = ResPack::open_or_create(&respack::respack_path(&vp_a), *ka).unwrap();
    let att = attachments::upload_pack(&pack_a, 1024 * 1024, "a.txt", "text/plain", b"hello").unwrap();
    va.items[0].attachments.push(att.clone());
    pack_a.put_with_ts(&format!("{NS_FAVICONS}stale"), b"old-icon", Utc::now().timestamp() - FAVICON_TTL_SECS - 10).unwrap();
    store::create_with_options(&vp_a, pw, &va, VaultCipher::XChaCha20Poly1305, FAST_KDF).unwrap();

    let cfg = RemoteSyncConfig {
        kind: RemoteSyncKind::Folder,
        endpoint: remote_vp.to_string_lossy().into_owned(),
        sync_resources: true,
        ..Default::default()
    };
    let r1 = run_remote_sync_with_respack(&vp_a, pw, &cfg, Some(&pack_a)).unwrap();
    assert_eq!(r1.respack.state, ResPackSyncState::Uploaded);

    // 缺口 #7：本地无 .kvres + 远端存在 + 双 key 不同（B 先有新钥 KB）→ 合并重加密安装并收敛。
    let mut vb = make_vault(vec![make_item("i1", "Item")]);
    let (kb, _) = vb.ensure_resource_key();
    vb.items[0].attachments.push(att.clone());
    assert_ne!(*ka, *kb);
    let mut cfg_b = cfg.clone();
    let r_b = sync_respack(
        &cfg,
        &mut cfg_b,
        ResPackSyncCtx {
            vault_path: &vp_b,
            final_vault: &vb,
            local_key: Some(kb.clone()),
            remote_key: Some(ka.clone()),
            final_key: Some(kb.clone()),
            keep_unreferenced: false,
            allow_fast_path: false,
            active_pack: None,
            session_gen: None,
        },
    );
    assert_eq!(r_b.warning, None);
    assert_eq!(r_b.state, ResPackSyncState::Merged);
    let pack_b = ResPack::open_or_create(&respack::respack_path(&vp_b), *kb).unwrap();
    assert_eq!(pack_b.get(&format!("{NS_ATTACHMENTS}{}", att.id)).unwrap().as_deref(), Some(b"hello".as_slice()));
    // 缺口 #9：过期 favicon 已被 TTL 修剪。
    assert_eq!(pack_b.get(&format!("{NS_FAVICONS}stale")).unwrap(), None);

    // 缺口 #8 + P1-4：删光最后一个附件并外部删除远端 .kvres（模拟 404）后重传 → 孤儿裁剪为合法 0 条目包。
    vb.items[0].attachments.clear();
    let _ = fs::remove_file(respack::respack_path(&remote_vp));
    let mut cfg_prune = cfg_b.clone();
    let r_prune = sync_respack(
        &cfg_b,
        &mut cfg_prune,
        ResPackSyncCtx {
            vault_path: &vp_b,
            final_vault: &vb,
            local_key: Some(kb.clone()),
            remote_key: None,
            final_key: Some(kb.clone()),
            keep_unreferenced: false,
            allow_fast_path: true,
            active_pack: Some(&pack_b),
            session_gen: None,
        },
    );
    assert_eq!(r_prune.warning, None);
    assert_eq!(r_prune.state, ResPackSyncState::Merged);
    assert_eq!(pack_b.stats().total_entries, 0);
    let remote_after = ResPack::open_or_create(&respack::respack_path(&remote_vp), *kb).unwrap();
    assert_eq!(remote_after.stats().total_entries, 0);

    // P1-5：sync_resources=true 但 resource_key 缺失且本地有 .kvres 时必须返回 warning。
    let mut no_key_cfg = cfg_prune.clone();
    let r_nokey = sync_respack(
        &cfg_prune,
        &mut no_key_cfg,
        ResPackSyncCtx {
            vault_path: &vp_b,
            final_vault: &make_vault(vec![]),
            local_key: None,
            remote_key: None,
            final_key: None,
            keep_unreferenced: false,
            allow_fast_path: true,
            active_pack: Some(&pack_b),
            session_gen: None,
        },
    );
    assert_eq!(r_nokey.state, ResPackSyncState::Skipped);
    assert!(r_nokey.warning.as_deref().is_some_and(|w| w.contains("资源密钥缺失")));

    // 缺口 #9：sync_resources 关 -> 开不丢失已保存基线。
    let mut off_cfg = cfg_prune.clone();
    off_cfg.sync_resources = false;
    let mut off_out = off_cfg.clone();
    let r_off = sync_respack(
        &off_cfg,
        &mut off_out,
        ResPackSyncCtx {
            vault_path: &vp_b,
            final_vault: &vb,
            local_key: Some(kb.clone()),
            remote_key: Some(kb.clone()),
            final_key: Some(kb),
            keep_unreferenced: false,
            allow_fast_path: true,
            active_pack: Some(&pack_b),
            session_gen: None,
        },
    );
    assert_eq!(r_off.state, ResPackSyncState::Skipped);
    assert_eq!(off_out.last_respack_etag, cfg_prune.last_respack_etag);
    assert_eq!(off_out.last_remote_respack_sha256, cfg_prune.last_remote_respack_sha256);
    assert_eq!(off_out.last_local_respack_sha256, cfg_prune.last_local_respack_sha256);
}

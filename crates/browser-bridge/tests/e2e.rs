//! 端到端回环集成测试：真实 UDS 服务端 + 模拟真实 KeePassXC-Browser 客户端
//! （crypto_box 双端真实加解密），全走 tempfile。
//!
//! 流程：change-public-keys → get-databasehash（未锁）→ 锁定 → 解锁 →
//! associate → test-associate → get-logins（命中 / 不命中 / 回收站过滤 /
//! 未配对拒绝）→ get-totp → generate-password → set-login →
//! lock-database → 锁定后 get-logins 返回错误码 1；锁定不影响
//! generate-password / test-associate。
//! 反向用例：内外 nonce 不一致 → 错误帧；损坏密文 → 错误码 2；未知 action
//! → 3；clientID 不匹配 → 3；超大帧 → 连接断开且服务端不崩溃。

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use keyvault_browser_bridge::matcher;
use keyvault_browser_bridge::protocol::{self, Envelope};
use keyvault_browser_bridge::server::start_server;
use keyvault_browser_bridge::{LoginEntry, PairedClient, SessionHandler, SetLoginRequest};
use keyvault_core::model::{ItemKind, LoginData, SecretString, TotpAlgorithm, TotpConfig, VaultItem};
use rand::Rng;
use serde_json::{Value, json};
use tempfile::TempDir;

/// 假保险库的稳定哈希（get-databasehash 断言基准）。
const FAKE_HASH: &str = "5f2c1a0d5f2c1a0d5f2c1a0d5f2c1a0d";

/// 假 TOTP 验证码（FakeVault 不真实计算，只回固定 6 位码）。
const FAKE_TOTP: &str = "123456";

/// 假生成的强密码。
const FAKE_PASSWORD: &str = "Kv!Generated#Passw0rd-2026";

/// 内存假保险库（共享状态：测试主线程翻转锁定 / 断言调用记录）。
struct FakeVaultInner {
    /// 当前锁定态（lock() 置位）。
    locked: AtomicBool,
    /// 已配对浏览器列表（associate 自动批准写入）。
    pairings: Mutex<Vec<PairedClient>>,
    /// 关联 ID 分配序号。
    pair_seq: AtomicUsize,
    /// set_login 调用记录。
    set_logins: Mutex<Vec<SetLoginRequest>>,
    /// 内置条目（命中 / 不命中 / 回收站 / 无 TOTP 四类）。
    items: Vec<VaultItem>,
}

impl FakeVaultInner {
    /// 内置条目：GitHub 命中（带 TOTP）、badexample 伪后缀不命中、
    /// 回收站条目（deleted）、无 TOTP 条目。
    fn new() -> FakeVaultInner {
        FakeVaultInner {
            locked: AtomicBool::new(false),
            pairings: Mutex::new(Vec::new()),
            pair_seq: AtomicUsize::new(0),
            set_logins: Mutex::new(Vec::new()),
            items: vec![
                vault_item("uuid-github", "GitHub", "octocat", "github-pw", &["https://github.com/x"], false, true),
                vault_item("uuid-example", "Example", "user-example", "example-pw", &["https://example.com"], false, false),
                vault_item("uuid-trash", "旧 GitHub", "old-cat", "old-pw", &["https://github.com/trash"], true, false),
                vault_item("uuid-other", "Other Site", "other-user", "other-pw", &["https://other.example.org"], false, false),
            ],
        }
    }
}

/// 构造最小测试条目。
#[allow(clippy::too_many_arguments)]
fn vault_item(
    id: &str,
    name: &str,
    username: &str,
    password: &str,
    urls: &[&str],
    deleted: bool,
    with_totp: bool,
) -> VaultItem {
    VaultItem {
        id: id.to_owned(),
        account_id: "acc-1".to_owned(),
        name: name.to_owned(),
        username: username.to_owned(),
        password: SecretString::new(password),
        urls: urls.iter().map(|u| (*u).to_owned()).collect(),
        totp: with_totp.then(|| TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::new("JBSWY3DPEHPK3PXP"),
            issuer: Some("KeyVault".to_owned()),
            account_name: Some(username.to_owned()),
        }),
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: ItemKind::Login(LoginData::default()),
        folder_id: None,
        favorite: false,
        deleted,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    }
}

/// SessionHandler 实现（转发到共享状态，测试主线程可继续观测）。
struct FakeVault(Arc<FakeVaultInner>);

impl SessionHandler for FakeVault {
    fn locked(&self) -> bool {
        self.0.locked.load(Ordering::SeqCst)
    }

    fn database_hash(&self) -> String {
        FAKE_HASH.to_owned()
    }

    fn approve_associate(&self, id_key: &str, key: &str) -> Option<String> {
        let seq = self.0.pair_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let id = format!("keyvault-browser-{seq}");
        self.0.pairings.lock().unwrap().push(PairedClient {
            id: id.clone(),
            id_key: id_key.to_owned(),
            key: key.to_owned(),
            name: Some("测试浏览器".to_owned()),
            paired_at: chrono::Utc::now(),
        });
        Some(id)
    }

    fn is_associated(&self, id: &str, key: &str) -> bool {
        self.0
            .pairings
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.id == id && p.id_key == key)
    }

    fn get_logins(&self, url: &str, submit_url: Option<&str>) -> Vec<LoginEntry> {
        self.0
            .items
            .iter()
            // 实现方负责过滤回收站（matcher::item_matches 已含 deleted 检查）。
            .filter(|it| matcher::item_matches(it, url, submit_url))
            .map(|it| LoginEntry {
                login: it.username.clone(),
                password: it.password.as_str().to_owned(),
                name: it.name.clone(),
                uuid: it.id.clone(),
                group: it.folder_id.clone().unwrap_or_default(),
                string_fields: vec![],
                expired: None,
            })
            .collect()
    }

    fn get_totp(&self, uuid: &str) -> Option<String> {
        self.0
            .items
            .iter()
            .find(|it| it.id == uuid)
            .filter(|it| it.has_totp())
            .map(|_| FAKE_TOTP.to_owned())
    }

    fn generate_password(&self) -> String {
        FAKE_PASSWORD.to_owned()
    }

    fn set_login(&self, req: &SetLoginRequest) -> Result<(), String> {
        self.0.set_logins.lock().unwrap().push(req.clone());
        Ok(())
    }

    fn lock(&self) {
        self.0.locked.store(true, Ordering::SeqCst);
    }
}

/// 用 rand 0.10 生成随机密钥（crypto_box 的 generate 需要 rand_core 0.6
/// 的 rng，与 workspace 的 rand 0.10 不互通，见 crypto.rs 的说明）。
fn random_secret_key() -> SecretKey {
    let mut rng = rand::rng();
    let mut bytes = [0_u8; 32];
    rng.fill_bytes(&mut bytes);
    SecretKey::from_bytes(bytes)
}

/// 随机 24 字节 nonce。
fn random_nonce() -> [u8; 24] {
    let mut nonce = [0_u8; 24];
    rand::rng().fill_bytes(&mut nonce);
    nonce
}

/// 模拟真实 KeePassXC-Browser 客户端：会话密钥对 + 永久识别密钥对，
/// 与服务端真实加解密。
struct TestClient {
    stream: UnixStream,
    /// 会话私钥（change-public-keys 用它的公钥）。
    secret: SecretKey,
    /// 服务端公钥（change-public-keys 响应获取）。
    server_public: [u8; 32],
    /// 浏览器永久识别公钥（base64；associate 的 idKey / test-associate
    /// 与 get-logins 的 key）。
    perm_key_b64: String,
    /// 本会话 clientID（change-public-keys 声明；加密消息必须同值携带）。
    client_id: String,
}

impl TestClient {
    /// 连接服务端并完成自己的密钥准备（不发消息）。
    fn connect(socket: &Path) -> TestClient {
        let secret = random_secret_key();
        let perm = random_secret_key();
        TestClient {
            stream: UnixStream::connect(socket).unwrap(),
            secret,
            server_public: [0; 32],
            perm_key_b64: B64.encode(perm.public_key().to_bytes()),
            client_id: "test-client".to_owned(),
        }
    }

    /// 客户端一侧的加密盒（服务端公钥 + 客户端私钥）。
    fn client_box(&self) -> SalsaBox {
        SalsaBox::new(&PublicKey::from_bytes(self.server_public), &self.secret)
    }

    /// 读一帧并解析为 JSON。
    fn read_frame_json(&mut self) -> Value {
        serde_json::from_str(&protocol::read_frame(&mut self.stream).unwrap()).unwrap()
    }

    /// 明文帧往返（仅 change-public-keys 阶段）。
    fn send_plaintext(&mut self, frame: &str) -> Value {
        protocol::write_frame(&mut self.stream, frame).unwrap();
        self.read_frame_json()
    }

    /// `change-public-keys`：发本端临时公钥 + clientID + 24 字节 nonce
    ///（2.7.10 契约：请求必须带合法 nonce，响应回 nonce+1），记录服务端公钥。
    fn change_public_keys(&mut self, client_id: &str) -> Value {
        let handshake_nonce = random_nonce();
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": B64.encode(self.secret.public_key().to_bytes()),
            "clientID": client_id,
            "nonce": B64.encode(handshake_nonce),
        })
        .to_string();
        let resp = self.send_plaintext(&frame);
        // 响应 nonce = 请求 nonce + 1。
        assert_eq!(
            resp["nonce"].as_str().unwrap(),
            B64.encode(protocol::increment_nonce(&handshake_nonce)),
            "change-public-keys 响应 nonce 应为请求 nonce+1"
        );
        // 记录服务端公钥与本会话 clientID（后续加密消息同值携带）。
        let pk = resp["publicKey"].as_str().expect("响应应包含 publicKey");
        self.server_public = B64.decode(pk).unwrap().try_into().unwrap();
        self.client_id = client_id.to_owned();
        resp
    }

    /// 加密往返（随机 nonce）：加密发 → 读响应帧 → 断言外层 nonce 递增 →
    /// 解密响应 → 返回内层 JSON。
    fn transact(&mut self, action: &str, inner: Value) -> Value {
        let nonce = random_nonce();
        // 加密 inner（内层 nonce 同值）。
        let mut inner_obj = inner;
        inner_obj["action"] = json!(action);
        inner_obj["nonce"] = json!(B64.encode(nonce));
        let inner_json = serde_json::to_string(&inner_obj).unwrap();
        let box_ = self.client_box();
        let ct = box_
            .encrypt(Nonce::from_slice(&nonce), inner_json.as_bytes())
            .unwrap();
        let frame = json!({
            "action": action,
            "nonce": B64.encode(nonce),
            "clientID": self.client_id.clone(),
            "message": B64.encode(ct),
        })
        .to_string();
        protocol::write_frame(&mut self.stream, &frame).unwrap();
        let resp = self.read_frame_json();
        // 外层 nonce = 请求 nonce + 1。
        let nonce_incr = protocol::increment_nonce(&nonce);
        assert_eq!(resp["nonce"].as_str().unwrap(), B64.encode(nonce_incr));
        // 解密响应（服务端用「客户端公钥 + 服务端私钥」加密，同一共享密钥）。
        let msg = resp["message"].as_str().expect("加密响应应包含 message");
        let ct = B64.decode(msg).unwrap();
        let pt = box_
            .decrypt(Nonce::from_slice(&nonce_incr), ct.as_slice())
            .unwrap();
        let inner: Value = serde_json::from_slice(&pt).unwrap();
        // 内层 nonce 同为请求 nonce + 1。
        assert_eq!(inner["nonce"].as_str().unwrap(), B64.encode(nonce_incr));
        inner
    }

    /// 加密发送一条 inner（真实加密），返回响应帧 JSON（不解密——供负例
    /// 读取明文错误帧）。
    fn transact_raw(&mut self, action: &str, inner: Value) -> Value {
        let nonce = random_nonce();
        let frame = self.encrypted_frame(action, inner, nonce);
        protocol::write_frame(&mut self.stream, &frame).unwrap();
        self.read_frame_json()
    }

    /// 构造一条加密帧（inner 的 nonce 自动置为外层同值）。
    fn encrypted_frame(&self, action: &str, mut inner: Value, nonce: [u8; 24]) -> String {
        inner["action"] = json!(action);
        inner["nonce"] = json!(B64.encode(nonce));
        let inner_json = serde_json::to_string(&inner).unwrap();
        let ct = self
            .client_box()
            .encrypt(Nonce::from_slice(&nonce), inner_json.as_bytes())
            .unwrap();
        json!({
            "action": action,
            "nonce": B64.encode(nonce),
            "clientID": self.client_id.clone(),
            "message": B64.encode(ct),
        })
        .to_string()
    }
}

/// 启动一个测试服务端（FakeVault 共享态 + tempfile socket）。
fn boot_server(dir: &TempDir) -> (keyvault_browser_bridge::server::ServerHandle, Arc<FakeVaultInner>) {
    let socket = dir.path().join("e2e.sock");
    let inner = Arc::new(FakeVaultInner::new());
    let handle = start_server(Some(&socket), FakeVault(Arc::clone(&inner)), 16).unwrap();
    (handle, inner)
}

/// 完整正向流程回环。
#[test]
fn full_browser_session_flow() {
    let dir = TempDir::new().unwrap();
    let (handle, vault) = boot_server(&dir);
    let socket = handle.socket_path().to_path_buf();

    // ---- 1. change-public-keys（明文）----
    let mut client = TestClient::connect(&socket);
    let resp = client.change_public_keys("test-client");
    assert_eq!(resp["action"], "change-public-keys");
    assert_eq!(resp["version"], keyvault_browser_bridge::PROTOCOL_VERSION);
    assert_eq!(resp["success"], "true");
    // 服务端公钥应为合法 32 字节 base64。
    assert_eq!(B64.decode(resp["publicKey"].as_str().unwrap()).unwrap().len(), 32);

    // ---- 2. get-databasehash（未锁）----
    let r = client.transact("get-databasehash", json!({}));
    assert_eq!(r["action"], "get-databasehash");
    assert_eq!(r["success"], "true");
    assert_eq!(r["hash"], FAKE_HASH);

    // ---- 3. 锁定后 get-databasehash → 错误码 1 ----
    vault.locked.store(true, Ordering::SeqCst);
    let r = client.transact("get-databasehash", json!({}));
    assert_eq!(r["success"], "false");
    assert_eq!(r["errorCode"], "1");
    assert_eq!(r["error"], "Database not opened");
    vault.locked.store(false, Ordering::SeqCst);

    // ---- 4. associate（自动批准）----
    let r = client.transact(
        "associate",
        json!({
            "idKey": client.perm_key_b64,
            "key": B64.encode(client.secret.public_key().to_bytes()),
        }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["hash"], FAKE_HASH);
    let assoc_id = r["id"].as_str().unwrap().to_owned();
    assert_eq!(assoc_id, "keyvault-browser-1");
    // 假保险库记录了配对。
    assert_eq!(vault.pairings.lock().unwrap().len(), 1);

    // ---- 5. test-associate（命中 / 未命中）----
    let r = client.transact(
        "test-associate",
        json!({"id": assoc_id, "key": client.perm_key_b64}),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["hash"], FAKE_HASH);
    let r = client.transact("test-associate", json!({"id": assoc_id, "key": "wrong-key"}));
    assert_eq!(r["success"], "false");

    // ---- 6. get-logins：命中 / 不命中 / 回收站过滤 / 未配对拒绝 ----
    let r = client.transact(
        "get-logins",
        json!({
            "url": "https://github.com",
            "submitUrl": "https://github.com/session",
            "keys": [{"id": assoc_id, "key": client.perm_key_b64}],
        }),
    );
    assert_eq!(r["success"], "true");
    // 命中条数 = 1（GitHub 条目；回收站条目被过滤）。
    assert_eq!(r["count"], 1);
    let entry = &r["entries"][0];
    assert_eq!(entry["login"], "octocat");
    assert_eq!(entry["password"], "github-pw");
    assert_eq!(entry["name"], "GitHub");
    assert_eq!(entry["uuid"], "uuid-github");

    // 不命中：badexample.com 不是 example.com 的子域（伪后缀）。
    let r = client.transact(
        "get-logins",
        json!({
            "url": "https://badexample.com",
            "keys": [{"id": assoc_id, "key": client.perm_key_b64}],
        }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["count"], 0);
    assert!(r["entries"].as_array().unwrap().is_empty());

    // keys 中无已配对浏览器 → "no associated key"。
    let r = client.transact(
        "get-logins",
        json!({
            "url": "https://github.com",
            "keys": [{"id": "intruder", "key": client.perm_key_b64}],
        }),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["error"], "no associated key");

    // ---- 7. get-totp（有 / 无）----
    let r = client.transact("get-totp", json!({"uuid": "uuid-github"}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["totp"], FAKE_TOTP);
    let r = client.transact("get-totp", json!({"uuid": "uuid-other"}));
    assert_eq!(r["success"], "false");

    // ---- 8. generate-password ----
    let r = client.transact("generate-password", json!({}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["password"], FAKE_PASSWORD);

    // ---- 9. set-login（新建 → FakeVault 记录）----
    let r = client.transact(
        "set-login",
        json!({
            "url": "https://newsite.example.com",
            "submitUrl": "https://newsite.example.com/login",
            "login": "newuser",
            "password": "new-pw",
            "group": "Internet",
        }),
    );
    assert_eq!(r["success"], "true");
    let records = vault.set_logins.lock().unwrap();
    assert_eq!(records.len(), 1);
    let rec = &records[0];
    assert_eq!(rec.url, "https://newsite.example.com");
    assert_eq!(rec.submit_url.as_deref(), Some("https://newsite.example.com/login"));
    assert_eq!(rec.login, "newuser");
    assert_eq!(rec.password, "new-pw");
    assert_eq!(rec.group, "Internet");
    assert!(rec.uuid.is_none());
    drop(records);

    // ---- 10. lock-database（FakeVault 置 locked）----
    let r = client.transact("lock-database", json!({}));
    assert_eq!(r["success"], "true");
    assert!(vault.locked.load(Ordering::SeqCst));

    // ---- 11. 锁定后 get-logins → 错误码 1 ----
    let r = client.transact(
        "get-logins",
        json!({
            "url": "https://github.com",
            "keys": [{"id": assoc_id, "key": client.perm_key_b64}],
        }),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["errorCode"], "1");
    assert_eq!(r["error"], "Database not opened");

    // ---- 12. 锁定不影响 generate-password / test-associate ----
    let r = client.transact("generate-password", json!({}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["password"], FAKE_PASSWORD);
    let r = client.transact(
        "test-associate",
        json!({"id": assoc_id, "key": client.perm_key_b64}),
    );
    assert_eq!(r["success"], "true");

    handle.stop();
}

/// 内外 nonce 不一致 → 明文错误帧（错误码 3），服务端继续可用。
#[test]
fn rejects_nonce_mismatch() {
    let dir = TempDir::new().unwrap();
    let (handle, _vault) = boot_server(&dir);
    let socket = handle.socket_path().to_path_buf();
    let mut client = TestClient::connect(&socket);
    client.change_public_keys("test-client");

    // 内层 nonce 与外层不一致（密文用外层 nonce 正确加密，保证解密成功）。
    let nonce = random_nonce();
    let wrong = protocol::increment_nonce(&nonce);
    let mut inner = json!({});
    inner["action"] = json!("get-databasehash");
    inner["nonce"] = json!(B64.encode(wrong));
    let inner_json = serde_json::to_string(&inner).unwrap();
    let ct = client
        .client_box()
        .encrypt(Nonce::from_slice(&nonce), inner_json.as_bytes())
        .unwrap();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "test-client",
        "message": B64.encode(ct),
    })
    .to_string();
    protocol::write_frame(&mut client.stream, &frame).unwrap();
    let resp = client.read_frame_json();
    // 明文错误帧：无 message，errorCode 3。
    assert_eq!(resp["action"], "get-databasehash");
    assert_eq!(resp["errorCode"], "3");
    assert!(resp["message"].is_null());

    // 服务端未崩：同连接继续正常加密往返。
    let r = client.transact("get-databasehash", json!({}));
    assert_eq!(r["success"], "true");
    handle.stop();
}

/// 损坏密文 → 明文错误帧（错误码 2）。
#[test]
fn rejects_corrupt_ciphertext() {
    let dir = TempDir::new().unwrap();
    let (handle, _vault) = boot_server(&dir);
    let socket = handle.socket_path().to_path_buf();
    let mut client = TestClient::connect(&socket);
    client.change_public_keys("test-client");

    let nonce = random_nonce();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "test-client",
        // 随机垃圾当密文（连 Poly1305 tag 长度都不够）。
        "message": B64.encode([0xAB; 8]),
    })
    .to_string();
    protocol::write_frame(&mut client.stream, &frame).unwrap();
    let resp = client.read_frame_json();
    assert_eq!(resp["action"], "get-databasehash");
    assert_eq!(resp["errorCode"], "2");
    assert_eq!(resp["error"], "decrypt failed");

    // 服务端未崩：后续正常往返。
    let r = client.transact("get-databasehash", json!({}));
    assert_eq!(r["success"], "true");
    handle.stop();
}

/// 未知 action → 错误码 3；clientID 不匹配 → 错误码 3。
#[test]
fn rejects_unknown_action_and_wrong_client_id() {
    let dir = TempDir::new().unwrap();
    let (handle, _vault) = boot_server(&dir);
    let socket = handle.socket_path().to_path_buf();
    let mut client = TestClient::connect(&socket);
    client.change_public_keys("test-client");

    // 未知 action（合法加密）。
    let resp = client.transact_raw("frobnicate", json!({}));
    assert_eq!(resp["action"], "frobnicate");
    assert_eq!(resp["errorCode"], "3");
    assert!(resp["message"].is_null());

    // clientID 不匹配（密文合法，仅 clientID 顶替为别的会话身份）。
    let nonce = random_nonce();
    let inner = json!({"action": "get-databasehash", "nonce": B64.encode(nonce)});
    let inner_json = serde_json::to_string(&inner).unwrap();
    let ct = client
        .client_box()
        .encrypt(Nonce::from_slice(&nonce), inner_json.as_bytes())
        .unwrap();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "other-client",
        "message": B64.encode(ct),
    })
    .to_string();
    protocol::write_frame(&mut client.stream, &frame).unwrap();
    let resp = client.read_frame_json();
    assert_eq!(resp["action"], "get-databasehash");
    assert_eq!(resp["errorCode"], "3");

    // 服务端未崩：正常往返。
    let r = client.transact("get-databasehash", json!({}));
    assert_eq!(r["success"], "true");
    handle.stop();
}

/// 超大帧：写 1 MiB+ 头后该连接被断开；服务端不崩溃，新连接仍可用。
#[test]
fn oversized_frame_disconnects_but_server_survives() {
    let dir = TempDir::new().unwrap();
    let (handle, _vault) = boot_server(&dir);
    let socket = handle.socket_path().to_path_buf();

    // 恶意大帧：长度头超过 MAX_FRAME（读头即拒绝，不读载荷，防 OOM）。
    let mut evil = UnixStream::connect(&socket).unwrap();
    let mut head = (protocol::MAX_FRAME as u32 + 1).to_le_bytes().to_vec();
    head.extend_from_slice(&[0xCD; 16]);
    use std::io::Write as _;
    evil.write_all(&head).unwrap();
    // 该连接应被断开：读到 EOF（或对端重置）。
    let mut buf = [0_u8; 8];
    use std::io::Read as _;
    let _ = evil.read(&mut buf);

    // 新客户端走一遍 change-public-keys：服务端健在。
    let mut ok = TestClient::connect(&socket);
    let resp = ok.change_public_keys("test-client-2");
    assert_eq!(resp["success"], "true");
    // 再来一轮完整加密往返。
    let r = ok.transact("generate-password", json!({}));
    assert_eq!(r["success"], "true");

    handle.stop();
}

/// 并发上限：超过 max_connections 的新连接被拒收。
#[test]
fn connection_limit_enforced() {
    let dir = TempDir::new().unwrap();
    let socket = dir.path().join("limit.sock");
    let inner = Arc::new(FakeVaultInner::new());
    let handle = start_server(Some(&socket), FakeVault(Arc::clone(&inner)), 2).unwrap();

    // 两个客户端完成握手并保持连接（服务端活跃计数 = 2）。
    let mut c1 = TestClient::connect(&socket);
    c1.change_public_keys("c1");
    let mut c2 = TestClient::connect(&socket);
    c2.change_public_keys("c2");

    // 第三个连接：被拒收（读到 EOF 或对端重置 RST——服务端 drop 未读数据
    // 的流时内核发 RST，两种都是拒收信号，不应收到任何响应帧）。
    let mut c3 = UnixStream::connect(&socket).unwrap();
    let frame = json!({"action": "change-public-keys", "publicKey": B64.encode([0_u8; 32]), "clientID": "c3"})
        .to_string();
    protocol::write_frame(&mut c3, &frame).unwrap();
    let mut buf = [0_u8; 16];
    use std::io::Read as _;
    match c3.read(&mut buf) {
        Ok(0) => {}
        Ok(_) => panic!("超限连接不应收到任何数据"),
        Err(_) => {}
    }

    // 释放一个位置（关闭 c1 → 服务端连接线程退出）后新连接可恢复。
    drop(c1);
    std::thread::sleep(std::time::Duration::from_millis(300));
    let mut c4 = TestClient::connect(&socket);
    let resp = c4.change_public_keys("c4");
    assert_eq!(resp["success"], "true");
    handle.stop();
}

/// 会话隔离：不同连接的 clientID 不串扰（A 的会话在 B 连接上无效）。
#[test]
fn sessions_are_isolated_per_connection() {
    let dir = TempDir::new().unwrap();
    let (handle, _vault) = boot_server(&dir);
    let socket = handle.socket_path().to_path_buf();

    let mut a = TestClient::connect(&socket);
    a.change_public_keys("client-a");
    // B 的会话：加密消息带 clientID client-a → 在 B 的会话里不匹配（client_id
    // 是 B 的）。构造：B 发 change-public-keys(client-b)，再顶替 clientID。
    let mut b = TestClient::connect(&socket);
    b.change_public_keys("client-b");
    // B 连接上携带 A 的 clientID：在 B 自己的会话里严格匹配失败。
    let nonce = random_nonce();
    let inner = json!({"action": "get-databasehash", "nonce": B64.encode(nonce)});
    let inner_json = serde_json::to_string(&inner).unwrap();
    let ct = b.client_box()
        .encrypt(Nonce::from_slice(&nonce), inner_json.as_bytes())
        .unwrap();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "client-a",
        "message": B64.encode(ct),
    })
    .to_string();
    protocol::write_frame(&mut b.stream, &frame).unwrap();
    let resp = b.read_frame_json();
    assert_eq!(resp["errorCode"], "3");

    // 两个会话各自正常。
    let r = a.transact("get-databasehash", json!({}));
    assert_eq!(r["success"], "true");
    let r = b.transact("get-databasehash", json!({}));
    assert_eq!(r["success"], "true");
    handle.stop();
}

/// 协议帧编解码口径：服务端响应 Envelope 反序列化无未知字段丢失。
#[test]
fn response_envelope_shape() {
    let dir = TempDir::new().unwrap();
    let (handle, _vault) = boot_server(&dir);
    let socket = handle.socket_path().to_path_buf();
    let mut client = TestClient::connect(&socket);
    client.change_public_keys("test-client");
    let nonce = random_nonce();
    let frame = client.encrypted_frame("get-databasehash", json!({}), nonce);
    protocol::write_frame(&mut client.stream, &frame).unwrap();
    let raw = protocol::read_frame(&mut client.stream).unwrap();
    // 可反序列化为 Envelope（clientID/publicKey 缺省跳过）。
    let env: Envelope = serde_json::from_str(&raw).unwrap();
    assert_eq!(env.action, "get-databasehash");
    assert_eq!(env.nonce, B64.encode(protocol::increment_nonce(&nonce)));
    assert!(env.message.is_some());
    assert!(env.client_id.is_none());
    assert!(env.public_key.is_none());
    handle.stop();
}
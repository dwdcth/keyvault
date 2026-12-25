//! Passkeys 端到端回环集成测试（Wave 3）：真实 UDS 服务端 + 模拟
//! KeePassXC-Browser 客户端（crypto_box 双端真实加解密），全走 tempfile。
//!
//! 覆盖：握手 → associate → test-associate → passkeys-register（Es256 /
//! EdDsa）→ attestationObject CBOR 解回（fmt "none"）+ authenticatorData
//! 逐段校验 → passkeys-get（按 credentialIds 过滤）→ **以 core::passkeys
//! 的 COSE 公钥独立验签**（通过；篡改一字节失败）→ sign_count 递增回写 →
//! 空过滤取首条 / 无匹配 / 跨域拒绝 → 锁定态错误码 1 → 默认 SessionHandler
//! 未接入错误。

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use keyvault_browser_bridge::protocol;
use keyvault_browser_bridge::server::{ServerHandle, start_server};
use keyvault_browser_bridge::{
    LoginEntry, PasskeysPayload, PasskeysResponse, SessionHandler, SetLoginRequest,
};
use keyvault_core::passkeys::{PasskeyAlg, PasskeyCredential, verify_assertion};
use rand::Rng as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

/// 假保险库稳定哈希。
const FAKE_HASH: &str = "9f8e7d6c5b4a39281706f5e4d3c2b1a0";

/// 共享态：锁定标志 + Passkey 凭据存储（直通 bridge::passkeys 实现）。
struct PasskeysVaultInner {
    locked: AtomicBool,
    store: Mutex<Vec<PasskeyCredential>>,
}

impl PasskeysVaultInner {
    fn new() -> PasskeysVaultInner {
        PasskeysVaultInner {
            locked: AtomicBool::new(false),
            store: Mutex::new(Vec::new()),
        }
    }
}

/// SessionHandler 实现：passkeys_register / passkeys_get 直通 register_into /
/// assert_from；其余方法最简实现（associate 自动批准）。
struct PasskeysVault(Arc<PasskeysVaultInner>);

impl SessionHandler for PasskeysVault {
    fn locked(&self) -> bool {
        self.0.locked.load(Ordering::SeqCst)
    }

    fn database_hash(&self) -> String {
        FAKE_HASH.to_owned()
    }

    fn approve_associate(&self, _id_key: &str, _key: &str) -> Option<String> {
        Some("keyvault-browser-1".to_owned())
    }

    fn is_associated(&self, id: &str, _key: &str) -> bool {
        id == "keyvault-browser-1"
    }

    fn get_logins(&self, _url: &str, _submit_url: Option<&str>) -> Vec<LoginEntry> {
        Vec::new()
    }

    fn get_totp(&self, _uuid: &str) -> Option<String> {
        None
    }

    fn generate_password(&self) -> String {
        "Kv!Passkeys#E2E-2026".to_owned()
    }

    fn set_login(&self, _req: &SetLoginRequest) -> Result<(), String> {
        Ok(())
    }

    fn passkeys_register(&self, req: &PasskeysPayload) -> Result<PasskeysResponse, String> {
        keyvault_browser_bridge::passkeys::register_into(&mut self.0.store.lock().unwrap(), req)
    }

    fn passkeys_get(&self, req: &PasskeysPayload) -> Result<PasskeysResponse, String> {
        keyvault_browser_bridge::passkeys::assert_from(&mut self.0.store.lock().unwrap(), req)
    }

    fn lock(&self) {
        self.0.locked.store(true, Ordering::SeqCst);
    }
}

/// 默认 SessionHandler（不覆盖 passkeys_* → 走 trait 默认错误）。
struct DefaultPasskeysOff;

impl SessionHandler for DefaultPasskeysOff {
    fn locked(&self) -> bool {
        false
    }
    fn database_hash(&self) -> String {
        FAKE_HASH.to_owned()
    }
    fn approve_associate(&self, _id_key: &str, _key: &str) -> Option<String> {
        Some("keyvault-browser-1".to_owned())
    }
    fn is_associated(&self, _id: &str, _key: &str) -> bool {
        true
    }
    fn get_logins(&self, _url: &str, _submit_url: Option<&str>) -> Vec<LoginEntry> {
        Vec::new()
    }
    fn get_totp(&self, _uuid: &str) -> Option<String> {
        None
    }
    fn generate_password(&self) -> String {
        String::new()
    }
    fn set_login(&self, _req: &SetLoginRequest) -> Result<(), String> {
        Ok(())
    }
    fn lock(&self) {}
}

/// 随机密钥（rand 0.10 → crypto_box 兼容构造，同 e2e.rs）。
fn random_secret_key() -> SecretKey {
    let mut bytes = [0_u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    SecretKey::from_bytes(bytes)
}

/// 随机 24 字节 nonce。
fn random_nonce() -> [u8; 24] {
    let mut nonce = [0_u8; 24];
    rand::rng().fill_bytes(&mut nonce);
    nonce
}

/// 模拟真实客户端：会话密钥对 + 真实加解密（同 e2e.rs 手法，精简版）。
struct TestClient {
    stream: UnixStream,
    secret: SecretKey,
    server_public: [u8; 32],
    client_id: String,
}

impl TestClient {
    fn connect(socket: &Path) -> TestClient {
        TestClient {
            stream: UnixStream::connect(socket).unwrap(),
            secret: random_secret_key(),
            server_public: [0; 32],
            client_id: String::new(),
        }
    }

    fn client_box(&self) -> SalsaBox {
        SalsaBox::new(&PublicKey::from_bytes(self.server_public), &self.secret)
    }

    fn read_frame_json(&mut self) -> Value {
        serde_json::from_str(&protocol::read_frame(&mut self.stream).unwrap()).unwrap()
    }

    fn change_public_keys(&mut self, client_id: &str) -> Value {
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": B64.encode(self.secret.public_key().to_bytes()),
            "clientID": client_id,
        })
        .to_string();
        protocol::write_frame(&mut self.stream, &frame).unwrap();
        let resp = self.read_frame_json();
        let pk = resp["publicKey"].as_str().expect("响应应包含 publicKey");
        self.server_public = B64.decode(pk).unwrap().try_into().unwrap();
        self.client_id = client_id.to_owned();
        resp
    }

    /// 加密往返（随机 nonce）：断言外层 nonce 递增并解出内层响应 JSON。
    fn transact(&mut self, action: &str, inner: Value) -> Value {
        let nonce = random_nonce();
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
        let nonce_incr = protocol::increment_nonce(&nonce);
        assert_eq!(resp["nonce"].as_str().unwrap(), B64.encode(nonce_incr));
        let msg = resp["message"].as_str().expect("加密响应应包含 message");
        let ct = B64.decode(msg).unwrap();
        let pt = box_
            .decrypt(Nonce::from_slice(&nonce_incr), ct.as_slice())
            .unwrap();
        let inner: Value = serde_json::from_slice(&pt).unwrap();
        assert_eq!(inner["nonce"].as_str().unwrap(), B64.encode(nonce_incr));
        inner
    }
}

/// 启动测试服务端（PasskeysVault + tempfile socket）。
fn boot(dir: &TempDir) -> (ServerHandle, Arc<PasskeysVaultInner>) {
    let socket = dir.path().join("passkeys-e2e.sock");
    let inner = Arc::new(PasskeysVaultInner::new());
    let handle = start_server(Some(&socket), PasskeysVault(Arc::clone(&inner)), 16).unwrap();
    (handle, inner)
}

/// 解 attestationObject（base64 → CBOR map）→ (fmt, attStmt 为空, authData)。
fn parse_attestation(b64: &str) -> (String, bool, Vec<u8>) {
    use keyvault_core::passkeys::ciborium::{self, Value};
    let bytes = B64.decode(b64).unwrap();
    let value: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
    let Value::Map(entries) = value else {
        panic!("attestationObject 应为 CBOR map");
    };
    let mut fmt = String::new();
    let mut att_stmt_empty = false;
    let mut auth_data = Vec::new();
    for (k, v) in entries {
        let Value::Text(k) = k else { continue };
        match k.as_str() {
            "fmt" => {
                let Value::Text(s) = v else {
                    panic!("fmt 应为 text");
                };
                fmt = s;
            }
            "attStmt" => att_stmt_empty = matches!(v, Value::Map(ref m) if m.is_empty()),
            "authData" => {
                let Value::Bytes(b) = v else {
                    panic!("authData 应为 byte string");
                };
                auth_data = b;
            }
            _ => {}
        }
    }
    (fmt, att_stmt_empty, auth_data)
}

/// 解 base64 clientDataJSON 为 JSON 并断言三字段。
fn check_client_data(b64: &str, kind: &str, challenge_b64: &str, origin: &str) {
    let raw = B64.decode(b64).unwrap();
    let v: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(v["type"], kind);
    assert_eq!(v["challenge"], challenge_b64);
    assert_eq!(v["origin"], origin);
}

/// 完整正向流程：注册（Es256 + EdDsa）→ 断言 → 独立验签 → sign_count 递增。
#[test]
fn passkeys_register_and_get_roundtrip() {
    let dir = TempDir::new().unwrap();
    let (handle, vault) = boot(&dir);
    let socket = handle.socket_path().to_path_buf();

    let mut client = TestClient::connect(&socket);
    let resp = client.change_public_keys("passkeys-client");
    assert_eq!(resp["success"], "true");

    // associate + test-associate（协议配对流）。
    let r = client.transact(
        "associate",
        json!({"idKey": "perm-key-b64", "key": B64.encode(client.secret.public_key().to_bytes())}),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["id"], "keyvault-browser-1");
    let r = client.transact(
        "test-associate",
        json!({"id": "keyvault-browser-1", "key": "perm-key-b64"}),
    );
    assert_eq!(r["success"], "true");

    // ---- 1. passkeys-register（Es256，缺省 alg）----
    let user_id_bytes = vec![1_u8, 2, 3, 4, 5];
    let user_id_b64 = B64.encode(&user_id_bytes);
    let reg_challenge = B64.encode("reg-challenge-es256");
    let r = client.transact(
        "passkeys-register",
        json!({
            "passkeys": {
                "url": "https://example.com",
                "rpId": "example.com",
                "rpName": "Example",
                "userName": "alice",
                "userDisplayName": "Alice",
                "userId": user_id_b64,
                "challenge": reg_challenge,
            }
        }),
    );
    assert_eq!(r["action"], "passkeys-register");
    assert_eq!(r["success"], "true", "register 应成功: {r}");
    assert!(r["error"].is_null());
    let resp = r["passkeys_response"].clone();
    let cred_id_b64 = resp["credentialId"].as_str().unwrap().to_owned();
    assert!(!cred_id_b64.is_empty());
    let att_b64 = resp["attestationObject"].as_str().unwrap().to_owned();
    check_client_data(
        resp["clientDataJSON"].as_str().unwrap(),
        "webauthn.create",
        &reg_challenge,
        "https://example.com",
    );
    // attestationObject 解回 CBOR：fmt == "none"，attStmt 空 map，authData 存在。
    let (fmt, att_stmt_empty, auth_data) = parse_attestation(&att_b64);
    assert_eq!(fmt, "none");
    assert!(att_stmt_empty);
    // authenticatorData 注册形态：37 + 18 + cred_id + cose；flags 0x41。
    let cred_id_bytes = B64.decode(&cred_id_b64).unwrap();
    let rp_hash = Sha256::digest(b"example.com");
    assert_eq!(&auth_data[..32], &rp_hash[..]);
    assert_eq!(auth_data[32], 0x41);
    assert_eq!(&auth_data[33..37], &[0, 0, 0, 0]);
    assert_eq!(&auth_data[37..53], &[0_u8; 16]);
    assert_eq!(&auth_data[53..55], &(cred_id_bytes.len() as u16).to_be_bytes());
    assert_eq!(&auth_data[55..55 + cred_id_bytes.len()], &cred_id_bytes[..]);
    // 凭据已入 store（Es256，字段齐全）。
    {
        let store = vault.store.lock().unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store[0].rp_id, "example.com");
        assert_eq!(store[0].user_name, "alice");
        assert_eq!(store[0].user_display_name, "Alice");
        assert_eq!(store[0].user_id, user_id_bytes);
        assert_eq!(store[0].alg, PasskeyAlg::Es256);
        assert_eq!(store[0].sign_count, 0);
        // authData 尾部 == COSE 公钥（长度严格等于 37+18+cred_id+cose）。
        let cose = &store[0].cose_public_key;
        assert_eq!(auth_data.len(), 37 + 18 + cred_id_bytes.len() + cose.len());
        assert_eq!(&auth_data[55 + cred_id_bytes.len()..], cose.as_slice());
    }

    // ---- 2. passkeys-register（EdDsa：alg -8；user 字段缺省回退）----
    let reg2_challenge = B64.encode("reg-challenge-eddsa");
    let r = client.transact(
        "passkeys-register",
        json!({
            "passkeys": {
                "url": "https://example.com",
                "userName": "bob",
                "challenge": reg2_challenge,
                "alg": -8,
            }
        }),
    );
    assert_eq!(r["success"], "true", "EdDsa register 应成功: {r}");
    let resp_ed = r["passkeys_response"].clone();
    let ed_id_b64 = resp_ed["credentialId"].as_str().unwrap().to_owned();
    assert_ne!(ed_id_b64, cred_id_b64);
    check_client_data(
        resp_ed["clientDataJSON"].as_str().unwrap(),
        "webauthn.create",
        &reg2_challenge,
        "https://example.com",
    );
    {
        let store = vault.store.lock().unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(store[1].alg, PasskeyAlg::EdDsa);
        assert_eq!(store[1].rp_id, "example.com");
        assert_eq!(store[1].user_name, "bob");
        assert_eq!(store[1].user_display_name, "bob");
        assert_eq!(store[1].user_id.len(), 16, "userId 缺省应随机 16 字节");
    }

    // ---- 3. passkeys-get（Es256，按 credentialIds 精确过滤）----
    let get_challenge = B64.encode("get-challenge-es256");
    let r = client.transact(
        "passkeys-get",
        json!({
            "passkeys": {
                "url": "https://example.com",
                "rpId": "example.com",
                "challenge": get_challenge,
                "credentialIds": [cred_id_b64],
            }
        }),
    );
    assert_eq!(r["action"], "passkeys-get");
    assert_eq!(r["success"], "true", "get 应成功: {r}");
    let resp = r["passkeys_response"].clone();
    assert_eq!(resp["credentialId"], cred_id_b64);
    assert_eq!(resp["signCount"], 1);
    assert_eq!(resp["userHandle"], user_id_b64);
    assert!(resp["attestationObject"].is_null());
    let sig_b64 = resp["signature"].as_str().unwrap().to_owned();
    assert!(!sig_b64.is_empty());
    let auth_b64 = resp["authenticatorData"].as_str().unwrap().to_owned();
    let cd_b64 = resp["clientDataJSON"].as_str().unwrap().to_owned();
    check_client_data(&cd_b64, "webauthn.get", &get_challenge, "https://example.com");
    let auth_data = B64.decode(&auth_b64).unwrap();
    let client_data = String::from_utf8(B64.decode(&cd_b64).unwrap()).unwrap();
    let sig = B64.decode(&sig_b64).unwrap();
    // 认证形态：37 字节，flags 0x05（UP|UV），signCount = 1。
    assert_eq!(auth_data.len(), 37);
    assert_eq!(&auth_data[..32], &rp_hash[..]);
    assert_eq!(auth_data[32], 0x05);
    assert_eq!(&auth_data[33..37], &[0, 0, 0, 1]);
    // 以 core::passkeys 的 COSE 公钥独立验签（authData || sha256(clientDataJSON)）。
    let es_cred = vault.store.lock().unwrap()[0].clone();
    assert!(verify_assertion(&es_cred, &auth_data, &client_data, &sig));
    // 篡改一字节 → 验证失败。
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;
    assert!(!verify_assertion(&es_cred, &auth_data, &client_data, &bad_sig));
    let mut bad_auth = auth_data.clone();
    bad_auth[36] ^= 0x01;
    assert!(!verify_assertion(&es_cred, &bad_auth, &client_data, &sig));

    // ---- 4. 再次 passkeys-get → sign_count 递增（2）并回写 store ----
    let r = client.transact(
        "passkeys-get",
        json!({
            "passkeys": {
                "url": "https://example.com",
                "rpId": "example.com",
                "challenge": B64.encode("get-challenge-2"),
                "credentialIds": [cred_id_b64],
            }
        }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["passkeys_response"]["signCount"], 2);
    assert_eq!(vault.store.lock().unwrap()[0].sign_count, 2);

    // ---- 5. EdDsa 断言（64 字节裸签名）----
    let ed_challenge = B64.encode("get-challenge-eddsa");
    let r = client.transact(
        "passkeys-get",
        json!({
            "passkeys": {
                "url": "https://example.com",
                "rpId": "example.com",
                "challenge": ed_challenge,
                "credentialIds": [ed_id_b64],
            }
        }),
    );
    assert_eq!(r["success"], "true", "EdDsa get 应成功: {r}");
    let resp = r["passkeys_response"].clone();
    assert_eq!(resp["signCount"], 1);
    let ed_auth = B64.decode(resp["authenticatorData"].as_str().unwrap()).unwrap();
    let ed_cd = String::from_utf8(
        B64.decode(resp["clientDataJSON"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    check_client_data(
        resp["clientDataJSON"].as_str().unwrap(),
        "webauthn.get",
        &ed_challenge,
        "https://example.com",
    );
    let ed_sig = B64.decode(resp["signature"].as_str().unwrap()).unwrap();
    assert_eq!(ed_sig.len(), 64);
    assert_eq!(ed_auth.len(), 37);
    assert_eq!(ed_auth[32], 0x05);
    let ed_cred = vault.store.lock().unwrap()[1].clone();
    assert!(verify_assertion(&ed_cred, &ed_auth, &ed_cd, &ed_sig));
    let mut bad_sig = ed_sig.clone();
    bad_sig[10] ^= 0x01;
    assert!(!verify_assertion(&ed_cred, &ed_auth, &ed_cd, &bad_sig));
    assert_eq!(vault.store.lock().unwrap()[1].sign_count, 1);

    // ---- 6. 空 credentialIds = 全部 → 取首条（Es256），sign_count = 3 ----
    let r = client.transact(
        "passkeys-get",
        json!({
            "passkeys": {
                "url": "https://sub.example.com",
                "rpId": "example.com",
                "challenge": B64.encode("get-challenge-any"),
            }
        }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["passkeys_response"]["credentialId"], cred_id_b64);
    assert_eq!(r["passkeys_response"]["signCount"], 3);

    // ---- 7. 负例：无匹配凭据 / 跨域 / 缺 url ----
    let r = client.transact(
        "passkeys-get",
        json!({
            "passkeys": {
                "url": "https://example.com",
                "rpId": "example.com",
                "challenge": B64.encode("x"),
                "credentialIds": ["no-such-cred"],
            }
        }),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["error"], "no matching credential");

    let r = client.transact(
        "passkeys-get",
        json!({
            "passkeys": {
                "url": "https://badexample.com",
                "rpId": "example.com",
                "challenge": B64.encode("x"),
            }
        }),
    );
    assert_eq!(r["success"], "false");
    assert!(r["error"].as_str().unwrap().contains("不匹配"), "跨域应拒绝: {r}");

    let r = client.transact("passkeys-register", json!({"passkeys": {"rpId": "example.com"}}));
    assert_eq!(r["success"], "false");
    assert!(r["error"].as_str().unwrap().contains("url"));

    // ---- 8. 锁定态 → 错误码 1 ----
    vault.locked.store(true, Ordering::SeqCst);
    let r = client.transact(
        "passkeys-register",
        json!({"passkeys": {"url": "https://example.com", "challenge": "AAAA"}}),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["errorCode"], "1");
    assert_eq!(r["error"], "Database not opened");
    let r = client.transact(
        "passkeys-get",
        json!({"passkeys": {"url": "https://example.com", "rpId": "example.com"}}),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["errorCode"], "1");
    vault.locked.store(false, Ordering::SeqCst);

    handle.stop();
}

/// 默认 SessionHandler（未覆盖 passkeys_*）→ success "false" + error "未接入"。
#[test]
fn default_handler_passkeys_not_implemented() {
    let dir = TempDir::new().unwrap();
    let socket = dir.path().join("default.sock");
    let handle = start_server(Some(&socket), DefaultPasskeysOff, 8).unwrap();
    let mut client = TestClient::connect(handle.socket_path());
    let resp = client.change_public_keys("default-client");
    assert_eq!(resp["success"], "true");

    let r = client.transact(
        "passkeys-register",
        json!({"passkeys": {"url": "https://example.com", "challenge": "AAAA"}}),
    );
    assert_eq!(r["action"], "passkeys-register");
    assert_eq!(r["success"], "false");
    assert!(
        r["error"].as_str().unwrap().contains("未接入"),
        "默认实现应提示未接入: {r}"
    );

    let r = client.transact(
        "passkeys-get",
        json!({"passkeys": {"url": "https://example.com", "rpId": "example.com"}}),
    );
    assert_eq!(r["success"], "false");
    assert!(r["error"].as_str().unwrap().contains("未接入"));

    handle.stop();
}

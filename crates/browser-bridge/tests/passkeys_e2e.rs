//! Passkeys 端到端回环集成测试（Wave 3；Wave 8 对齐官方 KeePassXC-Browser
//! 2.7.10 线格式）：真实 UDS 服务端 + 模拟官方扩展客户端（crypto_box 双端
//! 真实加解密），全走 tempfile。
//!
//! 官方线形态（Wave 8 P0-2）：
//! - 请求：顶层 `publicKey` JSON 对象（`rp` / `user` / `challenge` /
//!   `pubKeyCredParams` / `allowCredentials`）+ `origin` / `relatedOrigins`
//!   / `groupName` / `keys`；
//! - 响应：顶层 `response` 内嵌 `PublicKeyCredential`——`id` / `rawId`
//!   （**base64url**）/ `response{attestationObject|clientDataJSON|
//!   authenticatorData|signature|userHandle}` / `type == "public-key"`。
//!
//! 覆盖：握手（nonce+1）→ associate → passkeys-register（Es256 / EdDsa）→
//! attestationObject CBOR 解回（fmt "none"）+ authenticatorData 逐段校验 →
//! passkeys-get（allowCredentials 的 base64url id 过滤）→ 以 core::passkeys
//! 的 COSE 公钥独立验签（通过；篡改一字节失败）→ sign_count 递增回写 →
//! 空过滤取首条 / 无匹配 / 跨域拒绝 / relatedOrigins 命中 → 锁定态错误码 1
//! → 默认 SessionHandler 未接入错误 → 兼容旧 `passkeys` 嵌套形态。

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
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

    /// `change-public-keys`（2.7.10：请求带 24 字节 nonce，响应回 nonce+1）。
    fn change_public_keys(&mut self, client_id: &str) -> Value {
        let handshake_nonce = random_nonce();
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": B64.encode(self.secret.public_key().to_bytes()),
            "clientID": client_id,
            "nonce": B64.encode(handshake_nonce),
        })
        .to_string();
        protocol::write_frame(&mut self.stream, &frame).unwrap();
        let resp = self.read_frame_json();
        assert_eq!(
            resp["nonce"].as_str().unwrap(),
            B64.encode(protocol::increment_nonce(&handshake_nonce)),
            "握手响应 nonce 应为请求 nonce+1"
        );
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
        // P1-1：加密响应携带协议版本。
        assert_eq!(inner["version"].as_str().unwrap(), "2.7.10");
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

/// 官方线注册请求载荷（`publicKey` 对象 + origin 等）。
fn official_register(
    origin: &str,
    rp_id: &str,
    user_name: &str,
    user_display: &str,
    user_id_b64: &str,
    challenge_b64: &str,
    alg: i64,
) -> Value {
    json!({
        "origin": origin,
        "relatedOrigins": [],
        "groupName": "E2E 分组",
        "keys": [{"id": "keyvault-browser-1", "key": "perm-key-b64"}],
        "publicKey": {
            "challenge": challenge_b64,
            "rp": {"id": rp_id, "name": "E2E RP"},
            "user": {"id": user_id_b64, "name": user_name, "displayName": user_display},
            "pubKeyCredParams": [{"type": "public-key", "alg": alg}],
            "timeout": 60000,
            "attestation": "none"
        }
    })
}

/// 官方线认证请求载荷（`publicKey` + origin + 可选 allowCredentials）。
fn official_get(origin: &str, rp_id: &str, challenge_b64: &str, allowed_b64url: &[String]) -> Value {
    let allow: Vec<Value> = allowed_b64url
        .iter()
        .map(|id| json!({"type": "public-key", "id": id}))
        .collect();
    let mut public_key = json!({
        "challenge": challenge_b64,
        "rpId": rp_id,
        "userVerification": "preferred",
    });
    if !allow.is_empty() {
        public_key["allowCredentials"] = json!(allow);
    }
    json!({
        "origin": origin,
        "keys": [{"id": "keyvault-browser-1", "key": "perm-key-b64"}],
        "publicKey": public_key,
    })
}

/// 解 attestationObject（base64url → CBOR map）→ (fmt, attStmt 为空, authData)。
fn parse_attestation(b64url: &str) -> (String, bool, Vec<u8>) {
    use keyvault_core::passkeys::ciborium::{self, Value};
    assert!(!b64url.contains('+') && !b64url.contains('/') && !b64url.contains('='));
    let bytes = URL_SAFE_NO_PAD.decode(b64url).unwrap();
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

/// 解 base64url clientDataJSON 为 JSON 并断言三字段。
fn check_client_data(b64url: &str, kind: &str, challenge_b64: &str, origin: &str) {
    assert!(!b64url.contains('+') && !b64url.contains('/') && !b64url.contains('='));
    let raw = URL_SAFE_NO_PAD.decode(b64url).unwrap();
    let v: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(v["type"], kind);
    assert_eq!(v["challenge"], challenge_b64);
    assert_eq!(v["origin"], origin);
    assert_eq!(v["crossOrigin"], false);
}

/// 断言响应是官方 `PublicKeyCredential` 形态，返回其 `rawId`（base64url）。
fn expect_public_key_credential(cred: &Value) -> String {
    assert_eq!(cred["type"], "public-key", "type 应为 public-key: {cred}");
    let raw_id = cred["rawId"].as_str().expect("rawId 应为字符串");
    assert!(
        !raw_id.contains('+') && !raw_id.contains('/') && !raw_id.contains('='),
        "rawId 应为 base64url（无 +/=）: {raw_id}"
    );
    assert_eq!(cred["id"], cred["rawId"], "id 与 rawId 同值");
    assert!(cred["response"].is_object(), "response 应为对象");
    raw_id.to_owned()
}

/// 完整正向流程（官方 2.7.10 线）：注册（Es256 + EdDsa）→ 断言 →
/// 独立验签 → sign_count 递增 → relatedOrigins 命中 → 负例。
#[test]
fn passkeys_register_and_get_roundtrip_official_wire() {
    let dir = TempDir::new().unwrap();
    let (handle, vault) = boot(&dir);
    let socket = handle.socket_path().to_path_buf();

    let mut client = TestClient::connect(&socket);
    let resp = client.change_public_keys("passkeys-client");
    assert_eq!(resp["success"], "true");
    assert_eq!(resp["version"], "2.7.10");

    // associate（协议配对流；官方线 passkeys 请求同帧携带 keys）。
    let r = client.transact(
        "associate",
        json!({"idKey": "perm-key-b64", "key": B64.encode(client.secret.public_key().to_bytes())}),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["id"], "keyvault-browser-1");

    // ---- 1. passkeys-register（Es256，官方 publicKey 对象形态）----
    let user_id_bytes = vec![1_u8, 2, 3, 4, 5];
    let user_id_b64 = B64.encode(&user_id_bytes);
    let reg_challenge = B64.encode("reg-challenge-es256");
    let r = client.transact(
        "passkeys-register",
        official_register(
            "https://example.com",
            "example.com",
            "alice",
            "Alice",
            &user_id_b64,
            &reg_challenge,
            -7,
        ),
    );
    assert_eq!(r["action"], "passkeys-register");
    assert_eq!(r["success"], "true", "register 应成功: {r}");
    assert!(r["error"].is_null());
    // 官方响应形态：顶层 response 内嵌 PublicKeyCredential。
    let cred = r["response"].clone();
    let raw_id_b64url = expect_public_key_credential(&cred);
    let inner = &cred["response"];
    let att_b64 = inner["attestationObject"].as_str().unwrap().to_owned();
    let cd_b64 = inner["clientDataJSON"].as_str().unwrap().to_owned();
    assert!(inner["authenticatorData"].is_string());
    assert!(inner["publicKey"].is_string());
    assert_eq!(inner["publicKeyAlgorithm"], -7);
    assert_eq!(cred["authenticatorAttachment"], "platform");
    assert!(cred["clientExtensionResults"].is_object());
    assert!(inner["clientExtensionResults"].is_object());
    check_client_data(&cd_b64, "webauthn.create", &reg_challenge, "https://example.com");
    // 兼容：旧 `passkeys_response` 并存（credentialId 为标准 base64）。
    let legacy_id = r["passkeys_response"]["credentialId"].as_str().unwrap();
    assert_eq!(
        B64.decode(legacy_id).unwrap(),
        URL_SAFE_NO_PAD.decode(&raw_id_b64url).unwrap(),
        "新旧形态应指向同一凭据"
    );
    // attestationObject 解回 CBOR：fmt == "none"，attStmt 空 map，authData 存在。
    let (fmt, att_stmt_empty, auth_data) = parse_attestation(&att_b64);
    assert_eq!(fmt, "none");
    assert!(att_stmt_empty);
    // authenticatorData 注册形态：37 + 18 + cred_id + cose；flags 0x45（UP|UV|AT）。
    let cred_id_bytes = URL_SAFE_NO_PAD.decode(&raw_id_b64url).unwrap();
    let rp_hash = Sha256::digest(b"example.com");
    assert_eq!(&auth_data[..32], &rp_hash[..]);
    assert_eq!(auth_data[32], 0x45);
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
        official_register(
            "https://example.com",
            "",
            "bob",
            "",
            "",
            &reg2_challenge,
            -8,
        ),
    );
    assert_eq!(r["success"], "true", "EdDsa register 应成功: {r}");
    let ed_raw_id = expect_public_key_credential(&r["response"]);
    assert_ne!(ed_raw_id, raw_id_b64url);
    check_client_data(
        r["response"]["response"]["clientDataJSON"].as_str().unwrap(),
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

    // ---- 3. passkeys-get（Es256，allowCredentials 的 base64url id 过滤）----
    let get_challenge = B64.encode("get-challenge-es256");
    let r = client.transact(
        "passkeys-get",
        official_get("https://example.com", "example.com", &get_challenge, std::slice::from_ref(&raw_id_b64url)),
    );
    assert_eq!(r["action"], "passkeys-get");
    assert_eq!(r["success"], "true", "get 应成功: {r}");
    let cred = r["response"].clone();
    assert_eq!(cred["rawId"], json!(raw_id_b64url));
    let inner = &cred["response"];
    assert!(inner.get("attestationObject").is_none());
    let sig_b64 = inner["signature"].as_str().unwrap().to_owned();
    assert!(!sig_b64.is_empty());
    assert!(!sig_b64.contains('+') && !sig_b64.contains('/') && !sig_b64.contains('='));
    assert_eq!(inner["userHandle"], json!(URL_SAFE_NO_PAD.encode(&user_id_bytes)));
    let auth_b64 = inner["authenticatorData"].as_str().unwrap().to_owned();
    assert!(!auth_b64.contains('+') && !auth_b64.contains('/') && !auth_b64.contains('='));
    let cd_b64 = inner["clientDataJSON"].as_str().unwrap().to_owned();
    check_client_data(&cd_b64, "webauthn.get", &get_challenge, "https://example.com");
    let auth_data = URL_SAFE_NO_PAD.decode(&auth_b64).unwrap();
    let client_data = String::from_utf8(URL_SAFE_NO_PAD.decode(&cd_b64).unwrap()).unwrap();
    let sig = URL_SAFE_NO_PAD.decode(&sig_b64).unwrap();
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
        official_get(
            "https://example.com",
            "example.com",
            &B64.encode("get-challenge-2"),
            std::slice::from_ref(&raw_id_b64url),
        ),
    );
    assert_eq!(r["success"], "true");
    // 官方 response 不含 signCount 字段（计数在 authenticatorData 内）；
    // 旧 `passkeys_response` 并存形态仍携带 signCount。
    assert_eq!(r["passkeys_response"]["signCount"], 2);
    assert_eq!(vault.store.lock().unwrap()[0].sign_count, 2);

    // ---- 5. EdDsa 断言（64 字节裸签名）----
    let ed_challenge = B64.encode("get-challenge-eddsa");
    let r = client.transact(
        "passkeys-get",
        official_get("https://example.com", "example.com", &ed_challenge, std::slice::from_ref(&ed_raw_id)),
    );
    assert_eq!(r["success"], "true", "EdDsa get 应成功: {r}");
    let cred = r["response"].clone();
    assert_eq!(expect_public_key_credential(&cred), ed_raw_id);
    let inner = &cred["response"];
    // 计数从 authenticatorData 第 33..37 字节（BE u32）解出。
    let ed_auth_b64 = inner["authenticatorData"].as_str().unwrap();
    assert_eq!(
        u32::from_be_bytes(URL_SAFE_NO_PAD.decode(ed_auth_b64).unwrap()[33..37].try_into().unwrap()),
        1
    );
    let ed_auth = URL_SAFE_NO_PAD.decode(inner["authenticatorData"].as_str().unwrap()).unwrap();
    let ed_cd = String::from_utf8(
        URL_SAFE_NO_PAD.decode(inner["clientDataJSON"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let ed_sig = URL_SAFE_NO_PAD.decode(inner["signature"].as_str().unwrap()).unwrap();
    assert_eq!(ed_sig.len(), 64);
    assert_eq!(ed_auth.len(), 37);
    assert_eq!(ed_auth[32], 0x05);
    let ed_cred = vault.store.lock().unwrap()[1].clone();
    assert!(verify_assertion(&ed_cred, &ed_auth, &ed_cd, &ed_sig));
    let mut bad_sig = ed_sig.clone();
    bad_sig[10] ^= 0x01;
    assert!(!verify_assertion(&ed_cred, &ed_auth, &ed_cd, &bad_sig));
    assert_eq!(vault.store.lock().unwrap()[1].sign_count, 1);

    // ---- 6. 空 allowCredentials = 全部 → 取首条（Es256），sign_count = 3 ----
    let r = client.transact(
        "passkeys-get",
        official_get(
            "https://sub.example.com",
            "example.com",
            &B64.encode("get-challenge-any"),
            &[],
        ),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["response"]["rawId"], json!(raw_id_b64url));
    assert_eq!(r["passkeys_response"]["signCount"], 3);

    // ---- 6b. relatedOrigins：主 origin 不匹配但候选命中 → 放行 ----
    let mut req = official_get(
        "https://other.org",
        "example.com",
        &B64.encode("get-challenge-related"),
        std::slice::from_ref(&raw_id_b64url),
    );
    req["relatedOrigins"] = json!(["https://example.com"]);
    let r = client.transact("passkeys-get", req);
    assert_eq!(r["success"], "true", "relatedOrigins 候选命中应放行: {r}");
    assert_eq!(r["passkeys_response"]["signCount"], 4);

    // ---- 6c. 缺省 rpId 按 WebAuthn 规范从 origin 推导 ----
    let r = client.transact(
        "passkeys-get",
        json!({
            "origin": "https://example.com",
            "keys": [{"id": "keyvault-browser-1", "key": "perm-key-b64"}],
            "publicKey": {"challenge": B64.encode("get-challenge-no-rpid")},
        }),
    );
    assert_eq!(r["success"], "true", "缺省 rpId 应成功: {r}");
    assert_eq!(r["passkeys_response"]["signCount"], 5);

    // ---- 7. 负例：无匹配凭据 / 跨域 / 缺 url（按官方契约 success="true" + response.errorCode）----
    let r = client.transact(
        "passkeys-get",
        official_get(
            "https://example.com",
            "example.com",
            &B64.encode("x"),
            &["bm8tc3VjaC1jcmVk".to_owned()],
        ),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["error"], "no matching credential");
    assert_eq!(r["errorCode"], "15");
    assert_eq!(r["response"]["errorCode"], 15);

    let r = client.transact(
        "passkeys-get",
        official_get("https://badexample.com", "example.com", &B64.encode("x"), &[]),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["errorCode"], "28");
    assert_eq!(r["response"]["errorCode"], 28);
    assert!(r["error"].as_str().unwrap().contains("不匹配"), "跨域应拒绝: {r}");

    let mut no_origin = official_register("", "", "", "", "", &B64.encode("x"), -7);
    no_origin["origin"].take();
    let r = client.transact("passkeys-register", no_origin);
    assert_eq!(r["success"], "true");
    assert_eq!(r["errorCode"], "25");
    assert_eq!(r["response"]["errorCode"], 25);
    assert!(r["error"].as_str().unwrap().contains("url"), "缺 origin 应拒绝: {r}");

    // ---- 8. 锁定态 → 错误码 1 ----
    vault.locked.store(true, Ordering::SeqCst);
    let r = client.transact(
        "passkeys-register",
        official_register(
            "https://example.com",
            "",
            "",
            "",
            "",
            &B64.encode("x"),
            -7,
        ),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["errorCode"], "1");
    assert_eq!(r["error"], "Database not opened");
    let r = client.transact(
        "passkeys-get",
        official_get("https://example.com", "example.com", &B64.encode("x"), &[]),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["errorCode"], "1");
    vault.locked.store(false, Ordering::SeqCst);

    // ---- 9. 兼容：旧 `passkeys` 嵌套请求形态仍被接受 ----
    let legacy_challenge = B64.encode("legacy-shape");
    let r = client.transact(
        "passkeys-register",
        json!({
            "keys": [{"id": "keyvault-browser-1", "key": "perm-key-b64"}],
            "passkeys": {
                "url": "https://example.com",
                "rpId": "example.com",
                "userName": "legacy-user",
                "challenge": legacy_challenge,
            }
        }),
    );
    assert_eq!(r["success"], "true", "旧嵌套形态应兼容: {r}");
    expect_public_key_credential(&r["response"]);
    assert_eq!(vault.store.lock().unwrap().len(), 3);
    assert_eq!(vault.store.lock().unwrap()[2].user_name, "legacy-user");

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
        official_register(
            "https://example.com",
            "",
            "",
            "",
            "",
            &B64.encode("x"),
            -7,
        ),
    );
    assert_eq!(r["action"], "passkeys-register");
    assert_eq!(r["success"], "true");
    assert!(
        r["error"].as_str().unwrap().contains("未接入"),
        "默认实现应提示未接入: {r}"
    );
    assert_eq!(r["errorCode"], "31");
    assert_eq!(r["response"]["errorCode"], 31);
    assert!(
        r["response"].get("id").is_none() && r["response"].get("rawId").is_none(),
        "失败路径不应伪造 PublicKeyCredential: {r}"
    );

    let r = client.transact(
        "passkeys-get",
        official_get("https://example.com", "example.com", &B64.encode("x"), &[]),
    );
    assert_eq!(r["success"], "true");
    assert!(r["error"].as_str().unwrap().contains("未接入"));

    handle.stop();
}

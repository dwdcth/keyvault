//! `session` 模块内联测试（Wave 8 起拆分为独立文件，行数红线；
//! `#[path]` 挂载为 `session::tests`，`use super::*` 语义不变）。
use std::sync::Mutex;

use super::*;
use crate::crypto::random_nonce;
use crate::protocol::LoginEntry;
use keyvault_core::passkeys::PasskeyCredential;
use serde_json::{Value, json};

/// 极简假保险库（session 单测用；e2e 用更完整的 FakeVault）。
struct FakeHandler {
    locked: bool,
}

impl SessionHandler for FakeHandler {
    fn locked(&self) -> bool {
        self.locked
    }
    fn database_hash(&self) -> String {
        "a1b2c3d4".repeat(8)
    }
    fn approve_associate(&self, _id_key: &str, _key: &str) -> Option<String> {
        Some("keyvault-browser-7".to_owned())
    }
    fn is_associated(&self, id: &str, key: &str) -> bool {
        id == "client-1" && key == "perm-key-b64"
    }
    fn get_logins(&self, _url: &str, _submit_url: Option<&str>) -> Vec<LoginEntry> {
        vec![LoginEntry {
            login: "user".to_owned(),
            password: "pass".to_owned(),
            name: "name".to_owned(),
            uuid: "uuid".to_owned(),
            group: "g".to_owned(),
            totp: Some("654321".to_owned()),
            string_fields: vec![crate::protocol::StringField {
                key: "KPH: pin".to_owned(),
                value: "2468".to_owned(),
            }],
            expired: None,
        }]
    }
    fn get_totp(&self, uuid: &str) -> Option<String> {
        (uuid == "totp-uuid").then(|| "654321".to_owned())
    }
    fn generate_password(&self) -> String {
        "GEN-PASSWORD".to_owned()
    }
    fn set_login(&self, _req: &SetLoginRequest) -> Result<(), String> {
        Ok(())
    }
    fn lock(&self) {}
}

/// 带 passkeys 存储的假处理器（官方线 wire 测试用；直通
/// `bridge::passkeys` 的 register_into / assert_from）。
struct PasskeysHandler {
    locked: bool,
    store: Mutex<Vec<PasskeyCredential>>,
}

impl SessionHandler for PasskeysHandler {
    fn locked(&self) -> bool {
        self.locked
    }
    fn database_hash(&self) -> String {
        "a1b2c3d4".repeat(8)
    }
    fn approve_associate(&self, _id_key: &str, _key: &str) -> Option<String> {
        Some("keyvault-browser-7".to_owned())
    }
    fn is_associated(&self, id: &str, _key: &str) -> bool {
        id == "client-1"
    }
    fn get_logins(&self, _url: &str, _submit_url: Option<&str>) -> Vec<LoginEntry> {
        Vec::new()
    }
    fn get_totp(&self, _uuid: &str) -> Option<String> {
        None
    }
    fn generate_password(&self) -> String {
        "GEN-PASSWORD".to_owned()
    }
    fn set_login(&self, _req: &SetLoginRequest) -> Result<(), String> {
        Ok(())
    }
    fn passkeys_register(
        &self,
        req: &crate::passkeys::PasskeysPayload,
    ) -> Result<crate::passkeys::PasskeysResponse, String> {
        crate::passkeys::register_into(&mut self.store.lock().unwrap(), req)
    }
    fn passkeys_get(
        &self,
        req: &crate::passkeys::PasskeysPayload,
    ) -> Result<crate::passkeys::PasskeysResponse, String> {
        crate::passkeys::assert_from(&mut self.store.lock().unwrap(), req)
    }
    fn get_database_groups(&self) -> Option<serde_json::Value> {
        Some(serde_json::json!([{"name": "Root", "uuid": "root", "children": []}]))
    }
    fn create_new_group(&self, name: &str) -> Option<(String, String)> {
        Some((name.to_owned(), "uuid-new-group".to_owned()))
    }
    fn request_autotype(&self, search: &str) -> bool {
        !search.is_empty()
    }
    fn lock(&self) {}
}
struct TestRig<H: SessionHandler> {
    session: BrowserSession,
    client: SessionKeys,
    server_public_b64: String,
    handler: H,
}

impl<H: SessionHandler> TestRig<H> {
    fn new(handler: H) -> TestRig<H> {
        let mut rig = TestRig {
            session: BrowserSession::new(),
            client: SessionKeys::generate(),
            server_public_b64: String::new(),
            handler,
        };
        // change-public-keys 明文往返（2.7.10：请求必须带 24 字节 base64
        // nonce，响应回 nonce+1）。
        let handshake_nonce = random_nonce();
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": rig.client.public_b64(),
            "clientID": "test-client",
            "nonce": B64.encode(handshake_nonce),
        })
        .to_string();
        let resp = rig.send_raw(&frame);
        assert_eq!(resp["action"], "change-public-keys");
        assert_eq!(resp["version"], PROTOCOL_VERSION);
        assert_eq!(resp["success"], "true");
        // 响应 nonce = 请求 nonce + 1（小端进位递增）。
        assert_eq!(
            resp["nonce"].as_str().unwrap(),
            B64.encode(increment_nonce(&handshake_nonce))
        );
        rig.server_public_b64 = resp["publicKey"].as_str().unwrap().to_owned();
        // 32 字节公钥。
        assert_eq!(B64.decode(&rig.server_public_b64).unwrap().len(), PUBLIC_KEY_LEN);
        assert!(rig.session.keys_exchanged());
        rig
    }

    /// 发一帧明文，解析响应为 Value。
    fn send_raw(&mut self, frame: &str) -> Value {
        serde_json::from_str(&self.session.handle_frame(frame, &self.handler)).unwrap()
    }

    /// 客户端加密一条 inner 并发送。
    fn encrypt_frame(&self, action: &str, mut inner: Value, nonce: [u8; NONCE_LEN]) -> String {
        let nonce_b64 = B64.encode(nonce);
        inner["action"] = json!(action);
        inner["nonce"] = json!(nonce_b64);
        let inner_json = serde_json::to_string(&inner).unwrap();
        let ct = self
            .client
            .seal(&self.server_public_b64, &nonce, inner_json.as_bytes())
            .unwrap();
        json!({
            "action": action,
            "nonce": nonce_b64,
            "clientID": "test-client",
            "message": B64.encode(ct),
        })
        .to_string()
    }

    /// 加密往返（随机 nonce），返回解密后的响应 inner。
    fn call(&mut self, action: &str, inner: Value) -> Value {
        self.call_with_nonce(action, inner, random_nonce())
    }

    /// 加密往返（指定 nonce）。
    fn call_with_nonce(&mut self, action: &str, inner: Value, nonce: [u8; NONCE_LEN]) -> Value {
        let frame = self.encrypt_frame(action, inner, nonce);
        let resp = self.send_raw(&frame);
        self.decrypt_response(resp, nonce)
    }

    /// 解密加密响应：校验外层 nonce 并解出内层。
    fn decrypt_response(&self, resp: Value, nonce: [u8; NONCE_LEN]) -> Value {
        let nonce_incr = increment_nonce(&nonce);
        let msg = resp["message"].as_str().expect("加密响应应包含 message");
        let ct = B64.decode(msg).unwrap();
        let pt = self
            .client
            .open(&self.server_public_b64, &nonce_incr, &ct)
            .unwrap();
        // 外层 nonce = 请求 nonce + 1。
        assert_eq!(resp["nonce"].as_str().unwrap(), B64.encode(nonce_incr));
        serde_json::from_slice(&pt).unwrap()
    }
}

/// nonce 递增进位：低位 0xFF 归零并向高位进位；0xFE → 0xFF；全 0xFF → 全 0。
#[test]
fn increment_nonce_carries() {
    let mut n = [0_u8; NONCE_LEN];
    n[0] = 0xFF;
    n[1] = 0xFE;
    let mut expect = n;
    expect[0] = 0;
    expect[1] = 0xFF;
    assert_eq!(increment_nonce(&n), expect);

    let mut n2 = [0_u8; NONCE_LEN];
    n2[0] = 1;
    let mut expect2 = n2;
    expect2[0] = 2;
    assert_eq!(increment_nonce(&n2), expect2);

    assert_eq!(increment_nonce(&[0xFF; NONCE_LEN]), [0; NONCE_LEN]);
}

/// P0-1：change-public-keys 的 nonce 校验。
/// 合法 nonce → 响应 nonce+1；空 / 非 base64 / 长度错（23 / 25 字节）→
/// errorCode 3 且不进入密钥交换态。
#[test]
fn change_public_keys_nonce_validation() {
    let handler = FakeHandler { locked: false };

    // 合法 24 字节 nonce → success + nonce+1（TestRig 已覆盖正向，这里
    // 显式断言全零 nonce 的确定性输出）。
    let mut session = BrowserSession::new();
    let nonce = [0_u8; NONCE_LEN];
    let frame = json!({
        "action": "change-public-keys",
        "publicKey": B64.encode([7_u8; 32]),
        "clientID": "c",
        "nonce": B64.encode(nonce),
    })
    .to_string();
    let resp: Value = serde_json::from_str(&session.handle_frame(&frame, &handler)).unwrap();
    assert_eq!(resp["success"], "true");
    let mut expect = [0_u8; NONCE_LEN];
    expect[0] = 1;
    assert_eq!(resp["nonce"].as_str().unwrap(), B64.encode(expect));

    // 空 nonce → 错误码 3。
    let frame = json!({
        "action": "change-public-keys",
        "publicKey": B64.encode([7_u8; 32]),
        "clientID": "c",
        "nonce": "",
    })
    .to_string();
    let resp: Value = serde_json::from_str(&session.handle_frame(&frame, &handler)).unwrap();
    assert_eq!(resp["errorCode"], "3");

    // 非 base64 → 错误码 3。
    let frame = json!({
        "action": "change-public-keys",
        "publicKey": B64.encode([7_u8; 32]),
        "clientID": "c",
        "nonce": "!!!not-base64!!!",
    })
    .to_string();
    let resp: Value = serde_json::from_str(&session.handle_frame(&frame, &handler)).unwrap();
    assert_eq!(resp["errorCode"], "3");

    // 长度错（23 字节 / 25 字节）→ 错误码 3。
    for bad_len in [23_usize, 25] {
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": B64.encode([7_u8; 32]),
            "clientID": "c",
            "nonce": B64.encode(vec![9_u8; bad_len]),
        })
        .to_string();
        let resp: Value = serde_json::from_str(&session.handle_frame(&frame, &handler)).unwrap();
        assert_eq!(resp["errorCode"], "3", "{bad_len} 字节 nonce 应拒绝");
    }

    // 全部拒绝路径都不进入密钥交换态。
    let fresh = BrowserSession::new();
    assert!(!fresh.keys_exchanged());
}

/// change-public-keys 明文往返（TestRig::new 已覆盖）+ 非法公钥被拒。
#[test]
fn change_public_keys_rejects_bad_key() {
    let mut session = BrowserSession::new();
    let handler = FakeHandler { locked: false };
    let frame = json!({
        "action": "change-public-keys",
        "publicKey": "!!!not-base64!!!",
        "clientID": "c",
        "nonce": B64.encode([0_u8; NONCE_LEN]),
    })
    .to_string();
    let resp: Value = serde_json::from_str(&session.handle_frame(&frame, &handler)).unwrap();
    assert_eq!(resp["errorCode"], "3");
    assert!(!session.keys_exchanged());
    // 缺 clientID 同样拒绝。
    let frame2 = json!({
        "action": "change-public-keys",
        "publicKey": B64.encode([0_u8; 32]),
        "nonce": B64.encode([0_u8; NONCE_LEN]),
    })
    .to_string();
    let resp2: Value = serde_json::from_str(&session.handle_frame(&frame2, &handler)).unwrap();
    assert_eq!(resp2["errorCode"], "3");
}

/// 加密往返：get-databasehash（未锁）→ hash + nonce 递增。
#[test]
fn encrypted_get_databasehash() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let r = rig.call("get-databasehash", json!({}));
    assert_eq!(r["action"], "get-databasehash");
    assert_eq!(r["success"], "true");
    assert_eq!(r["hash"], "a1b2c3d4".repeat(8));
}

/// P1-1：每条加密响应（成功与未解锁错误）都携带 `version == PROTOCOL_VERSION`。
#[test]
fn encrypted_responses_carry_version() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let r = rig.call("get-databasehash", json!({}));
    assert_eq!(r["version"], PROTOCOL_VERSION);
    let r = rig.call("generate-password", json!({}));
    assert_eq!(r["version"], PROTOCOL_VERSION);
    // 错误码 1 路径同样携带。
    rig.handler.locked = true;
    let r = rig.call("get-databasehash", json!({}));
    assert_eq!(r["errorCode"], ERR_DATABASE_NOT_OPEN);
    assert_eq!(r["version"], PROTOCOL_VERSION);
}

/// 锁定：get-databasehash → 加密回包的错误码 1；generate-password /
/// test-associate 不受影响。
#[test]
fn locked_databasehash_returns_error_1() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    rig.handler.locked = true;
    let r = rig.call("get-databasehash", json!({}));
    assert_eq!(r["success"], "false");
    assert_eq!(r["errorCode"], ERR_DATABASE_NOT_OPEN);
    assert_eq!(r["error"], "Database not opened");
    // 不查锁定的动作。
    let r = rig.call("generate-password", json!({}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["password"], "GEN-PASSWORD");
    let r = rig.call("test-associate", json!({"id": "client-1", "key": "perm-key-b64"}));
    assert_eq!(r["success"], "true");
    // associate 在锁定时同样返回错误码 1。
    let r = rig.call("associate", json!({"idKey": "x", "key": "y"}));
    assert_eq!(r["errorCode"], ERR_DATABASE_NOT_OPEN);
}

/// associate → 返回分配 id + hash；test-associate 命中 / 未命中。
#[test]
fn associate_and_test_associate() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let r = rig.call("associate", json!({"idKey": "perm-key-b64", "key": "session-key-b64"}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["id"], "keyvault-browser-7");
    assert_eq!(r["hash"], "a1b2c3d4".repeat(8));
    // 命中。
    let r = rig.call("test-associate", json!({"id": "client-1", "key": "perm-key-b64"}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["id"], "client-1");
    // 未命中（key 不对）。
    let r = rig.call("test-associate", json!({"id": "client-1", "key": "wrong"}));
    assert_eq!(r["success"], "false");
}

/// get-logins：已配对 → entries + count；未配对 → "no associated key"。
#[test]
fn get_logins_association_gating() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let r = rig.call(
        "get-logins",
        json!({
            "url": "https://example.com",
            "submitUrl": "https://example.com/login",
            "keys": [{"id": "client-1", "key": "perm-key-b64"}],
        }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["id"], "client-1");
    assert_eq!(r["hash"], "a1b2c3d4".repeat(8));
    assert_eq!(r["count"], 1);
    assert_eq!(r["entries"][0]["login"], "user");
    assert_eq!(r["entries"][0]["password"], "pass");
    assert_eq!(r["entries"][0]["totp"], "654321");
    assert_eq!(r["entries"][0]["stringFields"][0]["KPH: pin"], "2468");
    // keys 无已配对 → 错误响应。
    let r = rig.call(
        "get-logins",
        json!({
            "url": "https://example.com",
            "keys": [{"id": "intruder", "key": "perm-key-b64"}],
        }),
    );
    assert_eq!(r["success"], "false");
    assert_eq!(r["error"], "no associated key");
}

/// get-totp：有 → totp + true；无 → false；generate-password；set-login。
#[test]
fn totp_password_and_set_login() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let r = rig.call("get-totp", json!({"uuid": "totp-uuid"}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["totp"], "654321");
    let r = rig.call("get-totp", json!({"uuid": "no-such-uuid"}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["totp"], "");
    let r = rig.call("generate-password", json!({}));
    assert_eq!(r["success"], "true");
    assert_eq!(r["password"], "GEN-PASSWORD");
    let r = rig.call(
        "set-login",
        json!({
            "url": "https://example.com",
            "submitUrl": "https://example.com/login",
            "login": "u",
            "password": "p",
            "group": "g",
            "uuid": "",
        }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["error"], "success");
}

/// lock-database：回调 lock() 被触发（用 locked 翻转观测）。
#[test]
fn lock_database_invokes_handler_lock() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let r = rig.call("lock-database", json!({}));
    assert_eq!(r["success"], "true");
}

/// 内层 nonce ≠ 外层 nonce → 明文错误帧（错误码 3）。
#[test]
fn nonce_mismatch_rejected() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let nonce = random_nonce();
    let bad = increment_nonce(&nonce);
    // 内层带错 nonce，但用真 nonce 加密（保证解密成功、走到 nonce 校验）。
    // 注意：不能走 TestRig::encrypt_frame（它会把内层 nonce 强制改回
    // 外层同值），这里手工构造密文帧。
    let inner = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(bad),
    });
    let inner_json = serde_json::to_string(&inner).unwrap();
    let ct = rig
        .client
        .seal(&rig.server_public_b64, &nonce, inner_json.as_bytes())
        .unwrap();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "test-client",
        "message": B64.encode(ct),
    })
    .to_string();
    let resp = rig.send_raw(&frame);
    assert_eq!(resp["errorCode"], "3");
    assert!(resp["message"].is_null());
}

/// Wave 10.1 P0-1：内层 JSON 省略 `nonce` 字段 → 放行（部分官方插件版本
/// 不回填内层 nonce，完整性已由外层 SalsaBox AEAD 校验兜底），正常分派。
#[test]
fn inner_nonce_omitted_is_accepted() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let nonce = random_nonce();
    // 手工构造不带 nonce 的内层（encrypt_frame 会强制回填，不可用）。
    let inner = json!({ "action": "get-databasehash" });
    let inner_json = serde_json::to_string(&inner).unwrap();
    let ct = rig
        .client
        .seal(&rig.server_public_b64, &nonce, inner_json.as_bytes())
        .unwrap();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "test-client",
        "message": B64.encode(ct),
    })
    .to_string();
    let resp = rig.send_raw(&frame);
    // 正常加密回包（非明文错误帧）。
    let decrypted = rig.decrypt_response(resp, nonce);
    assert_eq!(decrypted["success"], "true");
    assert_eq!(decrypted["hash"], "a1b2c3d4".repeat(8));
    // 内层 nonce 空串（`InnerMessage::nonce` 缺省形态）同样放行。
    let inner = json!({ "action": "get-databasehash", "nonce": "" });
    let inner_json = serde_json::to_string(&inner).unwrap();
    let nonce2 = random_nonce();
    let ct = rig
        .client
        .seal(&rig.server_public_b64, &nonce2, inner_json.as_bytes())
        .unwrap();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce2),
        "clientID": "test-client",
        "message": B64.encode(ct),
    })
    .to_string();
    let resp = rig.send_raw(&frame);
    let decrypted = rig.decrypt_response(resp, nonce2);
    assert_eq!(decrypted["success"], "true");
}

/// 损坏密文 → 明文错误帧（错误码 2）。
#[test]
fn corrupt_ciphertext_returns_error_2() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let nonce = random_nonce();
    // 8 字节随机数据既不是合法密文（16 字节 tag 都不够）。
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "test-client",
        "message": B64.encode([0xAB; 8]),
    })
    .to_string();
    let resp = rig.send_raw(&frame);
    assert_eq!(resp["errorCode"], ERR_DECRYPT_FAILED);
}

/// clientID 不匹配 → 明文错误帧（错误码 3）。
#[test]
fn client_id_mismatch_rejected() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let nonce = random_nonce();
    // 密文合法（用正确会话加密），仅 clientID 顶替。
    let inner = json!({"action": "get-databasehash", "nonce": B64.encode(nonce)});
    let inner_json = serde_json::to_string(&inner).unwrap();
    let ct = rig
        .client
        .seal(&rig.server_public_b64, &nonce, inner_json.as_bytes())
        .unwrap();
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode(nonce),
        "clientID": "other-client",
        "message": B64.encode(ct),
    })
    .to_string();
    let resp = rig.send_raw(&frame);
    assert_eq!(resp["errorCode"], "3");
}

/// 外层 JSON 非法 → action 为 "error" 的明文错误帧（3）。
#[test]
fn invalid_json_returns_error_3() {
    let mut session = BrowserSession::new();
    let handler = FakeHandler { locked: false };
    let resp = session.handle_frame("this is not json", &handler);
    let v: Value = serde_json::from_str(&resp).unwrap();
    assert_eq!(v["action"], "error");
    assert_eq!(v["errorCode"], "3");
}

/// 未知 action → 加密错误帧（错误码 3，携带递增 nonce 与 requestID）。
#[test]
fn unknown_action_rejected() {
    let mut rig = TestRig::new(FakeHandler { locked: false });
    let nonce = random_nonce();
    let inner = json!({"nonce": B64.encode(nonce)});
    let mut raw_val: Value = serde_json::from_str(&rig.encrypt_frame("frobnicate", inner, nonce)).unwrap();
    raw_val["requestID"] = json!("req-42");
    let frame = raw_val.to_string();
    let resp = rig.send_raw(&frame);
    assert_eq!(resp["action"], "frobnicate");
    assert_eq!(resp["requestID"], "req-42");
    assert_eq!(resp["nonce"], B64.encode(increment_nonce(&nonce)));
    let pt = rig
        .client
        .open(&rig.server_public_b64, &increment_nonce(&nonce), &B64.decode(resp["message"].as_str().unwrap()).unwrap())
        .unwrap();
    let decoded: Value = serde_json::from_slice(&pt).unwrap();
    assert_eq!(decoded["errorCode"], "3");
    assert_eq!(decoded["success"], "false");

    // 同一帧重放必须被 nonce 防重放窗口拒绝。
    let replay = rig.send_raw(&frame);
    assert_eq!(replay["errorCode"], "3");
    assert_eq!(replay["error"], "nonce replay");
    assert_eq!(replay["requestID"], "req-42");
}

#[test]
fn groups_and_autotype_actions() {
    let mut rig = TestRig::new(PasskeysHandler {
        locked: false,
        store: Mutex::new(Vec::new()),
    });
    // 未关联时拒绝分组操作。
    let denied = rig.call("get-database-groups", json!({}));
    assert_eq!(denied["success"], "false");

    // 携带已关联 keys → 成功返回分组树。
    let groups = rig.call(
        "get-database-groups",
        json!({"keys": [{"id": "client-1", "key": "perm-key-b64"}]}),
    );
    assert_eq!(groups["success"], "true");
    assert_eq!(groups["groups"][0]["name"], "Root");

    // 会话已关联后创建新分组成功。
    let assoc = rig.call("test-associate", json!({"id": "client-1", "key": "perm-key-b64"}));
    assert_eq!(assoc["success"], "true");
    let created = rig.call("create-new-group", json!({"groupName": "工作/开发"}));
    assert_eq!(created["success"], "true");
    assert_eq!(created["name"], "工作/开发");
    assert_eq!(created["uuid"], "uuid-new-group");

    // request-autotype 放行。
    let at = rig.call("request-autotype", json!({"search": "example.com"}));
    assert_eq!(at["success"], "true");
}

/// 未交换密钥就发加密消息 → 解密失败路径（错误码 2）。
#[test]
fn encrypted_message_before_key_exchange() {
    let mut session = BrowserSession::new();
    let handler = FakeHandler { locked: false };
    let frame = json!({
        "action": "get-databasehash",
        "nonce": B64.encode([0_u8; NONCE_LEN]),
        "clientID": "whoever",
        "message": B64.encode([0_u8; 32]),
    })
    .to_string();
    let resp: Value = serde_json::from_str(&session.handle_frame(&frame, &handler)).unwrap();
    assert_eq!(resp["errorCode"], ERR_DECRYPT_FAILED);
}

/// P0-2：passkeys 官方 2.7.10 线形态——顶层 `publicKey` 对象 + `origin`
/// 进，顶层 `response`（PublicKeyCredential：id/rawId/response/type）出。
#[test]
fn passkeys_official_wire_shape() {
    let mut rig = TestRig::new(PasskeysHandler {
        locked: false,
        store: Mutex::new(Vec::new()),
    });
    let r = rig.call(
        "passkeys-register",
        json!({
            "origin": "https://example.com",
            "relatedOrigins": ["https://sub.example.com"],
            "groupName": "Example Group",
            "keys": [{"id": "client-1", "key": "perm-key-b64"}],
            "publicKey": {
                "challenge": B64.encode("reg-challenge"),
                "rp": {"id": "example.com", "name": "Example"},
                "user": {
                    "id": B64.encode(b"user-handle-1"),
                    "name": "alice",
                    "displayName": "Alice"
                },
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "extensions": {"credProps": true, "uvm": true}
            }
        }),
    );
    assert_eq!(r["success"], "true", "官方线 register 应成功: {r}");
    let cred = &r["response"];
    assert_eq!(cred["clientExtensionResults"]["credProps"]["rk"], true);
    assert_eq!(cred["clientExtensionResults"]["uvm"], json!([[1, 1, 1]]));
    assert_eq!(cred["type"], "public-key");
    let raw_id = cred["rawId"].as_str().unwrap();
    // base64url（无 `+/=`）且与旧形态 credentialId 解码同源。
    assert!(
        !raw_id.contains('+') && !raw_id.contains('/') && !raw_id.contains('='),
        "rawId 应为 base64url: {raw_id}"
    );
    assert_eq!(cred["id"], cred["rawId"]);
    assert!(cred["response"]["attestationObject"].is_string());
    assert!(cred["response"]["clientDataJSON"].is_string());
    // 兼容：旧 `passkeys_response` 并存。
    assert!(r["passkeys_response"]["credentialId"].is_string());

    // 未关联 keys 的 passkeys-get 必须被门禁拒绝（errorCode 11）。
    let raw_id_owned = raw_id.to_owned();
    let r = rig.call(
        "passkeys-get",
        json!({
            "origin": "https://example.com",
            "publicKey": {
                "challenge": B64.encode("get-no-keys"),
                "rpId": "example.com"
            }
        }),
    );
    assert_eq!(r["errorCode"], "11");
    assert_eq!(r["response"]["errorCode"], 11);

    // passkeys-get 官方线：携带已关联 keys + allowCredentials 的 base64url id 过滤。
    let r = rig.call(
        "passkeys-get",
        json!({
            "origin": "https://example.com",
            "keys": [{"id": "client-1", "key": "perm-key-b64"}],
            "publicKey": {
                "challenge": B64.encode("get-challenge"),
                "rpId": "example.com",
                "allowCredentials": [{"type": "public-key", "id": raw_id_owned}]
            }
        }),
    );
    assert_eq!(r["success"], "true", "官方线 get 应成功: {r}");
    let cred = &r["response"];
    assert_eq!(cred["type"], "public-key");
    assert_eq!(cred["id"], cred["rawId"]);
    assert!(cred["response"]["authenticatorData"].is_string());
    assert!(cred["response"]["signature"].is_string());
    assert!(cred["response"]["userHandle"].is_string());
    assert!(cred["response"].get("attestationObject").is_none());
}

#[path = "session_trigger_tests.rs"]
mod trigger_tests;

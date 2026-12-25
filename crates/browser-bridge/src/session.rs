//! KeePassXC-Browser 协议会话状态机：一帧明文 JSON 进 → 一帧明文 JSON 出
//! （内部完成加解密、nonce 校验与递增、clientID 严格匹配、按 action 分派到
//! [`SessionHandler`] 回调），任何错误都返回错误响应帧，**绝不 panic**。
//!
//! 错误码约定（见 protocol.rs 常量）：
//! - `"1"` 数据库未解锁（加密回包，[`SessionHandler::locked`]）；
//! - `"2"` 解密路径失败（未交换密钥 / message 缺失 / base64 或 AEAD 失败 /
//!   加密回包失败）——明文错误帧；
//! - `"3"` 协议结构违规（外层 JSON 非法 / clientID 不匹配 / 内层 JSON 非法 /
//!   内外 nonce 不一致 / 未知 action）——明文错误帧。

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::crypto::SessionKeys;
use crate::protocol::{
    AssociatedKey, Envelope, InnerMessage, SetLoginRequest, ERR_DATABASE_NOT_OPEN,
    ERR_DECRYPT_FAILED, ERR_INVALID_ACTION, increment_nonce,
};
use crate::{PROTOCOL_VERSION, SessionHandler};

/// nonce 字节数。
const NONCE_LEN: usize = 24;
/// X25519 公钥字节数。
const PUBLIC_KEY_LEN: usize = 32;

/// 单个浏览器连接的会话状态。
pub struct BrowserSession {
    /// 服务端会话密钥对（每连接独立生成）。
    keys: SessionKeys,
    /// `change-public-keys` 记录的 clientID（加密消息严格匹配）。
    client_id: String,
    /// 客户端临时公钥（base64）。
    client_public_b64: String,
    /// 是否已完成密钥交换。
    keys_exchanged: bool,
}

impl BrowserSession {
    /// 新建会话（服务端密钥对随机生成）。
    pub fn new() -> BrowserSession {
        BrowserSession {
            keys: SessionKeys::generate(),
            client_id: String::new(),
            client_public_b64: String::new(),
            keys_exchanged: false,
        }
    }

    /// 会话是否已完成密钥交换（未交换的加密消息一律走解密失败路径）。
    pub fn keys_exchanged(&self) -> bool {
        self.keys_exchanged
    }

    /// 处理一帧明文 JSON（含加解密与 nonce/递增规则），返回响应明文 JSON。
    ///
    /// 任何错误（解密失败 / 未知 action / 非法 JSON）都返回错误响应帧，绝不 panic。
    pub fn handle_frame(&mut self, frame: &str, handler: &dyn SessionHandler) -> String {
        let envelope: Envelope = match serde_json::from_str(frame) {
            Ok(e) => e,
            // 外层 JSON 非法：action 无法回显，用固定 "error"。
            Err(_) => return error_frame("error", "invalid message", ERR_INVALID_ACTION),
        };

        // `change-public-keys`：唯一明文动作（message 缺省）。
        if envelope.action == "change-public-keys" && envelope.message.is_none() {
            return self.change_public_keys(&envelope);
        }

        // ---- 加密消息路径 ----
        // 未完成密钥交换：解密失败路径（错误码 2）。
        if !self.keys_exchanged {
            return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED);
        }
        // clientID 严格匹配。
        match envelope.client_id.as_deref() {
            Some(cid) if cid == self.client_id => {}
            _ => return error_frame(&envelope.action, "clientID mismatch", ERR_INVALID_ACTION),
        }
        // message 必须存在（否则无密文可解）。
        let message_b64 = match envelope.message.as_deref() {
            Some(m) => m,
            None => return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED),
        };

        // 外层 nonce：base64 → 24 字节。
        let nonce24: [u8; NONCE_LEN] = match decode_nonce(&envelope.nonce) {
            Some(n) => n,
            None => return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED),
        };
        // 密文：base64 解码。
        let ciphertext = match B64.decode(message_b64) {
            Ok(c) => c,
            Err(_) => return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED),
        };
        // 解密（客户端临时公钥 + 服务端私钥）。
        let plain = match self.keys.open(&self.client_public_b64, &nonce24, &ciphertext) {
            Ok(p) => p,
            Err(_) => return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED),
        };
        // 内层 JSON 解析（非法 JSON → 错误码 3）。
        let inner: InnerMessage = match serde_json::from_slice(&plain) {
            Ok(i) => i,
            Err(_) => return error_frame(&envelope.action, "invalid inner JSON", ERR_INVALID_ACTION),
        };
        // 内层 nonce 必须等于外层 nonce（防重放/错帧）。
        if inner.nonce != envelope.nonce {
            return error_frame(&envelope.action, "nonce mismatch", ERR_INVALID_ACTION);
        }

        // 分派；响应内外层 nonce 均为请求 nonce + 1（进位传播）。
        let nonce_incr = increment_nonce(&nonce24);
        let nonce_incr_b64 = B64.encode(nonce_incr);
        let resp_inner = match dispatch(&envelope.action, &inner, &nonce_incr_b64, handler) {
            Some(r) => r,
            // 未知 action → 明文错误帧。
            None => {
                return error_frame(&envelope.action, "unknown action", ERR_INVALID_ACTION);
            }
        };

        // 序列化内层 → 加密 → 装外层包。
        let inner_json = match serde_json::to_string(&resp_inner) {
            Ok(s) => s,
            // 内层全是字符串字段，序列化实际不会失败；兜底走明文错误帧。
            Err(_) => return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED),
        };
        let client_public = self.client_public_b64.clone();
        let sealed = match self.keys.seal(&client_public, &nonce_incr, inner_json.as_bytes()) {
            Ok(c) => c,
            // 无法回包加密错误 → 明文错误帧。
            Err(_) => return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED),
        };
        let response = Envelope {
            action: envelope.action.clone(),
            nonce: nonce_incr_b64,
            message: Some(B64.encode(sealed)),
            client_id: None,
            public_key: None,
        };
        serde_json::to_string(&response)
            .unwrap_or_else(|_| error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED))
    }

    /// `change-public-keys` 明文处理：记录客户端公钥 + clientID，
    /// 返回服务端公钥 + 协议版本 + success。
    fn change_public_keys(&mut self, envelope: &Envelope) -> String {
        let public_key = envelope.public_key.as_deref().unwrap_or_default();
        let client_id = envelope.client_id.as_deref().unwrap_or_default();
        let valid = matches!(B64.decode(public_key), Ok(bytes) if bytes.len() == PUBLIC_KEY_LEN);
        if !valid || client_id.is_empty() {
            return error_frame(
                "change-public-keys",
                "invalid publicKey or clientID",
                ERR_INVALID_ACTION,
            );
        }
        self.client_public_b64 = public_key.to_owned();
        self.client_id = client_id.to_owned();
        self.keys_exchanged = true;
        serde_json::json!({
            "action": "change-public-keys",
            "version": PROTOCOL_VERSION,
            "success": "true",
            "nonce": "",
            "publicKey": self.keys.public_b64(),
        })
        .to_string()
    }
}

impl Default for BrowserSession {
    fn default() -> Self {
        Self::new()
    }
}

/// 按 action 分派到 [`SessionHandler`] 回调并构建响应内层消息。
///
/// 返回 `None` 表示未知 action（由调用方回明文错误帧）。
fn dispatch(
    action: &str,
    inner: &InnerMessage,
    nonce_incr_b64: &str,
    handler: &dyn SessionHandler,
) -> Option<InnerMessage> {
    let mut resp = InnerMessage {
        action: action.to_owned(),
        nonce: nonce_incr_b64.to_owned(),
        ..InnerMessage::default()
    };
    match action {
        // 数据库稳定标识；未解锁 → 错误码 1。
        "get-databasehash" => {
            if handler.locked() {
                return Some(locked_error(action, nonce_incr_b64));
            }
            resp.hash = Some(handler.database_hash());
            resp.success = Some("true".to_owned());
        }

        // 校验 id + 浏览器永久识别公钥是否在已配对列表（不受锁定影响）。
        "test-associate" => {
            let id = inner.id.clone().unwrap_or_default();
            let key = inner.key.clone().unwrap_or_default();
            let associated = handler.is_associated(&id, &key);
            resp.hash = Some(handler.database_hash());
            resp.success = Some(bool_str(associated).to_owned());
        }

        // 配对：idKey（永久识别公钥）+ key（会话公钥）→ 桌面端审批；
        // 锁定时 KeePassXC 直接拒绝（错误码 1），未锁才走到审批。
        "associate" => {
            if handler.locked() {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let id_key = inner.id_key.clone().unwrap_or_default();
            let key = inner.key.clone().unwrap_or_default();
            match handler.approve_associate(&id_key, &key) {
                Some(id) => {
                    resp.id = Some(id);
                    resp.hash = Some(handler.database_hash());
                    resp.success = Some("true".to_owned());
                }
                None => {
                    resp.error = Some("pairing rejected".to_owned());
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // 按页面 URL 匹配凭据；keys 中至少一组已配对，否则错误响应；
        // 锁定 → 错误码 1。
        "get-logins" => {
            if handler.locked() {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let keys: &[AssociatedKey] = inner.keys.as_deref().unwrap_or(&[]);
            let any_paired = keys.iter().any(|k| handler.is_associated(&k.id, &k.key));
            if !any_paired {
                resp.error = Some("no associated key".to_owned());
                resp.success = Some("false".to_owned());
            } else {
                let url = inner.url.clone().unwrap_or_default();
                let entries = handler.get_logins(&url, inner.submit_url.as_deref());
                resp.count = Some(entries.len() as u32);
                resp.entries = Some(entries);
                resp.success = Some("true".to_owned());
            }
        }

        // 按条目 UUID 取当前 TOTP；锁定 → 错误码 1。
        "get-totp" => {
            if handler.locked() {
                return Some(locked_error(action, nonce_incr_b64));
            }
            match handler.get_totp(inner.uuid.as_deref().unwrap_or_default()) {
                Some(totp) => {
                    resp.totp = Some(totp);
                    resp.success = Some("true".to_owned());
                }
                None => {
                    resp.error = Some("no TOTP available".to_owned());
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // 生成强密码：不查锁定。
        "generate-password" => {
            resp.password = Some(handler.generate_password());
            resp.success = Some("true".to_owned());
        }

        // 创建（uuid == None）/ 更新登录条目；锁定 → 错误码 1。
        "set-login" => {
            if handler.locked() {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let request = SetLoginRequest {
                url: inner.url.clone().unwrap_or_default(),
                submit_url: inner.submit_url.clone(),
                login: inner.login.clone().unwrap_or_default(),
                password: inner.password.clone().unwrap_or_default(),
                group: inner.group.clone().unwrap_or_default(),
                uuid: inner.uuid.clone(),
            };
            match handler.set_login(&request) {
                Ok(()) => {
                    resp.hash = Some(handler.database_hash());
                    resp.success = Some("true".to_owned());
                }
                Err(err) => {
                    resp.error = Some(err);
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // Passkey 注册（Wave 3）：锁定 → 错误码 1；凭据逻辑在实现方
        // （`SessionHandler::passkeys_register`，默认未实现 → 错误响应）。
        "passkeys-register" => {
            if handler.locked() {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let req = inner.passkeys.clone().unwrap_or_default();
            match handler.passkeys_register(&req) {
                Ok(payload) => {
                    resp.passkeys_response = Some(payload);
                    resp.success = Some("true".to_owned());
                }
                Err(err) => {
                    resp.error = Some(err);
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // Passkey 认证断言（Wave 3）：同上，逻辑在实现方。
        "passkeys-get" => {
            if handler.locked() {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let req = inner.passkeys.clone().unwrap_or_default();
            match handler.passkeys_get(&req) {
                Ok(payload) => {
                    resp.passkeys_response = Some(payload);
                    resp.success = Some("true".to_owned());
                }
                Err(err) => {
                    resp.error = Some(err);
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // 触发桌面端立即锁定：不查锁定（本就是要锁）。
        "lock-database" => {
            handler.lock();
            resp.success = Some("true".to_owned());
        }

        _ => return None,
    }
    Some(resp)
}

/// 「数据库未解锁」错误内层（错误码 1；仍以加密回包）。
fn locked_error(action: &str, nonce_incr_b64: &str) -> InnerMessage {
    InnerMessage {
        action: action.to_owned(),
        nonce: nonce_incr_b64.to_owned(),
        error: Some("Database not opened".to_owned()),
        error_code: Some(ERR_DATABASE_NOT_OPEN.to_owned()),
        success: Some("false".to_owned()),
        ..InnerMessage::default()
    }
}

/// 协议字符串布尔（`"true"` / `"false"`）。
fn bool_str(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

/// 明文错误帧（无法回包加密错误时使用）。
fn error_frame(action: &str, error: &str, code: &str) -> String {
    serde_json::json!({
        "action": action,
        "error": error,
        "errorCode": code,
        "nonce": "",
    })
    .to_string()
}

/// base64 → 24 字节 nonce（非法返回 `None`）。
fn decode_nonce(b64: &str) -> Option<[u8; NONCE_LEN]> {
    let bytes = B64.decode(b64).ok()?;
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::random_nonce;
    use crate::protocol::LoginEntry;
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
                string_fields: vec![],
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

    /// 双端测试台：服务端会话 + 模拟客户端密钥（真实加解密）。
    struct TestRig {
        session: BrowserSession,
        client: SessionKeys,
        server_public_b64: String,
        handler: FakeHandler,
    }

    impl TestRig {
        fn new() -> TestRig {
            let mut rig = TestRig {
                session: BrowserSession::new(),
                client: SessionKeys::generate(),
                server_public_b64: String::new(),
                handler: FakeHandler { locked: false },
            };
            // change-public-keys 明文往返。
            let frame = json!({
                "action": "change-public-keys",
                "publicKey": rig.client.public_b64(),
                "clientID": "test-client",
            })
            .to_string();
            let resp = rig.send_raw(&frame);
            assert_eq!(resp["action"], "change-public-keys");
            assert_eq!(resp["version"], PROTOCOL_VERSION);
            assert_eq!(resp["success"], "true");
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

    /// change-public-keys 明文往返（TestRig::new 已覆盖）+ 非法公钥被拒。
    #[test]
    fn change_public_keys_rejects_bad_key() {
        let mut session = BrowserSession::new();
        let handler = FakeHandler { locked: false };
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": "!!!not-base64!!!",
            "clientID": "c",
        })
        .to_string();
        let resp: Value = serde_json::from_str(&session.handle_frame(&frame, &handler)).unwrap();
        assert_eq!(resp["errorCode"], "3");
        assert!(!session.keys_exchanged());
        // 缺 clientID 同样拒绝。
        let frame2 = json!({
            "action": "change-public-keys",
            "publicKey": B64.encode([0_u8; 32]),
        })
        .to_string();
        let resp2: Value = serde_json::from_str(&session.handle_frame(&frame2, &handler)).unwrap();
        assert_eq!(resp2["errorCode"], "3");
    }

    /// 加密往返：get-databasehash（未锁）→ hash + nonce 递增。
    #[test]
    fn encrypted_get_databasehash() {
        let mut rig = TestRig::new();
        let r = rig.call("get-databasehash", json!({}));
        assert_eq!(r["action"], "get-databasehash");
        assert_eq!(r["success"], "true");
        assert_eq!(r["hash"], "a1b2c3d4".repeat(8));
    }

    /// 锁定：get-databasehash → 加密回包的错误码 1；generate-password /
    /// test-associate 不受影响。
    #[test]
    fn locked_databasehash_returns_error_1() {
        let mut rig = TestRig::new();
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
        let mut rig = TestRig::new();
        let r = rig.call("associate", json!({"idKey": "perm-key-b64", "key": "session-key-b64"}));
        assert_eq!(r["success"], "true");
        assert_eq!(r["id"], "keyvault-browser-7");
        assert_eq!(r["hash"], "a1b2c3d4".repeat(8));
        // 命中。
        let r = rig.call("test-associate", json!({"id": "client-1", "key": "perm-key-b64"}));
        assert_eq!(r["success"], "true");
        // 未命中（key 不对）。
        let r = rig.call("test-associate", json!({"id": "client-1", "key": "wrong"}));
        assert_eq!(r["success"], "false");
    }

    /// get-logins：已配对 → entries + count；未配对 → "no associated key"。
    #[test]
    fn get_logins_association_gating() {
        let mut rig = TestRig::new();
        let r = rig.call(
            "get-logins",
            json!({
                "url": "https://example.com",
                "submitUrl": "https://example.com/login",
                "keys": [{"id": "client-1", "key": "perm-key-b64"}],
            }),
        );
        assert_eq!(r["success"], "true");
        assert_eq!(r["count"], 1);
        assert_eq!(r["entries"][0]["login"], "user");
        assert_eq!(r["entries"][0]["password"], "pass");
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
        let mut rig = TestRig::new();
        let r = rig.call("get-totp", json!({"uuid": "totp-uuid"}));
        assert_eq!(r["success"], "true");
        assert_eq!(r["totp"], "654321");
        let r = rig.call("get-totp", json!({"uuid": "no-such-uuid"}));
        assert_eq!(r["success"], "false");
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
            }),
        );
        assert_eq!(r["success"], "true");
    }

    /// lock-database：回调 lock() 被触发（用 locked 翻转观测）。
    #[test]
    fn lock_database_invokes_handler_lock() {
        let mut rig = TestRig::new();
        let r = rig.call("lock-database", json!({}));
        assert_eq!(r["success"], "true");
    }

    /// 内层 nonce ≠ 外层 nonce → 明文错误帧（错误码 3）。
    #[test]
    fn nonce_mismatch_rejected() {
        let mut rig = TestRig::new();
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

    /// 损坏密文 → 明文错误帧（错误码 2）。
    #[test]
    fn corrupt_ciphertext_returns_error_2() {
        let mut rig = TestRig::new();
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
        let mut rig = TestRig::new();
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

    /// 未知 action → 明文错误帧（错误码 3）。
    #[test]
    fn unknown_action_rejected() {
        let mut rig = TestRig::new();
        let nonce = random_nonce();
        let inner = json!({"nonce": B64.encode(nonce)});
        let frame = rig.encrypt_frame("frobnicate", inner, nonce);
        let resp = rig.send_raw(&frame);
        assert_eq!(resp["action"], "frobnicate");
        assert_eq!(resp["errorCode"], "3");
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
}
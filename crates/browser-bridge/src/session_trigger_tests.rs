//! `session` 唤醒解锁（`triggerUnlock`）专项回归测试。
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// 可模拟唤醒解锁结果的处理器（测 `triggerUnlock` 与续跑逻辑）。
struct UnlockableHandler {
    locked: AtomicBool,
    should_unlock: bool,
    trigger_calls: AtomicUsize,
}

impl UnlockableHandler {
    fn new(locked: bool, should_unlock: bool) -> Self {
        Self {
            locked: AtomicBool::new(locked),
            should_unlock,
            trigger_calls: AtomicUsize::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.trigger_calls.load(Ordering::SeqCst)
    }
}

impl SessionHandler for UnlockableHandler {
    fn locked(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }
    fn trigger_unlock(&self) -> bool {
        self.trigger_calls.fetch_add(1, Ordering::SeqCst);
        if self.should_unlock {
            self.locked.store(false, Ordering::SeqCst);
            return true;
        }
        false
    }
    fn database_hash(&self) -> String {
        "a1b2c3d4".repeat(8)
    }
    fn approve_associate(&self, _id_key: &str, _key: &str) -> Option<String> {
        Some("keyvault-browser-9".to_owned())
    }
    fn is_associated(&self, id: &str, key: &str) -> bool {
        id == "client-1" && key == "perm-key-b64"
    }
    fn get_logins(&self, _url: &str, _submit_url: Option<&str>) -> Vec<LoginEntry> {
        vec![LoginEntry {
            login: "user".to_owned(),
            password: "pass".to_owned(),
            name: "site".to_owned(),
            uuid: "u1".to_owned(),
            group: "g".to_owned(),
            totp: None,
            string_fields: vec![],
            expired: None,
        }]
    }
    fn get_totp(&self, _uuid: &str) -> Option<String> {
        None
    }
    fn generate_password(&self) -> String {
        "GEN".to_owned()
    }
    fn set_login(&self, _req: &SetLoginRequest) -> Result<(), String> {
        Ok(())
    }
    fn lock(&self) {}
}

struct LyingUnlockHandler;

impl SessionHandler for LyingUnlockHandler {
    fn locked(&self) -> bool {
        true
    }
    fn trigger_unlock(&self) -> bool {
        true
    }
    fn database_hash(&self) -> String {
        String::new()
    }
    fn approve_associate(&self, _: &str, _: &str) -> Option<String> {
        None
    }
    fn is_associated(&self, _: &str, _: &str) -> bool {
        false
    }
    fn get_logins(&self, _: &str, _: Option<&str>) -> Vec<LoginEntry> {
        Vec::new()
    }
    fn get_totp(&self, _: &str) -> Option<String> {
        None
    }
    fn generate_password(&self) -> String {
        String::new()
    }
    fn set_login(&self, _: &SetLoginRequest) -> Result<(), String> {
        Ok(())
    }
    fn lock(&self) {}
}

#[test]
fn trigger_unlock_wakes_and_continues_on_supported_actions() {
    // 无 triggerUnlock 的 get-databasehash：保持错误码 1，不唤起解锁。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call("get-databasehash", json!({}));
    assert_eq!(r["errorCode"], ERR_DATABASE_NOT_OPEN);
    assert_eq!(rig.handler.calls(), 0);

    // 字符串 "true" 形态：唤起一次并立即返回 hash。
    let r = rig.call("get-databasehash", json!({ "triggerUnlock": "true" }));
    assert_eq!(r["success"], "true");
    assert_eq!(r["hash"], "a1b2c3d4".repeat(8));
    assert_eq!(rig.handler.calls(), 1);

    // 布尔 true 形态：同样生效。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call("get-databasehash", json!({ "triggerUnlock": true }));
    assert_eq!(r["success"], "true");
    assert_eq!(rig.handler.calls(), 1);

    // test-associate 带 triggerUnlock：成功续跑返回 hash；失败回 success:"false"（无 errorCode）。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call(
        "test-associate",
        json!({ "id": "client-1", "key": "perm-key-b64", "triggerUnlock": "true" }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["hash"], "a1b2c3d4".repeat(8));
    assert_eq!(rig.handler.calls(), 1);

    let mut rig = TestRig::new(UnlockableHandler::new(true, false));
    let r = rig.call(
        "test-associate",
        json!({ "id": "client-1", "key": "perm-key-b64", "triggerUnlock": "true" }),
    );
    assert_eq!(r["success"], "false");
    assert!(r.get("errorCode").is_none());
    assert_eq!(rig.handler.calls(), 1);

    // 字符串 "false" 形态：不得唤起解锁。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call("get-databasehash", json!({ "triggerUnlock": "false" }));
    assert_eq!(r["errorCode"], ERR_DATABASE_NOT_OPEN);
    assert_eq!(rig.handler.calls(), 0);

    // 已解锁时即使带 triggerUnlock 也不调用 trigger_unlock。
    let mut rig = TestRig::new(UnlockableHandler::new(false, true));
    let r = rig.call("get-databasehash", json!({ "triggerUnlock": "true" }));
    assert_eq!(r["success"], "true");
    assert_eq!(rig.handler.calls(), 0);

    // get-logins 带 triggerUnlock：解锁后直接返回凭据。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call(
        "get-logins",
        json!({
            "url": "https://example.com",
            "keys": [{ "id": "client-1", "key": "perm-key-b64" }],
            "triggerUnlock": "true",
        }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["count"], 1);
    assert_eq!(rig.handler.calls(), 1);

    // passkeys-* 未带 triggerUnlock 不唤起解锁；显式带时唤起并续跑。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call("passkeys-get", json!({ "origin": "https://example.com" }));
    assert_eq!(r["errorCode"], ERR_DATABASE_NOT_OPEN);
    assert_eq!(rig.handler.calls(), 0);
    let r = rig.call(
        "passkeys-register",
        json!({
            "origin": "https://example.com",
            "keys": [{ "id": "client-1", "key": "perm-key-b64" }],
            "triggerUnlock": "true",
        }),
    );
    assert_eq!(rig.handler.calls(), 1);
    assert_eq!(r["success"], "true", "UnlockableHandler 默认未接入 passkeys（官方契约 success=\"true\" + errorCode）");
    assert_eq!(r["errorCode"], "31");
    assert_eq!(r["response"]["errorCode"], 31);

    // get-totp / set-login 带 triggerUnlock：解锁后直接续跑。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call("get-totp", json!({ "uuid": "u1", "triggerUnlock": true }));
    assert_eq!(rig.handler.calls(), 1);
    assert_eq!(r["success"], "true");
    assert_eq!(r["totp"], "");
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call(
        "set-login",
        json!({
            "url": "https://example.com",
            "login": "u",
            "password": "p",
            "triggerUnlock": "true",
        }),
    );
    assert_eq!(rig.handler.calls(), 1);
    assert_eq!(r["success"], "true");
    assert_eq!(r["error"], "success");

    // 双检：trigger_unlock 返回 true 但 locked() 仍为 true 时仍回错误码 1。
    let mut rig = TestRig::new(LyingUnlockHandler);
    let r = rig.call("get-databasehash", json!({ "triggerUnlock": "true" }));
    assert_eq!(r["errorCode"], ERR_DATABASE_NOT_OPEN);

    // associate 在锁定时即使未带 triggerUnlock 也主动唤起解锁并续跑审批。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let r = rig.call(
        "associate",
        json!({ "idKey": "perm-key-b64", "key": "sess-key-b64" }),
    );
    assert_eq!(r["success"], "true");
    assert_eq!(r["id"], "keyvault-browser-9");
    assert_eq!(rig.handler.calls(), 1);
}

/// 复刻官方 `keepassxc-browser/background/client.js:236-249`：
/// `triggerUnlock` 与 `requestID` 位于**外层明文 Envelope**，加密内层不含 `triggerUnlock`。
#[test]
fn outer_envelope_trigger_unlock_and_request_id() {
    fn send_with_outer(
        rig: &mut TestRig<UnlockableHandler>,
        action: &str,
        inner_payload: Value,
        outer_trigger: Value,
        request_id: Option<&str>,
    ) -> (Value, Value) {
        let nonce = random_nonce();
        let inner_json = serde_json::to_string(&inner_payload).unwrap();
        let ct = rig
            .client
            .seal(&rig.server_public_b64, &nonce, inner_json.as_bytes())
            .unwrap();
        let mut outer = json!({
            "action": action,
            "nonce": B64.encode(nonce),
            "clientID": "test-client",
            "message": B64.encode(ct),
            "triggerUnlock": outer_trigger,
        });
        if let Some(id) = request_id {
            outer["requestID"] = json!(id);
        }
        let resp_outer = rig.send_raw(&outer.to_string());
        let resp_inner = rig.decrypt_response(resp_outer.clone(), nonce);
        (resp_outer, resp_inner)
    }

    // 外层 "true" + 内层无 triggerUnlock → 唤起解锁、续跑返回 hash，且外层回显 requestID。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let (outer, inner) = send_with_outer(
        &mut rig,
        "get-databasehash",
        json!({ "action": "get-databasehash", "connectedKeys": [] }),
        json!("true"),
        Some("req-42"),
    );
    assert_eq!(outer["requestID"], "req-42");
    assert_eq!(inner["success"], "true");
    assert_eq!(inner["hash"], "a1b2c3d4".repeat(8));
    assert_eq!(rig.handler.calls(), 1);

    // 外层 "false" → 不得唤起解锁。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let (_outer, inner) = send_with_outer(
        &mut rig,
        "get-databasehash",
        json!({ "action": "get-databasehash", "connectedKeys": [] }),
        json!("false"),
        None,
    );
    assert_eq!(inner["errorCode"], ERR_DATABASE_NOT_OPEN);
    assert_eq!(rig.handler.calls(), 0);

    // 外层 JSON 布尔 true → 同样唤起解锁并续跑。
    let mut rig = TestRig::new(UnlockableHandler::new(true, true));
    let (_outer, inner) = send_with_outer(
        &mut rig,
        "get-databasehash",
        json!({ "action": "get-databasehash", "connectedKeys": [] }),
        json!(true),
        None,
    );
    assert_eq!(inner["success"], "true");
    assert_eq!(inner["hash"], "a1b2c3d4".repeat(8));
    assert_eq!(rig.handler.calls(), 1);
}

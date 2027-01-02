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

use std::collections::VecDeque;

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
/// 单连接防重放记录的最近 nonce 上限。
const MAX_SEEN_NONCES: usize = 256;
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
    /// 本连接是否已通过 `associate` / `test-associate` 验证关联。
    associated: bool,
    /// 本连接已处理的加密帧 nonce（防原样重放）。
    seen_nonces: VecDeque<[u8; NONCE_LEN]>,
}

impl BrowserSession {
    /// 新建会话（服务端密钥对随机生成）。
    pub fn new() -> BrowserSession {
        BrowserSession {
            keys: SessionKeys::generate(),
            client_id: String::new(),
            client_public_b64: String::new(),
            keys_exchanged: false,
            associated: false,
            seen_nonces: VecDeque::new(),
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
            Err(_) => return error_frame("error", "invalid message", ERR_INVALID_ACTION, None),
        };
        let req_id = envelope.request_id.as_deref();

        // `change-public-keys`：唯一明文动作（message 缺省）。
        if envelope.action == "change-public-keys" && envelope.message.is_none() {
            return self.change_public_keys(&envelope);
        }

        // ---- 加密消息路径 ----
        // 未完成密钥交换：解密失败路径（错误码 2）。
        if !self.keys_exchanged {
            return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id);
        }
        // clientID 严格匹配。
        match envelope.client_id.as_deref() {
            Some(cid) if cid == self.client_id => {}
            _ => {
                return error_frame(
                    &envelope.action,
                    "clientID mismatch",
                    ERR_INVALID_ACTION,
                    req_id,
                );
            }
        }
        // message 必须存在（否则无密文可解）。
        let message_b64 = match envelope.message.as_deref() {
            Some(m) => m,
            None => {
                return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id);
            }
        };

        // 外层 nonce：base64 → 24 字节。
        let nonce24: [u8; NONCE_LEN] = match decode_nonce(&envelope.nonce) {
            Some(n) => n,
            None => {
                return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id);
            }
        };
        // 防重放：拒绝同一连接内重复出现的 nonce。
        if self.seen_nonces.contains(&nonce24) {
            return error_frame(&envelope.action, "nonce replay", ERR_INVALID_ACTION, req_id);
        }
        // 密文：base64 解码。
        let ciphertext = match B64.decode(message_b64) {
            Ok(c) => c,
            Err(_) => {
                return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id);
            }
        };
        // 解密（客户端临时公钥 + 服务端私钥）。
        let plain = match self.keys.open(&self.client_public_b64, &nonce24, &ciphertext) {
            Ok(p) => p,
            Err(_) => {
                return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id);
            }
        };
        // 内层 JSON 解析（非法 JSON → 错误码 3）。
        let inner: InnerMessage = match serde_json::from_slice(&plain) {
            Ok(i) => i,
            Err(_) => {
                return error_frame(
                    &envelope.action,
                    "invalid inner JSON",
                    ERR_INVALID_ACTION,
                    req_id,
                );
            }
        };
        // 内层 nonce 校验（省略时放行，携带但不一致则拒收）。
        if !inner.nonce.is_empty() && inner.nonce != envelope.nonce {
            return error_frame(&envelope.action, "nonce mismatch", ERR_INVALID_ACTION, req_id);
        }
        // 解密与 nonce 校验全部通过后记录防重放窗口。
        if self.seen_nonces.len() >= MAX_SEEN_NONCES {
            self.seen_nonces.pop_front();
        }
        self.seen_nonces.push_back(nonce24);

        // 分派；响应内外层 nonce 均为请求 nonce + 1（进位传播）。
        let trigger_unlock =
            envelope.trigger_unlock_requested() || inner.trigger_unlock_requested();
        let nonce_incr = increment_nonce(&nonce24);
        let nonce_incr_b64 = B64.encode(nonce_incr);
        let resp_inner = match dispatch(
            &envelope.action,
            &inner,
            trigger_unlock,
            &nonce_incr_b64,
            handler,
            &mut self.associated,
        ) {
            Some(r) => r,
            // 未知 action：已解密成功，回加密错误帧并携带递增 nonce 与 requestID。
            None => InnerMessage {
                action: envelope.action.clone(),
                nonce: nonce_incr_b64.clone(),
                version: Some(PROTOCOL_VERSION.to_owned()),
                error: Some("unknown action".to_owned()),
                error_code: Some(ERR_INVALID_ACTION.to_owned()),
                success: Some("false".to_owned()),
                ..InnerMessage::default()
            },
        };

        // 序列化内层 → 加密 → 装外层包。
        let inner_json = match serde_json::to_string(&resp_inner) {
            Ok(s) => s,
            Err(_) => {
                return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id);
            }
        };
        let client_public = self.client_public_b64.clone();
        let sealed = match self.keys.seal(&client_public, &nonce_incr, inner_json.as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                return error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id);
            }
        };
        let response = Envelope {
            action: envelope.action.clone(),
            nonce: nonce_incr_b64,
            message: Some(B64.encode(sealed)),
            client_id: None,
            public_key: None,
            trigger_unlock: None,
            request_id: envelope.request_id.clone(),
        };
        serde_json::to_string(&response).unwrap_or_else(|_| {
            error_frame(&envelope.action, "decrypt failed", ERR_DECRYPT_FAILED, req_id)
        })
    }

    /// `change-public-keys` 明文处理：校验请求 envelope 的 `nonce`（24 字节
    /// base64；空 / 非法 / 长度错 → 错误码 3），记录客户端公钥 + clientID，
    /// 返回服务端公钥 + 协议版本 + `nonce = B64(increment_nonce(&n))`
    /// （官方 2.7.10 线：握手即建立 nonce 递增链）。
    fn change_public_keys(&mut self, envelope: &Envelope) -> String {
        let public_key = envelope.public_key.as_deref().unwrap_or_default();
        let client_id = envelope.client_id.as_deref().unwrap_or_default();
        let valid = matches!(B64.decode(public_key), Ok(bytes) if bytes.len() == PUBLIC_KEY_LEN);
        // nonce：24 字节 base64（空 / 非法 / 长度错一律拒绝）。
        let handshake_nonce = match decode_nonce(&envelope.nonce) {
            Some(n) => n,
            None => {
                return error_frame(
                    "change-public-keys",
                    "invalid publicKey, clientID or nonce",
                    ERR_INVALID_ACTION,
                    envelope.request_id.as_deref(),
                );
            }
        };
        if !valid || client_id.is_empty() {
            return error_frame(
                "change-public-keys",
                "invalid publicKey, clientID or nonce",
                ERR_INVALID_ACTION,
                envelope.request_id.as_deref(),
            );
        }
        self.client_public_b64 = public_key.to_owned();
        self.client_id = client_id.to_owned();
        self.keys_exchanged = true;
        self.associated = false;
        self.seen_nonces.clear();
        let mut resp = serde_json::json!({
            "action": "change-public-keys",
            "version": PROTOCOL_VERSION,
            "success": "true",
            "nonce": B64.encode(increment_nonce(&handshake_nonce)),
            "publicKey": self.keys.public_b64(),
        });
        if let Some(rid) = envelope.request_id.as_deref() {
            resp["requestID"] = serde_json::json!(rid);
        }
        resp.to_string()
    }
}

impl Default for BrowserSession {
    fn default() -> Self {
        Self::new()
    }
}

/// 检查是否已解锁；若锁定且允许唤起解锁，调用 `handler.trigger_unlock()`
/// 并在返回 `true` 后二次确认 `!handler.locked()`。
fn ensure_unlocked(
    trigger_unlock: bool,
    handler: &dyn SessionHandler,
    always_trigger: bool,
) -> bool {
    if !handler.locked() {
        return true;
    }
    if always_trigger || trigger_unlock {
        return handler.trigger_unlock() && !handler.locked();
    }
    false
}

/// 按 action 分派到 [`SessionHandler`] 回调并构建响应内层消息。
///
/// 返回 `None` 表示未知 action（由调用方回明文错误帧）。
fn dispatch(
    action: &str,
    inner: &InnerMessage,
    trigger_unlock: bool,
    nonce_incr_b64: &str,
    handler: &dyn SessionHandler,
    session_associated: &mut bool,
) -> Option<InnerMessage> {
    // P1-1：每条加密响应都回填协议版本（官方 2.7.10 客户端据此判别能力）。
    let mut resp = InnerMessage {
        action: action.to_owned(),
        nonce: nonce_incr_b64.to_owned(),
        version: Some(PROTOCOL_VERSION.to_owned()),
        ..InnerMessage::default()
    };
    match action {
        // 数据库稳定标识；未解锁 → 错误码 1（带 triggerUnlock 时先唤醒等待解锁）。
        "get-databasehash" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            resp.hash = Some(handler.database_hash());
            resp.success = Some("true".to_owned());
        }

        // 校验 id + 浏览器永久识别公钥是否在已配对列表；
        // 未传 triggerUnlock 时保持原语义（锁定也照常回复）；显式传 true 时尝试唤起解锁，
        // 解锁失败则按 KeePassXC 约定返回 success:"false"（而非错误码 1）。
        "test-associate" => {
            if handler.locked()
                && trigger_unlock
                && !(handler.trigger_unlock() && !handler.locked())
            {
                resp.hash = Some(handler.database_hash());
                resp.success = Some("false".to_owned());
                return Some(resp);
            }
            let id = inner.id.clone().unwrap_or_default();
            let key = inner.key.clone().unwrap_or_default();
            let associated = handler.is_associated(&id, &key);
            if associated {
                *session_associated = true;
                resp.id = Some(id);
            }
            resp.hash = Some(handler.database_hash());
            resp.success = Some(bool_str(associated).to_owned());
        }

        // 配对：idKey（永久识别公钥）+ key（会话公钥）→ 桌面端审批；
        // 锁定时主动触发唤醒等待解锁，成功即续跑审批，否则返回错误码 1。
        "associate" => {
            if !ensure_unlocked(trigger_unlock, handler, true) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let id_key = inner.id_key.clone().unwrap_or_default();
            let key = inner.key.clone().unwrap_or_default();
            match handler.approve_associate(&id_key, &key) {
                Some(id) => {
                    *session_associated = true;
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
        // 锁定 → 错误码 1（带 triggerUnlock 时先唤醒等待解锁）。
        "get-logins" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let keys: &[AssociatedKey] = inner.keys.as_deref().unwrap_or(&[]);
            let matched_key = keys.iter().find(|k| handler.is_associated(&k.id, &k.key));
            let Some(matched_key) = matched_key else {
                resp.error = Some("no associated key".to_owned());
                resp.success = Some("false".to_owned());
                return Some(resp);
            };
            let url = inner.url.clone().unwrap_or_default();
            let entries = handler.get_logins(&url, inner.submit_url.as_deref());
            resp.id = Some(matched_key.id.clone());
            resp.hash = Some(handler.database_hash());
            resp.count = Some(entries.len() as u32);
            resp.entries = Some(entries);
            resp.success = Some("true".to_owned());
        }

        // 按条目 UUID 取当前 TOTP；锁定 → 错误码 1（带 triggerUnlock 时先唤醒等待解锁）。
        // 对齐官方 KeePassXC BrowserAction::handleGetTotp：无 TOTP 时返回
        // success:"true" 与 totp:""，防止 keepassxc-browser 的 verifyResponse()
        // 因 success !== "true" 清空 associated.hash 并中断后续保存弹窗。
        "get-totp" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            resp.totp = Some(
                handler
                    .get_totp(inner.uuid.as_deref().unwrap_or_default())
                    .unwrap_or_default(),
            );
            resp.success = Some("true".to_owned());
        }

        // 生成强密码：不查锁定。
        "generate-password" => {
            resp.password = Some(handler.generate_password());
            resp.success = Some("true".to_owned());
        }

        // 创建（uuid == None）/ 更新登录条目；锁定 → 错误码 1（带 triggerUnlock 时先唤醒等待解锁）。
        "set-login" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            let request = SetLoginRequest {
                url: inner.url.clone().unwrap_or_default(),
                submit_url: inner.submit_url.clone(),
                login: inner.login.clone().unwrap_or_default(),
                password: inner.password.clone().unwrap_or_default(),
                group: inner.group.clone().unwrap_or_default(),
                group_uuid: inner.group_uuid.clone(),
                name: inner.name.clone(),
                uuid: inner
                    .uuid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            };
            match handler.set_login(&request) {
                Ok(()) => {
                    resp.hash = Some(handler.database_hash());
                    // 对齐官方 KeePassXC BrowserAction::handleSetLogin 与
                    // keepass.js::updateCredentials：必须回传 error:"success"，
                    // 否则扩展返回 undefined 并误报「数据库已关闭」。
                    resp.error = Some("success".to_owned());
                    resp.success = Some("true".to_owned());
                }
                Err(err) => {
                    resp.error = Some(err);
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // 获取数据库分组树（需解锁且已关联）。
        "get-database-groups" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            if !has_associated_key(*session_associated, inner, handler) {
                resp.error = Some("no associated key".to_owned());
                resp.success = Some("false".to_owned());
                return Some(resp);
            }
            match handler.get_database_groups() {
                Some(groups) => {
                    resp.groups = Some(groups);
                    resp.success = Some("true".to_owned());
                }
                None => {
                    resp.error = Some("no groups found".to_owned());
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // 创建新分组（需解锁且已关联）。
        "create-new-group" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            if !has_associated_key(*session_associated, inner, handler) {
                resp.error = Some("no associated key".to_owned());
                resp.success = Some("false".to_owned());
                return Some(resp);
            }
            let group_name = inner.group_name.as_deref().unwrap_or_default().trim();
            if group_name.is_empty() {
                resp.error = Some("empty groupName".to_owned());
                resp.success = Some("false".to_owned());
                return Some(resp);
            }
            match handler.create_new_group(group_name) {
                Some((name, uuid)) => {
                    resp.name = Some(name);
                    resp.uuid = Some(uuid);
                    resp.success = Some("true".to_owned());
                }
                None => {
                    resp.error = Some("cannot create new group".to_owned());
                    resp.success = Some("false".to_owned());
                }
            }
        }

        // 请求全局 Auto-Type（与官方 KeePassXC 一致：不强要求配对）。
        "request-autotype" => {
            let search = inner.search.as_deref().unwrap_or_default();
            if search.len() > 256 {
                resp.error = Some("search too long".to_owned());
                resp.success = Some("false".to_owned());
            } else {
                let _ = handler.request_autotype(search);
                resp.success = Some("true".to_owned());
            }
        }

        // Passkey 注册（P0 安全门禁：必须已关联 keys 或本会话已关联）。
        "passkeys-register" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            if !keys_associated(inner, handler) {
                passkeys_error(&mut resp, "no associated key".to_owned());
                return Some(resp);
            }
            let req = crate::passkeys::payload_from_message(inner);
            match handler.passkeys_register(&req) {
                Ok(payload) => {
                    resp.response = Some(crate::passkeys::public_key_credential_json(&payload));
                    resp.passkeys_response = Some(payload);
                    resp.success = Some("true".to_owned());
                }
                Err(err) => passkeys_error(&mut resp, err),
            }
        }

        // Passkey 认证断言（P0 安全门禁：必须携带已关联 keys）。
        "passkeys-get" => {
            if !ensure_unlocked(trigger_unlock, handler, false) {
                return Some(locked_error(action, nonce_incr_b64));
            }
            if !keys_associated(inner, handler) {
                passkeys_error(&mut resp, "no associated key".to_owned());
                return Some(resp);
            }
            let req = crate::passkeys::payload_from_message(inner);
            match handler.passkeys_get(&req) {
                Ok(payload) => {
                    resp.response = Some(crate::passkeys::public_key_credential_json(&payload));
                    resp.passkeys_response = Some(payload);
                    resp.success = Some("true".to_owned());
                }
                Err(err) => passkeys_error(&mut resp, err),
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

/// 构造官方 KeePassXC-Browser Passkeys 错误响应（同时在顶层 `errorCode` 与
/// `response.errorCode` 回传官方数字码）。
///
/// 对齐官方 KeePassXC `BrowserAction::handlePasskeysGet/Register`：Passkey 级业务错误
/// 仍通过 `buildResponse(...)` 以 `success: "true"` 封装。因为 `keepassxc-browser` 的
/// `client.js::verifyResponse()` 在 `success !== "true"` 时会清空 `keepass.associated.hash`
/// 并返回 `undefined`，导致关联断开且吞掉 `response.errorCode`。
fn passkeys_error(resp: &mut InnerMessage, err: String) {
    let code = crate::passkeys::error_code_for_message(&err);
    let code_num: u32 = code.parse().unwrap_or(31);
    resp.error = Some(err.clone());
    resp.error_code = Some(code.to_owned());
    resp.response = Some(serde_json::json!({
        "errorCode": code_num,
        "error": err,
    }));
    resp.success = Some("true".to_owned());
}

/// 「数据库未解锁」错误内层（错误码 1；仍以加密回包并携带版本）。
fn locked_error(action: &str, nonce_incr_b64: &str) -> InnerMessage {
    InnerMessage {
        action: action.to_owned(),
        nonce: nonce_incr_b64.to_owned(),
        version: Some(PROTOCOL_VERSION.to_owned()),
        error: Some("Database not opened".to_owned()),
        error_code: Some(ERR_DATABASE_NOT_OPEN.to_owned()),
        success: Some("false".to_owned()),
        ..InnerMessage::default()
    }
}

/// 协议校验：请求内层 `keys` 至少有一项已配对关联（passkeys 强制门禁）。
fn keys_associated(inner: &InnerMessage, handler: &dyn SessionHandler) -> bool {
    let keys: &[AssociatedKey] = inner.keys.as_deref().unwrap_or(&[]);
    keys.iter().any(|k| handler.is_associated(&k.id, &k.key))
}

/// 分组操作校验：会话已完成 associate/test-associate 或请求携带已关联 `keys`。
fn has_associated_key(
    session_associated: bool,
    inner: &InnerMessage,
    handler: &dyn SessionHandler,
) -> bool {
    session_associated || keys_associated(inner, handler)
}

/// 协议字符串布尔（`"true"` / `"false"`）。
fn bool_str(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

/// 明文错误帧（无法回包加密错误时使用；存在时回显 `requestID`）。
fn error_frame(action: &str, error: &str, code: &str, request_id: Option<&str>) -> String {
    let mut obj = serde_json::json!({
        "action": action,
        "error": error,
        "errorCode": code,
        "nonce": "",
    });
    if let Some(rid) = request_id {
        obj["requestID"] = serde_json::json!(rid);
    }
    obj.to_string()
}

/// base64 → 24 字节 nonce（非法返回 `None`）。
fn decode_nonce(b64: &str) -> Option<[u8; NONCE_LEN]> {
    let bytes = B64.decode(b64).ok()?;
    bytes.try_into().ok()
}

// 内联测试整体拆分至独立文件（Wave 8 行数红线；`mod tests` 语义不变，
// `use super::*` 照常可达本模块全部条目）。
#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;


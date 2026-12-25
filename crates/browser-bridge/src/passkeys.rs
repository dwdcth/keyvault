//! KeePassXC-Browser 风格 Passkeys 协议处理器（Wave 3）。
//!
//! ## 冻结契约（子代理 C 实现时保持签名）
//! ```ignore
//! pub struct PasskeysPayload {          // 请求宽松模型（register / get 共用）
//!     pub url: Option<String>,          // 页面 origin（RP ID 匹配依据）
//!     pub rp_id: Option<String>,
//!     pub rp_name: Option<String>,
//!     pub user_name: Option<String>,
//!     pub user_display_name: Option<String>,
//!     pub user_id: Option<String>,      // base64 user handle
//!     pub challenge: Option<String>,    // base64 challenge
//!     pub credential_ids: Option<Vec<String>>,  // get：允许的 credential id 过滤
//!     pub alg: Option<i64>,             // register：期望 COSE alg（-7/-8，缺省 -7）
//! }
//! pub struct PasskeysResponse {         // 响应（base64 字段）
//!     pub credential_id: String,
//!     pub attestation_object: Option<String>,   // register：CBOR attestationObject
//!     pub authenticator_data: Option<String>,   // get：authenticatorData
//!     pub client_data_json: Option<String>,     // 回显的 client data JSON（base64）
//!     pub signature: Option<String>,            // get：断言签名
//!     pub user_handle: Option<String>,          // get：user handle
//!     pub sign_count: Option<u32>,
//! }
//! pub fn register_into(store: &mut Vec<keyvault_core::passkeys::PasskeyCredential>,
//!     req: &PasskeysPayload) -> Result<PasskeysResponse, String>;
//! // 生成凭据入 store + attestationObject（fmt "none"）+ client_data_json 回显。
//! pub fn assert_from(store: &mut Vec<keyvault_core::passkeys::PasskeyCredential>,
//!     req: &PasskeysPayload) -> Result<PasskeysResponse, String>;
//! // 按 rp_id 匹配 + credential_ids 过滤（空 = 全部）→ 断言签名 → sign_count +1 回写。
//! pub fn client_data_json_for(kind: &str, challenge_b64: &str, origin: &str)
//!     -> String;  // {"type":"webauthn.create"/"get","challenge":…,"origin":…}
//! pub fn attestation_object(auth_data: &[u8]) -> Result<String, String>;
//! // CBOR {fmt:"none",attStmt:{},authData} → base64。
//! ```
//! 错误统一 `Err(String)`（协议层转 `error` 字段 + `success:"false"`）。
use base64::engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use keyvault_core::passkeys::{
    PasskeyAlg, PasskeyCredential, authenticator_data, generate, rp_id_matches, sign_assertion,
};
use serde::{Deserialize, Serialize};

/// Passkeys 请求载荷（宽松模型：字段按 action 出现，缺省 `None`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PasskeysPayload {
    /// 页面 origin（RP ID 匹配依据）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// RP ID（缺省从 origin 推导 host）。
    #[serde(rename = "rpId", default, skip_serializing_if = "Option::is_none")]
    pub rp_id: Option<String>,
    /// RP 显示名（register）。
    #[serde(rename = "rpName", default, skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,
    /// 用户名（register）。
    #[serde(rename = "userName", default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    /// 用户显示名（register）。
    #[serde(rename = "userDisplayName", default, skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    /// user handle（base64）。
    #[serde(rename = "userId", default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// challenge（base64）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    /// get：允许的 credential id 列表（空 / 缺省 = 该 RP 全部）。
    #[serde(rename = "credentialIds", default, skip_serializing_if = "Option::is_none")]
    pub credential_ids: Option<Vec<String>>,
    /// register：期望 COSE alg（-7 ES256 缺省 / -8 EdDSA）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<i64>,
    /// 官方线（2.7.10）：`relatedOrigins`（跨 origin 凭据匹配候选；
    /// RP 匹配时 origin 与候选任一命中即可）。
    #[serde(rename = "relatedOrigins", default, skip_serializing_if = "Option::is_none")]
    pub related_origins: Option<Vec<String>>,
}

/// Passkeys 响应载荷（base64 字段）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PasskeysResponse {
    /// credential id（base64）。
    #[serde(rename = "credentialId")]
    pub credential_id: String,
    /// register：attestationObject（CBOR，base64）。
    #[serde(rename = "attestationObject", default, skip_serializing_if = "Option::is_none")]
    pub attestation_object: Option<String>,
    /// get：authenticatorData（base64）。
    #[serde(rename = "authenticatorData", default, skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    /// 回显的 client data JSON（base64）。
    #[serde(rename = "clientDataJSON", default, skip_serializing_if = "Option::is_none")]
    pub client_data_json: Option<String>,
    /// get：断言签名（base64）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// get：user handle（base64）。
    #[serde(rename = "userHandle", default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
    /// get：签名计数。
    #[serde(rename = "signCount", default, skip_serializing_if = "Option::is_none")]
    pub sign_count: Option<u32>,
}

/// 注册凭据入存储并构造响应。
///
/// 流程：`url` 必需（origin）；`rp_id` 缺省取 origin host（显式给出时校验
/// `rp_id_matches`）→ 用户字段缺省回退（user_name = "user"）→ `user_id`
/// base64（缺省随机 16 字节）→ alg 映射（-8 → EdDsa，其余 → Es256）→
/// `core::passkeys::generate` → 入 store → authenticator_data（注册形态）→
/// attestationObject（fmt "none"）→ client_data_json("webauthn.create")。
pub fn register_into(
    store: &mut Vec<PasskeyCredential>,
    req: &PasskeysPayload,
) -> Result<PasskeysResponse, String> {
    let origin = require_origin(req)?;
    // rp_id：显式值须与 origin（或 relatedOrigins 候选）匹配；缺省取 origin
    // host（并做整体有效性校验）。
    let rp_id = match non_empty(req.rp_id.as_deref()) {
        Some(rp) => {
            let rp = rp.to_ascii_lowercase();
            if !rp_matches_any(&rp, req) {
                return Err(format!("rp_id 与 origin 不匹配: {rp} vs {origin}"));
            }
            rp
        }
        None => {
            let host = origin_host(origin)
                .ok_or_else(|| format!("url 无合法 host: {origin}"))?;
            if !rp_id_matches(&host, origin) {
                return Err(format!("origin 不是合法的 WebAuthn 安全上下文: {origin}"));
            }
            host
        }
    };

    let user_name = non_empty(req.user_name.as_deref()).unwrap_or("user").to_owned();
    let user_display_name = non_empty(req.user_display_name.as_deref())
        .unwrap_or(user_name.as_str())
        .to_owned();
    let user_id = match non_empty(req.user_id.as_deref()) {
        Some(b64) => decode_b64(b64, "userId")?,
        None => {
            use rand::Rng as _;
            let mut bytes = [0_u8; 16];
            rand::rng().fill_bytes(&mut bytes);
            bytes.to_vec()
        }
    };
    // COSE alg 映射：-8 → EdDsa；其余（含缺省 / -7）→ Es256。
    let alg = match req.alg {
        Some(-8) => PasskeyAlg::EdDsa,
        _ => PasskeyAlg::Es256,
    };

    let cred = generate(alg, &rp_id, &user_name, &user_display_name, user_id)
        .map_err(|e| format!("生成 passkey 凭据失败: {e}"))?;
    let cred_id_b64 = credential_id_b64(&cred);
    let auth_data = authenticator_data(
        &cred.rp_id,
        cred.sign_count,
        Some((cred.id.as_bytes(), &cred.cose_public_key)),
    );
    let att_obj = attestation_object(&auth_data)?;
    let client_data = client_data_json_for(
        "webauthn.create",
        req.challenge.as_deref().unwrap_or(""),
        origin,
    );

    let response = PasskeysResponse {
        credential_id: cred_id_b64,
        attestation_object: Some(att_obj),
        authenticator_data: None,
        client_data_json: Some(B64.encode(client_data.as_bytes())),
        signature: None,
        user_handle: None,
        sign_count: None,
    };
    store.push(cred);
    Ok(response)
}

/// 认证断言（RP ID 匹配 + credential 过滤 + sign_count 递增回写）。
///
/// `url` 与 `rpId` 均必需；`rp_id` 须满足 `rp_id_matches(rp_id, origin)`。
/// 候选凭据：`cred.rp_id == rp_id`（与 origin 匹配已由上一步门禁），
/// `credential_ids` 非空时再按其过滤（同时接受响应里的 base64 形态与原始
/// id 字符串）；命中多条时取**首条**（调用方通常传精确 credentialIds）。
/// `sign_count` 先 +1 回写 store，再以其值构造认证形态 authenticator_data
/// 并签名。
// 冻结契约签名要求 `&mut Vec`（需要 `position` 定位与按索引可变回写），
// 不得改为 `&mut [_]`。
#[allow(clippy::ptr_arg)]
pub fn assert_from(
    store: &mut Vec<PasskeyCredential>,
    req: &PasskeysPayload,
) -> Result<PasskeysResponse, String> {
    let origin = require_origin(req)?;
    let rp_id = non_empty(req.rp_id.as_deref())
        .ok_or_else(|| "缺少 rpId".to_owned())?
        .to_ascii_lowercase();
    if !rp_matches_any(&rp_id, req) {
        return Err(format!("rp_id 与 origin 不匹配: {rp_id} vs {origin}"));
    }

    let allowed: &[String] = req.credential_ids.as_deref().unwrap_or(&[]);
    let index = store
        .iter()
        .position(|cred| {
            if !cred.rp_id.eq_ignore_ascii_case(&rp_id) {
                return false;
            }
            if allowed.is_empty() {
                return true;
            }
            let id_b64 = credential_id_b64(cred);
            let id_b64url = credential_id_b64url(cred);
            allowed
                .iter()
                .any(|want| want == &id_b64 || want == &id_b64url || want == &cred.id)
        })
        .ok_or_else(|| "no matching credential".to_owned())?;

    let client_data = client_data_json_for(
        "webauthn.get",
        req.challenge.as_deref().unwrap_or(""),
        origin,
    );

    // 取首条命中凭据：sign_count +1 回写 → 认证形态 authenticator_data →
    // 断言签名。
    let cred = &mut store[index];
    cred.sign_count = cred.sign_count.wrapping_add(1);
    let auth_data = authenticator_data(&cred.rp_id, cred.sign_count, None);
    let signature =
        sign_assertion(cred, &auth_data, &client_data).map_err(|e| format!("断言签名失败: {e}"))?;
    let response = PasskeysResponse {
        credential_id: credential_id_b64(cred),
        attestation_object: None,
        authenticator_data: Some(B64.encode(&auth_data)),
        client_data_json: Some(B64.encode(client_data.as_bytes())),
        signature: Some(B64.encode(&signature)),
        user_handle: Some(B64.encode(&cred.user_id)),
        sign_count: Some(cred.sign_count),
    };
    Ok(response)
}

/// 构造 WebAuthn client data JSON（紧凑序列化）。
pub fn client_data_json_for(kind: &str, challenge_b64: &str, origin: &str) -> String {
    serde_json::json!({
        "type": kind,
        "challenge": challenge_b64,
        "origin": origin,
    })
    .to_string()
}

/// 从协议内层消息构造 passkeys 请求载荷（Wave 8 官方 2.7.10 线形态优先）。
///
/// 官方线：顶层 `publicKey` JSON 对象 + `origin` / `relatedOrigins`；
/// 字段映射 `publicKey.rp.id|name`、`publicKey.user.name|displayName|id`、
/// `publicKey.challenge`、`publicKey.pubKeyCredParams[0].alg`、
/// `publicKey.allowCredentials[].id`。旧 `passkeys` 嵌套形态兜底
/// （两者并存时官方线优先）。`groupName` 仅接受不参与凭据逻辑。
pub fn payload_from_message(msg: &crate::protocol::InnerMessage) -> PasskeysPayload {
    let Some(options) = msg.public_key.as_ref().filter(|v| v.is_object()) else {
        // 旧形态（Wave 3 嵌套载荷）。
        let mut legacy = msg.passkeys.clone().unwrap_or_default();
        if legacy.url.is_none()
            && let Some(origin) = non_empty(msg.origin.as_deref())
        {
            legacy.url = Some(origin.to_owned());
        }
        return legacy;
    };
    let str_of = |key: &str| {
        options
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .filter(|s| !s.trim().is_empty())
    };
    let nested_str_of = |parent: &str, key: &str| {
        options
            .get(parent)
            .and_then(|v| v.get(key))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .filter(|s| !s.trim().is_empty())
    };
    let credential_ids = options
        .get("allowCredentials")
        .and_then(serde_json::Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|c| {
                    c.get("id")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .filter(|s| !s.trim().is_empty())
                })
                .collect::<Vec<String>>()
        })
        .filter(|list| !list.is_empty());
    PasskeysPayload {
        url: non_empty(msg.origin.as_deref()).map(str::to_owned),
        // rpId：get（RequestOptions）为 `publicKey.rpId` 直属字段；
        // register（CreationOptions）为 `publicKey.rp.id`——两处都取。
        rp_id: str_of("rpId").or_else(|| nested_str_of("rp", "id")),
        rp_name: nested_str_of("rp", "name"),
        user_name: nested_str_of("user", "name"),
        user_display_name: nested_str_of("user", "displayName"),
        user_id: nested_str_of("user", "id"),
        challenge: str_of("challenge"),
        credential_ids,
        alg: options
            .get("pubKeyCredParams")
            .and_then(serde_json::Value::as_array)
            .and_then(|list| {
                list.iter().find_map(|p| p.get("alg")).and_then(serde_json::Value::as_i64)
            }),
        related_origins: msg.related_origins.clone().filter(|v| !v.is_empty()),
    }
}

/// 响应 → 官方 2.7.10 线形态的顶层 `response`（内嵌 `PublicKeyCredential`）。
///
/// `id` / `rawId` 为凭据 id 字节的 **base64url**（无填充）；`response` 内
/// 各二进制字段沿用 base64（STANDARD，带填充）字符串；`type` 固定
/// `"public-key"`（与真实 Chromium 审计观测一致）。
pub fn public_key_credential_json(resp: &PasskeysResponse) -> serde_json::Value {
    let raw_id = B64
        .decode(resp.credential_id.as_bytes())
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .unwrap_or_else(|_| resp.credential_id.clone());
    let mut inner = serde_json::Map::new();
    if let Some(att) = resp.attestation_object.as_deref() {
        inner.insert("attestationObject".to_owned(), serde_json::json!(att));
    }
    if let Some(client_data) = resp.client_data_json.as_deref() {
        inner.insert("clientDataJSON".to_owned(), serde_json::json!(client_data));
    }
    if let Some(auth_data) = resp.authenticator_data.as_deref() {
        inner.insert("authenticatorData".to_owned(), serde_json::json!(auth_data));
    }
    if let Some(signature) = resp.signature.as_deref() {
        inner.insert("signature".to_owned(), serde_json::json!(signature));
    }
    if let Some(user_handle) = resp.user_handle.as_deref() {
        inner.insert("userHandle".to_owned(), serde_json::json!(user_handle));
    }
    serde_json::json!({
        "id": raw_id,
        "rawId": raw_id,
        "response": inner,
        "type": "public-key",
    })
}

/// CBOR attestationObject：`{fmt:"none", attStmt:{}, authData}` → base64。
pub fn attestation_object(auth_data: &[u8]) -> Result<String, String> {
    use keyvault_core::passkeys::ciborium::{self, Value};
    let map = Value::Map(vec![
        (Value::Text("fmt".to_owned()), Value::Text("none".to_owned())),
        (
            Value::Text("attStmt".to_owned()),
            Value::Map(Vec::new()),
        ),
        (
            Value::Text("authData".to_owned()),
            Value::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out)
        .map_err(|e| format!("attestationObject CBOR 编码失败: {e:?}"))?;
    Ok(B64.encode(out))
}

/// 页面 origin（必需且非空）。
fn require_origin(req: &PasskeysPayload) -> Result<&str, String> {
    non_empty(req.url.as_deref()).ok_or_else(|| "缺少 url（页面 origin）".to_owned())
}

/// 取非空白字符串（空白视同缺省）。
fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// origin → 小写 host（已剥离端口）。
fn origin_host(origin: &str) -> Option<String> {
    let url = url::Url::parse(origin).ok()?;
    url.host_str().map(|h| h.to_ascii_lowercase())
}

/// rp_id 与 origin / relatedOrigins 任一候选匹配（官方 2.7.10 线：
/// relatedOrigins 允许跨 origin 使用同域凭据）。
fn rp_matches_any(rp_id: &str, req: &PasskeysPayload) -> bool {
    let candidates = std::iter::empty()
        .chain(req.url.as_deref())
        .chain(req.related_origins.iter().flatten().map(String::as_str));
    candidates
        .filter(|origin| non_empty(Some(origin)).is_some())
        .any(|origin| rp_id_matches(rp_id, origin))
}

/// 凭据 id 对外形态：UUID 字符串字节的 base64（与 authenticator_data 里
/// 的 credential_id 字节一致）。
fn credential_id_b64(cred: &PasskeyCredential) -> String {
    B64.encode(cred.id.as_bytes())
}

/// 凭据 id 的 base64url 形态（官方 2.7.10 线 `rawId` / `allowCredentials[].id`）。
fn credential_id_b64url(cred: &PasskeyCredential) -> String {
    URL_SAFE_NO_PAD.encode(cred.id.as_bytes())
}

/// 宽松 base64 解码（容忍无填充 / URL-safe 变体；非法 → Err 文案）。
fn decode_b64(input: &str, field: &str) -> Result<Vec<u8>, String> {
    let input = input.trim();
    B64.decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .map_err(|_| format!("{field} 不是合法 base64"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload_register() -> PasskeysPayload {
        PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            user_name: Some("alice".to_owned()),
            user_display_name: Some("Alice".to_owned()),
            user_id: Some(B64.encode(b"user-handle-1")),
            challenge: Some(B64.encode(b"challenge-1")),
            alg: None,
            ..PasskeysPayload::default()
        }
    }

    #[test]
    fn register_then_assert_roundtrip_es256_and_eddsa() {
        let mut store = Vec::new();
        let reg = register_into(&mut store, &payload_register()).unwrap();
        assert!(!reg.credential_id.is_empty());
        assert!(reg.attestation_object.is_some());
        assert!(reg.client_data_json.is_some());
        assert_eq!(store.len(), 1);
        assert_eq!(store[0].alg, PasskeyAlg::Es256);
        assert_eq!(store[0].rp_id, "example.com");
        let client_data = B64
            .decode(reg.client_data_json.as_deref().unwrap())
            .unwrap();
        let cd: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
        assert_eq!(cd["type"], "webauthn.create");
        assert_eq!(cd["origin"], "https://example.com");
        assert_eq!(cd["challenge"], B64.encode(b"challenge-1"));

        // EdDSA（alg -8）。
        let mut ed_req = payload_register();
        ed_req.alg = Some(-8);
        ed_req.user_name = Some("bob".to_owned());
        let reg_ed = register_into(&mut store, &ed_req).unwrap();
        assert_eq!(store[1].alg, PasskeyAlg::EdDsa);
        assert_ne!(reg_ed.credential_id, reg.credential_id);

        // 断言：按 credentialIds 精确过滤。
        let mut get_req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            challenge: Some(B64.encode(b"challenge-2")),
            credential_ids: Some(vec![reg.credential_id.clone()]),
            ..PasskeysPayload::default()
        };
        let got = assert_from(&mut store, &get_req).unwrap();
        assert_eq!(got.sign_count, Some(1));
        assert_eq!(store[0].sign_count, 1);
        assert_eq!(store[1].sign_count, 0);
        let auth_data = B64.decode(got.authenticator_data.as_deref().unwrap()).unwrap();
        let client_data = B64.decode(got.client_data_json.as_deref().unwrap()).unwrap();
        let sig = B64.decode(got.signature.as_deref().unwrap()).unwrap();
        let client_json = String::from_utf8(client_data).unwrap();
        assert!(
            keyvault_core::passkeys::verify_assertion(
                &store[0],
                &auth_data,
                &client_json,
                &sig
            ),
            "断言签名应可被 COSE 公钥独立验证"
        );

        // 再断言一次 → sign_count 2。
        get_req.challenge = Some(B64.encode(b"challenge-3"));
        let got2 = assert_from(&mut store, &get_req).unwrap();
        assert_eq!(got2.sign_count, Some(2));
        assert_eq!(store[0].sign_count, 2);

        // EdDSA 断言。
        get_req.credential_ids = Some(vec![reg_ed.credential_id.clone()]);
        let got_ed = assert_from(&mut store, &get_req).unwrap();
        assert_eq!(got_ed.sign_count, Some(1));
        assert_eq!(store[1].sign_count, 1);
        let ed_auth = B64.decode(got_ed.authenticator_data.as_deref().unwrap()).unwrap();
        let ed_cd = String::from_utf8(
            B64.decode(got_ed.client_data_json.as_deref().unwrap()).unwrap(),
        )
        .unwrap();
        let ed_sig = B64.decode(got_ed.signature.as_deref().unwrap()).unwrap();
        assert_eq!(ed_sig.len(), 64);
        assert!(keyvault_core::passkeys::verify_assertion(
            &store[1],
            &ed_auth,
            &ed_cd,
            &ed_sig
        ));
    }

    #[test]
    fn assert_errors() {
        let mut store = Vec::new();
        register_into(&mut store, &payload_register()).unwrap();
        // 缺 url。
        let req = PasskeysPayload {
            rp_id: Some("example.com".to_owned()),
            ..PasskeysPayload::default()
        };
        assert!(assert_from(&mut store, &req).unwrap_err().contains("url"));
        // 缺 rpId。
        let req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            ..PasskeysPayload::default()
        };
        assert!(assert_from(&mut store, &req).unwrap_err().contains("rpId"));
        // 跨域 rp_id。
        let req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("evil.com".to_owned()),
            ..PasskeysPayload::default()
        };
        assert!(!assert_from(&mut store, &req).is_ok());
        // 无匹配凭据。
        let req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            credential_ids: Some(vec!["no-such-cred".to_owned()]),
            ..PasskeysPayload::default()
        };
        assert_eq!(assert_from(&mut store, &req).unwrap_err(), "no matching credential");
        // 空 credential_ids = 全部（取首条）。
        let req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            ..PasskeysPayload::default()
        };
        assert!(assert_from(&mut store, &req).is_ok());
    }

    #[test]
    fn register_defaults_and_errors() {
        // 缺 url → Err。
        let mut store = Vec::new();
        assert!(register_into(&mut store, &PasskeysPayload::default()).is_err());
        // rp_id 缺省取 origin host；user 字段缺省回退 "user"；user_id 随机 16B。
        let req = PasskeysPayload {
            url: Some("https://Sub.Example.com:8443/login".to_owned()),
            ..PasskeysPayload::default()
        };
        let resp = register_into(&mut store, &req).unwrap();
        assert!(!resp.credential_id.is_empty());
        assert_eq!(store[0].rp_id, "sub.example.com");
        assert_eq!(store[0].user_name, "user");
        assert_eq!(store[0].user_display_name, "user");
        assert_eq!(store[0].user_id.len(), 16);
        // 非法 userId base64 → Err。
        let req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            user_id: Some("!!!not-base64".to_owned()),
            ..PasskeysPayload::default()
        };
        assert!(register_into(&mut store, &req).unwrap_err().contains("userId"));
    }

    #[test]
    fn attestation_object_is_none_fmt_cbor() {
        use keyvault_core::passkeys::ciborium::{self, Value};
        let att = attestation_object(&[1, 2, 3]).unwrap();
        let bytes = B64.decode(att).unwrap();
        let value: Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let Value::Map(entries) = value else {
            panic!("attestationObject 应为 CBOR map");
        };
        let mut fmt = None;
        let mut auth_data = None;
        let mut att_stmt_empty = false;
        for (k, v) in entries {
            if let Value::Text(name) = k {
                match name.as_str() {
                    "fmt" => fmt = v.as_text().map(str::to_owned),
                    "authData" => auth_data = v.as_bytes().cloned(),
                    "attStmt" => att_stmt_empty = matches!(v, Value::Map(ref m) if m.is_empty()),
                    _ => {}
                }
            }
        }
        assert_eq!(fmt.as_deref(), Some("none"));
        assert!(att_stmt_empty);
        assert_eq!(auth_data.as_deref(), Some(&[1_u8, 2, 3][..]));
    }

    #[test]
    fn client_data_json_shape() {
        let raw = client_data_json_for("webauthn.get", "Y2hhbGxlbmdl", "https://example.com");
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["type"], "webauthn.get");
        assert_eq!(v["challenge"], "Y2hhbGxlbmdl");
        assert_eq!(v["origin"], "https://example.com");
        assert!(!raw.contains(' '), "应为紧凑 JSON");
    }

    /// 官方 2.7.10 线请求解析：顶层 `publicKey` 对象 + origin /
    /// relatedOrigins；旧 `passkeys` 嵌套形态兜底。
    #[test]
    fn payload_from_message_prefers_official_shape() {
        use crate::protocol::InnerMessage;
        let inner: InnerMessage = serde_json::from_str(
            r#"{
                "action": "passkeys-register",
                "origin": "https://example.com",
                "relatedOrigins": ["https://sub.example.com"],
                "groupName": "Example Group",
                "keys": [{"id": "kvid-1", "key": "perm-key-b64"}],
                "publicKey": {
                    "challenge": "Y2hhbGxlbmdl",
                    "rp": {"id": "example.com", "name": "Example"},
                    "user": {"id": "dXNlci0x", "name": "alice", "displayName": "Alice"},
                    "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                    "allowCredentials": [{"type": "public-key", "id": "cGFzc2tleQ"}]
                }
            }"#,
        )
        .unwrap();
        let payload = payload_from_message(&inner);
        assert_eq!(payload.url.as_deref(), Some("https://example.com"));
        // rpId 兼取两形态：get 的 `publicKey.rpId` 与 register 的 `publicKey.rp.id`。
        assert_eq!(payload.rp_id.as_deref(), Some("example.com"));
        assert_eq!(payload.rp_name.as_deref(), Some("Example"));
        assert_eq!(payload.user_name.as_deref(), Some("alice"));
        assert_eq!(payload.user_display_name.as_deref(), Some("Alice"));
        assert_eq!(payload.user_id.as_deref(), Some("dXNlci0x"));
        assert_eq!(payload.challenge.as_deref(), Some("Y2hhbGxlbmdl"));
        assert_eq!(payload.alg, Some(-7));
        assert_eq!(
            payload.credential_ids.as_deref(),
            Some(&["cGFzc2tleQ".to_owned()][..])
        );
        assert_eq!(
            payload.related_origins.as_deref(),
            Some(&["https://sub.example.com".to_owned()][..])
        );

        // get（RequestOptions）形态：rpId 为 publicKey 直属字段。
        let get_shape: InnerMessage = serde_json::from_str(
            r#"{"action": "passkeys-get", "origin": "https://example.com",
                "publicKey": {"challenge": "Y2hh", "rpId": "example.com",
                    "userVerification": "preferred"}}"#,
        )
        .unwrap();
        let payload = payload_from_message(&get_shape);
        assert_eq!(payload.url.as_deref(), Some("https://example.com"));
        assert_eq!(payload.rp_id.as_deref(), Some("example.com"));
        assert_eq!(payload.challenge.as_deref(), Some("Y2hh"));
        assert!(payload.credential_ids.is_none(), "空 allowCredentials 不构成过滤");

        // 旧嵌套形态兜底（无 publicKey 字段）。
        let legacy: InnerMessage = serde_json::from_str(
            r#"{"action": "passkeys-get",
                "passkeys": {"url": "https://example.com", "rpId": "example.com"}}"#,
        )
        .unwrap();
        let payload = payload_from_message(&legacy);
        assert_eq!(payload.url.as_deref(), Some("https://example.com"));
        assert_eq!(payload.rp_id.as_deref(), Some("example.com"));

        // publicKey 非对象（如字符串）→ 视同缺省走旧形态兜底。
        let bad: InnerMessage =
            serde_json::from_str(r#"{"action": "passkeys-get", "publicKey": "not-an-object"}"#)
                .unwrap();
        assert!(payload_from_message(&bad).url.is_none());
    }

    /// 响应转换：`id` / `rawId` 为 base64url，`type == "public-key"`，
    /// 内层 response 按有无携带字段增减。
    #[test]
    fn public_key_credential_json_shape() {
        let mut store = Vec::new();
        let reg = register_into(&mut store, &payload_register()).unwrap();
        let cred = public_key_credential_json(&reg);
        let expected_raw = URL_SAFE_NO_PAD.encode(store[0].id.as_bytes());
        assert_eq!(cred["id"], serde_json::json!(expected_raw));
        assert_eq!(cred["rawId"], serde_json::json!(expected_raw));
        assert_eq!(cred["type"], "public-key");
        assert!(!expected_raw.contains('+') && !expected_raw.contains('/') && !expected_raw.contains('='));
        let inner = &cred["response"];
        assert!(inner["attestationObject"].is_string());
        assert!(inner["clientDataJSON"].is_string());
        assert!(inner.get("authenticatorData").is_none());
        assert!(inner.get("signature").is_none());
        assert!(inner.get("userHandle").is_none());

        // 认证响应：authenticatorData / signature / userHandle 携带，
        // attestationObject 缺席。
        let get_req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            challenge: Some(B64.encode(b"challenge-2")),
            ..PasskeysPayload::default()
        };
        let got = assert_from(&mut store, &get_req).unwrap();
        let cred = public_key_credential_json(&got);
        assert_eq!(cred["type"], "public-key");
        let inner = &cred["response"];
        assert!(inner["authenticatorData"].is_string());
        assert!(inner["signature"].is_string());
        assert!(inner["userHandle"].is_string());
        assert!(inner.get("attestationObject").is_none());
    }

    /// relatedOrigins 候选匹配：主 origin 不匹配但候选命中 → 放行。
    #[test]
    fn related_origins_enable_cross_origin_assert() {
        let mut store = Vec::new();
        register_into(&mut store, &payload_register()).unwrap();
        // 主 origin 与 rp_id 完全不匹配，但候选 origin 命中 → 放行。
        let req = PasskeysPayload {
            url: Some("https://other.org".to_owned()),
            rp_id: Some("example.com".to_owned()),
            related_origins: Some(vec!["https://example.com".to_owned()]),
            ..PasskeysPayload::default()
        };
        assert!(assert_from(&mut store, &req).is_ok(), "候选 origin 命中应放行");
        // 无候选时同请求必须拒绝。
        let req = PasskeysPayload {
            url: Some("https://other.org".to_owned()),
            rp_id: Some("example.com".to_owned()),
            ..PasskeysPayload::default()
        };
        assert!(assert_from(&mut store, &req).is_err(), "无候选且不匹配应拒绝");
    }

    /// 官方线 allowCredentials 的 base64url id 也能命中凭据。
    #[test]
    fn allow_credentials_base64url_id_matches() {
        let mut store = Vec::new();
        let reg = register_into(&mut store, &payload_register()).unwrap();
        // 标准形态（response.credentialId 是 base64）转 base64url 后过滤。
        let raw = B64.decode(&reg.credential_id).unwrap();
        let b64url = URL_SAFE_NO_PAD.encode(raw);
        let req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            credential_ids: Some(vec![b64url]),
            ..PasskeysPayload::default()
        };
        assert!(assert_from(&mut store, &req).is_ok(), "base64url id 应命中");
    }
}

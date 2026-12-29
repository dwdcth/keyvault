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
    spki_public_key,
};
use serde::{Deserialize, Serialize};

/// 官方 KeePassXC-Browser Passkeys 错误码（字符串线值，对齐 `BrowserMessageBuilder.cpp`）。
pub const ERR_PASSKEYS_ASSOCIATION_FAILED: &str = "11";
pub const ERR_PASSKEYS_NO_LOGINS_FOUND: &str = "15";
pub const ERR_PASSKEYS_CREDENTIAL_IS_EXCLUDED: &str = "21";
pub const ERR_PASSKEYS_REQUEST_CANCELED: &str = "22";
pub const ERR_PASSKEYS_INVALID_URL_PROVIDED: &str = "25";
pub const ERR_PASSKEYS_DOMAIN_RPID_MISMATCH: &str = "28";
pub const ERR_PASSKEYS_NO_SUPPORTED_ALGORITHMS: &str = "29";
pub const ERR_PASSKEYS_UNKNOWN_ERROR: &str = "31";
pub const ERR_PASSKEYS_INVALID_USER_ID: &str = "33";

/// 将 passkeys 内部错误文本映射为官方 KeePassXC-Browser `errorCode`。
pub fn error_code_for_message(err: &str) -> &'static str {
    let lower = err.to_ascii_lowercase();
    if lower.contains("no associated key") || lower.contains("association failed") {
        ERR_PASSKEYS_ASSOCIATION_FAILED
    } else if lower.contains("no matching credential") {
        ERR_PASSKEYS_NO_LOGINS_FOUND
    } else if lower.contains("excluded") {
        ERR_PASSKEYS_CREDENTIAL_IS_EXCLUDED
    } else if lower.contains("request canceled") || lower.contains("用户取消") || lower.contains("已取消") {
        ERR_PASSKEYS_REQUEST_CANCELED
    } else if lower.contains("rp_id") && lower.contains("origin") {
        ERR_PASSKEYS_DOMAIN_RPID_MISMATCH
    } else if lower.contains("no supported algorithm") {
        ERR_PASSKEYS_NO_SUPPORTED_ALGORITHMS
    } else if lower.contains("userid") {
        ERR_PASSKEYS_INVALID_USER_ID
    } else if lower.contains("缺少 url") || lower.contains("无合法 host") || lower.contains("安全上下文")
    {
        ERR_PASSKEYS_INVALID_URL_PROVIDED
    } else {
        ERR_PASSKEYS_UNKNOWN_ERROR
    }
}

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
    /// register：排除的 credential id 列表（命中已存在凭据 → 错误码 21）。
    #[serde(rename = "excludeCredentials", default, skip_serializing_if = "Option::is_none")]
    pub exclude_credentials: Option<Vec<String>>,
    /// register：期望 COSE alg（-7 ES256 缺省 / -8 EdDSA）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<i64>,
    /// register：`pubKeyCredParams` 中全部候选 COSE 算法（按优先级协商）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithms: Option<Vec<i64>>,
    /// 官方线（2.7.10）：`relatedOrigins`（跨 origin 凭据匹配候选；
    /// RP 匹配时 origin 与候选任一命中即可）。
    #[serde(rename = "relatedOrigins", default, skip_serializing_if = "Option::is_none")]
    pub related_origins: Option<Vec<String>>,
    /// WebAuthn 扩展：`credProps`（返回 `{ credProps: { rk: true } }`）。
    #[serde(default)]
    pub ext_cred_props: bool,
    /// WebAuthn 扩展：`uvm`（返回 `{ uvm: [[1, 1, 1]] }`）。
    #[serde(default)]
    pub ext_uvm: bool,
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
    /// register / get：authenticatorData（base64）。
    #[serde(rename = "authenticatorData", default, skip_serializing_if = "Option::is_none")]
    pub authenticator_data: Option<String>,
    /// register：SPKI DER 公钥（base64）。
    #[serde(rename = "publicKey", default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// register：COSE 公钥算法（`-7` ES256 / `-8` EdDSA）。
    #[serde(rename = "publicKeyAlgorithm", default, skip_serializing_if = "Option::is_none")]
    pub public_key_algorithm: Option<i64>,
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
    /// WebAuthn 扩展结果（如 `credProps` / `uvm`）。
    #[serde(rename = "clientExtensionResults", default, skip_serializing_if = "Option::is_none")]
    pub client_extension_results: Option<serde_json::Value>,
}

/// 校验注册请求（供桌面确认弹窗前置校验，避免无效请求弹框）并返回解析后的 `rp_id`。
pub fn validate_register_request(
    store: &[PasskeyCredential],
    req: &PasskeysPayload,
) -> Result<String, String> {
    let rp_id = resolve_rp_id(req)?;

    // excludeCredentials：若该 RP 下已存匹配凭据 → 按 WebAuthn / KeePassXC 规范返回排除错误（21）。
    if let Some(excluded) = req.exclude_credentials.as_deref()
        && !excluded.is_empty()
        && store.iter().any(|cred| {
            cred.rp_id.eq_ignore_ascii_case(&rp_id) && cred_matches_any_id(cred, excluded)
        })
    {
        return Err("credential is excluded".to_owned());
    }

    if let Some(b64) = non_empty(req.user_id.as_deref()) {
        let _ = decode_b64(b64, "userId")?;
    }
    let _ = negotiate_alg(req)?;
    Ok(rp_id)
}

/// 查找与断言请求匹配的凭据候选（`rpId` 缺省按 WebAuthn 规范从 `origin` 推导）。
pub fn matching_credentials<'a>(
    store: &'a [PasskeyCredential],
    req: &PasskeysPayload,
) -> Result<(String, Vec<&'a PasskeyCredential>), String> {
    let rp_id = resolve_rp_id(req)?;
    let allowed: &[String] = req.credential_ids.as_deref().unwrap_or(&[]);
    let matches = store
        .iter()
        .filter(|cred| {
            if !cred.rp_id.eq_ignore_ascii_case(&rp_id) {
                return false;
            }
            if allowed.is_empty() {
                return true;
            }
            cred_matches_any_id(cred, allowed)
        })
        .collect();
    Ok((rp_id, matches))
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
    let rp_id = validate_register_request(store, req)?;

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
    // 多算法协商：优先遍历 pubKeyCredParams 列表，回退单值 alg；未指定时默认 ES256。
    let (alg, cose_alg) = negotiate_alg(req)?;

    let cred = generate(alg, &rp_id, &user_name, &user_display_name, user_id)
        .map_err(|e| format!("生成 passkey 凭据失败: {e}"))?;
    let spki = spki_public_key(&cred).map_err(|e| format!("导出 SPKI 公钥失败: {e}"))?;
    let cred_id_b64 = credential_id_b64(&cred);
    let auth_data = authenticator_data(
        &cred.rp_id,
        cred.sign_count,
        Some((cred.wire_id(), &cred.cose_public_key)),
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
        authenticator_data: Some(B64.encode(&auth_data)),
        public_key: Some(B64.encode(spki)),
        public_key_algorithm: Some(cose_alg),
        client_data_json: Some(B64.encode(client_data.as_bytes())),
        signature: None,
        user_handle: None,
        sign_count: None,
        client_extension_results: build_extension_results(req),
    };
    store.push(cred);
    Ok(response)
}

/// 认证断言（RP ID 匹配 + credential 过滤 + sign_count 递增回写）。
///
/// `url` 必需；`rpId` 缺省按 W3C WebAuthn 规范从 `origin` 推导 host。
/// `rp_id` 须满足 `rp_id_matches(rp_id, origin)`（或 `relatedOrigins`）。
/// 候选凭据：`cred.rp_id == rp_id`，`credential_ids` 非空时再按其过滤
/// （同时接受响应里的 base64 / base64url 与原始 id 字符串）；命中多条时取
/// **首条**（指定具体凭据请用 [`assert_with_credential`]）。
/// `sign_count` 先 +1 回写 store，再以其值构造认证形态 authenticator_data
/// 并签名。
// 冻结契约签名要求 `&mut Vec`（需要 `position` 定位与按索引可变回写），
// 不得改为 `&mut [_]`。
#[allow(clippy::ptr_arg)]
pub fn assert_from(
    store: &mut Vec<PasskeyCredential>,
    req: &PasskeysPayload,
) -> Result<PasskeysResponse, String> {
    assert_with_credential(store, req, None)
}

/// 使用指定（或首个匹配）凭据签发认证断言并递增 `sign_count`。
#[allow(clippy::ptr_arg)]
pub fn assert_with_credential(
    store: &mut Vec<PasskeyCredential>,
    req: &PasskeysPayload,
    credential_id: Option<&str>,
) -> Result<PasskeysResponse, String> {
    let origin = require_origin(req)?;
    let rp_id = resolve_rp_id(req)?;

    let allowed: &[String] = req.credential_ids.as_deref().unwrap_or(&[]);
    let index = store
        .iter()
        .position(|cred| {
            if !cred.rp_id.eq_ignore_ascii_case(&rp_id) {
                return false;
            }
            if !allowed.is_empty() && !cred_matches_any_id(cred, allowed) {
                return false;
            }
            match credential_id {
                Some(want) => cred.id == want,
                None => true,
            }
        })
        .ok_or_else(|| "no matching credential".to_owned())?;

    let client_data = client_data_json_for(
        "webauthn.get",
        req.challenge.as_deref().unwrap_or(""),
        origin,
    );

    // 取命中凭据：sign_count +1 回写 → 认证形态 authenticator_data → 断言签名。
    let cred = &mut store[index];
    cred.sign_count = cred.sign_count.wrapping_add(1);
    let auth_data = authenticator_data(&cred.rp_id, cred.sign_count, None);
    let signature =
        sign_assertion(cred, &auth_data, &client_data).map_err(|e| format!("断言签名失败: {e}"))?;
    let response = PasskeysResponse {
        credential_id: credential_id_b64(cred),
        attestation_object: None,
        authenticator_data: Some(B64.encode(&auth_data)),
        public_key: None,
        public_key_algorithm: None,
        client_data_json: Some(B64.encode(client_data.as_bytes())),
        signature: Some(B64.encode(&signature)),
        user_handle: Some(B64.encode(&cred.user_id)),
        sign_count: Some(cred.sign_count),
        client_extension_results: build_extension_results(req),
    };
    Ok(response)
}

/// 构造 WebAuthn client data JSON（紧凑序列化，显式携带 `crossOrigin: false`）。
pub fn client_data_json_for(kind: &str, challenge_b64: &str, origin: &str) -> String {
    serde_json::json!({
        "type": kind,
        "challenge": challenge_b64,
        "origin": origin,
        "crossOrigin": false,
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
    let id_list = |key: &str| {
        options
            .get(key)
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
            .filter(|list| !list.is_empty())
    };
    let credential_ids = id_list("allowCredentials");
    let exclude_credentials = id_list("excludeCredentials");
    let algorithms = options
        .get("pubKeyCredParams")
        .and_then(serde_json::Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|p| p.get("alg").and_then(serde_json::Value::as_i64))
                .collect::<Vec<i64>>()
        })
        .filter(|list| !list.is_empty());
    let alg = algorithms
        .as_deref()
        .and_then(|list| list.iter().copied().find(|a| matches!(a, -7 | -8)).or_else(|| list.first().copied()));
    let ext_cred_props = options
        .get("extensions")
        .and_then(|v| v.get("credProps"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let ext_uvm = options
        .get("extensions")
        .and_then(|v| v.get("uvm"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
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
        exclude_credentials,
        alg,
        algorithms,
        related_origins: msg.related_origins.clone().filter(|v| !v.is_empty()),
        ext_cred_props,
        ext_uvm,
    }
}

/// 响应 → 官方 2.7.10 线形态的顶层 `response`（内嵌 `PublicKeyCredential`）。
///
/// 全部二进制字段（`id` / `rawId` / `response.*`）均编码为 **base64url（无填充）**，
/// 对齐官方 KeePassXC `BrowserMessageBuilder::getBase64FromArray` 与 WebAuthn
/// `PublicKeyCredential.toJSON()`；空 `userHandle` 省略以便 `passkeys.js` 映射为 `null`。
pub fn public_key_credential_json(resp: &PasskeysResponse) -> serde_json::Value {
    let raw_id = b64_to_b64url(&resp.credential_id);
    let mut inner = serde_json::Map::new();
    if let Some(att) = resp.attestation_object.as_deref() {
        inner.insert("attestationObject".to_owned(), serde_json::json!(b64_to_b64url(att)));
    }
    if let Some(client_data) = resp.client_data_json.as_deref() {
        inner.insert("clientDataJSON".to_owned(), serde_json::json!(b64_to_b64url(client_data)));
    }
    if let Some(auth_data) = resp.authenticator_data.as_deref() {
        inner.insert("authenticatorData".to_owned(), serde_json::json!(b64_to_b64url(auth_data)));
    }
    if let Some(pk) = resp.public_key.as_deref() {
        inner.insert("publicKey".to_owned(), serde_json::json!(b64_to_b64url(pk)));
    }
    if let Some(alg) = resp.public_key_algorithm {
        inner.insert("publicKeyAlgorithm".to_owned(), serde_json::json!(alg));
    }
    if let Some(signature) = resp.signature.as_deref() {
        inner.insert("signature".to_owned(), serde_json::json!(b64_to_b64url(signature)));
    }
    if let Some(user_handle) = resp.user_handle.as_deref() {
        let encoded = b64_to_b64url(user_handle);
        if !encoded.is_empty() {
            inner.insert("userHandle".to_owned(), serde_json::json!(encoded));
        }
    }
    let ext = resp
        .client_extension_results
        .clone()
        .unwrap_or_else(|| serde_json::json!({}));
    inner.insert("clientExtensionResults".to_owned(), ext.clone());
    serde_json::json!({
        "authenticatorAttachment": "platform",
        "clientExtensionResults": ext,
        "id": raw_id,
        "rawId": raw_id,
        "response": inner,
        "type": "public-key",
    })
}

/// 构造 WebAuthn `clientExtensionResults`（对齐 KeePassXC `PasskeyUtils::buildExtensionData`）。
fn build_extension_results(req: &PasskeysPayload) -> Option<serde_json::Value> {
    let mut map = serde_json::Map::new();
    if req.ext_cred_props {
        map.insert("credProps".to_owned(), serde_json::json!({ "rk": true }));
    }
    if req.ext_uvm {
        map.insert("uvm".to_owned(), serde_json::json!([[1, 1, 1]]));
    }
    (!map.is_empty()).then_some(serde_json::Value::Object(map))
}

/// STANDARD base64 → URL-safe 无填充 base64（解析失败原样回退）。
fn b64_to_b64url(std_b64: &str) -> String {
    B64.decode(std_b64.as_bytes())
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .unwrap_or_else(|_| std_b64.to_owned())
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

/// 解析并校验有效 RP ID（显式值须与 `origin`/`relatedOrigins` 匹配；
/// 缺省按 W3C WebAuthn 规范取 `origin` 的 host 并校验安全上下文）。
fn resolve_rp_id(req: &PasskeysPayload) -> Result<String, String> {
    let origin = require_origin(req)?;
    match non_empty(req.rp_id.as_deref()) {
        Some(rp) => {
            let rp = rp.to_ascii_lowercase();
            if !rp_matches_any(&rp, req) {
                return Err(format!("rp_id 与 origin 不匹配: {rp} vs {origin}"));
            }
            Ok(rp)
        }
        None => {
            let host = origin_host(origin)
                .ok_or_else(|| format!("url 无合法 host: {origin}"))?;
            if !rp_id_matches(&host, origin) {
                return Err(format!("origin 不是合法的 WebAuthn 安全上下文: {origin}"));
            }
            Ok(host)
        }
    }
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

/// 判断凭据是否命中给定 ID 列表（兼容标准 base64 / base64url / 原始 id）。
fn cred_matches_any_id(cred: &PasskeyCredential, ids: &[String]) -> bool {
    let id_b64 = credential_id_b64(cred);
    let id_b64url = credential_id_b64url(cred);
    ids.iter()
        .any(|want| want == &id_b64 || want == &id_b64url || want == &cred.id)
}

/// 从 `algorithms` / `alg` 协商支持的 COSE 算法（-7 ES256 / -8 EdDSA）。
fn negotiate_alg(req: &PasskeysPayload) -> Result<(PasskeyAlg, i64), String> {
    if let Some(list) = req.algorithms.as_deref().filter(|l| !l.is_empty()) {
        for &alg in list {
            match alg {
                -7 => return Ok((PasskeyAlg::Es256, -7)),
                -8 => return Ok((PasskeyAlg::EdDsa, -8)),
                _ => {}
            }
        }
        return Err("no supported algorithms".to_owned());
    }
    match req.alg {
        None | Some(-7) => Ok((PasskeyAlg::Es256, -7)),
        Some(-8) => Ok((PasskeyAlg::EdDsa, -8)),
        Some(_) => Err("no supported algorithms".to_owned()),
    }
}

/// 凭据 id 对外形态：WebAuthn 原始凭据字节的 base64（与 authenticator_data 里
/// 的 credential_id 字节一致；`raw_id` 为空时由 `wire_id()` 回退 `id.as_bytes()`）。
fn credential_id_b64(cred: &PasskeyCredential) -> String {
    B64.encode(cred.wire_id())
}

/// 凭据 id 的 base64url 形态（官方 2.7.10 线 `rawId` / `allowCredentials[].id`）。
fn credential_id_b64url(cred: &PasskeyCredential) -> String {
    URL_SAFE_NO_PAD.encode(cred.wire_id())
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

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `passkeys::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "passkeys_tests.rs"]
mod tests;

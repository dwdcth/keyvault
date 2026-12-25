//! # Bitwarden HTTP 客户端（reqwest blocking）
//!
//! 端点与请求形态（Clean-Room，对齐官方 API）：
//!
//! - `POST {base}/api/accounts/prelogin`：JSON `{"email"}`（无需 Bearer）
//!   → KDF 参数；
//! - `POST {base}/identity/connect/token`：**form-urlencoded**
//!   （`grant_type=password` / `username={email}` / `password={auth_hash_b64}`
//!   / `scope="api offline_access"` / `client_id="cli"` 公共客户端无 secret）；
//!   2FA：响应 400 且含 `TwoFactorProviders` → 回调取码重试，附
//!   `twoFactorToken={code}` + `twoFactorProvider={0|1}`；
//! - `GET {base}/api/sync`（Bearer）→ SyncResponse；
//! - `POST {base}/api/ciphers`（Bearer + JSON，全部敏感字段 EncString 加密）
//!   → `{id, revisionDate}`；`PUT /api/ciphers/{id}` 同载荷；
//! - `DELETE {base}/api/ciphers/{id}`（软删除到回收站语义）。
//!
//! 错误约定：非 2xx → [`CoreError::Other`]（附状态码与响应体前 200 字符）；
//! 网络层错误 → [`CoreError::Io`]；JSON 解析失败 → [`CoreError::Json`]。
//!
//! 会话态：`access_token` / `refresh_token`（Wave 1 只存储，不刷新）/
//! `UserKey` / RSA 私钥 / 组织密钥表（sync 时解包）。
//! 组织条目的**写回**（用组织密钥加密）Wave 1 暂不支持：`create_cipher` /
//! `update_cipher` 一律用用户密钥加密（个人条目路径）。

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::model::VaultItem;
use crate::totp::to_otpauth_url;

use super::enc::{EncString, MasterKey, UserKey, parse_private_key, rsa_private_decrypt};
use super::models::{
    CIPHER_TYPE_CARD, CIPHER_TYPE_IDENTITY, CIPHER_TYPE_LOGIN, CIPHER_TYPE_NOTE, HttpTransport,
    PreloginRequest, PreloginResponse, parse_sync_response,
};
use super::sync::{DecryptedSync, decrypt_sync};

/// 单请求超时（秒）。
const REQUEST_TIMEOUT_SECS: u64 = 30;

// ===== 两步验证回调契约 =====

/// 两步验证提供方（官方 API 数值：`0` = Authenticator、`1` = Email）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoFactorProvider {
    /// TOTP 认证器 App。
    Authenticator,
    /// 邮箱验证码。
    Email,
}

impl TwoFactorProvider {
    /// 官方 API 数值。
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Authenticator => 0,
            Self::Email => 1,
        }
    }

    /// 从官方 API 数值解析（`0` / `1` 之外 → `None`）。
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Authenticator),
            1 => Some(Self::Email),
            _ => None,
        }
    }
}

/// 两步验证提示（回调入参：该用哪种提供方、验证码发往哪个邮箱）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorPrompt {
    /// 要求的两步验证提供方。
    pub provider: TwoFactorProvider,
    /// 邮箱提示（验证码接收邮箱）。
    pub email_hint: Option<String>,
}

/// 两步验证回调：UI 层向用户索要验证码（弹窗 / 等待输入）。
pub trait TwoFactorCallback {
    /// 返回用户输入的验证码（取消 / 失败 → `Err`）。
    fn obtain(&self, prompt: &TwoFactorPrompt) -> Result<String, CoreError>;
}

// ===== 登录载荷 =====

/// 登录成功后的会话凭据（token 响应原文字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginSecrets {
    /// 访问令牌（Bearer）。
    pub access_token: String,
    /// 刷新令牌（Wave 1 只存储）。
    pub refresh_token: Option<String>,
    /// token 响应 `Key`：用户密钥的 `2.` 形态包装（master 派生密钥可解）。
    pub protected_key: EncString,
    /// token 响应 `PrivateKey`：RSA 私钥 DER 的 `2.` 形态包装（UserKey 可解）。
    pub protected_private_key: Option<EncString>,
}

/// token 响应（官方形态：snake_case `access_token` / `refresh_token` +
/// 大写 `Key` / `PrivateKey`；别名兜底 camelCase 变体；`#[serde(default)]` 宽松）。
#[derive(Deserialize)]
struct TokenResponse {
    #[serde(alias = "accessToken")]
    access_token: String,
    #[serde(default, alias = "refreshToken")]
    refresh_token: Option<String>,
    #[serde(default, rename = "Key", alias = "key")]
    key: Option<String>,
    #[serde(default, rename = "PrivateKey", alias = "privateKey", alias = "private_key")]
    private_key: Option<String>,
}

// ===== 写回载荷 =====

/// cipher 写回请求载荷（`POST /api/ciphers` 与 `PUT /api/ciphers/{id}` 同构；
/// 敏感字段全部 EncString 字符串，空值传 null）。
///
/// `Debug` 打印的是协议密文字符串（非明文 / 非密钥材料）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct CipherRequest {
    /// 条目类型（`#[serde(rename = "type")]` 与 camelCase 组合）。
    #[serde(rename = "type")]
    cipher_type: u8,
    /// 名称（EncString）。
    name: String,
    /// 备注（EncString / null）。
    notes: Option<String>,
    /// 是否收藏。
    favorite: bool,
    /// 文件夹 UUID（明文 / null）。
    folder_id: Option<String>,
    /// 登录载荷（非 Login 类型 null）。
    login: Option<LoginRequest>,
}

/// 登录条目载荷（全部 EncString / null）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginRequest {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Option<Vec<UriRequest>>,
}

/// 单个 URI（`login.uris` 数组元素）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UriRequest {
    uri: String,
}

/// 写回响应（`{id}`；部分实现用 `uuid` 字段名。`revisionDate` 不解析：
/// 写回后的映射推进由上层在推送成功时以当前时间近似）。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CipherWriteResponse {
    #[serde(alias = "uuid")]
    id: String,
}

// ===== 客户端 =====

/// Bitwarden 云端同步客户端：reqwest blocking HTTP + 会话态。
///
/// `Clone`：UI 层克隆会话进推送 / Sends 后台 worker（`ZeroizeOnDrop` 同样约束副本）。
#[derive(Clone)]
pub struct BitwardenClient {
    /// HTTP 客户端（30 秒超时）。
    http: reqwest::blocking::Client,
    /// 端点 URL 构造（base 可指 `http://127.0.0.1:{port}` mock 回环）。
    transport: HttpTransport,
    /// 会话：Bearer 访问令牌。
    access_token: Option<String>,
    /// 会话：刷新令牌（Wave 1 只存储）。
    refresh_token: Option<String>,
    /// 会话：用户密钥（个人条目加解密）。
    user_key: Option<UserKey>,
    /// 会话：用户 RSA 私钥（组织密钥解包 / Send key 包装）。
    private_key: Option<rsa::PrivateKey>,
    /// 会话：组织密钥表（sync 时解包，组织条目解密）。
    org_keys: BTreeMap<String, UserKey>,
}

impl std::fmt::Debug for BitwardenClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BitwardenClient")
            .field("base_url", &self.transport.base_url)
            .field("logged_in", &self.access_token.is_some())
            .finish_non_exhaustive()
    }
}

impl BitwardenClient {
    /// 构造客户端（base 可指官方云 / 自托管 / `http://127.0.0.1:{port}` mock）。
    pub fn new(base_url: impl Into<String>) -> Result<Self, CoreError> {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .build()
            .map_err(|e| CoreError::Io(std::io::Error::other(format!("Bitwarden HTTP 客户端构建失败: {e}"))))?;
        Ok(Self {
            http,
            transport: HttpTransport::new(base_url),
            access_token: None,
            refresh_token: None,
            user_key: None,
            private_key: None,
            org_keys: BTreeMap::new(),
        })
    }

    /// prelogin：`POST /api/accounts/prelogin`（无需 Bearer）→ KDF 参数。
    pub fn prelogin(&self, email: &str) -> Result<PreloginResponse, CoreError> {
        let response = self
            .http
            .post(self.transport.prelogin_url())
            .json(&PreloginRequest { email: email.to_owned() })
            .send()
            .map_err(io_err)?;
        let text = ensure_success("prelogin", response)?;
        serde_json::from_str(&text).map_err(|e| {
            CoreError::Format(format!("prelogin 响应解析失败: {e}"))
        })
    }

    /// 密码登录：prelogin 已取得的 KDF 参数 + 主密码 → token。
    ///
    /// 1. `MasterKey::derive` → `auth_hash_b64` → `POST /identity/connect/token`
    ///    （form：`grant_type=password` / `username` / `password=auth_hash_b64` /
    ///    `scope="api offline_access"` / `client_id="cli"`）；
    /// 2. 响应 400 且含 `TwoFactorProviders` → 调 `two_factor` 回调取码 → 重试
    ///    附 `twoFactorToken` + `twoFactorProvider`（Authenticator=0 / Email=1）；
    ///    验证码仍错 → [`CoreError::Other`]；
    /// 3. `Key`（EncString）用 master 解包出 UserKey 存会话；`PrivateKey`
    ///    用 UserKey 解出 DER → `parse_private_key` 存会话。
    pub fn login_with_password(
        &mut self,
        email: &str,
        password: &str,
        kdf: &PreloginResponse,
        two_factor: Option<&dyn TwoFactorCallback>,
    ) -> Result<LoginSecrets, CoreError> {
        let master = MasterKey::derive(email, password, kdf)?;
        let auth_hash = master.auth_hash_b64(password);
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".to_owned()),
            ("username", email.to_owned()),
            ("password", auth_hash),
            ("scope", "api offline_access".to_owned()),
            ("client_id", "cli".to_owned()),
        ];
        let url = self.transport.login_url();

        let mut response = self.http.post(&url).form(&form).send().map_err(io_err)?;
        if response.status().as_u16() == 400 {
            // 可能是 2FA 要求（也可能只是密码错误，交由下方统一报错）。
            let body = response.text().map_err(io_err)?;
            let Some(prompt) = parse_two_factor_prompt(&body, email) else {
                // 非 2FA 的 400（用户名 / 密码错误等）：带响应体报出。
                let head: String = body.chars().take(200).collect();
                return Err(CoreError::Other(format!("Bitwarden 登录失败: HTTP 400: {head}")));
            };
            let callback = two_factor.ok_or_else(|| {
                CoreError::Other("Bitwarden 账户需要两步验证，但未提供两步验证回调".into())
            })?;
            let code = callback.obtain(&prompt)?;
            form.push(("twoFactorToken", code));
            form.push(("twoFactorProvider", prompt.provider.as_u8().to_string()));
            response = self.http.post(&url).form(&form).send().map_err(io_err)?;
            if response.status().as_u16() == 400 {
                let retry_body = response.text().map_err(io_err)?;
                if parse_two_factor_prompt(&retry_body, email).is_some() {
                    // 带码重试仍是 2FA 要求 → 验证码错误。
                    return Err(CoreError::Other("Bitwarden 两步验证码不正确".into()));
                }
                // 带 2FA 的重试仍失败（其他 400）：带响应体报出。
                let head: String = retry_body.chars().take(200).collect();
                return Err(CoreError::Other(format!("Bitwarden 登录失败: HTTP 400: {head}")));
            }
        }
        let text = ensure_success("登录", response)?;
        let token: TokenResponse = serde_json::from_str(&text).map_err(CoreError::from)?;

        // 解包用户密钥（`Key` 字段，master 可解）并存会话。
        let key_raw = token.key.as_deref().ok_or_else(|| {
            CoreError::Other("token 响应缺少 Key 字段（用户密钥包装）".into())
        })?;
        let protected_key = EncString::parse(key_raw)?;
        let user_key = master.decrypt_user_key(&protected_key)?;

        // `PrivateKey` 字段（EncString）用 UserKey 解出 DER → RSA 私钥存会话。
        let private_key = token
            .private_key
            .as_deref()
            .map(EncString::parse)
            .transpose()?
            .map(|protected| -> Result<rsa::PrivateKey, CoreError> {
                let der = user_key.decrypt(&protected)?;
                parse_private_key(&der)
            })
            .transpose()?;

        self.access_token = Some(token.access_token.clone());
        self.refresh_token = token.refresh_token.clone();
        self.user_key = Some(user_key);
        self.private_key = private_key;
        self.org_keys.clear();

        Ok(LoginSecrets {
            access_token: token.access_token,
            refresh_token: token.refresh_token,
            protected_key,
            protected_private_key: token.private_key.as_deref().map(EncString::parse).transpose()?,
        })
    }

    /// 拉取并解密：`GET /api/sync`（Bearer）→ 组织密钥解包（`4.` 形态 RSA）
    /// → 逐 cipher / folder 解密 → [`DecryptedSync`]。
    ///
    /// 单条目解密失败由 [`decrypt_sync`] 静默跳过（不让脏数据毁掉同步）。
    pub fn sync(&mut self) -> Result<DecryptedSync, CoreError> {
        let token = self.require_token()?.to_owned();
        let response = self
            .http
            .get(self.transport.sync_url())
            .bearer_auth(&token)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("sync", response)?;
        let sync_response = parse_sync_response(&text)?;

        // 组织密钥：`organizations[].key`（`4.` 形态）→ RSA 解包 → 组织 UserKey。
        // 先解包并落会话，再以字段级借用取用户密钥（避免整结构借用冲突）。
        let private_key = self.private_key.as_ref().ok_or_else(|| {
            CoreError::Other("未登录 Bitwarden 账户（缺少 RSA 私钥，无法解包组织密钥）".into())
        })?;
        let mut org_keys = BTreeMap::new();
        for organization in &sync_response.organizations {
            let Some(key_raw) = organization.key.as_deref() else {
                continue;
            };
            let wrapped = EncString::parse(key_raw)?;
            let raw = rsa_private_decrypt(private_key, &wrapped)?;
            let org_key = UserKey::from_raw_64(&raw)?;
            org_keys.insert(organization.id.clone(), org_key);
        }
        self.org_keys = org_keys;
        let user_key = self.user_key.as_ref().ok_or_else(|| {
            CoreError::Other("未登录 Bitwarden 账户（缺少用户密钥）".into())
        })?;

        Ok(decrypt_sync(&sync_response, user_key, &self.org_keys))
    }

    /// 创建远端条目：`POST /api/ciphers`（Bearer + 全字段 EncString 加密）
    /// → 返回 cipher UUID。
    ///
    /// SSH 密钥 / 环境变量类型不支持 Bitwarden 同步（[`CoreError::Other`]）；
    /// 组织条目写回 Wave 1 暂不支持（一律用户密钥加密，见模块文档）。
    pub fn create_cipher(&self, item: &VaultItem) -> Result<String, CoreError> {
        let token = self.require_token()?;
        let user_key = self.require_user_key()?;
        let payload = cipher_request_payload(user_key, item)?;
        let response = self
            .http
            .post(self.transport.cipher_url(None))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("创建条目", response)?;
        let created: CipherWriteResponse = serde_json::from_str(&text).map_err(CoreError::from)?;
        Ok(created.id)
    }

    /// 更新远端条目：`PUT /api/ciphers/{id}`（同创建载荷结构，回读
    /// `{id, revisionDate}`；`revisionDate` 由上层再 sync / set_mapping 推进）。
    pub fn update_cipher(&self, cipher_id: &str, item: &VaultItem) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let user_key = self.require_user_key()?;
        let payload = cipher_request_payload(user_key, item)?;
        let response = self
            .http
            .put(self.transport.cipher_url(Some(cipher_id)))
            .bearer_auth(token)
            .json(&payload)
            .send()
            .map_err(io_err)?;
        let text = ensure_success("更新条目", response)?;
        let updated: CipherWriteResponse = serde_json::from_str(&text).map_err(CoreError::from)?;
        if updated.id != cipher_id {
            return Err(CoreError::Other(format!(
                "PUT 响应 id 与请求不一致：期望 {cipher_id}，实际 {}",
                updated.id
            )));
        }
        Ok(())
    }

    /// 删除到回收站：`DELETE /api/ciphers/{id}`（软删除语义，后续 sync
    /// 返回该 cipher 带 deleted 标志）。
    pub fn trash_cipher(&self, cipher_id: &str) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let response = self
            .http
            .delete(self.transport.cipher_url(Some(cipher_id)))
            .bearer_auth(token)
            .send()
            .map_err(io_err)?;
        let _ = ensure_success("删除条目", response)?;
        Ok(())
    }

    /// Sends 会话三元组（用户密钥 / RSA 私钥 / 服务器基地址，`sends` 模块的
    /// 字段加密 / Send key 包装 / 分享链接构造用）；未登录 → 「未登录 Bitwarden 账户」。
    pub fn send_session(&self) -> Result<(&UserKey, &rsa::PrivateKey, &str), CoreError> {
        let user_key = self
            .user_key
            .as_ref()
            .ok_or_else(|| CoreError::other("未登录 Bitwarden 账户"))?;
        let private_key = self.private_key.as_ref().ok_or_else(|| {
            CoreError::other("未登录 Bitwarden 账户（缺少 RSA 私钥，无法包装 Send key）")
        })?;
        Ok((user_key, private_key, &self.transport.base_url))
    }

    /// `POST /api/sends`（Bearer + JSON 载荷）→ 响应文本。
    pub fn send_create(&self, payload: &serde_json::Value) -> Result<String, CoreError> {
        let url = self.transport.send_base_url();
        self.send_request("创建 Send", reqwest::Method::POST, url, Some(payload))
    }

    /// `GET /api/sends`（Bearer）→ 响应文本。
    pub fn send_list(&self) -> Result<String, CoreError> {
        self.send_request("拉取 Sends", reqwest::Method::GET, self.transport.send_base_url(), None)
    }

    /// `DELETE /api/sends/{id}`（Bearer）。
    pub fn send_delete(&self, send_id: &str) -> Result<(), CoreError> {
        let url = format!("{}/{}", self.transport.send_base_url(), send_id);
        self.send_request("删除 Send", reqwest::Method::DELETE, url, None).map(|_| ())
    }

    /// Sends 端点通用请求（Bearer + 可选 JSON 载荷）→ 响应文本。
    fn send_request(
        &self,
        op: &str,
        method: reqwest::Method,
        url: String,
        payload: Option<&serde_json::Value>,
    ) -> Result<String, CoreError> {
        let token = self.require_token()?;
        let mut request = self.http.request(method, url).bearer_auth(token);
        if let Some(payload) = payload {
            request = request.json(payload);
        }
        request.send().map_err(io_err).and_then(|response| ensure_success(op, response))
    }

    /// 会话令牌（未登录 → [`CoreError::Other`]）。
    fn require_token(&self) -> Result<&str, CoreError> {
        self.access_token
            .as_deref()
            .ok_or_else(|| CoreError::Other("未登录 Bitwarden 账户（缺少 access_token）".into()))
    }

    /// 会话用户密钥（未登录 → [`CoreError::Other`]）。
    fn require_user_key(&self) -> Result<&UserKey, CoreError> {
        self.user_key
            .as_ref()
            .ok_or_else(|| CoreError::Other("未登录 Bitwarden 账户（缺少用户密钥）".into()))
    }
}

// ===== 内部辅助 =====

/// 网络层错误归类为 [`CoreError::Io`]。
fn io_err(error: reqwest::Error) -> CoreError {
    CoreError::Io(std::io::Error::other(format!("Bitwarden HTTP 请求失败: {error}")))
}

/// 非 2xx → [`CoreError::Other`]（附状态码与响应体前 200 字符），成功返回响应文本。
fn ensure_success(op: &str, response: reqwest::blocking::Response) -> Result<String, CoreError> {
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.text().unwrap_or_default();
        let head: String = body.chars().take(200).collect();
        return Err(CoreError::Other(format!("Bitwarden {op} 失败: HTTP {status}: {head}")));
    }
    response.text().map_err(io_err)
}

/// 解析 2FA 提示：响应体 JSON 含 `TwoFactorProviders`（数组或对象键）且非空。
///
/// 提供方选择：优先 Authenticator（0），其次 Email（1），其他忽略；
/// `email_hint` 用登录邮箱兜底（验证码接收邮箱）。
fn parse_two_factor_prompt(body: &str, email: &str) -> Option<TwoFactorPrompt> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let providers = value.get("TwoFactorProviders")?;
    let mut nums: Vec<u8> = Vec::new();
    match providers {
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(num) = item.as_u64()
                    && num <= u64::from(u8::MAX)
                {
                    nums.push(num as u8);
                }
            }
        }
        serde_json::Value::Object(map) => {
            for key in map.keys() {
                if let Ok(num) = key.parse::<u8>() {
                    nums.push(num);
                }
            }
        }
        _ => {}
    }
    let provider = if nums.contains(&TwoFactorProvider::Authenticator.as_u8()) {
        TwoFactorProvider::Authenticator
    } else if nums.contains(&TwoFactorProvider::Email.as_u8()) {
        TwoFactorProvider::Email
    } else {
        // 非官方提供方（Duo 等）：本客户端不支持。
        return None;
    };
    Some(TwoFactorPrompt { provider, email_hint: Some(email.to_owned()) })
}

/// 条目 → 写回载荷（全部敏感字段用 `user_key` 加密为 EncString）。
fn cipher_request_payload(
    user_key: &UserKey,
    item: &VaultItem,
) -> Result<CipherRequest, CoreError> {
    let cipher_type = match &item.kind {
        crate::model::ItemKind::Login(_) => CIPHER_TYPE_LOGIN,
        crate::model::ItemKind::Note => CIPHER_TYPE_NOTE,
        crate::model::ItemKind::Card(_) => CIPHER_TYPE_CARD,
        crate::model::ItemKind::Identity(_) => CIPHER_TYPE_IDENTITY,
        crate::model::ItemKind::SshKey(_) | crate::model::ItemKind::Env(_) => {
            return Err(CoreError::Other(
                "该条目类型（SSH 密钥 / 环境变量）不支持 Bitwarden 云端同步".into(),
            ));
        }
    };
    let name = user_key.encrypt_str(&item.name)?.to_ciphertext();
    let notes = optional_encrypt_str(user_key, &item.notes)?;
    let login = if cipher_type == CIPHER_TYPE_LOGIN {
        let totp = item
            .totp
            .as_ref()
            .map(|config| user_key.encrypt_str(&to_otpauth_url(config)))
            .transpose()?
            .map(|enc| enc.to_ciphertext());
        let uris: Vec<UriRequest> = item
            .urls
            .iter()
            .filter(|url| !url.is_empty())
            .map(|url| Ok(UriRequest { uri: user_key.encrypt_str(url)?.to_ciphertext() }))
            .collect::<Result<_, CoreError>>()?;
        Some(LoginRequest {
            username: optional_encrypt_str(user_key, &item.username)?,
            password: if item.password.is_empty() {
                None
            } else {
                Some(user_key.encrypt_str(item.password.as_str())?.to_ciphertext())
            },
            totp,
            uris: (!uris.is_empty()).then_some(uris),
        })
    } else {
        None
    };
    Ok(CipherRequest {
        cipher_type,
        name,
        notes,
        favorite: item.favorite,
        folder_id: item.folder_id.clone(),
        login,
    })
}

/// 空字符串 → `None`，否则加密为 EncString 字符串。
fn optional_encrypt_str(key: &UserKey, value: &str) -> Result<Option<String>, CoreError> {
    if value.is_empty() {
        Ok(None)
    } else {
        Ok(Some(key.encrypt_str(value)?.to_ciphertext()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CustomField, LoginData};
    use chrono::{DateTime, Utc};

    fn test_key() -> UserKey {
        UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("测试密钥构造失败")
    }

    fn login_item() -> VaultItem {
        VaultItem {
            id: "item-1".to_owned(),
            account_id: "local-acc".to_owned(),
            name: "GitHub 中文条目".to_owned(),
            username: "alice@example.com".to_owned(),
            password: crate::model::SecretString::new("p@ss!中文"),
            urls: vec!["https://github.com".to_owned(), String::new()],
            totp: Some(crate::totp::parse_otpauth(
                "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
            ).expect("TOTP 解析失败")),
            notes: "中文备注".to_owned(),
            tags: vec![],
            fields: vec![CustomField::default()],
            attachments: vec![],
            kind: crate::model::ItemKind::Login(LoginData::default()),
            folder_id: Some("f-remote".to_owned()),
            favorite: true,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: DateTime::<Utc>::UNIX_EPOCH,
            updated_at: DateTime::<Utc>::UNIX_EPOCH,
        }
    }

    /// 解回明文（与 cipher_request_payload 对偶，供断言）。
    fn decrypt_field(key: &UserKey, raw: &str) -> String {
        let enc = EncString::parse(raw).expect("EncString 解析失败");
        key.decrypt_str(&enc).expect("解密失败")
    }

    #[test]
    fn two_factor_provider_values() {
        assert_eq!(TwoFactorProvider::Authenticator.as_u8(), 0);
        assert_eq!(TwoFactorProvider::Email.as_u8(), 1);
        assert_eq!(TwoFactorProvider::from_u8(0), Some(TwoFactorProvider::Authenticator));
        assert_eq!(TwoFactorProvider::from_u8(1), Some(TwoFactorProvider::Email));
        assert_eq!(TwoFactorProvider::from_u8(2), None);
    }

    #[test]
    fn parse_two_factor_prompt_variants() {
        // 数组形态（0/1 都在）：优先 Authenticator。
        let body = r#"{"TwoFactorProviders":[0,1],"error":"TwoFactor required"}"#;
        let prompt = parse_two_factor_prompt(body, "alice@example.com").expect("应解析出提示");
        assert_eq!(prompt.provider, TwoFactorProvider::Authenticator);
        assert_eq!(prompt.email_hint.as_deref(), Some("alice@example.com"));
        // 只有 Email（1）→ Email。
        let body = r#"{"TwoFactorProviders":[1]}"#;
        let prompt = parse_two_factor_prompt(body, "a@b.c").expect("应解析出提示");
        assert_eq!(prompt.provider, TwoFactorProvider::Email);
        // 对象键形态（官方部分版本）。
        let body = r#"{"TwoFactorProviders":{"0":null,"1":"x@y.z"}}"#;
        let prompt = parse_two_factor_prompt(body, "a@b.c").expect("对象键形态应解析");
        assert_eq!(prompt.provider, TwoFactorProvider::Authenticator);
        // 非 2FA 错误（密码错 invalid_grant）→ None。
        assert!(parse_two_factor_prompt(r#"{"error":"invalid_grant"}"#, "a@b.c").is_none());
        // 空提供方列表 → None。
        assert!(parse_two_factor_prompt(r#"{"TwoFactorProviders":[]}"#, "a@b.c").is_none());
        // 非 JSON → None。
        assert!(parse_two_factor_prompt("not json", "a@b.c").is_none());
    }

    #[test]
    fn token_response_parses_official_and_alias_shapes() {
        // 官方形态：snake access_token / refresh_token + 大写 Key / PrivateKey。
        let official = r#"{
            "access_token": "at-1",
            "refresh_token": "rt-1",
            "Key": "2.abc|def|ghi",
            "PrivateKey": "2.jkl|mno|pqr"
        }"#;
        let token: TokenResponse = serde_json::from_str(official).expect("官方形态解析失败");
        assert_eq!(token.access_token, "at-1");
        assert_eq!(token.refresh_token.as_deref(), Some("rt-1"));
        assert_eq!(token.key.as_deref(), Some("2.abc|def|ghi"));
        assert_eq!(token.private_key.as_deref(), Some("2.jkl|mno|pqr"));
        // camelCase 变体（accessToken）。
        let alias = r#"{ "accessToken": "at-2" }"#;
        let token: TokenResponse = serde_json::from_str(alias).expect("别名形态解析失败");
        assert_eq!(token.access_token, "at-2");
        assert_eq!(token.refresh_token, None);
        assert_eq!(token.key, None);
        assert_eq!(token.private_key, None);
    }

    #[test]
    fn cipher_request_payload_encrypts_all_fields() {
        let key = test_key();
        let item = login_item();
        let payload = cipher_request_payload(&key, &item).expect("载荷构造失败");
        // 明文字段全部加密（可解回）。
        assert_eq!(payload.cipher_type, CIPHER_TYPE_LOGIN);
        assert_eq!(decrypt_field(&key, &payload.name), "GitHub 中文条目");
        assert_eq!(
            payload.notes.as_deref().map(|raw| decrypt_field(&key, raw)),
            Some("中文备注".to_owned())
        );
        let login = payload.login.as_ref().expect("登录载荷缺失");
        assert_eq!(
            login.username.as_deref().map(|raw| decrypt_field(&key, raw)),
            Some("alice@example.com".to_owned())
        );
        assert_eq!(
            login.password.as_deref().map(|raw| decrypt_field(&key, raw)),
            Some("p@ss!中文".to_owned())
        );
        // totp 重加密为 otpauth URI。
        let totp_raw = login.totp.as_deref().expect("totp 缺失");
        let totp_uri = decrypt_field(&key, totp_raw);
        assert!(totp_uri.starts_with("otpauth://totp/"));
        assert!(totp_uri.contains("secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        // uris：非空 URL 全部上传（空串过滤）。
        let uris = login.uris.as_ref().expect("uris 缺失");
        assert_eq!(uris.len(), 1);
        assert_eq!(decrypt_field(&key, &uris[0].uri), "https://github.com");
        assert!(payload.favorite);
        assert_eq!(payload.folder_id.as_deref(), Some("f-remote"));
        // JSON 形态：`"type"`/`"folderId"` 字段名 + null 空值。
        let json = serde_json::to_string(&payload).expect("序列化失败");
        assert!(json.contains(r#""type":1"#), "JSON: {json}");
        assert!(json.contains(r#""folderId":"f-remote""#));
        assert!(json.contains(r#""uris":[{"uri":"2."#));
    }

    #[test]
    fn cipher_request_payload_nulls_for_empty_values() {
        let key = test_key();
        let mut item = login_item();
        item.username = String::new();
        item.password = crate::model::SecretString::default();
        item.notes = String::new();
        item.urls = vec![String::new()];
        item.totp = None;
        let payload = cipher_request_payload(&key, &item).expect("载荷构造失败");
        assert_eq!(payload.notes, None);
        let login = payload.login.as_ref().expect("登录载荷缺失");
        assert_eq!(login.username, None);
        assert_eq!(login.password, None);
        assert_eq!(login.totp, None);
        assert!(login.uris.is_none());
        // 空 null 值序列化为显式 null。
        let json = serde_json::to_string(&payload).expect("序列化失败");
        assert!(json.contains(r#""notes":null"#), "JSON: {json}");
        assert!(json.contains(r#""username":null"#));
        assert!(json.contains(r#""uris":null"#));
    }

    #[test]
    fn cipher_request_payload_non_login_kinds() {
        let key = test_key();
        let mut item = login_item();
        item.kind = crate::model::ItemKind::Note;
        let payload = cipher_request_payload(&key, &item).expect("载荷构造失败");
        assert_eq!(payload.cipher_type, CIPHER_TYPE_NOTE);
        assert!(payload.login.is_none());
        // 卡 / 身份占位（无登录载荷）。
        item.kind = crate::model::ItemKind::Card(crate::model::CardData::default());
        let payload = cipher_request_payload(&key, &item).expect("载荷构造失败");
        assert_eq!(payload.cipher_type, CIPHER_TYPE_CARD);
        assert!(payload.login.is_none());
        // SSH 密钥 / 环境变量：不支持。
        item.kind = crate::model::ItemKind::SshKey(crate::model::SshKeyData::default());
        let err = cipher_request_payload(&key, &item).unwrap_err();
        assert!(matches!(err, CoreError::Other(_)), "实际: {err:?}");
    }

    #[test]
    fn cipher_write_response_parses_id_and_alias() {
        // 写回响应只解析 id（revisionDate 不解析：映射推进由上层近似处理）。
        let text = r#"{ "id": "cipher-uuid-1", "revisionDate": "2026-05-05T00:00:00.000Z" }"#;
        let parsed: CipherWriteResponse = serde_json::from_str(text).expect("解析失败");
        assert_eq!(parsed.id, "cipher-uuid-1");
        // uuid 别名形态。
        let text = r#"{ "uuid": "cipher-uuid-2" }"#;
        let parsed: CipherWriteResponse = serde_json::from_str(text).expect("解析失败");
        assert_eq!(parsed.id, "cipher-uuid-2");
    }

    #[test]
    fn bitwarden_client_new_base_url() {
        let mut client = BitwardenClient::new("http://127.0.0.1:38080/").expect("客户端构造失败");
        // 会话初始为空；base 尾部 `/` 归一。
        assert_eq!(client.transport.prelogin_url(), "http://127.0.0.1:38080/api/accounts/prelogin");
        assert!(client.sync().is_err(), "未登录应报错");
    }
}
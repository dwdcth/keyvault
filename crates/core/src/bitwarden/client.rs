//! # Bitwarden HTTP 客户端（reqwest blocking）
//!
//! 端点与请求形态（Clean-Room，对齐官方 API）：
//!
//! - `POST {base}/identity/accounts/prelogin`：JSON `{"email"}`（无需 Bearer；404/405 时回退旧版 `/api/accounts/prelogin`）
//!   → KDF 参数；
//! - `POST {base}/identity/connect/token`：**form-urlencoded**
//!   （`grant_type=password` / `username={email}` / `password={auth_hash_b64}`
//!   / `scope="api offline_access"` / `client_id="cli"` / `deviceType` / `deviceIdentifier` / `deviceName`）；
//!   2FA：响应 400 且含 `TwoFactorProviders` → 回调取码重试，附
//!   `twoFactorToken={code}` + `twoFactorProvider={0|1}`；
//! - `GET {base}/api/sync`（Bearer）→ SyncResponse；
//! - `POST {base}/api/ciphers`（Bearer + JSON，全部敏感字段 EncString 加密）
//!   → `{id, revisionDate}`；`PUT /api/ciphers/{id}` 同载荷；
//! - `PUT {base}/api/ciphers/{id}/delete`（软删除到回收站；Wave 10.1 P0-4：
//!   `DELETE /api/ciphers/{id}` 是永久删除，仅保留在 `purge_cipher`）。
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
use crate::model::SecretString;

use super::enc::{EncString, MasterKey, UserKey, parse_private_key, rsa_private_decrypt};
use super::models::{HttpTransport, PreloginRequest, PreloginResponse, parse_sync_response};
use super::sync::{DecryptedSync, decrypt_sync};

/// 单请求超时（秒）。
const REQUEST_TIMEOUT_SECS: u64 = 30;

// ===== 两步验证回调契约 =====

/// 两步验证提供方（官方 API 数值：`0` Authenticator / `1` Email / `3` YubiKeyOtp / `7` WebAuthn）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TwoFactorProvider {
    /// TOTP 认证器 App。
    Authenticator,
    /// 邮箱验证码。
    Email,
    /// YubiKey OTP（USB HID 键盘直出）。
    YubiKeyOtp,
    /// FIDO2 / WebAuthn 安全密钥或跨设备手机通行密钥（caBLEv2）。
    WebAuthn,
}

impl TwoFactorProvider {
    /// 官方 API 数值。
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Authenticator => 0,
            Self::Email => 1,
            Self::YubiKeyOtp => 3,
            Self::WebAuthn => 7,
        }
    }

    /// 从官方 API 数值解析（支持 `0` / `1` / `3` / `7`）。
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Authenticator),
            1 => Some(Self::Email),
            3 => Some(Self::YubiKeyOtp),
            7 => Some(Self::WebAuthn),
            _ => None,
        }
    }

    /// 中文显示名称。
    pub fn label(self) -> &'static str {
        match self {
            Self::Authenticator => "验证器",
            Self::Email => "邮箱",
            Self::YubiKeyOtp => "YubiKey OTP",
            Self::WebAuthn => "安全密钥 / 手机",
        }
    }
}

/// 两步验证提交载荷（允许回调从服务端提供的列表中切换提供方）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorSubmission {
    /// 实际使用的两步验证提供方。
    pub provider: TwoFactorProvider,
    /// 验证码、YubiKey OTP 或 WebAuthn 断言 JSON 字符串。
    pub token: String,
}

/// 两步验证提示（回调入参：默认提供方、全部可选提供方、邮箱提示与 WebAuthn 挑战）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorPrompt {
    /// 默认推荐的两步验证提供方（优先级：Authenticator > YubiKeyOtp > WebAuthn > Email）。
    pub provider: TwoFactorProvider,
    /// 服务端提供的全部受支持提供方（去重，按优先级排列）。
    pub available_providers: Vec<TwoFactorProvider>,
    /// 邮箱提示（优先取 `TwoFactorProviders2["1"]["Email"]`，回退登录邮箱）。
    pub email_hint: Option<String>,
    /// WebAuthn 挑战载荷（来自 `TwoFactorProviders2["7"]`）。
    pub webauthn_challenge: Option<serde_json::Value>,
}

/// 两步验证回调：UI 层向用户索要验证码或安全密钥断言（弹窗 / 等待输入）。
pub trait TwoFactorCallback {
    /// 返回用户输入的验证码（取消 / 失败 → `Err`）。
    fn obtain(&self, prompt: &TwoFactorPrompt) -> Result<String, CoreError>;

    /// 返回实际选择的提供方与凭据载荷（默认沿用 `prompt.provider` + `obtain`）。
    fn obtain_submission(
        &self,
        prompt: &TwoFactorPrompt,
    ) -> Result<TwoFactorSubmission, CoreError> {
        Ok(TwoFactorSubmission {
            provider: prompt.provider,
            token: self.obtain(prompt)?,
        })
    }
}

// ===== 登录载荷 =====

/// 登录成功后的会话凭据（token 响应原文字段；Wave 8 P0-11 起 token
/// 以 [`SecretString`] 承载——Drop 擦除，`Debug` 遮蔽）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginSecrets {
    /// 访问令牌（Bearer）。
    pub access_token: SecretString,
    /// 刷新令牌（Wave 1 只存储）。
    pub refresh_token: Option<SecretString>,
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
/// Wave 10 Track A：载荷构造移至 `client_extra::cipher_request_payload`
/// （本文件只留协议模型；card / identity / sshKey / fields /
/// passwordHistory / reprompt / uris[].match / fido2Credentials 全量编码）。
///
/// `Debug` 打印的是协议密文字符串（非明文 / 非密钥材料）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CipherRequest {
    /// 条目类型（`#[serde(rename = "type")]` 与 camelCase 组合）。
    #[serde(rename = "type")]
    pub(crate) cipher_type: u8,
    /// 名称（EncString）。
    pub(crate) name: String,
    /// 备注（EncString / null）。
    pub(crate) notes: Option<String>,
    /// 是否收藏。
    pub(crate) favorite: bool,
    /// 文件夹 UUID（明文 / null）。
    pub(crate) folder_id: Option<String>,
    /// 登录载荷（非 Login 类型 null）。
    pub(crate) login: Option<LoginRequest>,
    /// 组织 UUID（组织条目写回时携带；个人条目省略）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) organization_id: Option<String>,
    /// 组织集合 UUID 列表（组织条目创建时携带）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) collection_ids: Option<Vec<String>>,
    /// 自定义字段（Wave 10；name / value 为 EncString）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fields: Option<Vec<super::dto_extra::FieldDto>>,
    /// 支付卡载荷（cipher type 3；Wave 10）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) card: Option<super::dto_extra::CardDto>,
    /// 身份载荷（cipher type 4；Wave 10）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) identity: Option<super::dto_extra::IdentityDto>,
    /// SSH 密钥载荷（cipher type 5；Wave 10）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) ssh_key: Option<super::dto_extra::SshKeyDto>,
    /// 敏感操作前二次验证（`0` 无 / `1` 密码；Wave 10）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reprompt: Option<u8>,
    /// 归档时间（Wave 10；`None` = 未归档）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) archived_date: Option<chrono::DateTime<chrono::Utc>>,
    /// 密码历史（**cipher 顶层** `passwordHistory`；Wave 10）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) password_history: Option<Vec<super::dto_extra::PasswordHistoryDto>>,
}

/// 登录条目载荷（全部 EncString / null）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LoginRequest {
    pub(crate) username: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) totp: Option<String>,
    pub(crate) uris: Option<Vec<UriRequest>>,
    /// WebAuthn Passkeys（Wave 10 P1-22 反向编码；ES256 全量，非 ES256 跳过）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fido2_credentials: Option<Vec<super::models::Fido2CredentialDto>>,
}

/// 单个 URI（`login.uris` 数组元素）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UriRequest {
    pub(crate) uri: String,
    /// 逐 URI 匹配模式（`#[serde(rename = "match")]`；Wave 10；None = 默认）。
    #[serde(rename = "match", skip_serializing_if = "Option::is_none")]
    pub(crate) match_type: Option<u8>,
}

/// 写回响应（`{id}`；部分实现用 `uuid` 字段名。`revisionDate` 不解析：
/// 写回后的映射推进由上层在推送成功时以当前时间近似）。
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CipherWriteResponse {
    #[serde(alias = "uuid")]
    pub(crate) id: String,
}

// ===== 客户端 =====

/// Bitwarden 云端同步客户端：reqwest blocking HTTP + 会话态。
///
/// `Clone`：UI 层克隆会话进推送 / Sends 后台 worker（`ZeroizeOnDrop` 同样约束副本）。
#[derive(Clone)]
pub struct BitwardenClient {
    /// HTTP 客户端（30 秒超时）。
    pub(crate) http: reqwest::blocking::Client,
    /// 端点 URL 构造（base 可指 `http://127.0.0.1:{port}` mock 回环）。
    pub(crate) transport: HttpTransport,
    /// 会话：Bearer 访问令牌（`SecretString` 承载，Drop 擦除）。
    pub(crate) access_token: Option<SecretString>,
    /// 会话：刷新令牌（`SecretString` 承载；`client_extra::refresh_login` 续期）。
    pub(crate) refresh_token: Option<SecretString>,
    /// 会话：用户密钥（个人条目加解密）。
    pub(crate) user_key: Option<UserKey>,
    /// 会话：用户 RSA 私钥（组织密钥解包 / Send key 包装）。
    pub(crate) private_key: Option<rsa::PrivateKey>,
    /// 会话：组织密钥表（sync 时解包，组织条目解密）。
    pub(crate) org_keys: BTreeMap<String, UserKey>,
    /// 组织条目归属表（cipher UUID → 组织 ID；sync 时记录，写回时据此刻意
    /// 改用组织密钥加密——防用户密钥密文覆盖远端组织条目，Wave 10）。
    pub(crate) org_cipher_ids: BTreeMap<String, String>,
    /// 组织条目集合归属表（cipher UUID → collectionIds；Wave 10.1 P1-8：
    /// sync 时记录，更新组织条目时随载荷回传，防丢 collection）。
    pub(crate) cipher_collections: BTreeMap<String, Vec<String>>,
    /// 最近一次 sync 抓到的原始 `login.fido2Credentials`（cipher UUID →
    /// 密文 DTO 列表；Wave 10.1 P1-7：本地未托管 Passkey 的条目被
    /// `update_cipher` 全量覆盖时透传原密文，防清空远端 Passkeys）。
    pub(crate) synced_fido2: BTreeMap<String, Vec<super::models::Fido2CredentialDto>>,
    /// 登录使用的设备标识（供 AuthRequests 响应复用）。
    pub(crate) device_id: Option<String>,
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
            org_cipher_ids: BTreeMap::new(),
            cipher_collections: BTreeMap::new(),
            synced_fido2: BTreeMap::new(),
            device_id: None,
        })
    }

    /// prelogin：`POST /identity/accounts/prelogin`（免认证主路径）→ KDF 参数；
    /// 若服务端返回 404/405（极老版本 Vaultwarden），自动回退一次 `/api/accounts/prelogin`。
    pub fn prelogin(&self, email: &str) -> Result<PreloginResponse, CoreError> {
        let payload = PreloginRequest {
            email: email.trim().to_owned(),
        };
        let mut response = self
            .http
            .post(self.transport.prelogin_url())
            .json(&payload)
            .send()
            .map_err(io_err)?;
        if matches!(response.status().as_u16(), 404 | 405) {
            response = self
                .http
                .post(self.transport.legacy_prelogin_url())
                .json(&payload)
                .send()
                .map_err(io_err)?;
        }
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
        let email = email.trim();
        let master = MasterKey::derive(email, password, kdf)?;
        let auth_hash = master.auth_hash_b64(password);
        let device_id = device_identifier(&self.transport.base_url, email);
        let auth_email_hdr = auth_email_header(email);
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".to_owned()),
            ("username", email.to_owned()),
            ("password", auth_hash),
            ("scope", "api offline_access".to_owned()),
            ("client_id", "cli".to_owned()),
            ("deviceType", device_type_code().to_owned()),
            ("deviceIdentifier", device_id.clone()),
            ("deviceName", "keyvault".to_owned()),
        ];
        let url = self.transport.login_url();

        let mut response = self
            .http
            .post(&url)
            .header("Auth-Email", &auth_email_hdr)
            .form(&form)
            .send()
            .map_err(io_err)?;
        if response.status().as_u16() == 400 {
            // 可能是 2FA 要求（也可能只是密码错误，交由下方统一报错）。
            let body = response.text().map_err(io_err)?;
            let Some(prompt) = parse_two_factor_prompt(&body, email) else {
                if has_unsupported_two_factor(&body) {
                    return Err(CoreError::Other(
                        "账户仅启用了暂不支持的两步验证方式（如 Duo），请在网页端启用验证器 / 邮箱 / YubiKey OTP / WebAuthn".into(),
                    ));
                }
                let head: String = body.chars().take(200).collect();
                return Err(CoreError::Other(format!("Bitwarden 登录失败: HTTP 400: {head}")));
            };
            let callback = two_factor.ok_or_else(|| {
                CoreError::Other("Bitwarden 账户需要两步验证，但未提供两步验证回调".into())
            })?;
            let sub = callback.obtain_submission(&prompt)?;
            if !prompt.available_providers.contains(&sub.provider) {
                return Err(CoreError::Other(format!(
                    "所选两步验证方式（{}）不在服务端支持列表内",
                    sub.provider.label()
                )));
            }
            form.push(("twoFactorToken", sub.token));
            form.push(("twoFactorProvider", sub.provider.as_u8().to_string()));
            response = self
                .http
                .post(&url)
                .header("Auth-Email", &auth_email_hdr)
                .form(&form)
                .send()
                .map_err(io_err)?;
            if response.status().as_u16() == 400 {
                let retry_body = response.text().map_err(io_err)?;
                if parse_two_factor_prompt(&retry_body, email).is_some() {
                    let detail = extract_error_detail(&retry_body);
                    return match detail {
                        Some(msg) => Err(CoreError::Other(format!("Bitwarden 两步验证码不正确：{msg}"))),
                        None => Err(CoreError::Other("Bitwarden 两步验证码不正确".into())),
                    };
                }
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

        self.access_token = Some(SecretString::new(token.access_token.clone()));
        self.refresh_token = token.refresh_token.clone().map(SecretString::new);
        self.user_key = Some(user_key);
        self.private_key = private_key;
        self.device_id = Some(device_id);
        self.org_keys.clear();
        self.org_cipher_ids.clear();

        Ok(LoginSecrets {
            access_token: SecretString::new(token.access_token),
            refresh_token: token.refresh_token.map(SecretString::new),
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
        let mut response = self
            .http
            .get(self.transport.sync_url())
            .bearer_auth(&token)
            .send()
            .map_err(io_err)?;
        // Wave 10：401（access_token 过期）→ refresh_token 续期后重试一次，
        // 免整账户重登；续期失败则按原始 401 报错。
        if response.status().as_u16() == 401 && self.refresh_login().is_ok() {
            let token = self.require_token()?.to_owned();
            response = self
                .http
                .get(self.transport.sync_url())
                .bearer_auth(&token)
                .send()
                .map_err(io_err)?;
        }
        let text = ensure_success("sync", response)?;
        let sync_response = parse_sync_response(&text)?;

        // 组织密钥：`organizations[].key`（`4.` 形态）→ RSA 解包 → 组织 UserKey。
        // P0-11：仅当**存在**组织密钥时才要求 RSA `private_key`（无组织的
        // 个人账户即使 token 响应缺 `PrivateKey` 也能正常 sync）。
        let mut org_keys = BTreeMap::new();
        for organization in &sync_response.organizations {
            let Some(key_raw) = organization.key.as_deref() else {
                continue;
            };
            let wrapped = EncString::parse(key_raw)?;
            let Some(private_key) = self.private_key.as_ref() else {
                return Err(CoreError::Other(
                    "未登录 Bitwarden 账户（存在组织密钥但缺少 RSA 私钥，无法解包组织密钥）"
                        .into(),
                ));
            };
            let raw = rsa_private_decrypt(private_key, &wrapped)?;
            let org_key = UserKey::from_raw_64(&raw)?;
            org_keys.insert(organization.id.clone(), org_key);
        }
        self.org_keys = org_keys;
        // Wave 10：记录组织条目归属（写回时据此切换组织密钥加密）。
        self.org_cipher_ids = sync_response
            .ciphers
            .iter()
            .filter_map(|cipher| {
                cipher
                    .organization_id
                    .as_ref()
                    .map(|org_id| (cipher.id.clone(), org_id.clone()))
            })
            .collect();
        // Wave 10.1 P1-8：记录组织条目的 collection 归属（更新时回传防丢）。
        self.cipher_collections = sync_response
            .ciphers
            .iter()
            .filter_map(|cipher| {
                cipher
                    .collection_ids
                    .as_ref()
                    .filter(|ids| !ids.is_empty())
                    .map(|ids| (cipher.id.clone(), ids.clone()))
            })
            .collect();
        // Wave 10.1 P1-7：缓存原始 fido2Credentials 密文（写回透传防清空）。
        self.synced_fido2 = sync_response
            .ciphers
            .iter()
            .filter_map(|cipher| {
                cipher
                    .login
                    .as_ref()
                    .and_then(|login| login.fido2_credentials.as_ref())
                    .filter(|list| !list.is_empty())
                    .map(|list| (cipher.id.clone(), list.clone()))
            })
            .collect();
        let user_key = self.user_key.as_ref().ok_or_else(|| {
            CoreError::Other("未登录 Bitwarden 账户（缺少用户密钥）".into())
        })?;

        Ok(decrypt_sync(&sync_response, user_key, &self.org_keys))
    }

    // `create_cipher` / `update_cipher`（含组织条目写回守卫与组织密钥分支）
    // 的方法体在 `client_extra.rs` 的 `impl BitwardenClient` 块内实现
    // （Wave 10 行数红线：本文件只留协议模型与会话态）。

    /// 删除到回收站：`PUT /api/ciphers/{id}/delete`（Wave 10.1 P0-4 纠偏：
    /// 官方软删除语义是 PUT delete，后续 sync 返回该 cipher 带 deleted 标志；
    /// `DELETE /api/ciphers/{id}` 是永久删除，仅保留在 `purge_cipher`）。
    pub fn trash_cipher(&self, cipher_id: &str) -> Result<(), CoreError> {
        let token = self.require_token()?;
        let response = self
            .http
            .put(self.transport.cipher_delete_url(cipher_id))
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
    pub(crate) fn send_request(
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

    /// 会话令牌（未登录 → [`CoreError::Other`]；`SecretString` 内部明文）。
    pub(crate) fn require_token(&self) -> Result<&str, CoreError> {
        self.access_token
            .as_ref()
            .map(SecretString::as_str)
            .ok_or_else(|| CoreError::Other("未登录 Bitwarden 账户（缺少 access_token）".into()))
    }

    /// 会话用户密钥（未登录 → [`CoreError::Other`]）。
    pub(crate) fn require_user_key(&self) -> Result<&UserKey, CoreError> {
        self.user_key
            .as_ref()
            .ok_or_else(|| CoreError::Other("未登录 Bitwarden 账户（缺少用户密钥）".into()))
    }

    /// AuthRequests 响应携带的设备标识（优先复用登录时的 device_id）。
    pub(crate) fn auth_device_identifier(&self) -> String {
        self.device_id
            .clone()
            .unwrap_or_else(|| device_identifier(&self.transport.base_url, "keyvault-auth-request"))
    }
}

// ===== 内部辅助 =====

/// 网络层错误归类为 [`CoreError::Io`]。
pub(crate) fn io_err(error: reqwest::Error) -> CoreError {
    CoreError::Io(std::io::Error::other(format!("Bitwarden HTTP 请求失败: {error}")))
}

/// 非 2xx → [`CoreError::Other`]（附状态码与响应体前 200 字符），成功返回响应文本。
pub(crate) fn ensure_success(op: &str, response: reqwest::blocking::Response) -> Result<String, CoreError> {
    if !response.status().is_success() {
        let status = response.status().as_u16();
        let body = response.text().unwrap_or_default();
        let head: String = body.chars().take(200).collect();
        let hint = if op == "prelogin" && status == 401 {
            "（请确认服务器地址为根域名且未套前置认证拦截，如 https://vault.example.com）"
        } else {
            ""
        };
        return Err(CoreError::Other(format!(
            "Bitwarden {op} 失败: HTTP {status}: {head}{hint}"
        )));
    }
    response.text().map_err(io_err)
}

/// Bitwarden `DeviceType` 枚举值（6=Windows / 7=macOS / 8=Linux Desktop）。
const fn device_type_code() -> &'static str {
    if cfg!(windows) {
        "6"
    } else if cfg!(target_os = "macos") {
        "7"
    } else {
        "8"
    }
}

/// 生成稳定的 UUID 形态设备 ID（避免每次同步都被服务端判定为新设备）。
pub(crate) fn device_identifier(base_url: &str, email: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"keyvault-device:");
    hasher.update(base_url.trim_end_matches('/').as_bytes());
    hasher.update(b":");
    hasher.update(email.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    uuid::Uuid::from_bytes(bytes).to_string()
}

/// 官方 `Auth-Email` 请求头值（小写去空白邮箱的 base64url 无填充编码）。
fn auth_email_header(email: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(email.trim().to_ascii_lowercase().as_bytes())
}

fn extract_provider_nums(value: &serde_json::Value) -> Vec<u8> {
    let Some(providers) = value.get("TwoFactorProviders") else {
        return Vec::new();
    };
    let mut nums = Vec::new();
    match providers {
        serde_json::Value::Array(items) => {
            for item in items {
                if let Some(num) = item.as_u64() && num <= u64::from(u8::MAX) {
                    nums.push(num as u8);
                } else if let Some(s) = item.as_str() && let Ok(num) = s.trim().parse::<u8>() {
                    nums.push(num);
                }
            }
        }
        serde_json::Value::Object(map) => {
            for key in map.keys() {
                if let Ok(num) = key.trim().parse::<u8>() {
                    nums.push(num);
                }
            }
        }
        serde_json::Value::String(s) => {
            for part in s.split(',') {
                if let Ok(num) = part.trim().parse::<u8>() {
                    nums.push(num);
                }
            }
        }
        _ => {}
    }
    nums
}

fn has_unsupported_two_factor(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .is_some_and(|v| !extract_provider_nums(&v).is_empty())
}

fn extract_error_detail(body: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("error_description")
        .or_else(|| v.get("ErrorModel").and_then(|m| m.get("Message")))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(120).collect())
}

/// 解析 2FA 提示：解析 `TwoFactorProviders`（数组/对象键/逗号串）与 `TwoFactorProviders2`。
///
/// 优先级：Authenticator(0) > YubiKeyOtp(3) > WebAuthn(7) > Email(1)。
fn parse_two_factor_prompt(body: &str, email: &str) -> Option<TwoFactorPrompt> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let nums = extract_provider_nums(&value);
    let priority = [
        TwoFactorProvider::Authenticator,
        TwoFactorProvider::YubiKeyOtp,
        TwoFactorProvider::WebAuthn,
        TwoFactorProvider::Email,
    ];
    let available_providers: Vec<TwoFactorProvider> = priority
        .into_iter()
        .filter(|p| nums.contains(&p.as_u8()))
        .collect();
    let provider = *available_providers.first()?;
    let p2 = value.get("TwoFactorProviders2").and_then(serde_json::Value::as_object);
    let email_hint = p2
        .and_then(|m| m.get("1"))
        .and_then(|v| v.get("Email").or_else(|| v.get("email")))
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| Some(email.to_owned()));
    let webauthn_challenge = p2.and_then(|m| m.get("7")).and_then(|raw| match raw {
        serde_json::Value::Object(_) => Some(raw.clone()),
        serde_json::Value::String(s) => serde_json::from_str::<serde_json::Value>(s).ok(),
        _ => None,
    });
    Some(TwoFactorPrompt {
        provider,
        available_providers,
        email_hint,
        webauthn_challenge,
    })
}

/// 条目 → 写回载荷的构造在 `client_extra.rs`（Wave 10：card / identity /
/// sshKey / fields / passwordHistory / reprompt / uris[].match /
/// fido2Credentials 全量编码 + 未建模类型守卫）。此处 re-bind 供
/// `client::tests`（`#[path]` 子模块）以 `super::cipher_request_payload`
/// 旧路径继续引用。
#[cfg(test)]
use super::client_extra::cipher_request_payload;

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "webauthn_2fa_tests.rs"]
mod webauthn_2fa_tests;


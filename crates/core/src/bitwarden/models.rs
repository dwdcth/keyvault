//! Bitwarden / Vaultwarden 协议模型（serde 契约）。
//!
//! 数据层契约：prelogin / token / sync 响应的 serde 模型、同步响应解析与
//! HTTP 端点 URL 构造。**真实网络请求**由 `client` 模块承担（reqwest
//! blocking），解密 / 映射由 `enc` + `sync` 模块承担。
//!
//! 密文约定：官方 API 中 `name` / `username` / `password` / `totp` /
//! `notes` / 文件夹名 / 组织密钥等字段全部是 **EncString 密文原文字符串**
//! （如 `2.iv|data|mac`），本层只建模字符串；解密在 `sync` 层完成
//! （用户条目用用户密钥、组织条目用组织密钥）。
//! 字段命名对齐官方 API 的 **camelCase**（`folderId` / `revisionDate` /
//! `organizationId` / `deletedDate`），宽进严出：prelogin / token 响应
//! 同时接受官方 camelCase 与本框架文档的简写形态（serde alias）。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// prelogin 请求体（`POST {base}/identity/accounts/prelogin`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginRequest {
    /// 登录邮箱。
    pub email: String,
}

/// prelogin 响应（服务器要求的主密钥 KDF 参数）。
///
/// `memory` 为官方 API 的 Argon2id 内存（**MiB**；派生时 × 1024 转 KiB）；
/// 序列化字段兼容官方 camelCase / PascalCase（`kdfIterations` / `KdfIterations` 等）
/// 与简写 `iterations` / `memory` / `parallelism` 形态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloginResponse {
    /// KDF 类型（见 [`KdfType`]）。
    #[serde(alias = "Kdf")]
    pub kdf: u8,
    /// PBKDF2 迭代次数 / Argon2id 时间成本。
    #[serde(alias = "kdfIterations", alias = "KdfIterations")]
    pub iterations: u32,
    /// Argon2id 内存（MiB），PBKDF2 时为 `None`。
    #[serde(default, alias = "kdfMemory", alias = "KdfMemory")]
    pub memory: Option<u64>,
    /// Argon2id 并行度，PBKDF2 时为 `None`。
    #[serde(default, alias = "kdfParallelism", alias = "KdfParallelism")]
    pub parallelism: Option<u32>,
}

/// KDF 类型（Bitwarden 官方数值：`0` = PBKDF2-SHA256、`1` = Argon2id）。
///
/// 以 u8 newtype 建模（协议直接传数字），常量见 [`KdfType::ARGON2ID`] /
/// [`KdfType::PBKDF2_SHA256`]。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KdfType(pub u8);

impl KdfType {
    /// Argon2id（`1`）。
    pub const ARGON2ID: Self = Self(1);
    /// PBKDF2-SHA256（`0`）。
    pub const PBKDF2_SHA256: Self = Self(0);
}

/// 用户资料（sync 响应的 `profile` 字段）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// 用户 ID（UUID）。
    pub id: String,
    /// 登录邮箱。
    pub email: String,
    /// 显示名。
    #[serde(default)]
    pub name: Option<String>,
}

/// 文件夹（sync 响应的 `folders` 数组元素）。
///
/// `name` 为 EncString 密文原文（解密在 `sync` 层完成）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderDto {
    /// 文件夹 ID（UUID）。
    pub id: String,
    /// 名称（EncString 密文）。
    pub name: String,
}

/// 登录载荷（cipher 的 `login` 字段）。
///
/// `username` / `password` / `totp` / `uris[].uri` 均为 EncString 密文原文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginDto {
    /// 用户名（EncString 密文）。
    #[serde(default)]
    pub username: Option<String>,
    /// 密码（EncString 密文）。
    #[serde(default)]
    pub password: Option<String>,
    /// URL 列表（官方 API 为 `{uri, match}` 对象数组，uri 为 EncString 密文）。
    #[serde(default)]
    pub uris: Option<Vec<UriDto>>,
    /// TOTP（otpauth URI 或裸 Base32 密钥的 EncString 密文）。
    #[serde(default)]
    pub totp: Option<String>,
    /// WebAuthn Passkeys（FIDO2 凭据数组；敏感字段为 EncString 密文，逐元素容错）。
    #[serde(default, deserialize_with = "deserialize_fido2_credentials_lossy")]
    pub fido2_credentials: Option<Vec<Fido2CredentialDto>>,
}

/// 逐元素容错反序列化 `fido2Credentials`：单个元素字段类型异常时跳过该项，
/// 不拖垮整份 `/api/sync` 响应；字段为 `null` 或非数组时视为 `None`。
fn deserialize_fido2_credentials_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<Fido2CredentialDto>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::Array(items)) = value else {
        return Ok(None);
    };
    let parsed = items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<Fido2CredentialDto>(item).ok())
        .collect();
    Ok(Some(parsed))
}

/// Bitwarden / Vaultwarden `login.fido2Credentials` 单个 Passkey 载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fido2CredentialDto {
    /// 凭据 ID（EncString 密文）。
    #[serde(default)]
    pub credential_id: Option<String>,
    /// 密钥类型（通常 EncString `"public-key"`）。
    #[serde(default)]
    pub key_type: Option<String>,
    /// 算法名（通常 EncString `"ECDSA"` / `"EdDSA"`）。
    #[serde(default)]
    pub key_algorithm: Option<String>,
    /// 曲线名（通常 EncString `"P-256"` / `"Ed25519"`）。
    #[serde(default)]
    pub key_curve: Option<String>,
    /// 私钥 PKCS#8 DER 的 base64url/base64 编码（EncString 密文）。
    #[serde(default)]
    pub key_value: Option<String>,
    /// Relying Party ID（EncString 密文，如 `github.com`）。
    #[serde(default)]
    pub rp_id: Option<String>,
    /// Relying Party 名称（EncString 密文，可选）。
    #[serde(default)]
    pub rp_name: Option<String>,
    /// 用户句柄 base64url/base64 编码（EncString 密文，可选）。
    #[serde(default)]
    pub user_handle: Option<String>,
    /// 用户名（EncString 密文，可选）。
    #[serde(default)]
    pub user_name: Option<String>,
    /// 用户显示名（EncString 密文，可选）。
    #[serde(default)]
    pub user_display_name: Option<String>,
    /// 签名计数十进制字符串（EncString 密文，可选）。
    #[serde(default)]
    pub counter: Option<String>,
    /// 创建时间（明文 ISO-8601，可选）。
    #[serde(default)]
    pub creation_date: Option<DateTime<Utc>>,
}

/// 登录条目的单个 URI（`login.uris` 数组元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UriDto {
    /// URL（EncString 密文）。
    pub uri: String,
}

/// 条目（cipher）：sync 响应的 `ciphers` 数组元素。
///
/// `name` / `notes` 为 EncString 密文原文；`deleted` 与 `deletedDate`
/// 同时建模（软删除语义：`deletedDate.is_some()` 即已进回收站）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CipherDto {
    /// 条目 ID（UUID）。
    pub id: String,
    /// 条目类型（`1` Login / `2` Note / `3` Card / `4` Identity）。
    #[serde(rename = "type")]
    pub cipher_type: u8,
    /// 名称（EncString 密文）。
    pub name: String,
    /// 登录载荷（仅 Login 类型条目有）。
    #[serde(default)]
    pub login: Option<LoginDto>,
    /// 备注（EncString 密文）。
    #[serde(default)]
    pub notes: Option<String>,
    /// 是否收藏。
    #[serde(default)]
    pub favorite: bool,
    /// 所属文件夹 ID（Bitwarden 文件夹 UUID，明文）。
    #[serde(default)]
    pub folder_id: Option<String>,
    /// 所属组织 ID（非空即组织条目，用组织密钥解密）。
    #[serde(default)]
    pub organization_id: Option<String>,
    /// 远端最后修订时间（冲突解决基准）。
    #[serde(default)]
    pub revision_date: Option<DateTime<Utc>>,
    /// 进回收站时间（`is_some()` 即已软删除）。
    #[serde(default)]
    pub deleted_date: Option<DateTime<Utc>>,
    /// 是否在回收站（官方部分实现只带该布尔位而不带 `deletedDate`）。
    #[serde(default)]
    pub deleted: bool,
}

/// 组织（sync 响应的 `organizations` 数组元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationDto {
    /// 组织 ID（UUID）。
    pub id: String,
    /// 组织对称密钥（64B 的 `4.` RSA-OAEP 包装，EncString 密文）。
    #[serde(default)]
    pub key: Option<String>,
}

/// 集合（sync 响应的 `collections` 数组元素）。
///
/// Wave 1 只解析不映射 UI（`name` 为 EncString 密文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionDto {
    /// 集合 ID（UUID）。
    pub id: String,
    /// 集合名（EncString 密文）。
    #[serde(default)]
    pub name: Option<String>,
}

/// sync 响应（`GET /api/sync`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncResponse {
    /// 用户资料。
    pub profile: Profile,
    /// 文件夹列表（name 为 EncString 密文）。
    #[serde(default)]
    pub folders: Vec<FolderDto>,
    /// 条目列表。
    #[serde(default)]
    pub ciphers: Vec<CipherDto>,
    /// 组织列表（`key` 为 `4.` 形态 RSA 包装的组织对称密钥）。
    #[serde(default)]
    pub organizations: Vec<OrganizationDto>,
    /// 集合列表（Wave 1 只解析不映射 UI）。
    #[serde(default)]
    pub collections: Vec<CollectionDto>,
}

// ===== 官方协议常量 =====

/// 条目类型：登录凭证。
pub const CIPHER_TYPE_LOGIN: u8 = 1;
/// 条目类型：安全笔记。
pub const CIPHER_TYPE_NOTE: u8 = 2;
/// 条目类型：支付卡。
pub const CIPHER_TYPE_CARD: u8 = 3;
/// 条目类型：身份信息。
pub const CIPHER_TYPE_IDENTITY: u8 = 4;

// ===== 解析 =====

/// 解析 sync 响应 JSON（`format`/结构非法 → [`CoreError::Format`]）。
pub fn parse_sync_response(json: &str) -> Result<SyncResponse, CoreError> {
    serde_json::from_str(json)
        .map_err(|e| CoreError::Format(format!("Bitwarden sync 响应解析失败: {e}")))
}

// ===== HTTP 端点 URL 构造（真实请求由 `client` 模块发出） =====

/// Bitwarden 协议传输层：服务器基地址 + 全部端点 URL 构造。
///
/// base 可指官方云（`https://vault.bitwarden.com`）、自托管 Vaultwarden
/// 或本地 mock（`http://127.0.0.1:{port}`，回环测试注入）；
/// 允许带尾部 `/`（构造时归一）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTransport {
    /// 服务器基地址（如 `https://vault.bitwarden.com` 或自托管 Vaultwarden），
    /// 允许带尾部 `/`（构造时归一）。
    pub base_url: String,
}

impl HttpTransport {
    /// 以基地址构造（首尾空白与尾部 `/` 自动归一）。
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim().trim_end_matches('/').to_owned(),
        }
    }

    /// prelogin 端点：`{base}/identity/accounts/prelogin`（Bitwarden / Vaultwarden 官方免认证路径）。
    pub fn prelogin_url(&self) -> String {
        self.url("identity/accounts/prelogin")
    }

    /// 旧版 prelogin 回退端点：`{base}/api/accounts/prelogin`（仅在 `/identity/` 返回 404/405 时回退）。
    pub fn legacy_prelogin_url(&self) -> String {
        self.url("api/accounts/prelogin")
    }

    /// 登录 token 端点：`{base}/identity/connect/token`。
    pub fn login_url(&self) -> String {
        self.url("identity/connect/token")
    }

    /// sync 端点：`{base}/api/sync`。
    pub fn sync_url(&self) -> String {
        self.url("api/sync")
    }

    /// cipher 端点：`{base}/api/ciphers`（`id` 为 `None` 时为创建，
    /// `Some(id)` 时为单条目操作路径）。
    pub fn cipher_url(&self, id: Option<&str>) -> String {
        match id {
            Some(id) => self.url(&format!("api/ciphers/{id}")),
            None => self.url("api/ciphers"),
        }
    }

    /// Sends 端点前缀：`{base}/api/sends`（`sends` 模块在其后拼 `/{id}`）。
    pub fn send_base_url(&self) -> String {
        self.url("api/sends")
    }

    /// `{base}/{path}`：base 尾部 `/` 去重后拼接。
    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base_url.trim_end_matches('/'), path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// sync 响应 fixture：profile + 2 文件夹 + 6 条目（登录 TOTP / 笔记 / 卡 /
    /// 身份 / 已删登录 / 组织登录）。密文字段为 EncString 形态字符串——本层
    /// 只解析不解密（真实加密 / 解密断言在 `sync` 模块的动态 fixture 测试）。
    const SYNC_FIXTURE: &str = r#"{
        "profile": { "id": "profile-uuid-1", "email": "alice@example.com", "name": "Alice" },
        "folders": [
            { "id": "f-1", "name": "2.folder-cipher-one" },
            { "id": "f-2", "name": "2.folder-cipher-two" }
        ],
        "ciphers": [
            {
                "id": "c-1", "type": 1, "name": "2.name-cipher",
                "login": {
                    "username": "2.username-cipher",
                    "password": "2.password-cipher",
                    "uris": [ { "uri": "2.uri-cipher" }, { "uri": "2.uri-cipher-2" } ],
                    "totp": "2.totp-cipher"
                },
                "notes": "2.notes-cipher", "favorite": true, "folderId": "f-1",
                "revisionDate": "2026-01-01T00:00:00.000Z"
            },
            {
                "id": "c-2", "type": 2, "name": "2.note-name-cipher",
                "notes": "2.note-text-cipher", "favorite": false
            },
            { "id": "c-3", "type": 3, "name": "2.card-name-cipher", "favorite": true, "folderId": "f-2" },
            { "id": "c-4", "type": 4, "name": "2.identity-name-cipher" },
            {
                "id": "c-5", "type": 1, "name": "2.ghost-cipher",
                "login": { "username": "2.ghost-user", "password": "2.ghost-pass", "uris": null, "totp": null },
                "deleted": true, "deletedDate": "2026-02-02T03:04:05.000Z"
            },
            {
                "id": "c-6", "type": 1, "name": "2.org-cipher",
                "login": { "username": "2.org-user", "password": "2.org-pass" },
                "organizationId": "org-1", "revisionDate": "2026-01-02T00:00:00.000Z"
            }
        ],
        "organizations": [
            { "id": "org-1", "key": "4.rsa-wrapped-org-key" }
        ],
        "collections": [
            { "id": "col-1", "name": "2.collection-name-cipher" }
        ]
    }"#;

    #[test]
    fn parse_sync_response_fixture_fields() {
        let sync = parse_sync_response(SYNC_FIXTURE).expect("解析失败");
        // profile / folders。
        assert_eq!(sync.profile.id, "profile-uuid-1");
        assert_eq!(sync.profile.email, "alice@example.com");
        assert_eq!(sync.profile.name.as_deref(), Some("Alice"));
        assert_eq!(sync.folders.len(), 2);
        assert_eq!(sync.folders[0].name, "2.folder-cipher-one");

        // 登录条目：uris 对象数组 / folderId camelCase / revisionDate。
        let login = sync.ciphers.iter().find(|c| c.id == "c-1").unwrap();
        assert_eq!(login.cipher_type, CIPHER_TYPE_LOGIN);
        let login_data = login.login.as_ref().unwrap();
        assert_eq!(
            login_data.uris.as_ref().unwrap()[..],
            [
                UriDto { uri: "2.uri-cipher".to_owned() },
                UriDto { uri: "2.uri-cipher-2".to_owned() }
            ]
        );
        assert_eq!(
            login_data.uris.as_deref().unwrap()[1].uri.as_str(),
            "2.uri-cipher-2"
        );
        assert_eq!(login_data.totp.as_deref(), Some("2.totp-cipher"));
        assert!(login.favorite);
        assert_eq!(login.folder_id.as_deref(), Some("f-1"));
        assert_eq!(
            login.revision_date.unwrap().to_rfc3339(),
            "2026-01-01T00:00:00+00:00"
        );
        assert_eq!(login.organization_id, None);
        assert!(!login.deleted);

        // 组织条目：organizationId。
        let org_cipher = sync.ciphers.iter().find(|c| c.id == "c-6").unwrap();
        assert_eq!(org_cipher.organization_id.as_deref(), Some("org-1"));
        assert_eq!(
            org_cipher.revision_date.unwrap().to_rfc3339(),
            "2026-01-02T00:00:00+00:00"
        );

        // organizations / collections 解析（Wave 1 只解析不映射 UI）。
        assert_eq!(sync.organizations.len(), 1);
        assert_eq!(sync.organizations[0].id, "org-1");
        assert_eq!(
            sync.organizations[0].key.as_deref(),
            Some("4.rsa-wrapped-org-key")
        );
        assert_eq!(sync.collections.len(), 1);
        assert_eq!(sync.collections[0].id, "col-1");
        assert_eq!(
            sync.collections[0].name.as_deref(),
            Some("2.collection-name-cipher")
        );

        // 可选字段缺省（无 login / notes 的卡条目）。
        let card = sync.ciphers.iter().find(|c| c.id == "c-3").unwrap();
        assert_eq!(card.cipher_type, CIPHER_TYPE_CARD);
        assert!(card.login.is_none());
        assert!(card.notes.is_none());
        assert!(card.favorite);
        assert!(card.revision_date.is_none());
        assert!(card.deleted_date.is_none());
    }

    #[test]
    fn deleted_semantics_both_fields_modeled() {
        let sync = parse_sync_response(SYNC_FIXTURE).expect("解析失败");
        // c-5：deleted 布尔位与 deletedDate 同时建模。
        let ghost = sync.ciphers.iter().find(|c| c.id == "c-5").unwrap();
        assert!(ghost.deleted);
        assert_eq!(
            ghost.deleted_date.unwrap().to_rfc3339(),
            "2026-02-02T03:04:05+00:00"
        );

        // 只带 deletedDate、不带 deleted 布尔的实现（Vaultwarden 变体）同样解析。
        let json = serde_json::json!({
            "profile": { "id": "p", "email": "e@x.com" },
            "folders": [],
            "ciphers": [
                { "id": "d-1", "type": 1, "name": "2.x", "deletedDate": "2026-03-03T00:00:00.000Z" }
            ],
            "organizations": [],
            "collections": []
        })
        .to_string();
        let parsed = parse_sync_response(&json).expect("解析失败");
        let cipher = &parsed.ciphers[0];
        assert!(!cipher.deleted); // 布尔位缺省 false
        assert!(cipher.deleted_date.is_some()); // 但 deletedDate 已解析（软删除语义）
    }

    #[test]
    fn parse_failures_are_format_error() {
        let err = parse_sync_response("不是 JSON").unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");
        // 缺 profile 字段同样 Format。
        let err = parse_sync_response(r#"{"folders":[],"ciphers":[]}"#).unwrap_err();
        assert!(matches!(err, CoreError::Format(_)), "实际: {err:?}");
    }

    #[test]
    fn prelogin_models_roundtrip_and_aliases() {
        // 请求体序列化。
        let request = PreloginRequest {
            email: "alice@example.com".into(),
        };
        assert_eq!(
            serde_json::to_string(&request).expect("序列化失败"),
            r#"{"email":"alice@example.com"}"#
        );
        // 官方 camelCase 形态（kdfIterations / kdfMemory / kdfParallelism）。
        let official = serde_json::json!({
            "kdf": 1,
            "kdfIterations": 600_000,
            "kdfMemory": 64,
            "kdfParallelism": 4
        })
        .to_string();
        let response: PreloginResponse = serde_json::from_str(&official).expect("官方形态解析失败");
        assert_eq!(response.kdf, KdfType::ARGON2ID.0);
        assert_eq!(response.iterations, 600_000);
        assert_eq!(response.memory, Some(64));
        assert_eq!(response.parallelism, Some(4));
        // 简写形态。
        let shorthand = serde_json::json!({ "kdf": 0, "iterations": 100_000 }).to_string();
        let response: PreloginResponse = serde_json::from_str(&shorthand).expect("解析失败");
        assert_eq!(response.kdf, KdfType::PBKDF2_SHA256.0);
        assert_eq!(response.memory, None);
        assert_eq!(response.parallelism, None);
        // KdfType 以纯数字序列化（serde transparent newtype）。
        assert_eq!(
            serde_json::to_string(&KdfType::ARGON2ID).expect("序列化失败"),
            "1"
        );
        let parsed: KdfType = serde_json::from_str("0").expect("解析失败");
        assert_eq!(parsed, KdfType::PBKDF2_SHA256);
    }

    #[test]
    fn transport_urls_are_well_formed() {
        let transport = HttpTransport::new("https://vault.bitwarden.com");
        assert_eq!(
            transport.prelogin_url(),
            "https://vault.bitwarden.com/identity/accounts/prelogin"
        );
        assert_eq!(
            transport.legacy_prelogin_url(),
            "https://vault.bitwarden.com/api/accounts/prelogin"
        );
        assert_eq!(
            transport.login_url(),
            "https://vault.bitwarden.com/identity/connect/token"
        );
        assert_eq!(transport.sync_url(), "https://vault.bitwarden.com/api/sync");
        assert_eq!(
            transport.cipher_url(None),
            "https://vault.bitwarden.com/api/ciphers"
        );
        assert_eq!(
            transport.cipher_url(Some("uuid-1")),
            "https://vault.bitwarden.com/api/ciphers/uuid-1"
        );
        assert_eq!(
            transport.send_base_url(),
            "https://vault.bitwarden.com/api/sends"
        );
        // 自托管 Vaultwarden + 尾部 `/`：拼接时归一。
        let self_hosted = HttpTransport::new("  https://bw.example.com/  ");
        assert_eq!(
            self_hosted.prelogin_url(),
            "https://bw.example.com/identity/accounts/prelogin"
        );
        assert_eq!(self_hosted.sync_url(), "https://bw.example.com/api/sync");
        assert_eq!(
            self_hosted.cipher_url(Some("x")),
            "https://bw.example.com/api/ciphers/x"
        );
        // mock 回环注入（本地假服务器测试用）。
        let mock = HttpTransport::new("http://127.0.0.1:38080");
        assert_eq!(
            mock.prelogin_url(),
            "http://127.0.0.1:38080/identity/accounts/prelogin"
        );
    }

    #[test]
    fn fido2_credentials_deserialize_skips_malformed_elements() {
        let json = serde_json::json!({
            "profile": { "id": "p", "email": "e@x.com" },
            "folders": [],
            "ciphers": [{
                "id": "c-fido",
                "type": 1,
                "name": "2.n",
                "login": {
                    "fido2Credentials": [
                        { "credentialId": "2.ok-1", "rpId": "2.rp" },
                        { "credentialId": 12345, "rpId": "2.bad" },
                        "not-an-object",
                        { "credentialId": "2.ok-2", "creationDate": "2026-01-01T00:00:00Z" }
                    ]
                }
            }]
        })
        .to_string();
        let parsed = parse_sync_response(&json).expect("坏元素不应拖垮整份 sync 响应");
        let list = parsed.ciphers[0]
            .login
            .as_ref()
            .and_then(|l| l.fido2_credentials.as_deref())
            .expect("应保留合法数组");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].credential_id.as_deref(), Some("2.ok-1"));
        assert_eq!(list[1].credential_id.as_deref(), Some("2.ok-2"));
    }
}
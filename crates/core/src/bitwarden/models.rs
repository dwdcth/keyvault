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
    /// 所属组织列表（真实 Bitwarden / Vaultwarden `/api/sync` 放在此处）。
    #[serde(default)]
    pub organizations: Vec<OrganizationDto>,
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
    /// URL 列表（官方 API 为 `{uri, match}` 对象数组，uri 为 EncString 密文；
    /// 逐元素容错，避免空行或异常项拖垮整份 sync）。
    #[serde(default, deserialize_with = "deserialize_uris_lossy")]
    pub uris: Option<Vec<UriDto>>,
    /// 旧版单数 URI 槽位（仅在 `uris` 为空/缺失时作为回退）。
    #[serde(default)]
    pub uri: Option<String>,
    /// TOTP（otpauth URI 或裸 Base32 密钥的 EncString 密文）。
    #[serde(default)]
    pub totp: Option<String>,
    /// WebAuthn Passkeys（FIDO2 凭据数组；敏感字段为 EncString 密文，逐元素容错）。
    #[serde(default, deserialize_with = "deserialize_fido2_credentials_lossy")]
    pub fido2_credentials: Option<Vec<Fido2CredentialDto>>,
    /// 密码最近修改时间（明文 ISO-8601）。
    #[serde(default, deserialize_with = "deserialize_opt_datetime_lossy")]
    pub password_revision_date: Option<DateTime<Utc>>,
}

/// 逐元素容错反序列化 `login.uris`：单元素结构异常时跳过该项，
/// 字段为 `null` 或非数组时视为 `None`。
fn deserialize_uris_lossy<'de, D>(deserializer: D) -> Result<Option<Vec<UriDto>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::Array(items)) = value else {
        return Ok(None);
    };
    let parsed = items
        .into_iter()
        .filter_map(|item| serde_json::from_value::<UriDto>(item).ok())
        .collect();
    Ok(Some(parsed))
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
    /// 签名计数十进制字符串（EncString 密文，或明文数字/字符串，可选）。
    #[serde(default, deserialize_with = "deserialize_opt_string_or_u64")]
    pub counter: Option<String>,
    /// 创建时间（ISO-8601，兼容带/不带时区后缀；非法值容错为 `None`）。
    #[serde(default, deserialize_with = "deserialize_opt_datetime_lossy")]
    pub creation_date: Option<DateTime<Utc>>,
}

/// 容错反序列化可选时间（接受 RFC3339 与无 `Z` 的 naive ISO-8601，异常值返回 `None`）。
pub(crate) fn deserialize_opt_datetime_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::String(s)) = value else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S"))
    {
        return Ok(Some(naive.and_utc()));
    }
    Ok(None)
}

/// 容错反序列化可选无符号整数（支持 JSON 整数与数字字符串 `"1234"`）。
pub(crate) fn deserialize_opt_u64_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::Number(n)) => n.as_u64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    })
}

/// 容错反序列化可选字符串或非负整数（`0` → `Some("0")`，其他异常类型 → `None`）。
fn deserialize_opt_string_or_u64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::String(s)) => Some(s),
        Some(serde_json::Value::Number(n)) => n.as_u64().map(|v| v.to_string()),
        _ => None,
    })
}

/// 登录条目的单个 URI（`login.uris` 数组元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UriDto {
    /// URL（EncString 密文；空白 URI 行可能为 `null`）。
    #[serde(default)]
    pub uri: Option<String>,
    /// 逐 URI 匹配模式（Wave 10；0=Domain 1=Host 2=StartsWith 3=Exact 4=Regex 5=Never）。
    #[serde(default, rename = "match")]
    pub match_type: Option<u8>,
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
    /// 条目级对称密钥（`2.<iv>|<data>|<mac>`，由 `user_key` 或 `org_key` 包装；
    /// 新版 Bitwarden / Vaultwarden 客户端会对新建或编辑过的条目生成独立密钥）。
    #[serde(default)]
    pub key: Option<String>,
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
    /// 归属集合 ID 列表（组织条目；Wave 10.1 P1-8 解析并随映射保存，
    /// 防更新组织条目时丢 collection）。
    #[serde(default)]
    pub collection_ids: Option<Vec<String>>,
    /// 远端创建时间（ISO-8601，兼容缺省或无时区后缀）。
    #[serde(default, deserialize_with = "deserialize_opt_datetime_lossy")]
    pub creation_date: Option<DateTime<Utc>>,
    /// 远端最后修订时间（冲突解决基准）。
    #[serde(default, deserialize_with = "deserialize_opt_datetime_lossy")]
    pub revision_date: Option<DateTime<Utc>>,
    /// 进回收站时间（`is_some()` 即已软删除）。
    #[serde(default, deserialize_with = "deserialize_opt_datetime_lossy")]
    pub deleted_date: Option<DateTime<Utc>>,
    /// 是否在回收站（官方部分实现只带该布尔位而不带 `deletedDate`）。
    #[serde(default)]
    pub deleted: bool,
    // ===== Wave 10 扩展载荷（全 `#[serde(default)]` 容错）=====
    /// 自定义字段（`fields`；name/value 为 EncString 密文；逐元素容错——
    /// Wave 10.1 P0-3：单元素异常跳过该项，不打挂整份 sync）。
    #[serde(default, deserialize_with = "deserialize_fields_lossy")]
    pub fields: Option<Vec<crate::bitwarden::dto_extra::FieldDto>>,
    /// 安全笔记载荷（cipher type 2）。
    #[serde(default)]
    pub secure_note: Option<crate::bitwarden::dto_extra::SecureNoteDto>,
    /// 支付卡载荷（cipher type 3）。
    #[serde(default)]
    pub card: Option<crate::bitwarden::dto_extra::CardDto>,
    /// 身份载荷（cipher type 4）。
    #[serde(default)]
    pub identity: Option<crate::bitwarden::dto_extra::IdentityDto>,
    /// SSH 密钥载荷（cipher type 5）。
    #[serde(default)]
    pub ssh_key: Option<crate::bitwarden::dto_extra::SshKeyDto>,
    /// 附件元数据列表（逐元素容错）。
    #[serde(default, deserialize_with = "deserialize_attachments_lossy")]
    pub attachments: Option<Vec<crate::bitwarden::dto_extra::AttachmentDto>>,
    /// 组织条目编辑权限位（`Some(false)` = 只读）。
    #[serde(default)]
    pub edit: Option<bool>,
    /// 组织条目查看密码权限位。
    #[serde(default)]
    pub view_password: Option<bool>,
    /// 敏感操作前二次验证（`0` 无 / `1` 密码）。
    #[serde(default)]
    pub reprompt: Option<u8>,
    /// 归档时间（`is_some()` 即归档态）。
    #[serde(default, deserialize_with = "deserialize_opt_datetime_lossy")]
    pub archived_date: Option<chrono::DateTime<chrono::Utc>>,
    /// 密码历史（Wave 10 纠偏：官方 `CipherResponseModel.PasswordHistory`
    /// 位于 **cipher 顶层**（与 fields / reprompt 同级），不在 login 内；
    /// `lastUsedDate` 为明文时间，password 为密文；逐元素容错）。
    #[serde(default, deserialize_with = "deserialize_password_history_lossy")]
    pub password_history: Option<Vec<crate::bitwarden::dto_extra::PasswordHistoryDto>>,
}

/// 逐元素容错反序列化 `fields`（Wave 10.1 P0-3）：单个元素字段类型异常
/// （如 `type` 为字符串）时跳过该项；字段为 `null` / 非数组视为 `None`。
fn deserialize_fields_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<crate::bitwarden::dto_extra::FieldDto>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::Array(items)) = value else {
        return Ok(None);
    };
    let parsed = items
        .into_iter()
        .filter_map(|item| {
            serde_json::from_value::<crate::bitwarden::dto_extra::FieldDto>(item).ok()
        })
        .collect();
    Ok(Some(parsed))
}

/// 逐元素容错反序列化 `passwordHistory`（Wave 10.1 P0-3）。
fn deserialize_password_history_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<crate::bitwarden::dto_extra::PasswordHistoryDto>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::Array(items)) = value else {
        return Ok(None);
    };
    let parsed = items
        .into_iter()
        .filter_map(|item| {
            serde_json::from_value::<crate::bitwarden::dto_extra::PasswordHistoryDto>(item)
                .ok()
        })
        .collect();
    Ok(Some(parsed))
}

/// 逐元素容错反序列化 `attachments`。
fn deserialize_attachments_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<crate::bitwarden::dto_extra::AttachmentDto>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(serde_json::Value::Array(items)) = value else {
        return Ok(None);
    };
    let parsed = items
        .into_iter()
        .filter_map(|item| {
            serde_json::from_value::<crate::bitwarden::dto_extra::AttachmentDto>(item).ok()
        })
        .collect();
    Ok(Some(parsed))
}

/// 容错反序列化 `sends`（非数组或缺失返回 `None`，空数组 `[]` 返回 `Some(vec![])`）。
fn deserialize_sends_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<serde_json::Value>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match value {
        Some(serde_json::Value::Array(items)) => Some(items),
        _ => None,
    })
}

/// 组织（sync 响应的 `organizations` 数组元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationDto {
    /// 组织 ID（UUID）。
    pub id: String,
    /// 组织名称（明文）。
    #[serde(default)]
    pub name: Option<String>,
    /// 组织对称密钥（64B 的 `4.` RSA-OAEP 包装，EncString 密文）。
    #[serde(default)]
    pub key: Option<String>,
}

/// 集合（sync 响应的 `collections` 数组元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionDto {
    /// 集合 ID（UUID）。
    pub id: String,
    /// 所属组织 ID（UUID）。
    #[serde(default)]
    pub organization_id: Option<String>,
    /// 集合名（EncString 密文）。
    #[serde(default)]
    pub name: Option<String>,
    /// 是否只读集合。
    #[serde(default)]
    pub read_only: bool,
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
    /// 集合列表（`name` 为 EncString 密文）。
    #[serde(default)]
    pub collections: Vec<CollectionDto>,
    /// 等价域名（Wave 10：用户自定义 + 全局组，供 URL 匹配扩展；Wave 10.1
    /// P0-3 lossy——结构异常时置 `None`，不打挂整份 sync）。
    #[serde(default, deserialize_with = "deserialize_domains_lossy")]
    pub domains: Option<crate::bitwarden::dto_extra::DomainsDto>,
    /// 随主 sync 下发的 Sends 原始数组（`None` = 字段缺失，`Some([])` = 远端已清空）。
    #[serde(default, deserialize_with = "deserialize_sends_lossy")]
    pub sends: Option<Vec<serde_json::Value>>,
}

/// lossy 反序列化 `domains`（Wave 10.1 P0-3）：整体 / 单元素结构异常时
/// 降级为「跳过该元素」而非打挂整份 sync；字段缺失 → `None`。
fn deserialize_domains_lossy<'de, D>(
    deserializer: D,
) -> Result<Option<crate::bitwarden::dto_extra::DomainsDto>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use crate::bitwarden::dto_extra::{DomainsDto, GlobalEquivalentDomainDto};
    let value = Option::<serde_json::Value>::deserialize(deserializer)?;
    let Some(value) = value else {
        return Ok(None);
    };
    if !value.is_object() {
        return Ok(None);
    }
    // 用户自定义组：[[domain, ...], ...]（单组非数组 / 单域名非字符串跳过）。
    let equivalent_domains = value
        .get("equivalentDomains")
        .and_then(serde_json::Value::as_array)
        .map(|groups| {
            groups
                .iter()
                .filter_map(|group| {
                    let arr = group.as_array()?;
                    // 组内任一域名非字符串 → 整组丢弃：半残组只保留合法成员
                    // 会产生错误的等价关系。
                    let list: Vec<String> = arr
                        .iter()
                        .map(|v| v.as_str().map(str::to_owned))
                        .collect::<Option<Vec<_>>>()?;
                    (!list.is_empty()).then_some(list)
                })
                .collect()
        })
        .unwrap_or_default();
    // 全局组：[{type, domains, excluded}, ...]（单元素异常跳过）。
    let global_equivalent_domains = value
        .get("globalEquivalentDomains")
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    serde_json::from_value::<GlobalEquivalentDomainDto>(item.clone()).ok()
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(DomainsDto { equivalent_domains, global_equivalent_domains }))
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
/// 条目类型：SSH 密钥（Wave 10 Track A 建模双向同步）。
pub const CIPHER_TYPE_SSH_KEY: u8 = 5;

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

    // ===== Wave 10 Track A 扩展端点（client_extra 消费）=====

    /// 文件夹端点：`{base}/api/folders`（`Some(id)` 为单文件夹操作路径）。
    pub fn folder_url(&self, id: Option<&str>) -> String {
        match id {
            Some(id) => self.url(&format!("api/folders/{id}")),
            None => self.url("api/folders"),
        }
    }

    /// cipher 恢复端点：`{base}/api/ciphers/{id}/restore`（回收站还原）。
    pub fn cipher_restore_url(&self, id: &str) -> String {
        self.url(&format!("api/ciphers/{id}/restore"))
    }

    /// cipher 软删除端点：`{base}/api/ciphers/{id}/delete`（Wave 10.1 P0-4：
    /// 回收站语义走 PUT delete，`DELETE /api/ciphers/{id}` 是永久删除）。
    pub fn cipher_delete_url(&self, id: &str) -> String {
        self.url(&format!("api/ciphers/{id}/delete"))
    }

    /// 组织条目创建端点：`{base}/api/ciphers/create`（Wave 10.1 P1-8：
    /// 包装 `{"cipher": ..., "collectionIds": [...]}`）。
    pub fn cipher_create_admin_url(&self) -> String {
        self.url("api/ciphers/create")
    }

    /// 单个附件端点：`{base}/api/ciphers/{cipher_id}/attachment/{attachment_id}`。
    pub fn cipher_attachment_url(&self, cipher_id: &str, attachment_id: &str) -> String {
        self.url(&format!("api/ciphers/{cipher_id}/attachment/{attachment_id}"))
    }

    /// 附件 v2 上传初始化端点：`{base}/api/ciphers/{cipher_id}/attachment/v2`。
    pub fn cipher_attachment_v2_url(&self, cipher_id: &str) -> String {
        self.url(&format!("api/ciphers/{cipher_id}/attachment/v2"))
    }

    /// 旧版一步附件上传端点：`{base}/api/ciphers/{cipher_id}/attachment`。
    pub fn cipher_attachment_legacy_url(&self, cipher_id: &str) -> String {
        self.url(&format!("api/ciphers/{cipher_id}/attachment"))
    }

    /// 单个 Send 端点：`{base}/api/sends/{id}`（PUT 编辑用）。
    pub fn send_url(&self, send_id: &str) -> String {
        self.url(&format!("api/sends/{send_id}"))
    }

    /// Send 移除口令端点：`{base}/api/sends/{id}/remove-password`。
    pub fn send_remove_password_url(&self, send_id: &str) -> String {
        self.url(&format!("api/sends/{send_id}/remove-password"))
    }

    /// Send 文件 v2 创建端点：`{base}/api/sends/file/v2`。
    pub fn send_file_v2_url(&self) -> String {
        self.url("api/sends/file/v2")
    }

    /// Send 文件直传端点：`{base}/api/sends/{send_id}/file/{file_id}`。
    pub fn send_file_upload_url(&self, send_id: &str, file_id: &str) -> String {
        self.url(&format!("api/sends/{send_id}/file/{file_id}"))
    }

    /// 2FA Email 验证码重发端点（Wave 10.1 P0-5 纠偏）：
    /// `{base}/api/two-factor/send-email-login`（api 域而非 identity 域）。
    pub fn send_email_login_url(&self) -> String {
        self.url("api/two-factor/send-email-login")
    }

    /// `{base}/{path}`：base 尾部 `/` 去重后拼接。
    fn url(&self, path: &str) -> String {
        format!("{}/{}", self.base_url.trim_end_matches('/'), path)
    }
}

// 内联测试整体拆分至独立文件（Wave 10.1 行数红线；`#[path]` 挂载为
// `models::tests`，`use super::*` 语义不变——同 bitwarden 各模块先例）。
#[cfg(test)]
#[path = "models_tests.rs"]
mod tests;

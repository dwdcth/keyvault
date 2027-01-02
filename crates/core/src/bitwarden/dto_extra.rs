//! Bitwarden 协议扩展 DTO（Wave 10 冻结）：Card / Identity / SshKey 载荷、
//! 自定义字段、密码历史、Send 文件上传与等价域名。
//!
//! 全部字段 `#[serde(default)]` 容错——Vaultwarden / 旧服务器缺字段按空处理，
//! 单元素类型异常**不得**拖垮整份 sync 响应（与 `models.rs` 的既有纪律一致：
//! 字段全为 EncString 密文原文，解密由 `sync` 层完成）。

use serde::{Deserialize, Serialize};

/// Bitwarden `FieldType` 线值：`0` Text / `1` Hidden / `2` Boolean / `3` Linked。
pub const FIELD_TYPE_TEXT: u8 = 0;
/// Hidden 字段类型线值。
pub const FIELD_TYPE_HIDDEN: u8 = 1;
/// Boolean 字段类型线值。
pub const FIELD_TYPE_BOOLEAN: u8 = 2;
/// Linked 字段类型线值。
pub const FIELD_TYPE_LINKED: u8 = 3;

/// cipher 自定义字段（`fields` 数组元素；`name` / `value` 为 EncString 密文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldDto {
    /// 字段名（EncString 密文）。
    #[serde(default)]
    pub name: Option<String>,
    /// 字段值（EncString 密文；Boolean 字段为 `"true"` / `"false"` 密文）。
    #[serde(default)]
    pub value: Option<String>,
    /// 字段类型（缺省按 Text 处理；Wave 10.1 P0-3 改 `Option`——个别服务器
    /// 会下发非数字形态，lossy 反序列化按缺省 Text 而非打挂整份 sync）。
    #[serde(default, rename = "type")]
    pub field_type: Option<u8>,
    /// Linked 字段的目标属性 ID（Bitwarden `LinkedId`：1=用户名 2=密码 3=URI…）。
    #[serde(default)]
    pub linked_id: Option<u32>,
}

/// 支付卡载荷（cipher type 3 的 `card` 对象；字段为 EncString 密文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CardDto {
    /// 持卡人（密文）。
    #[serde(default)]
    pub cardholder_name: Option<String>,
    /// 卡号（密文）。
    #[serde(default)]
    pub number: Option<String>,
    /// 卡组织（密文）。
    #[serde(default)]
    pub brand: Option<String>,
    /// 有效期月（密文）。
    #[serde(default)]
    pub exp_month: Option<String>,
    /// 有效期年（密文）。
    #[serde(default)]
    pub exp_year: Option<String>,
    /// 安全码（密文）。
    #[serde(default)]
    pub code: Option<String>,
    /// 起始月（密文；Wave 10.1 P2：非标槽位，编码侧不再上传，
    /// 仅保留解码兼容）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_month: Option<String>,
    /// 起始年（密文；同上）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_year: Option<String>,
}

/// 身份载荷（cipher type 4 的 `identity` 对象；字段为 EncString 密文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityDto {
    /// 称谓（密文）。
    #[serde(default)]
    pub title: Option<String>,
    /// 名（密文）。
    #[serde(default)]
    pub first_name: Option<String>,
    /// 中間名（密文）。
    #[serde(default)]
    pub middle_name: Option<String>,
    /// 姓（密文）。
    #[serde(default)]
    pub last_name: Option<String>,
    /// 公司（密文）。
    #[serde(default)]
    pub company: Option<String>,
    /// 社会保障号（密文）。
    #[serde(default)]
    pub ssn: Option<String>,
    /// 用户名（密文）。
    #[serde(default)]
    pub username: Option<String>,
    /// 护照号（密文）。
    #[serde(default)]
    pub passport_number: Option<String>,
    /// 驾照号（密文）。
    #[serde(default)]
    pub license_number: Option<String>,
    /// 邮箱（密文）。
    #[serde(default)]
    pub email: Option<String>,
    /// 电话（密文）。
    #[serde(default)]
    pub phone: Option<String>,
    /// 地址行 1-3（密文）。
    #[serde(default)]
    pub address1: Option<String>,
    /// 地址行 2（密文）。
    #[serde(default)]
    pub address2: Option<String>,
    /// 地址行 3（密文）。
    #[serde(default)]
    pub address3: Option<String>,
    /// 城市（密文）。
    #[serde(default)]
    pub city: Option<String>,
    /// 州 / 省（密文）。
    #[serde(default)]
    pub state: Option<String>,
    /// 邮编（密文）。
    #[serde(default)]
    pub postal_code: Option<String>,
    /// 国家（密文）。
    #[serde(default)]
    pub country: Option<String>,
}

/// SSH 密钥载荷（cipher type 5 的 `sshKey` 对象；字段为 EncString 密文）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyDto {
    /// 私钥（密文）。
    #[serde(default)]
    pub private_key: Option<String>,
    /// 公钥（密文）。
    #[serde(default)]
    pub public_key: Option<String>,
    /// 指纹（密文）。
    #[serde(default)]
    pub key_fingerprint: Option<String>,
}

/// 密码历史条目（**cipher 顶层** `passwordHistory` 数组元素，与 fields /
/// reprompt 同级——官方 `CipherResponseModel.PasswordHistory` 位置；
/// `password` 为 EncString 密文，`lastUsedDate` 为明文时间）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistoryDto {
    /// 历史密码（密文）。
    #[serde(default)]
    pub password: Option<String>,
    /// 该密码最后使用时间。
    #[serde(default)]
    pub last_used_date: Option<chrono::DateTime<chrono::Utc>>,
}

/// 全局等价域名组（sync 响应 `domains.globalEquivalentDomains` 数组元素）。
///
/// Wave 10.1 P0-3 纠偏：真实线格式是对象数组
/// `[{"type": 2, "domains": [...], "excluded": false}]`（此前误按
/// `Vec<Vec<String>>` 解析，打挂全部真实 Bitwarden / Vaultwarden 同步）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalEquivalentDomainDto {
    /// 全局组类型编号（服务器策略分类，透传不参与本地语义）。
    #[serde(default, rename = "type")]
    pub type_: u8,
    /// 组内互为等价的域名列表。
    #[serde(default)]
    pub domains: Vec<String>,
    /// 服务器策略排除位（`true` 的组不参与本地等价域名匹配）。
    #[serde(default)]
    pub excluded: bool,
}

/// 等价域名（sync 响应 `domains` 对象的一组）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainsDto {
    /// 用户自定义等价域名组（每组内域名互为同一站点）。
    #[serde(default)]
    pub equivalent_domains: Vec<Vec<String>>,
    /// 全局等价域名组（由服务器策略下发，如 google.com ↔ youtube.com 子域组；
    /// `excluded == true` 的组由 sync 层跳过）。
    #[serde(default)]
    pub global_equivalent_domains: Vec<GlobalEquivalentDomainDto>,
}

/// 安全笔记载荷（cipher type 2 的 `secureNote` 对象；`type: 0` = Generic）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureNoteDto {
    /// 笔记子类型（官方恒为 `0`）。
    #[serde(rename = "type", default)]
    pub note_type: u8,
}

/// Bitwarden 附件元数据 DTO（`ciphers[].attachments[]`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDto {
    /// 远端附件 ID。
    pub id: String,
    /// 文件名（EncString 密文）。
    #[serde(default)]
    pub file_name: Option<String>,
    /// 可选附件级对称密钥（64B EncString 密文）。
    #[serde(default)]
    pub key: Option<String>,
    /// 字节大小（兼容整数与字符串 `"1234"`）。
    #[serde(default, deserialize_with = "super::models::deserialize_opt_u64_lossy")]
    pub size: Option<u64>,
    /// 人类可读大小。
    #[serde(default)]
    pub size_name: Option<String>,
    /// 下载 URL（相对路径或预签名 SAS URL）。
    #[serde(default)]
    pub url: Option<String>,
}

/// 已解密的远端附件描述符（供 `DecryptedSync` 与下载层使用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteAttachment {
    /// 远端附件 ID。
    pub id: String,
    /// 已解密文件名。
    pub name: String,
    /// 远端记录的字节数（可能含密文填充，下载后以实际明文为准）。
    pub size_bytes: u64,
    /// 附件级密钥密文（`None` 时回退 cipher 有效密钥）。
    pub key_enc: Option<String>,
    /// 下载 URL（`None` 时需先调 `GET /api/ciphers/{cid}/attachment/{aid}` 获取）。
    pub url: Option<String>,
    /// 文件名解密失败时的占位标记（保留 ID 防 reconcile 误删本地副本，但不触发重复下载）。
    pub name_fallback: bool,
}

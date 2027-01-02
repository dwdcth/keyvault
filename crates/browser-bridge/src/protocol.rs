//! KeePassXC-Browser 协议消息模型：明文外层包（Envelope）与加密内层
//! 消息（InnerMessage），以及帧编解码（u32 小端长度头 + UTF-8 JSON）与
//! nonce 递增规则。
//!
//! 本文件是**冻结契约**：字段名与 serde 重命名必须与公开的
//! KeePassXC-Browser 协议规范逐字对应（`clientID` / `submitUrl` / `idKey`
//! / `stringFields` / `totp` 均为协议原文大小写），修改会破坏与官方扩展
//! 的互操作性，请保持稳定。
//!
//! 协议规则速览（由 `session` 状态机实现，此处仅定义数据形态）：
//! - `change-public-keys` 为**明文**消息，其余 action 一律经
//!   `message`（base64 密文）承载，内层 JSON 亦带同值 `nonce`；
//! - 响应外层 `nonce` 与内层 `nonce` 均为请求 nonce 按小端无符号大整数
//!   加一（见 [`increment_nonce`]，进位传播）；
//! - `success` 字段为字符串 `"true"` / `"false"`；
//! - 未解锁统一返回 `errorCode: "1"`、`error: "Database not opened"`。

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

/// 单帧字节上限（1 MiB，防 OOM）。
pub const MAX_FRAME: usize = 1024 * 1024;

/// 错误码：数据库未解锁（`"1"` / `Database not opened`）。
pub const ERR_DATABASE_NOT_OPEN: &str = "1";
/// 错误码：会话密文解密失败（无法回包加密错误时以明文错误帧返回）。
pub const ERR_DECRYPT_FAILED: &str = "2";
/// 错误码：未知 action / 非法 JSON。
pub const ERR_INVALID_ACTION: &str = "3";

/// 明文外层包：Native Messaging 与 UDS 共用的统一帧格式。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    /// 动作名，如 `change-public-keys` / `get-logins`。
    pub action: String,
    /// base64（24 字节）请求 nonce；明文消息可为空串。
    #[serde(default)]
    pub nonce: String,
    /// base64 密文（加密消息）；明文消息缺省。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// 浏览器侧随机 clientID（会话期间严格匹配）。
    #[serde(rename = "clientID", default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `change-public-keys` 明文阶段的客户端临时公钥（base64 32 字节）。
    #[serde(rename = "publicKey", default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// 锁定时是否请求桌面端唤起解锁界面（官方 `keepassxc-browser` 在外层明文包传 `"triggerUnlock": "true"`）。
    #[serde(rename = "triggerUnlock", default, skip_serializing_if = "Option::is_none")]
    pub trigger_unlock: Option<serde_json::Value>,
    /// 客户端请求追踪 ID（存在时响应外层原样回显）。
    #[serde(rename = "requestID", default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

impl Envelope {
    /// 外层包是否请求在锁定时唤起解锁界面（兼容 `"true"` 字符串与 `true` 布尔）。
    pub fn trigger_unlock_requested(&self) -> bool {
        is_trigger_unlock_true(self.trigger_unlock.as_ref())
    }
}

fn is_trigger_unlock_true(val: Option<&serde_json::Value>) -> bool {
    match val {
        Some(serde_json::Value::Bool(true)) => true,
        Some(serde_json::Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// 加密内层消息（统一宽松模型：请求与响应共用，未出现的字段缺省跳过）。
///
/// 设计说明：KeePassXC 的内层 JSON 是松散对象（字段按 action 增减），
/// 统一结构体 + `Option` + `skip_serializing_if` 与官方行为一致且往返安全；
/// 未知字段会被忽略（官方实现同样只挑自己关心的字段）。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InnerMessage {
    /// 动作回显。
    #[serde(default)]
    pub action: String,
    /// 请求携带的 nonce（等于外层 nonce）；响应为请求 nonce 加一。
    #[serde(default)]
    pub nonce: String,
    /// 协议字符串布尔：`"true"` / `"false"`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub success: Option<String>,
    /// 错误码（字符串形式）。
    #[serde(rename = "errorCode", default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    /// 错误文本。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// 协议版本（`change-public-keys` 响应携带）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// 数据库稳定标识（get-databasehash / associate 响应）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// `associate` 响应：服务端分配的关联 ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// 服务端临时公钥（`change-public-keys` 响应，base64 32 字节）。
    ///
    /// Wave 8（2.7.10 官方线）：passkeys 请求复用同名 `publicKey` 键承载
    /// PublicKeyCredentialCreationOptions / RequestOptions **JSON 对象**，
    /// 故内层统一放宽为 [`serde_json::Value`]（字符串形态照常兼容）。
    #[serde(rename = "publicKey", default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<serde_json::Value>,
    /// passkeys 官方线（2.7.10）请求：顶层 `origin`（页面 origin）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// passkeys 官方线：`relatedOrigins`（跨 origin 凭据匹配候选）。
    #[serde(rename = "relatedOrigins", default, skip_serializing_if = "Option::is_none")]
    pub related_origins: Option<Vec<String>>,
    /// passkeys 官方线：`groupName`（条目分组名；仅接受，不参与匹配）。
    #[serde(rename = "groupName", default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// passkeys 官方线响应：顶层 `response`（内嵌 `PublicKeyCredential`，
    /// 见 `passkeys::public_key_credential_json`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<serde_json::Value>,
    /// `get-logins` 响应：命中条数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
    /// `get-logins` 响应：凭据列表。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<LoginEntry>>,
    /// `get-totp` 响应：当前验证码。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    /// `generate-password` 响应：生成的密码。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    // ---- 以下为请求侧参数 ----
    /// `get-logins` 请求：页面 URL。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// `get-logins` 请求：表单提交 URL。
    #[serde(rename = "submitUrl", default, skip_serializing_if = "Option::is_none")]
    pub submit_url: Option<String>,
    /// `get-logins` 请求：已配对浏览器密钥对列表。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keys: Option<Vec<AssociatedKey>>,
    /// `associate` 请求：浏览器永久识别公钥（base64）。
    #[serde(rename = "idKey", default, skip_serializing_if = "Option::is_none")]
    pub id_key: Option<String>,
    /// `associate` 请求：会话公钥（base64）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// 条目 UUID（get-totp / set-login）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// 登录名（set-login）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// 条目名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// 分组名。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// 分组 UUID（`set-login` 指定目标文件夹 ID）。
    #[serde(rename = "groupUuid", default, skip_serializing_if = "Option::is_none")]
    pub group_uuid: Option<String>,
    /// 是否下载站点图标（`set-login`；兼容解析）。
    #[serde(rename = "downloadFavicon", default, skip_serializing_if = "Option::is_none")]
    pub download_favicon: Option<String>,
    /// `get-database-groups` 响应：分组树载荷。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<serde_json::Value>,
    /// `request-autotype` 请求：搜索域名/关键词。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// passkeys-register / passkeys-get 请求载荷（Wave 3）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<crate::passkeys::PasskeysPayload>,
    /// passkeys-register / passkeys-get 响应载荷（Wave 3）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys_response: Option<crate::passkeys::PasskeysResponse>,
    /// 锁定时是否请求桌面端唤起解锁界面（官方 2.7.x 传 `"true"` 或布尔 `true`）。
    #[serde(rename = "triggerUnlock", default, skip_serializing_if = "Option::is_none")]
    pub trigger_unlock: Option<serde_json::Value>,
}

impl InnerMessage {
    /// 是否请求在锁定时唤起解锁界面（兼容 `"true"` 字符串与 `true` 布尔）。
    pub fn trigger_unlock_requested(&self) -> bool {
        is_trigger_unlock_true(self.trigger_unlock.as_ref())
    }
}

/// `get-logins` 响应中的单条凭据。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginEntry {
    /// 登录名。
    pub login: String,
    /// 密码明文（经会话加密通道返回）。
    pub password: String,
    /// 条目名。
    pub name: String,
    /// 条目 UUID。
    pub uuid: String,
    /// 分组路径。
    #[serde(default)]
    pub group: String,
    /// 当前 TOTP 验证码（官方 KeePassXC `BrowserService::prepareEntry` 契约：
    /// 扩展据此判定 `entryHasTotp(entry)` 并启用 TOTP 自动补全与 `get-totp` 刷新）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<String>,
    /// 自定义字符串字段（KeePassXC 2.7.x 形态：`{"<key>": "<value>"}` 单键值对象数组）。
    #[serde(rename = "stringFields", default, skip_serializing_if = "Vec::is_empty")]
    pub string_fields: Vec<StringField>,
    /// 2.7.10：条目是否已过期（协议原文为字符串 `"true"`；仅过期时序列化）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expired: Option<String>,
}

/// 自定义字符串字段（官方 KeePassXC-Browser 线形态为单键值对象 `{"KPH: ...": "..."}`，
/// 反序列化同时兼容遗留 `{"Key": "...", "Value": "..."}`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringField {
    /// 字段名。
    pub key: String,
    /// 字段值。
    pub value: String,
}

impl Serialize for StringField {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(&self.key, &self.value)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for StringField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::Map::deserialize(deserializer)?;
        if map.len() == 2
            && let (Some(k), Some(v)) = (
                map.get("Key").and_then(serde_json::Value::as_str),
                map.get("Value").and_then(serde_json::Value::as_str),
            )
        {
            return Ok(StringField {
                key: k.to_owned(),
                value: v.to_owned(),
            });
        }
        if let Some((k, v)) = map.iter_mut().next() {
            let value = match v.take() {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            return Ok(StringField {
                key: k.clone(),
                value,
            });
        }
        Err(serde::de::Error::custom("empty stringField object"))
    }
}

/// `get-logins` 请求携带的已配对浏览器密钥对。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssociatedKey {
    /// 关联 ID。
    pub id: String,
    /// 浏览器永久识别公钥（base64）。
    pub key: String,
}

/// 数据库分组树节点（`get-database-groups` 响应元素）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseGroup {
    /// 分组显示名。
    pub name: String,
    /// 分组 UUID（本地 Folder ID）。
    pub uuid: String,
    /// 子分组列表。
    #[serde(default)]
    pub children: Vec<DatabaseGroup>,
}

/// `set-login` 请求（宿主侧领域形态，编解码由 [`InnerMessage`] 承担）。
#[derive(Debug, Clone)]
pub struct SetLoginRequest {
    /// 站点 URL。
    pub url: String,
    /// 表单提交 URL。
    pub submit_url: Option<String>,
    /// 登录名。
    pub login: String,
    /// 密码。
    pub password: String,
    /// 分组名 / 路径。
    pub group: String,
    /// 目标分组 UUID（存在时优先于 `group`）。
    pub group_uuid: Option<String>,
    /// 条目显示名（可选，新建时优先于 URL host）。
    pub name: Option<String>,
    /// 更新的条目 UUID（`None` = 新建）。
    pub uuid: Option<String>,
}

/// nonce 按小端无符号大整数加一（进位传播；0xFF 进位归零）。
///
/// 与 KeePassXC 官方实现一致：从最低字节（下标 0）起逐字节递增，
/// 遇 0xFF 归零并向高字节进位。
pub fn increment_nonce(nonce: &[u8; 24]) -> [u8; 24] {
    let mut out = *nonce;
    for byte in &mut out {
        if *byte == 0xFF {
            *byte = 0;
        } else {
            *byte += 1;
            break;
        }
    }
    out
}

/// 帧编码：`u32 LE 长度头 + UTF-8 JSON`。
pub fn encode_frame(json: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(json.as_bytes());
    out
}

/// 从读取流解一帧（长度头 + JSON 文本）。
pub fn read_frame<R: Read>(reader: &mut R) -> Result<String, FrameError> {
    let mut head = [0_u8; 4];
    reader.read_exact(&mut head)?;
    let len = u32::from_le_bytes(head) as usize;
    (len <= MAX_FRAME).then_some(()).ok_or(FrameError::TooLarge(len))?;
    let mut buf = vec![0_u8; len];
    reader.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(FrameError::NotUtf8)
}

/// 向写出流写一帧。
pub fn write_frame<W: Write>(writer: &mut W, json: &str) -> std::io::Result<()> {
    writer.write_all(&(json.len() as u32).to_le_bytes())?;
    writer.write_all(json.as_bytes())?;
    writer.flush()
}

/// 帧层错误。
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// IO 失败 / 对端关闭（`read_exact` 的 UnexpectedEof 归入此处）。
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    /// 超出 [`MAX_FRAME`] 上限。
    #[error("帧超限：{0} 字节（上限 1 MiB）")]
    TooLarge(usize),
    /// 非 UTF-8 JSON 文本。
    #[error("帧不是 UTF-8 文本")]
    NotUtf8(std::string::FromUtf8Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_field_official_and_legacy_serde() {
        let sf = StringField {
            key: "KPH: {TOTP}".to_owned(),
            value: "123456".to_owned(),
        };
        let v = serde_json::to_value(&sf).expect("serialize");
        assert_eq!(v, serde_json::json!({ "KPH: {TOTP}": "123456" }));
        let back: StringField = serde_json::from_value(v).expect("deserialize official");
        assert_eq!(back, sf);

        let legacy: StringField =
            serde_json::from_value(serde_json::json!({ "Key": "PIN", "Value": "9999" }))
                .expect("deserialize legacy");
        assert_eq!(
            legacy,
            StringField {
                key: "PIN".to_owned(),
                value: "9999".to_owned(),
            }
        );
    }
}
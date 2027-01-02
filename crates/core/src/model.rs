//! 保险库领域模型：账户、条目（Login/Card/Identity/Note/SshKey/Env）、TOTP 配置、
//! 文件夹、自定义字段、附件元数据与安全发送草稿。
//!
//! 本文件是**冻结契约**：`crates/app` 的视图与 `crates/core` 的全部引擎模块都基于这些类型；
//! 修改字段会破坏所有下游模块，请保持稳定。

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

/// 敏感字符串：serde 按普通 String 透明序列化（保险库整体加密后落盘），
/// 内存中 Drop 时主动擦除（`ZeroizeOnDrop`），`Debug` 输出永远遮蔽。
#[derive(Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    /// 以明文构建。
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// 只读明文引用（仅用于加解密 / 显示 / 复制等显式敏感路径）。
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 明文长度。
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// 消费并返回明文（调用方负责不再需要时擦除；用于加密前提取）。
    pub fn into_inner(mut self) -> String {
        std::mem::take(&mut self.0)
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString(«已遮蔽»)")
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// TOTP 哈希算法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TotpAlgorithm {
    /// RFC 6238 SHA-1（最广泛兼容）。
    #[default]
    Sha1,
    /// SHA-256。
    Sha256,
    /// SHA-512。
    Sha512,
}

impl TotpAlgorithm {
    /// otpauth URI 中的参数名。
    pub const fn uri_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// 一条 TOTP 动态验证码配置（secret 以 Base32 文本保存）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    /// 哈希算法，默认 SHA-1。
    pub algorithm: TotpAlgorithm,
    /// 位数字：6 或 8。
    pub digits: u8,
    /// 周期秒数，默认 30。
    pub period: u16,
    /// Base32 编码的共享密钥。
    pub secret: SecretString,
    /// 签发方（如 GitHub）。
    pub issuer: Option<String>,
    /// 账户名（如邮箱）。
    pub account_name: Option<String>,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::default(),
            issuer: None,
            account_name: None,
        }
    }
}

/// 条目类型体系（标签 / 载荷 / 字段类型）拆分至 `model/kinds.rs`（Wave 10
/// 行数红线），Bitwarden `LinkedId` 映射拆分至 `model/linked_id.rs`，全量再导出——
/// 下游 `crate::model::Xxx` 路径不变。
mod kinds;
pub mod linked_id;
mod sync_meta;

pub use kinds::{
    BankAccountData, CardData, DriversLicenseData, EnvData, EnvVar, FieldKind, GpgKeyData,
    IdentityData, ItemKind, ItemKindTag, LoginData, PassportData, SshKeyData,
    all_linked_targets, linked_id_label, linked_targets_for_kind, linked_targets_for_tag,
    normalize_linked_id, resolve_linked_field,
};
pub use sync_meta::{AttachmentSyncRef, SyncedCollectionInfo};

/// 自定义字段（Wave 10：`kind` 对齐 Bitwarden 字段类型；旧库仅 `hidden`
/// 布尔——反序列化后经 [`FieldKind::normalized`] 归一读取）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    /// 字段名。
    pub label: String,
    /// 字段值。
    pub value: SecretString,
    /// 是否为隐藏文本（旧库兼容位；语义以 `kind` 归一结果为准）。
    pub hidden: bool,
    /// 字段类型（Wave 10；旧库缺省 `Text`）。
    #[serde(default)]
    pub kind: FieldKind,
}

impl CustomField {
    /// 归一后的有效类型（`hidden && Text` → `Hidden`）。
    pub fn effective_kind(&self) -> FieldKind {
        self.kind.normalized(self.hidden)
    }
}

/// 附件元数据（附件本体不入库，只记录元信息）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    /// 附件 ID。
    pub id: String,
    /// 文件名。
    pub name: String,
    /// MIME 类型。
    pub mime: String,
    /// 字节数。
    pub size_bytes: u64,
}

/// 密码历史条目（Wave 10；改密时旧值入档，封顶 20 条）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHistoryEntry {
    /// 历史密码。
    pub password: SecretString,
    /// 该密码最后一次生效的起始时间。
    pub changed_at: DateTime<Utc>,
}

/// 保险库条目：条目的统一抽象（公共字段 + 类型化载荷）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    /// 条目 ID（UUID 字符串）。
    pub id: String,
    /// 所属账户 ID。
    pub account_id: String,
    /// 名称。
    pub name: String,
    /// 用户名 / 账户名 / 标识。
    pub username: String,
    /// 密码（或主秘密值；非 Login 类型可留空）。
    pub password: SecretString,
    /// URL 列表。
    pub urls: Vec<String>,
    /// TOTP 配置。
    pub totp: Option<TotpConfig>,
    /// 备注（Markdown 文本）。
    pub notes: String,
    /// 标签列表。
    pub tags: Vec<String>,
    /// 自定义字段。
    pub fields: Vec<CustomField>,
    /// 附件元数据列表。
    pub attachments: Vec<AttachmentMeta>,
    /// 类型化载荷。
    pub kind: ItemKind,
    /// 所属文件夹 ID。
    pub folder_id: Option<String>,
    /// 是否收藏。
    pub favorite: bool,
    /// 是否在回收站。
    pub deleted: bool,
    /// 进入回收站的时间。
    pub deleted_at: Option<DateTime<Utc>>,
    /// 过期时间（Watchtower「即将过期」依据）。
    pub expires_at: Option<DateTime<Utc>>,
    /// 上次密码修改时间。
    pub password_changed_at: Option<DateTime<Utc>>,
    /// 创建时间。
    pub created_at: DateTime<Utc>,
    /// 最后更新时间。
    pub updated_at: DateTime<Utc>,
    /// 敏感操作前二次验证主密码（Wave 10；对齐 Bitwarden reprompt）。
    #[serde(default)]
    pub reprompt: bool,
    /// 归档时间（Wave 10；`Some` 即归档态，列表默认排除）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<DateTime<Utc>>,
    /// 密码历史（Wave 10；封顶 20 条，见 [`VaultItem::push_password_history`]）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<PasswordHistoryEntry>,
    /// 逐 URL 匹配模式（Wave 10；key 为 `url.trim()`，value 对齐 Bitwarden
    /// `UriMatchType`：0=Domain 1=Host 2=StartsWith 3=Exact 4=Regex 5=Never）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub uri_match_modes: std::collections::BTreeMap<String, u8>,
    /// 自定义图标标识（Wave C P2-20：`preset:<name>` 或 `<sha256>.png`；随 `.kvlt` 加密）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_icon: Option<String>,
}

/// 密码历史上限（超出裁最旧）。
pub const PASSWORD_HISTORY_CAP: usize = 20;

impl VaultItem {
    /// 条目类型标签。
    pub fn kind_tag(&self) -> ItemKindTag {
        self.kind.tag()
    }

    /// 主 URL（首个非空）。
    pub fn primary_url(&self) -> Option<&str> {
        self.urls.iter().find(|u| !u.is_empty()).map(String::as_str)
    }

    /// 是否为登录类且配置了 TOTP。
    pub fn has_totp(&self) -> bool {
        self.totp.is_some()
    }

    /// 指定 URL 的逐条匹配模式（Wave 10；精确 key 命中，未配置返回 `None`）。
    pub fn uri_match_mode(&self, url: &str) -> Option<u8> {
        self.uri_match_modes.get(url.trim()).copied()
    }

    /// 是否处于归档态。
    pub fn is_archived(&self) -> bool {
        self.archived_at.is_some()
    }

    /// 把旧密码压入历史（封顶 [`PASSWORD_HISTORY_CAP`]，跳过空串与最近重复）。
    ///
    /// 调用方在改密时传入**旧值**（即当前 `password` 的克隆）——与当前
    /// 密码的比较不在此做（否则改密入档必然自我命中）；去重只针对最近
    /// 一条历史，防连续两次相同改密重复入档。
    pub fn push_password_history(&mut self, old: SecretString, now: DateTime<Utc>) {
        if old.is_empty() {
            return;
        }
        if self.password_history.last().is_some_and(|e| e.password == old) {
            return;
        }
        self.password_history.push(PasswordHistoryEntry {
            password: old,
            changed_at: now,
        });
        let overflow = self.password_history.len().saturating_sub(PASSWORD_HISTORY_CAP);
        if overflow > 0 {
            self.password_history.drain(..overflow);
        }
    }
}

/// 账户类型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum AccountKind {
    /// 本地 KeyVault 账户（默认）。
    Local,
    /// Bitwarden / Vaultwarden 云端账户。
    Bitwarden {
        /// 服务器地址。
        server_url: String,
        /// 登录邮箱。
        email: String,
    },
    /// KeePass `.kdbx` 文件账户。
    Kdbx {
        /// `.kdbx` 文件路径。
        file_path: String,
    },
}

/// 一个保险库账户。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// 账户 ID。
    pub id: String,
    /// 显示名。
    pub label: String,
    /// 账户类型载荷。
    pub kind: AccountKind,
    /// 品牌色种子（用于卡片与徽章）。
    pub color_seed: u32,
    /// 是否处于锁定态（未同步 / 未解锁其源文件）。
    pub locked: bool,
    /// 创建时间。
    pub created_at: DateTime<Utc>,
    /// 最后更新时间。
    pub updated_at: DateTime<Utc>,
    /// 上次同步时间。
    pub last_sync_at: Option<DateTime<Utc>>,
}

impl Account {
    /// 类型中文名。
    pub const fn type_label(&self) -> &'static str {
        match &self.kind {
            AccountKind::Local => "本地保险库",
            AccountKind::Bitwarden { .. } => "Bitwarden",
            AccountKind::Kdbx { .. } => "KeePass (.kdbx)",
        }
    }
}

/// 文件夹（支持单层嵌套）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    /// 文件夹 ID。
    pub id: String,
    /// 名称。
    pub name: String,
    /// 父文件夹 ID（None = 根）。
    pub parent_id: Option<String>,
}

/// 安全发送（Send）草稿：本地保存的加密临时分享（本阶段不上传云端）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendItem {
    /// 发送 ID。
    pub id: String,
    /// 名称。
    pub name: String,
    /// 分享正文。
    pub text: SecretString,
    /// MIME 类型（默认 `text/plain`）。
    pub mime: String,
    /// 附注。
    pub notes: String,
    /// 可选的额外口令。
    pub password: Option<SecretString>,
    /// 最大访问次数。
    pub max_accesses: Option<u32>,
    /// 已访问次数。
    pub accessed: u32,
    /// 过期时间。
    pub expires_at: Option<DateTime<Utc>>,
    /// 创建时间。
    pub created_at: DateTime<Utc>,
    /// 是否停用。
    pub disabled: bool,
}

/// Bitwarden 云端同步的映射条目（冲突解决与写回依据，Wave 1）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherMapping {
    /// Bitwarden cipher UUID（远端条目标识）。
    pub cipher_id: String,
    /// 远端最后修订时间（`revisionDate`，冲突解决基准）。
    pub revision_date: DateTime<Utc>,
    /// 本地脏标记：条目在本地被修改但尚未推送到远端。
    pub dirty: bool,
}

/// 默认 Bitwarden 自动同步间隔（分钟）。
const fn default_sync_interval_mins() -> u32 {
    15
}

/// 账户同步方向模式（每个同步账户独立配置）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    /// 单向（只读）：仅从该账户拉取到本软件，不向该账户推送或写回。
    #[default]
    ReadOnly,
    /// 双向同步：拉取到本软件，并将本软件全部未删除密码同步到该账户。
    Bidirectional,
}

impl SyncMode {
    /// 中文显示名。
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "单向（只读）",
            Self::Bidirectional => "双向同步",
        }
    }
}

/// 单个 Bitwarden 账户的同步偏好（随保险库加密落盘，绝不写明文配置）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAccountPrefs {
    /// 是否记住 Bitwarden 主密码。
    #[serde(default)]
    pub remember_password: bool,
    /// 是否启用自动同步（解锁后及按间隔定时拉取）。
    #[serde(default)]
    pub auto_sync: bool,
    /// 自动同步间隔（分钟；`0` 表示仅解锁时同步一次，默认 15）。
    #[serde(default = "default_sync_interval_mins")]
    pub auto_sync_interval_mins: u32,
    /// 是否启用双向自动同步（拉取并自动推送无冲突的本地修改）。
    #[serde(default)]
    pub bidirectional: bool,
    /// 记住的 Bitwarden 主密码（随 `.kvlt` 整体加密；取消记住立即清空）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_password: Option<SecretString>,
    /// Bitwarden 刷新令牌（随 `.kvlt` 整体加密；登出 / 删除账户清空，绝不写明文配置）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bw_refresh_token: Option<SecretString>,
}

impl Default for SyncAccountPrefs {
    fn default() -> Self {
        Self {
            remember_password: false,
            auto_sync: false,
            auto_sync_interval_mins: default_sync_interval_mins(),
            bidirectional: false,
            saved_password: None,
            bw_refresh_token: None,
        }
    }
}

/// 远端 `.kvlt` 文件同步后端类型（WebDAV / 本地或云盘同步目录）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteSyncKind {
    /// 未启用。
    #[default]
    Disabled,
    /// 标准 WebDAV（坚果云 / Nextcloud / OwnCloud / Alist / 群晖等）。
    WebDav,
    /// 本地或云盘同步目录（iCloud / Syncthing / OneDrive / Dropbox / SMB）。
    Folder,
    /// S3 兼容对象存储（AWS S3 / Cloudflare R2 / MinIO / 阿里云 OSS / 腾讯云 COS）。
    S3,
}

impl RemoteSyncKind {
    /// 中文显示名。
    pub const fn label(self) -> &'static str {
        match self {
            Self::Disabled => "未启用",
            Self::WebDav => "WebDAV",
            Self::Folder => "同步文件夹",
            Self::S3 => "S3 对象存储",
        }
    }
}

/// 远端 `.kvlt` 端到端加密同步配置与 3-way 合并基线（随 `.kvlt` 加密落盘）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteSyncConfig {
    /// 同步后端类型。
    #[serde(default)]
    pub kind: RemoteSyncKind,
    /// WebDAV 完整文件 URL（或同步文件夹内的 `.kvlt` 目标文件路径）。
    #[serde(default)]
    pub endpoint: String,
    /// WebDAV Basic Auth 用户名（同步文件夹模式留空）。
    #[serde(default)]
    pub username: String,
    /// WebDAV 密码 / 应用专用密码（或 S3 Secret Access Key；仅随 `.kvlt` 加密保存）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretString>,
    /// S3 区域名（如 `us-east-1` / `auto` / `cn-hangzhou`；非 S3 模式留空）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub region: String,
    /// 是否启用自动双向同步（解锁时及按间隔后台检查）。
    #[serde(default)]
    pub auto_sync: bool,
    /// 自动同步间隔（分钟；`0` 表示仅解锁时同步一次，默认 15）。
    #[serde(default = "default_sync_interval_mins")]
    pub interval_mins: u32,
    /// 上次同步时的远端 WebDAV ETag（用于 `If-Match` 乐观并发防覆盖）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_etag: Option<String>,
    /// 上次同步完成时的远端密文 SHA-256 hex。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_remote_sha256: Option<String>,
    /// 上次同步完成时的本地密文 SHA-256 hex。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_local_sha256: Option<String>,
    /// 上次同步成功时间。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<DateTime<Utc>>,
    /// 是否随远端主库一并同步旁侧加密资源库（`.kvres`：附件与图标；默认 `true`）。
    #[serde(default = "default_sync_resources")]
    pub sync_resources: bool,
    /// 上次同步时的远端 `.kvres` ETag（用于 `If-Match` 与 `HEAD` 0 字节快路径）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_respack_etag: Option<String>,
    /// 上次同步完成时的远端 `.kvres` 密文 SHA-256 hex。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_remote_respack_sha256: Option<String>,
    /// 上次同步完成时的本地 `.kvres` 密文 SHA-256 hex。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_local_respack_sha256: Option<String>,
    /// 上次共同基线中各条目 ID → 规范化内容 SHA-256 hex（3-way 冲突检测基线）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub base_item_hashes: std::collections::BTreeMap<String, String>,
}

const fn default_sync_resources() -> bool {
    true
}

impl Default for RemoteSyncConfig {
    fn default() -> Self {
        Self {
            kind: RemoteSyncKind::Disabled,
            endpoint: String::new(),
            username: String::new(),
            password: None,
            region: String::new(),
            auto_sync: false,
            interval_mins: default_sync_interval_mins(),
            last_etag: None,
            last_remote_sha256: None,
            last_local_sha256: None,
            last_sync_at: None,
            sync_resources: true,
            last_respack_etag: None,
            last_remote_respack_sha256: None,
            last_local_respack_sha256: None,
            base_item_hashes: std::collections::BTreeMap::new(),
        }
    }
}

/// Bitwarden 云端同步状态（挂载在 [`Vault`] 上随保险库持久化；
/// 非 Bitwarden 场景恒为空默认值）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncState {
    /// 本地条目 ID → cipher 映射。
    pub mappings: std::collections::BTreeMap<String, CipherMapping>,
    /// Bitwarden 账户 ID → 记住密码与自动同步偏好（旧库缺省为空）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub account_prefs: std::collections::BTreeMap<String, SyncAccountPrefs>,
    /// 用户本地主动删除过的 Passkey ID 墓碑（防止下次 Bitwarden 同步复活）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub deleted_passkey_ids: std::collections::BTreeSet<String>,
    /// 等价域名组（Wave 10；来自 Bitwarden `domains` 同步 + 用户自定义，
    /// 组内域名视为同一站点参与 URL 匹配）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub equivalent_domains: Vec<Vec<String>>,
    /// WebDAV / 同步文件夹端到端加密同步配置与 3-way 基线（旧库缺省为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_sync: Option<RemoteSyncConfig>,
    /// 账户 ID → 同步方向模式（单向只读 / 双向全库同步）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub account_sync_modes: std::collections::BTreeMap<String, SyncMode>,
    /// 账户 ID →（本地条目 ID → cipher 映射），支持多个双向同步账户独立映射。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub account_mappings:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, CipherMapping>>,
    /// 账户 ID →（本地附件 ID → 远端附件锚点）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub attachment_mappings:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, AttachmentSyncRef>>,
    /// 账户 ID → 上次 sync 见过的远端文件夹 ID 集合（仅清理来自该账户且已删除的文件夹）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub synced_folder_ids:
        std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    /// 账户 ID → 上次 sync 见过的远端 Passkey ID 集合。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub synced_passkey_ids:
        std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    /// 账户 ID →（Passkey ID → 所属 cipher UUID），防止同域多账号串挂。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub passkey_cipher_owners:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    /// 账户 ID → 远端只读组织条目 cipher ID 集合（`edit == false`）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub read_only_ciphers:
        std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    /// 账户 ID →（cipher UUID → (org_id, collection_ids)），用于恢复会话时保留组织元信息。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub cipher_org_meta:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, (String, Vec<String>)>>,
    /// 账户 ID → 同步下来的组织集合元信息。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub synced_collections:
        std::collections::BTreeMap<String, Vec<SyncedCollectionInfo>>,
    /// 账户 ID →（组织 ID → 组织名称）。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub synced_org_names:
        std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>,
    /// 最近同步缓存的云端 Sends（离线可见，随 `.kvlt` 整体加密落盘）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_cloud_sends: Vec<SendItem>,
}

/// 加密保存在 `.kvlt` 内的生成器历史记录（Wave C P2-8；仅在用户开启持久化时写入）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenHistoryEntry {
    /// 生成类型标签（如 `"密码"` / `"助记词"` / `"PIN"` / `"用户名"`）。
    pub kind: String,
    /// 生成结果明文（随 `.kvlt` 整体加密，Drop 擦除）。
    pub value: SecretString,
    /// 生成时间（UTC）。
    pub created_at: DateTime<Utc>,
}

/// 一个完整的保险库（解锁后的明文内存态；由 `store` 整体加密落盘）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    /// 账户列表（多账户 / 多保险库抽象）。
    pub accounts: Vec<Account>,
    /// 文件夹列表。
    pub folders: Vec<Folder>,
    /// 全部条目（跨所有账户的合并视图数据源）。
    pub items: Vec<VaultItem>,
    /// 安全发送草稿列表。
    pub sends: Vec<SendItem>,
    /// Bitwarden 云端同步状态（旧版本保险库文件无此字段，逐字段补默认）。
    #[serde(default)]
    pub sync_state: SyncState,
    /// WebAuthn 软件 Passkeys（Wave 7；旧保险库缺省为空 vec，向后兼容）。
    #[serde(default)]
    pub passkeys: Vec<crate::passkeys::PasskeyCredential>,
    /// 可选加密持久化的生成器历史（Wave C P2-8；默认空且跳过序列化）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gen_history: Vec<GenHistoryEntry>,
    /// 资源库（`.kvres`）256-bit 对称密钥（64 位小写 hex；随主库整体加密落盘，
    /// 改主密码或换加密算法时无需重写 `.kvres`；旧库缺省自动补生）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_key: Option<SecretString>,
}

impl Vault {
    /// 生成新的 UUID 字符串（条目 / 文件夹 / 账户通用）。
    pub fn new_uuid() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    /// 解析资源库 `.kvres` 的 32 字节对称密钥（缺失或格式非法返回 `None`；Drop 时自动擦除）。
    pub fn resource_key_bytes(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        let raw = self.resource_key.as_ref()?.as_str().trim();
        let bytes = zeroize::Zeroizing::new(hex::decode(raw).ok()?);
        let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
        Some(zeroize::Zeroizing::new(arr))
    }

    /// 返回既有资源库密钥；缺失或无效时随机生成并写入 `self.resource_key`，
    /// 返回 `(key, newly_created)`。
    pub fn ensure_resource_key(&mut self) -> (zeroize::Zeroizing<[u8; 32]>, bool) {
        if let Some(key) = self.resource_key_bytes() {
            return (key, false);
        }
        let key = zeroize::Zeroizing::new(crate::crypto::random_key());
        let encoded = zeroize::Zeroizing::new(hex::encode(*key));
        self.resource_key = Some(SecretString::new(encoded.as_str()));
        (key, true)
    }

    /// 按 ID 查找条目。
    pub fn item(&self, id: &str) -> Option<&VaultItem> {
        self.items.iter().find(|item| item.id == id)
    }

    /// 按 ID 可变查找条目。
    pub fn item_mut(&mut self, id: &str) -> Option<&mut VaultItem> {
        self.items.iter_mut().find(|item| item.id == id)
    }

    /// 按 ID 查找文件夹名。
    pub fn folder_name(&self, id: Option<&str>) -> Option<&str> {
        let id = id?;
        self.folders.iter().find(|f| f.id == id).map(|f| f.name.as_str())
    }

    /// 第一个账户（本地账户）。
    pub fn primary_account(&self) -> Option<&Account> {
        self.accounts.first()
    }

    /// 读取指定账户的同步方向模式（旧库无显式配置时，若开启了 `bidirectional`
    /// 自动同步则视为 `Bidirectional`，否则默认安全的 `ReadOnly`）。
    pub fn sync_mode(&self, account_id: &str) -> SyncMode {
        if let Some(&mode) = self.sync_state.account_sync_modes.get(account_id) {
            return mode;
        }
        if self
            .sync_state
            .account_prefs
            .get(account_id)
            .is_some_and(|p| p.bidirectional)
        {
            SyncMode::Bidirectional
        } else {
            SyncMode::ReadOnly
        }
    }

    /// 设置指定账户的同步方向模式（联动更新 `account_prefs.bidirectional`）。
    pub fn set_sync_mode(&mut self, account_id: &str, mode: SyncMode) {
        self.sync_state
            .account_sync_modes
            .insert(account_id.to_owned(), mode);
        if let Some(prefs) = self.sync_state.account_prefs.get_mut(account_id) {
            prefs.bidirectional = mode == SyncMode::Bidirectional && prefs.auto_sync;
        }
    }

    /// 查询某条目在指定 Bitwarden 账户下的同步映射（优先 `account_mappings`，
    /// 兼容旧库单账户 `mappings`）。
    pub fn item_mapping(&self, account_id: &str, item_id: &str) -> Option<&CipherMapping> {
        if let Some(mapping) = self
            .sync_state
            .account_mappings
            .get(account_id)
            .and_then(|map| map.get(item_id))
        {
            return Some(mapping);
        }
        self.sync_state
            .mappings
            .get(item_id)
            .filter(|_| self.item(item_id).is_some_and(|it| it.account_id == account_id))
    }

    /// 写入某条目在指定 Bitwarden 账户下的同步映射（同时维护旧库单账户兼容位）。
    pub fn set_item_mapping(&mut self, account_id: &str, item_id: &str, mapping: CipherMapping) {
        let same_origin = self.item(item_id).is_some_and(|it| it.account_id == account_id);
        self.sync_state
            .account_mappings
            .entry(account_id.to_owned())
            .or_default()
            .insert(item_id.to_owned(), mapping.clone());
        if same_origin {
            self.sync_state.mappings.insert(item_id.to_owned(), mapping);
        }
    }

    /// 存活条目数（非回收站）。
    pub fn alive_count(&self) -> usize {
        self.items.iter().filter(|i| !i.deleted).count()
    }

    /// 按 id 或（名称, 父级）去重并入文件夹（Wave10 审查修复：kdbx 拉取合并）。
    pub fn merge_folders(&mut self, folders: Vec<Folder>) {
        for f in folders {
            let dup = self
                .folders
                .iter()
                .any(|x| x.id == f.id || (x.name == f.name && x.parent_id == f.parent_id));
            if !dup {
                self.folders.push(f);
            }
        }
    }

    /// 回收站条目数。
    pub fn trash_count(&self) -> usize {
        self.items.iter().filter(|i| i.deleted).count()
    }

    /// 收藏条目数。
    pub fn favorite_count(&self) -> usize {
        self.items.iter().filter(|i| i.favorite && !i.deleted).count()
    }
}
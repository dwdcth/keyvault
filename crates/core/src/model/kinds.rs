//! 条目类型体系（Wave 10 自 `model.rs` 拆出，控其行数红线）：
//! 类型标签、六类 + 四类新条目载荷、自定义字段类型。
//!
//! 经 `model.rs` 全量 `pub use` 再导出——下游 `crate::model::Xxx` 路径不变。

use serde::{Deserialize, Serialize};

use super::SecretString;

/// 条目类型筛选标签（`None`/`All` = 全部）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKindTag {
    /// 全部类型。
    #[default]
    All,
    /// 登录凭证。
    Login,
    /// 支付卡。
    Card,
    /// 身份信息。
    Identity,
    /// 安全笔记。
    Note,
    /// SSH 密钥。
    SshKey,
    /// 环境变量。
    Env,
    /// 银行账户（Wave 10）。
    BankAccount,
    /// 驾照（Wave 10）。
    DriversLicense,
    /// 护照（Wave 10）。
    Passport,
    /// GPG 密钥（Wave 10，PEM 元数据）。
    GpgKey,
}

impl ItemKindTag {
    /// 中文显示名。
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "全部",
            Self::Login => "登录",
            Self::Card => "支付卡",
            Self::Identity => "身份",
            Self::Note => "笔记",
            Self::SshKey => "SSH 密钥",
            Self::Env => "环境变量",
            Self::BankAccount => "银行账户",
            Self::DriversLicense => "驾照",
            Self::Passport => "护照",
            Self::GpgKey => "GPG 密钥",
        }
    }
}

/// 登录条目的扩展数据（核心用户名 / 密码 / URL / TOTP 位于 [`super::VaultItem`] 公共字段）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginData {
    /// 预留：登录页备注、移动端 App 标记等。
    pub app_hint: String,
}

/// 支付卡数据。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardData {
    /// 持卡人姓名。
    pub cardholder: String,
    /// 卡号。
    pub number: SecretString,
    /// 卡组织（Visa / 万事达等）。
    pub brand: String,
    /// 有效期月（`MM`）。
    pub expiry_month: String,
    /// 有效期年（`YYYY`）。
    pub expiry_year: String,
    /// 安全码。
    pub cvv: SecretString,
    /// 发卡行（Wave 10）。
    #[serde(default)]
    pub from_month: String,
    /// 起始年（Wave 10）。
    #[serde(default)]
    pub from_year: String,
}

/// 身份数据（Wave 10 补齐 Bitwarden 18 字段；既有字段名保持兼容）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityData {
    /// 全名（兼容既有条目；等价 Bitwarden firstName+lastName）。
    pub full_name: String,
    /// 邮箱。
    pub email: String,
    /// 电话。
    pub phone: String,
    /// 通讯地址（自由文本；详细分字段见 address1-3）。
    pub address: String,
    /// 证件号（身份证 / 护照等；详细见 passport_number / license_number）。
    pub document: String,
    /// 称谓（Mr. / Ms. …）。
    #[serde(default)]
    pub title: String,
    /// 中間名。
    #[serde(default)]
    pub middle_name: String,
    /// 姓（与 full_name 并存，Bitwarden 线字段）。
    #[serde(default)]
    pub last_name: String,
    /// 公司。
    #[serde(default)]
    pub company: String,
    /// 社会保障号。
    #[serde(default)]
    pub ssn: SecretString,
    /// 身份用户名（与登录用户名区分）。
    #[serde(default)]
    pub username: String,
    /// 护照号。
    #[serde(default)]
    pub passport_number: SecretString,
    /// 驾照号。
    #[serde(default)]
    pub license_number: SecretString,
    /// 地址行 1。
    #[serde(default)]
    pub address1: String,
    /// 地址行 2。
    #[serde(default)]
    pub address2: String,
    /// 地址行 3。
    #[serde(default)]
    pub address3: String,
    /// 城市。
    #[serde(default)]
    pub city: String,
    /// 州 / 省。
    #[serde(default)]
    pub state: String,
    /// 邮编。
    #[serde(default)]
    pub postal_code: String,
    /// 国家。
    #[serde(default)]
    pub country: String,
}

/// SSH 密钥数据。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyData {
    /// 公钥（OpenSSH 单行格式）。
    pub public_key: String,
    /// 私钥（OpenSSH PEM 格式）。
    pub private_key: SecretString,
    /// 算法名，如 `ssh-ed25519`。
    pub key_type: String,
    /// 指纹（`SHA256:` 前缀的 Base64）。
    pub fingerprint: String,
    /// 注释。
    pub comment: String,
    /// 证书（Wave 10，OpenSSH 证书 blob 文本；无证书为空）。
    #[serde(default)]
    pub certificate: String,
}

/// 单个环境变量。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    /// 变量名，如 `DATABASE_URL`。
    pub key: String,
    /// 变量值。
    pub value: SecretString,
}

/// 环境变量集合数据。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvData {
    /// 变量列表。
    pub variables: Vec<EnvVar>,
}

/// 银行账户数据（Wave 10 新类型）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankAccountData {
    /// 银行名称。
    pub bank_name: String,
    /// 账户类型（借记卡 / 信用卡 / 储蓄…）。
    pub account_type: String,
    /// 账号。
    pub account_number: SecretString,
    /// 路由号 / SWIFT / IBAN。
    pub routing_number: String,
    /// 有效期（卡类账户，`YYYY` 或 `MM/YY`）。
    pub expiry: String,
}

/// 驾照数据（Wave 10 新类型）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriversLicenseData {
    /// 持证人全名。
    pub full_name: String,
    /// 驾照号。
    pub number: SecretString,
    /// 签发国家 / 地区。
    pub issuing_country: String,
    /// 有效期（`YYYY-MM-DD`）。
    pub expiry_date: String,
}

/// 护照数据（Wave 10 新类型）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassportData {
    /// 持证人全名。
    pub full_name: String,
    /// 护照号。
    pub number: SecretString,
    /// 签发国家。
    pub issuing_country: String,
    /// 国籍。
    pub nationality: String,
    /// 有效期（`YYYY-MM-DD`）。
    pub expiry_date: String,
}

/// GPG 密钥数据（Wave 10 新类型；仅存 PEM 元数据，OpenPGP 运算走 gpg-tools）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpgKeyData {
    /// 公钥 Armor（`-----BEGIN PGP PUBLIC KEY BLOCK-----`）。
    pub public_pem: String,
    /// 私钥 Armor（加密导出形态）。
    pub private_pem: SecretString,
    /// 指纹（40 位 hex）。
    pub fingerprint: String,
    /// 算法与位长（如 `EdDSA-25519`）。
    pub key_type: String,
}

/// 条目的类型化载荷。
///
/// 变体载荷大小差异较大（Identity 20 字段 vs 空 Note）——领域模型语义
/// 优先，接受装箱成本（Clone 场景为冷路径）。
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ItemKind {
    /// 登录凭证。
    Login(LoginData),
    /// 支付卡。
    Card(CardData),
    /// 身份信息。
    Identity(IdentityData),
    /// 安全笔记。
    Note,
    /// SSH 密钥。
    SshKey(SshKeyData),
    /// 环境变量。
    Env(EnvData),
    /// 银行账户（Wave 10）。
    BankAccount(BankAccountData),
    /// 驾照（Wave 10）。
    DriversLicense(DriversLicenseData),
    /// 护照（Wave 10）。
    Passport(PassportData),
    /// GPG 密钥（Wave 10）。
    GpgKey(GpgKeyData),
}

impl Default for ItemKind {
    fn default() -> Self {
        Self::Login(LoginData::default())
    }
}

impl ItemKind {
    /// 对应的筛选标签。
    pub fn tag(&self) -> ItemKindTag {
        match self {
            Self::Login(_) => ItemKindTag::Login,
            Self::Card(_) => ItemKindTag::Card,
            Self::Identity(_) => ItemKindTag::Identity,
            Self::Note => ItemKindTag::Note,
            Self::SshKey(_) => ItemKindTag::SshKey,
            Self::Env(_) => ItemKindTag::Env,
            Self::BankAccount(_) => ItemKindTag::BankAccount,
            Self::DriversLicense(_) => ItemKindTag::DriversLicense,
            Self::Passport(_) => ItemKindTag::Passport,
            Self::GpgKey(_) => ItemKindTag::GpgKey,
        }
    }

    /// 中文显示名。
    pub fn label(&self) -> &'static str {
        self.tag().label()
    }
}

/// 自定义字段类型（Wave 10；对齐 Bitwarden `FieldType`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    /// 纯文本（默认）。
    #[default]
    Text,
    /// 隐藏文本（值不直接显示）。
    Hidden,
    /// 布尔（复选框；值语义为 `true` / `false`）。
    Boolean,
    /// 链接字段：引用条目自身属性（全部 27 个 Bitwarden `LinkedIdType` 及旧别名 `1`/`2`/`3`，见 [`super::linked_id`]）。
    Linked(u32),
}

pub use super::linked_id::{
    all_linked_targets, linked_id_label, linked_targets_for_kind, linked_targets_for_tag,
    normalize_linked_id, resolve_linked_field,
};

impl FieldKind {
    /// 兼容旧库的语义归一：`hidden == true && kind == Text` 视为 [`FieldKind::Hidden`]。
    pub fn normalized(self, hidden: bool) -> Self {
        match (self, hidden) {
            (Self::Text, true) => Self::Hidden,
            (kind, _) => kind,
        }
    }
}

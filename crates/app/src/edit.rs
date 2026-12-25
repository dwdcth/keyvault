//! 条目 / 账户 / Send 编辑弹窗的表单草稿与双向转换
//! （`EditDraft` ⇄ `VaultItem`，`KindDraft` ⇄ `ItemKind`）。

use keyvault_core::model::{
    CardData, EnvData, EnvVar, IdentityData, ItemKind, LoginData, SecretString, SshKeyData,
    VaultItem,
};

/// 条目编辑弹窗草稿（新建 / 编辑共用）。
#[derive(Debug, Clone)]
pub struct EditDraft {
    /// 正在编辑的条目 ID；`None` = 新建。
    pub editing_id: Option<String>,
    /// 所属账户 ID。
    pub account_id: String,
    /// 类型筛选（决定 `kind_draft` 形态）。
    pub kind_tag: keyvault_core::model::ItemKindTag,
    /// 名称。
    pub name: String,
    /// 用户名。
    pub username: String,
    /// 密码明文（编辑期间暂存；弹窗关闭时丢弃）。
    pub password: String,
    /// 确认密码。
    pub password_confirm: String,
    /// 主 URL。
    pub url: String,
    /// TOTP（Base32 密钥或 otpauth:// URI）。
    pub totp: String,
    /// 备注。
    pub notes: String,
    /// 标签（逗号分隔）。
    pub tags: String,
    /// 是否收藏。
    pub favorite: bool,
    /// 类型化草稿。
    pub kind_draft: KindDraft,
}

/// 类型化编辑草稿（全部为表单友好 `String`）。
#[derive(Debug, Clone, Default)]
pub enum KindDraft {
    /// 登录（`LoginData`）。
    Login {
        /// 应用提示。
        app_hint: String,
    },
    /// 支付卡（`CardData`）。
    Card {
        /// 持卡人。
        cardholder: String,
        /// 卡号。
        number: String,
        /// 卡组织。
        brand: String,
        /// 有效期月。
        expiry_month: String,
        /// 有效期年。
        expiry_year: String,
        /// 安全码。
        cvv: String,
    },
    /// 身份（`IdentityData`）。
    Identity {
        /// 全名。
        full_name: String,
        /// 邮箱。
        email: String,
        /// 电话。
        phone: String,
        /// 地址。
        address: String,
        /// 证件号。
        document: String,
    },
    /// 笔记（无额外字段）。
    #[default]
    Note,
    /// SSH 密钥（`SshKeyData`）。
    SshKey {
        /// 公钥。
        public_key: String,
        /// 私钥。
        private_key: String,
        /// 算法名。
        key_type: String,
        /// 指纹。
        fingerprint: String,
        /// 注释。
        comment: String,
    },
    /// 环境变量（`KEY=VALUE` 每行一条）。
    Env {
        /// 变量文本。
        vars: String,
    },
}

/// 新建账户弹窗草稿。
#[derive(Debug, Clone)]
pub struct AddAccountDraft {
    /// 显示名。
    pub label: String,
    /// 类型化草稿。
    pub kind: AddAccountKind,
}

/// 新建账户类型化草稿。
#[derive(Debug, Clone)]
pub enum AddAccountKind {
    /// 本地账户。
    Local,
    /// Bitwarden。
    Bitwarden {
        /// 服务器地址。
        server_url: String,
        /// 邮箱。
        email: String,
    },
    /// KeePass 文件。
    Kdbx {
        /// 文件路径。
        file_path: String,
        /// 主密码（导入用，用后丢弃）。
        password: String,
    },
}

/// 添加 Send 草稿表单。
#[derive(Debug, Clone, Default)]
pub struct SendDraft {
    /// 名称。
    pub name: String,
    /// 正文。
    pub text: String,
    /// 口令。
    pub password: String,
    /// 过期天数。
    pub expires_days: u32,
    /// 最大访问次数。
    pub max_accesses: u32,
}

impl EditDraft {
    /// 空白草稿（新建登录条目）。
    pub fn blank() -> Self {
        Self::blank_with(String::new(), keyvault_core::model::ItemKindTag::Login)
    }

    /// 按指定类型新建空白草稿。
    pub fn blank_with(
        account_id: String,
        kind_tag: keyvault_core::model::ItemKindTag,
    ) -> Self {
        use keyvault_core::model::ItemKindTag;
        let kind_tag = if kind_tag == ItemKindTag::All {
            ItemKindTag::Login
        } else {
            kind_tag
        };
        let kind_draft = match kind_tag {
            ItemKindTag::Login | ItemKindTag::All => {
                KindDraft::Login { app_hint: String::new() }
            }
            ItemKindTag::Card => KindDraft::Card {
                cardholder: String::new(),
                number: String::new(),
                brand: String::new(),
                expiry_month: String::new(),
                expiry_year: String::new(),
                cvv: String::new(),
            },
            ItemKindTag::Identity => KindDraft::Identity {
                full_name: String::new(),
                email: String::new(),
                phone: String::new(),
                address: String::new(),
                document: String::new(),
            },
            ItemKindTag::Note => KindDraft::Note,
            ItemKindTag::SshKey => KindDraft::SshKey {
                public_key: String::new(),
                private_key: String::new(),
                key_type: "ssh-ed25519".to_owned(),
                fingerprint: String::new(),
                comment: String::new(),
            },
            ItemKindTag::Env => KindDraft::Env { vars: String::new() },
        };
        Self {
            editing_id: None,
            account_id,
            kind_tag,
            name: String::new(),
            username: String::new(),
            password: String::new(),
            password_confirm: String::new(),
            url: String::new(),
            totp: String::new(),
            notes: String::new(),
            tags: String::new(),
            favorite: false,
            kind_draft,
        }
    }

    /// 从条目构建编辑草稿。
    pub fn from_item(item: &VaultItem, account_id: &str) -> Self {
        use keyvault_core::model::ItemKind;
        let kind_draft = match &item.kind {
            ItemKind::Login(data) => {
                KindDraft::Login { app_hint: data.app_hint.clone() }
            }
            ItemKind::Card(data) => KindDraft::Card {
                cardholder: data.cardholder.clone(),
                number: data.number.as_str().to_owned(),
                brand: data.brand.clone(),
                expiry_month: data.expiry_month.clone(),
                expiry_year: data.expiry_year.clone(),
                cvv: data.cvv.as_str().to_owned(),
            },
            ItemKind::Identity(data) => KindDraft::Identity {
                full_name: data.full_name.clone(),
                email: data.email.clone(),
                phone: data.phone.clone(),
                address: data.address.clone(),
                document: data.document.clone(),
            },
            ItemKind::Note => KindDraft::Note,
            ItemKind::SshKey(data) => KindDraft::SshKey {
                public_key: data.public_key.clone(),
                private_key: data.private_key.as_str().to_owned(),
                key_type: data.key_type.clone(),
                fingerprint: data.fingerprint.clone(),
                comment: data.comment.clone(),
            },
            ItemKind::Env(data) => KindDraft::Env {
                vars: data
                    .variables
                    .iter()
                    .map(|v| format!("{}={}", v.key, v.value.as_str()))
                    .collect::<Vec<_>>()
                    .join("\n"),
            },
        };
        Self {
            editing_id: Some(item.id.clone()),
            account_id: account_id.to_owned(),
            kind_tag: item.kind_tag(),
            name: item.name.clone(),
            username: item.username.clone(),
            password: item.password.as_str().to_owned(),
            password_confirm: item.password.as_str().to_owned(),
            url: item.primary_url().unwrap_or_default().to_owned(),
            totp: item
                .totp
                .as_ref()
                .map(|t| t.secret.as_str().to_owned())
                .unwrap_or_default(),
            notes: item.notes.clone(),
            tags: item.tags.join(", "),
            favorite: item.favorite,
            kind_draft,
        }
    }

    /// 草稿 → 领域条目（`modals.rs` 提交时经 `app.commit_edit` 使用）。
    pub fn to_item(
        &self,
        account_id: &str,
        id: &str,
        created_at: chrono::DateTime<chrono::Utc>,
    ) -> VaultItem {
        use keyvault_core::model::TotpConfig;
        let kind = match self.kind_draft.clone() {
            KindDraft::Login { app_hint } => ItemKind::Login(LoginData { app_hint }),
            KindDraft::Card { cardholder, number, brand, expiry_month, expiry_year, cvv } => {
                ItemKind::Card(CardData {
                    cardholder,
                    number: SecretString::new(number),
                    brand,
                    expiry_month,
                    expiry_year,
                    cvv: SecretString::new(cvv),
                })
            }
            KindDraft::Identity { full_name, email, phone, address, document } => {
                ItemKind::Identity(IdentityData { full_name, email, phone, address, document })
            }
            KindDraft::Note => ItemKind::Note,
            KindDraft::SshKey { public_key, private_key, key_type, fingerprint, comment } => {
                ItemKind::SshKey(SshKeyData {
                    public_key,
                    private_key: SecretString::new(private_key),
                    key_type,
                    fingerprint,
                    comment,
                })
            }
            KindDraft::Env { vars } => ItemKind::Env(EnvData {
                variables: vars
                    .lines()
                    .filter_map(|line| {
                        let line = line.trim();
                        if line.is_empty() {
                            return None;
                        }
                        let (key, value) = line.split_once('=')?;
                        Some(EnvVar {
                            key: key.trim().to_owned(),
                            value: SecretString::new(value.trim()),
                        })
                    })
                    .collect(),
            }),
        };
        let urls: Vec<String> = self
            .url
            .split_whitespace()
            .map(str::to_owned)
            .filter(|u| !u.is_empty())
            .collect();
        let totp = (!self.totp.trim().is_empty()).then(|| TotpConfig {
            secret: SecretString::new(self.totp.trim()),
            ..Default::default()
        });
        VaultItem {
            id: id.to_owned(),
            account_id: account_id.to_owned(),
            name: self.name.trim().to_owned(),
            username: self.username.clone(),
            password: SecretString::new(self.password.clone()),
            urls,
            totp,
            notes: self.notes.clone(),
            tags: self
                .tags
                .split(',')
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind,
            folder_id: None,
            favorite: self.favorite,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at,
            updated_at: chrono::Utc::now(),
        }
    }
}
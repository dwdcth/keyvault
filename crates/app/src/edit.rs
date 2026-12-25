//! 条目 / 账户 / Send 编辑弹窗的表单草稿与双向转换
//! （`EditDraft` ⇄ `VaultItem`，`KindDraft` ⇄ `ItemKind`）。

use keyvault_core::model::{
    CardData, EnvData, EnvVar, IdentityData, ItemKind, LoginData, SecretString, SshKeyData,
    TotpConfig, VaultItem,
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
    /// 待确认的目标类型（Wave 8：编辑中切换 `kind_tag` 会清空类型化草稿，
    /// 有数据时先经确认弹窗；`None` = 无待确认切换）。
    pub pending_kind: Option<keyvault_core::model::ItemKindTag>,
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
            pending_kind: None,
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
            pending_kind: None,
        }
    }

    /// 类型化草稿是否为空白（无任何实质内容）——`kind_tag` 切换会清空
    /// 类型化草稿，`!is_blank()` 时必须先经用户确认（Wave 8 防误清）。
    pub fn kind_draft_is_blank(&self) -> bool {
        match &self.kind_draft {
            KindDraft::Login { app_hint } => app_hint.trim().is_empty(),
            KindDraft::Card { cardholder, number, brand, expiry_month, expiry_year, cvv } => {
                [cardholder, number, brand, expiry_month, expiry_year, cvv]
                    .iter()
                    .all(|s| s.trim().is_empty())
            }
            KindDraft::Identity { full_name, email, phone, address, document } => {
                [full_name, email, phone, address, document]
                    .iter()
                    .all(|s| s.trim().is_empty())
            }
            KindDraft::Note => true,
            KindDraft::SshKey { public_key, private_key, fingerprint, comment, .. } => {
                // key_type 有默认值（ssh-ed25519），不视为「有数据」。
                [public_key, private_key, fingerprint, comment]
                    .iter()
                    .all(|s| s.trim().is_empty())
            }
            KindDraft::Env { vars } => vars.trim().is_empty(),
        }
    }

    /// 把草稿**合并**进既有条目（编辑提交路径，Wave 8 P0-2 丢字段修复）。
    ///
    /// 只覆盖草稿实际承载的字段；以下数据**原样保留**：
    /// - `id` / `account_id` / `created_at` / `deleted` / `deleted_at`；
    /// - `fields` / `attachments` / `folder_id` / `expires_at`（不在编辑弹窗内，
    ///   此前 `*item = to_item(...)` 全量覆盖正是丢这些字段的根因）；
    /// - `password_changed_at`：仅当密码明文变化时推进为 `now`；
    /// - 次要 URLs：草稿 URL 按空白拆分后 upsert 到队首并去重，其余既有
    ///   URL 原序保留；草稿 URL 为空时既有 URL 全部保留；
    /// - 既有 `TotpConfig` 的 algorithm / digits / period / issuer /
    ///   account_name：草稿只编辑 secret 文本，参数绝不回退默认值；草稿
    ///   清空时保留原配置整体（防误清，编辑弹窗不提供删除 TOTP 的途径）。
    pub fn merge_into(&self, item: &mut VaultItem, now: chrono::DateTime<chrono::Utc>) {
        item.name = self.name.trim().to_owned();
        item.username = self.username.clone();
        if self.password != item.password.as_str() {
            item.password = SecretString::new(self.password.clone());
            item.password_changed_at = Some(now);
        }
        // URL upsert：草稿 URL（空白拆分，与 to_item 同规则）非空才动既有列表。
        if !self.url.trim().is_empty() {
            let fresh: Vec<String> = self
                .url
                .split_whitespace()
                .map(str::to_owned)
                .filter(|u| !u.is_empty())
                .collect();
            let mut urls = fresh.clone();
            for existing in &item.urls {
                if !existing.is_empty() && !fresh.iter().any(|u| u == existing) {
                    urls.push(existing.clone());
                }
            }
            item.urls = urls;
        }
        // TOTP：secret 文本变化 → 保留既有参数仅换 secret；清空 → 原样保留。
        if !self.totp.trim().is_empty() {
            let secret = SecretString::new(self.totp.trim());
            match &item.totp {
                Some(prev) if prev.secret.as_str() != secret.as_str() => {
                    item.totp = Some(TotpConfig {
                        algorithm: prev.algorithm,
                        digits: prev.digits,
                        period: prev.period,
                        issuer: prev.issuer.clone(),
                        account_name: prev.account_name.clone(),
                        secret,
                    });
                }
                Some(_) => {}
                None => {
                    item.totp = Some(TotpConfig { secret, ..Default::default() });
                }
            }
        }
        item.notes = self.notes.clone();
        item.tags = self
            .tags
            .split(',')
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();
        item.favorite = self.favorite;
        item.kind = kind_from_draft(&self.kind_draft);
    }

    /// 草稿 → 领域条目（`modals.rs` 提交时经 `app.commit_edit` 使用）。
    ///
    /// 仅用于**新建**；更新既有条目走 [`EditDraft::merge_into`]（合并保留，
    /// 防丢字段）。新建时 `password_changed_at` 取创建时刻（与浏览器
    /// `set-login` 新建条目语义一致）。
    pub fn to_item(
        &self,
        account_id: &str,
        id: &str,
        created_at: chrono::DateTime<chrono::Utc>,
    ) -> VaultItem {
        let kind = kind_from_draft(&self.kind_draft);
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
            password_changed_at: Some(created_at),
            created_at,
            updated_at: chrono::Utc::now(),
        }
    }
}

/// 类型化草稿 → 领域载荷（`to_item` 新建与 `merge_into` 更新共用）。
fn kind_from_draft(kind_draft: &KindDraft) -> ItemKind {
    match kind_draft {
        KindDraft::Login { app_hint } => ItemKind::Login(LoginData { app_hint: app_hint.clone() }),
        KindDraft::Card { cardholder, number, brand, expiry_month, expiry_year, cvv } => {
            ItemKind::Card(CardData {
                cardholder: cardholder.clone(),
                number: SecretString::new(number.clone()),
                brand: brand.clone(),
                expiry_month: expiry_month.clone(),
                expiry_year: expiry_year.clone(),
                cvv: SecretString::new(cvv.clone()),
            })
        }
        KindDraft::Identity { full_name, email, phone, address, document } => {
            ItemKind::Identity(IdentityData {
                full_name: full_name.clone(),
                email: email.clone(),
                phone: phone.clone(),
                address: address.clone(),
                document: document.clone(),
            })
        }
        KindDraft::Note => ItemKind::Note,
        KindDraft::SshKey { public_key, private_key, key_type, fingerprint, comment } => {
            ItemKind::SshKey(SshKeyData {
                public_key: public_key.clone(),
                private_key: SecretString::new(private_key.clone()),
                key_type: key_type.clone(),
                fingerprint: fingerprint.clone(),
                comment: comment.clone(),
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};

    /// 测试固定时间戳。
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
    }

    /// 带「草稿外数据」的完整条目 fixture：自定义字段 / 附件 / 文件夹 /
    /// 过期时间 / 多 URL / 带参数 TOTP / 历史密码修改时间。
    fn rich_item() -> VaultItem {
        VaultItem {
            id: "item-1".to_owned(),
            account_id: "acc-1".to_owned(),
            name: "原名".to_owned(),
            username: "原用户".to_owned(),
            password: SecretString::new("原密码"),
            urls: vec![
                "https://a.example.com".to_owned(),
                "https://b.example.com".to_owned(),
            ],
            totp: Some(TotpConfig {
                algorithm: keyvault_core::model::TotpAlgorithm::Sha512,
                digits: 8,
                period: 60,
                issuer: Some("签发方".to_owned()),
                account_name: Some("acct@example.com".to_owned()),
                secret: SecretString::new("BASE32SECRET"),
            }),
            notes: "原备注".to_owned(),
            tags: vec!["原标签".to_owned()],
            fields: vec![keyvault_core::model::CustomField {
                label: "自定义".to_owned(),
                value: SecretString::new("值"),
                hidden: true,
            }],
            attachments: vec![keyvault_core::model::AttachmentMeta {
                id: "att-1".to_owned(),
                name: "file.bin".to_owned(),
                mime: "application/octet-stream".to_owned(),
                size_bytes: 42,
            }],
            kind: ItemKind::Login(Default::default()),
            folder_id: Some("folder-9".to_owned()),
            favorite: true,
            deleted: false,
            deleted_at: None,
            expires_at: Some(ts(1_900_000_000)),
            password_changed_at: Some(ts(1_800_000_000)),
            created_at: ts(1_700_000_000),
            updated_at: ts(1_800_000_000),
        }
    }

    /// P0-2 核心：编辑提交（merge_into）不丢草稿外字段。
    #[test]
    fn merge_preserves_unedited_data() {
        let item = rich_item();
        let mut draft = EditDraft::from_item(&item, "acc-1");
        draft.name = "新名称".to_owned();
        draft.notes = "新备注".to_owned();
        let mut target = item.clone();
        let now = ts(1_950_000_000);
        draft.merge_into(&mut target, now);
        assert_eq!(target.name, "新名称");
        assert_eq!(target.notes, "新备注");
        // 草稿外字段原样保留（此前 to_item 全量覆盖会全部清空）。
        assert_eq!(target.fields.len(), 1);
        assert_eq!(target.fields[0].label, "自定义");
        assert_eq!(target.attachments.len(), 1);
        assert_eq!(target.folder_id.as_deref(), Some("folder-9"));
        assert_eq!(target.expires_at, Some(ts(1_900_000_000)));
        assert_eq!(target.created_at, ts(1_700_000_000));
        assert_eq!(target.account_id, "acc-1");
        assert!(target.favorite);
        // 密码未改 → password_changed_at 保留旧值。
        assert_eq!(target.password_changed_at, Some(ts(1_800_000_000)));
        // URL 草稿未动 → 全部保留。
        assert_eq!(target.urls.len(), 2);
        // TOTP 未动 → 参数与 secret 完整保留。
        let totp = target.totp.as_ref().expect("TOTP 应保留");
        assert_eq!(totp.period, 60);
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.algorithm, keyvault_core::model::TotpAlgorithm::Sha512);
        assert_eq!(totp.issuer.as_deref(), Some("签发方"));
        assert_eq!(totp.secret.as_str(), "BASE32SECRET");
    }

    /// 密码明文变化才推进 password_changed_at。
    #[test]
    fn merge_advances_password_changed_at_only_on_change() {
        let item = rich_item();
        let mut draft = EditDraft::from_item(&item, "acc-1");
        draft.password = "全新密码".to_owned();
        draft.password_confirm = "全新密码".to_owned();
        let mut target = item.clone();
        let now = ts(1_950_000_000);
        draft.merge_into(&mut target, now);
        assert_eq!(target.password.as_str(), "全新密码");
        assert_eq!(target.password_changed_at, Some(now));
    }

    /// 主 URL upsert：新 URL 提为首位，既有次要 URL 去重保留。
    #[test]
    fn merge_upserts_primary_url_keeps_secondary() {
        let item = rich_item();
        let mut draft = EditDraft::from_item(&item, "acc-1");
        draft.url = "https://login.example.com".to_owned();
        let mut target = item.clone();
        draft.merge_into(&mut target, ts(1_950_000_000));
        assert_eq!(
            target.urls,
            vec![
                "https://login.example.com".to_owned(),
                "https://a.example.com".to_owned(),
                "https://b.example.com".to_owned(),
            ]
        );
        // upsert 同值不重复：再次合并相同 URL 长度不变。
        let draft2 = EditDraft {
            url: "https://a.example.com".to_owned(),
            ..EditDraft::from_item(&target, "acc-1")
        };
        let before = target.urls.len();
        draft2.merge_into(&mut target, ts(1_960_000_000));
        assert_eq!(target.urls.len(), before);
        assert_eq!(target.urls[0], "https://a.example.com");
    }

    /// TOTP secret 变化时保留既有参数；草稿清空时保留原配置整体。
    #[test]
    fn merge_totp_params_survive_secret_change_and_clear() {
        let item = rich_item();
        // secret 变化：参数保留。
        let mut draft = EditDraft::from_item(&item, "acc-1");
        draft.totp = "NEWSECRET".to_owned();
        let mut target = item.clone();
        draft.merge_into(&mut target, ts(1_950_000_000));
        let totp = target.totp.as_ref().expect("TOTP 应存在");
        assert_eq!(totp.secret.as_str(), "NEWSECRET");
        assert_eq!(totp.period, 60);
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.issuer.as_deref(), Some("签发方"));
        // 草稿清空：原配置整体保留（编辑弹窗不提供删 TOTP 途径，防误清）。
        let mut draft2 = EditDraft::from_item(&item, "acc-1");
        draft2.totp.clear();
        let mut target2 = item.clone();
        draft2.merge_into(&mut target2, ts(1_950_000_000));
        let totp2 = target2.totp.as_ref().expect("清空草稿不应删除 TOTP");
        assert_eq!(totp2.secret.as_str(), "BASE32SECRET");
        assert_eq!(totp2.period, 60);
        // 原本无 TOTP + 草稿非空 → 新建默认参数配置。
        let mut bare = rich_item();
        bare.totp = None;
        let mut draft3 = EditDraft::from_item(&bare, "acc-1");
        draft3.totp = "FRESH".to_owned();
        draft3.merge_into(&mut bare, ts(1_950_000_000));
        let totp3 = bare.totp.as_ref().expect("新 TOTP 应建立");
        assert_eq!(totp3.secret.as_str(), "FRESH");
        assert_eq!(totp3.period, 30);
    }

    /// 类型化草稿空白判定（kind 切换确认门槛）。
    #[test]
    fn kind_draft_blank_detection() {
        let mut draft = EditDraft::blank();
        assert!(draft.kind_draft_is_blank());
        draft.totp = "key".to_owned(); // 基础字段不算类型化草稿数据。
        assert!(draft.kind_draft_is_blank());
        if let KindDraft::Login { app_hint } = &mut draft.kind_draft {
            app_hint.push_str("移动端 App");
        }
        assert!(!draft.kind_draft_is_blank());
        // SSH：key_type 默认值不算数据。
        let ssh = EditDraft::blank_with(String::new(), keyvault_core::model::ItemKindTag::SshKey);
        assert!(ssh.kind_draft_is_blank());
    }
}
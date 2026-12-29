//! 条目 / 账户 / Send 编辑弹窗的表单草稿与双向转换
//! （`EditDraft` ⇄ `VaultItem`，`KindDraft` ⇄ `ItemKind`）。
//!
//! Wave 10 Track B 扩容：多 URL + 逐 URL 匹配模式、可重复自定义字段、
//! 文件夹 / 过期日期 / reprompt、改密自动压入密码历史、4 个新条目类型的
//! 真实可编辑草稿（取代冻结期 `Preserved` 占位）。

use keyvault_core::model::{
    BankAccountData, CardData, DriversLicenseData, EnvData, EnvVar, GpgKeyData, IdentityData,
    ItemKind, ItemKindTag, LoginData, PassportData, SecretString, SshKeyData, TotpConfig,
    VaultItem,
};

// 草稿行类型（多 URL / 自定义字段）定义于编辑行 UI 模块 `views::modals_fields`
//（Wave 10 拆分，控本文件行数红线；模块互引在 Rust 中合法）。
use crate::views::modals_fields::{FieldDraft, UrlDraft};

/// 条目编辑弹窗草稿（新建 / 编辑共用）。
#[derive(Debug, Clone)]
pub struct EditDraft {
    /// 正在编辑的条目 ID；`None` = 新建。
    pub editing_id: Option<String>,
    /// 所属账户 ID。
    pub account_id: String,
    /// 类型筛选（决定 `kind_draft` 形态）。
    pub kind_tag: ItemKindTag,
    /// 名称。
    pub name: String,
    /// 用户名。
    pub username: String,
    /// 密码明文（编辑期间暂存；弹窗关闭时丢弃）。
    pub password: String,
    /// 确认密码。
    pub password_confirm: String,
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
    pub pending_kind: Option<ItemKindTag>,
    /// 关闭前「放弃未保存修改？」二次确认横幅开关。
    pub confirm_discard: bool,
    // ===== Wave 10 Track B 扩容 =====
    /// 多 URL 列表 + 逐 URL 匹配模式（P1-1）。
    pub urls: Vec<UrlDraft>,
    /// 自定义字段行（P0-3）。
    pub fields: Vec<FieldDraft>,
    /// 所属文件夹 ID（空串 = 无文件夹；P1-6）。
    pub folder: String,
    /// 过期日期（`YYYY-MM-DD` 文本；空 = 不过期；P1-6）。
    pub expires: String,
    /// 敏感操作前二次验证主密码开关（P1-3）。
    pub reprompt: bool,
    /// SSH 证书（独立承载以避免破坏 `generator.rs` 解构；收口可并入变体）。
    pub ssh_certificate: String,
}

/// 类型化编辑草稿（全部为表单友好 `String`；变体大小差异属表单形态使然）。
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum KindDraft {
    /// 登录（`LoginData`）。
    Login {
        /// 应用提示。
        app_hint: String,
    },
    /// 支付卡（`CardData`；Wave 10 补 `from_month` / `from_year`）。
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
        /// 起始月（Wave 10）。
        from_month: String,
        /// 起始年（Wave 10）。
        from_year: String,
    },
    /// 身份（`IdentityData`；Wave 10 补齐 Bitwarden 20 字段）。
    Identity {
        full_name: String, email: String, phone: String, address: String,
        document: String, title: String, middle_name: String, last_name: String,
        company: String, ssn: String, username: String, passport_number: String,
        license_number: String, address1: String, address2: String, address3: String,
        city: String, state: String, postal_code: String, country: String,
    },
    /// 笔记（无额外字段）。
    #[default]
    Note,
    /// SSH 密钥（`SshKeyData`；证书见 [`EditDraft::ssh_certificate`]）。
    SshKey {
        public_key: String,
        private_key: String,
        key_type: String,
        fingerprint: String,
        comment: String,
    },
    /// 环境变量（`KEY=VALUE` 每行一条）。
    Env {
        /// 变量文本。
        vars: String,
    },
    /// 银行账户（Wave 10 P1-5 真实化）。
    BankAccount {
        bank_name: String,
        account_type: String,
        account_number: String,
        routing_number: String,
        expiry: String,
    },
    /// 驾照（Wave 10 P1-5 真实化）。
    DriversLicense {
        full_name: String,
        number: String,
        issuing_country: String,
        expiry_date: String,
    },
    /// 护照（Wave 10 P1-5 真实化）。
    Passport {
        full_name: String,
        number: String,
        issuing_country: String,
        nationality: String,
        expiry_date: String,
    },
    /// GPG 密钥（Wave 10 P1-5 真实化；PEM 元数据）。
    GpgKey {
        public_pem: String,
        private_pem: String,
        fingerprint: String,
        key_type: String,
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

/// 全部字符串去除首尾空白后为空。
fn all_blank(vals: &[&str]) -> bool {
    vals.iter().all(|s| s.trim().is_empty())
}

/// 逗号分隔标签文本 → 去空白非空标签列表（`merge_into` / `to_item` 共用）。
fn parse_tags(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

/// 解析 `YYYY-MM-DD` 过期日期（当日 23:59:59 UTC；非法 / 空 → `None`）。
pub fn parse_expiry(s: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::NaiveDate::parse_from_str(s.trim(), "%Y-%m-%d")
        .ok()?
        .and_hms_opt(23, 59, 59)
        .map(|dt| dt.and_utc())
}

/// 草稿 URL 列表 →（去重保序 URL 列表, 逐 URL 模式表）。
fn urls_and_modes(urls: &[UrlDraft]) -> (Vec<String>, std::collections::BTreeMap<String, u8>) {
    let mut seen = std::collections::BTreeSet::new();
    let fresh: Vec<String> = urls
        .iter()
        .map(|u| u.url.trim().to_owned())
        .filter(|u| !u.is_empty() && seen.insert(u.clone()))
        .collect();
    let mut modes = std::collections::BTreeMap::new();
    for u in urls {
        let key = u.url.trim().to_owned();
        let kept = !key.is_empty() && fresh.contains(&key);
        if let (Some(mode), true) = (u.match_mode, kept) {
            modes.insert(key, mode);
        }
    }
    (fresh, modes)
}

impl EditDraft {
    /// 空白草稿（新建登录条目）。
    pub fn blank() -> Self {
        Self::blank_with(String::new(), ItemKindTag::Login)
    }

    /// 按指定类型新建空白草稿。
    pub fn blank_with(account_id: String, kind_tag: ItemKindTag) -> Self {
        let kind_tag = if kind_tag == ItemKindTag::All {
            ItemKindTag::Login
        } else {
            kind_tag
        };
        let kind_draft = match kind_tag {
            ItemKindTag::Login | ItemKindTag::All => KindDraft::Login { app_hint: String::new() },
            ItemKindTag::Card => KindDraft::Card {
                cardholder: String::new(),
                number: String::new(),
                brand: String::new(),
                expiry_month: String::new(),
                expiry_year: String::new(),
                cvv: String::new(),
                from_month: String::new(),
                from_year: String::new(),
            },
            ItemKindTag::Identity => KindDraft::Identity {
                full_name: String::new(),
                email: String::new(),
                phone: String::new(),
                address: String::new(),
                document: String::new(),
                title: String::new(),
                middle_name: String::new(),
                last_name: String::new(),
                company: String::new(),
                ssn: String::new(),
                username: String::new(),
                passport_number: String::new(),
                license_number: String::new(),
                address1: String::new(),
                address2: String::new(),
                address3: String::new(),
                city: String::new(),
                state: String::new(),
                postal_code: String::new(),
                country: String::new(),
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
            ItemKindTag::BankAccount => KindDraft::BankAccount {
                bank_name: String::new(),
                account_type: String::new(),
                account_number: String::new(),
                routing_number: String::new(),
                expiry: String::new(),
            },
            ItemKindTag::DriversLicense => KindDraft::DriversLicense {
                full_name: String::new(),
                number: String::new(),
                issuing_country: String::new(),
                expiry_date: String::new(),
            },
            ItemKindTag::Passport => KindDraft::Passport {
                full_name: String::new(),
                number: String::new(),
                issuing_country: String::new(),
                nationality: String::new(),
                expiry_date: String::new(),
            },
            ItemKindTag::GpgKey => KindDraft::GpgKey {
                public_pem: String::new(),
                private_pem: String::new(),
                fingerprint: String::new(),
                key_type: String::new(),
            },
        };
        Self {
            editing_id: None,
            account_id,
            kind_tag,
            name: String::new(),
            username: String::new(),
            password: String::new(),
            password_confirm: String::new(),
            totp: String::new(),
            notes: String::new(),
            tags: String::new(),
            favorite: false,
            kind_draft,
            pending_kind: None,
            confirm_discard: false,
            urls: Vec::new(),
            fields: Vec::new(),
            folder: String::new(),
            expires: String::new(),
            reprompt: false,
            ssh_certificate: String::new(),
        }
    }

    /// 从条目构建编辑草稿。
    pub fn from_item(item: &VaultItem, account_id: &str) -> Self {
        let kind_draft = match &item.kind {
            ItemKind::Login(data) => KindDraft::Login { app_hint: data.app_hint.clone() },
            ItemKind::Card(data) => KindDraft::Card {
                cardholder: data.cardholder.clone(),
                number: data.number.as_str().to_owned(),
                brand: data.brand.clone(),
                expiry_month: data.expiry_month.clone(),
                expiry_year: data.expiry_year.clone(),
                cvv: data.cvv.as_str().to_owned(),
                from_month: data.from_month.clone(),
                from_year: data.from_year.clone(),
            },
            ItemKind::Identity(data) => KindDraft::Identity {
                full_name: data.full_name.clone(),
                email: data.email.clone(),
                phone: data.phone.clone(),
                address: data.address.clone(),
                document: data.document.clone(),
                title: data.title.clone(),
                middle_name: data.middle_name.clone(),
                last_name: data.last_name.clone(),
                company: data.company.clone(),
                ssn: data.ssn.as_str().to_owned(),
                username: data.username.clone(),
                passport_number: data.passport_number.as_str().to_owned(),
                license_number: data.license_number.as_str().to_owned(),
                address1: data.address1.clone(),
                address2: data.address2.clone(),
                address3: data.address3.clone(),
                city: data.city.clone(),
                state: data.state.clone(),
                postal_code: data.postal_code.clone(),
                country: data.country.clone(),
            },
            ItemKind::Note => KindDraft::Note,
            ItemKind::SshKey(data) => KindDraft::SshKey {
                public_key: data.public_key.clone(),
                private_key: data.private_key.as_str().to_owned(),
                key_type: data.key_type.clone(),
                fingerprint: data.fingerprint.clone(),
                comment: data.comment.clone(),
            },
            ItemKind::BankAccount(data) => KindDraft::BankAccount {
                bank_name: data.bank_name.clone(),
                account_type: data.account_type.clone(),
                account_number: data.account_number.as_str().to_owned(),
                routing_number: data.routing_number.clone(),
                expiry: data.expiry.clone(),
            },
            ItemKind::DriversLicense(data) => KindDraft::DriversLicense {
                full_name: data.full_name.clone(),
                number: data.number.as_str().to_owned(),
                issuing_country: data.issuing_country.clone(),
                expiry_date: data.expiry_date.clone(),
            },
            ItemKind::Passport(data) => KindDraft::Passport {
                full_name: data.full_name.clone(),
                number: data.number.as_str().to_owned(),
                issuing_country: data.issuing_country.clone(),
                nationality: data.nationality.clone(),
                expiry_date: data.expiry_date.clone(),
            },
            ItemKind::GpgKey(data) => KindDraft::GpgKey {
                public_pem: data.public_pem.clone(),
                private_pem: data.private_pem.as_str().to_owned(),
                fingerprint: data.fingerprint.clone(),
                key_type: data.key_type.clone(),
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
            confirm_discard: false,
            urls: item
                .urls
                .iter()
                .map(|u| UrlDraft { url: u.clone(), match_mode: item.uri_match_mode(u) })
                .collect(),
            fields: item.fields.iter().map(FieldDraft::from_field).collect(),
            folder: item.folder_id.clone().unwrap_or_default(),
            expires: item
                .expires_at
                .map(|t| t.format("%Y-%m-%d").to_string())
                .unwrap_or_default(),
            reprompt: item.reprompt,
            ssh_certificate: match &item.kind {
                ItemKind::SshKey(data) => data.certificate.clone(),
                _ => String::new(),
            },
        }
    }

    /// 类型化草稿是否为空白（无任何实质内容）——`kind_tag` 切换会清空
    /// 类型化草稿，`!is_blank()` 时必须先经用户确认（Wave 8 防误清）。
    pub fn kind_draft_is_blank(&self) -> bool {
        match &self.kind_draft {
            KindDraft::Login { app_hint } => app_hint.trim().is_empty(),
            KindDraft::Card {
                cardholder,
                number,
                brand,
                expiry_month,
                expiry_year,
                cvv,
                from_month,
                from_year,
            } => all_blank(&[cardholder, number, brand, expiry_month, expiry_year, cvv, from_month, from_year]),
            KindDraft::Identity {
                full_name,
                email,
                phone,
                address,
                document,
                title,
                middle_name,
                last_name,
                company,
                ssn,
                username,
                passport_number,
                license_number,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
            } => all_blank(&[
                full_name,
                email,
                phone,
                address,
                document,
                title,
                middle_name,
                last_name,
                company,
                ssn,
                username,
                passport_number,
                license_number,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
            ]),
            KindDraft::Note => true,
            KindDraft::SshKey { public_key, private_key, fingerprint, comment, .. } => {
                // key_type 有默认值（ssh-ed25519），不视为「有数据」；
                // 证书独立承载，同样参与空白判定。
                all_blank(&[public_key, private_key, fingerprint, comment])
                    && self.ssh_certificate.trim().is_empty()
            }
            KindDraft::Env { vars } => vars.trim().is_empty(),
            KindDraft::BankAccount {
                bank_name,
                account_type,
                account_number,
                routing_number,
                expiry,
            } => all_blank(&[bank_name, account_type, account_number, routing_number, expiry]),
            KindDraft::DriversLicense {
                full_name,
                number,
                issuing_country,
                expiry_date,
            } => all_blank(&[full_name, number, issuing_country, expiry_date]),
            KindDraft::Passport {
                full_name,
                number,
                issuing_country,
                nationality,
                expiry_date,
            } => all_blank(&[full_name, number, issuing_country, nationality, expiry_date]),
            KindDraft::GpgKey { public_pem, private_pem, fingerprint, key_type } => {
                all_blank(&[public_pem, private_pem, fingerprint, key_type])
            }
        }
    }

    /// 把草稿**合并**进既有条目（编辑提交路径）。
    ///
    /// 草稿外数据原样保留：`id` / `account_id` / `created_at` / `deleted(_at)` /
    /// `archived_at` / `attachments`。改密时旧密码压入 `password_history`
    /// （P1-2）；`urls` / `uri_match_modes` / `fields` / `folder` / `expires` /
    /// `reprompt` 由草稿整表重建（`from_item` 预填，见各字段文档）；TOTP 只
    /// 编辑 secret 文本，既有参数保留，清空不删配置（防误清）。
    pub fn merge_into(&self, item: &mut VaultItem, now: chrono::DateTime<chrono::Utc>) {
        item.name = self.name.trim().to_owned();
        item.username = self.username.clone();
        if self.password != item.password.as_str() {
            // 旧密码入历史（空 / 与当前相同自动跳过，封顶 20）。
            item.push_password_history(item.password.clone(), now);
            item.password = SecretString::new(self.password.clone());
            item.password_changed_at = Some(now);
        }
        let (urls, modes) = urls_and_modes(&self.urls);
        item.urls = urls;
        item.uri_match_modes = modes;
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
                None => item.totp = Some(TotpConfig { secret, ..Default::default() }),
            }
        }
        item.notes = self.notes.clone();
        item.tags = parse_tags(&self.tags);
        item.favorite = self.favorite;
        item.kind = self.kind_from_draft();
        item.fields = self.fields.iter().map(FieldDraft::to_field).collect();
        item.folder_id = (!self.folder.is_empty()).then(|| self.folder.clone());
        // 过期往返零漂移：同日保留原精确时刻（防未编辑重写归一）。
        let parsed = parse_expiry(&self.expires);
        item.expires_at = match (parsed, item.expires_at) {
            (Some(new), Some(old)) if new.date_naive() == old.date_naive() => Some(old),
            (new, _) => new,
        };
        item.reprompt = self.reprompt;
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
        let kind = self.kind_from_draft();
        let (urls, modes) = urls_and_modes(&self.urls);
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
            tags: parse_tags(&self.tags),
            fields: self.fields.iter().map(FieldDraft::to_field).collect(),
            attachments: Vec::new(),
            kind,
            folder_id: (!self.folder.is_empty()).then(|| self.folder.clone()),
            favorite: self.favorite,
            deleted: false,
            deleted_at: None,
            expires_at: parse_expiry(&self.expires),
            password_changed_at: Some(created_at),
            created_at,
            updated_at: chrono::Utc::now(),
            reprompt: self.reprompt,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: modes,
            custom_icon: None,
        }
    }

    /// 类型化草稿 → 领域载荷（`to_item` 新建与 `merge_into` 更新共用）。
    fn kind_from_draft(&self) -> ItemKind {
        match &self.kind_draft {
            KindDraft::Login { app_hint } => ItemKind::Login(LoginData { app_hint: app_hint.clone() }),
            KindDraft::Card {
                cardholder,
                number,
                brand,
                expiry_month,
                expiry_year,
                cvv,
                from_month,
                from_year,
            } => ItemKind::Card(CardData {
                cardholder: cardholder.clone(),
                number: SecretString::new(number.clone()),
                brand: brand.clone(),
                expiry_month: expiry_month.clone(),
                expiry_year: expiry_year.clone(),
                cvv: SecretString::new(cvv.clone()),
                from_month: from_month.clone(),
                from_year: from_year.clone(),
            }),
            KindDraft::Identity {
                full_name,
                email,
                phone,
                address,
                document,
                title,
                middle_name,
                last_name,
                company,
                ssn,
                username,
                passport_number,
                license_number,
                address1,
                address2,
                address3,
                city,
                state,
                postal_code,
                country,
            } => ItemKind::Identity(IdentityData {
                full_name: full_name.clone(),
                email: email.clone(),
                phone: phone.clone(),
                address: address.clone(),
                document: document.clone(),
                title: title.clone(),
                middle_name: middle_name.clone(),
                last_name: last_name.clone(),
                company: company.clone(),
                ssn: SecretString::new(ssn.clone()),
                username: username.clone(),
                passport_number: SecretString::new(passport_number.clone()),
                license_number: SecretString::new(license_number.clone()),
                address1: address1.clone(),
                address2: address2.clone(),
                address3: address3.clone(),
                city: city.clone(),
                state: state.clone(),
                postal_code: postal_code.clone(),
                country: country.clone(),
            }),
            KindDraft::Note => ItemKind::Note,
            KindDraft::SshKey { public_key, private_key, key_type, fingerprint, comment } => {
                ItemKind::SshKey(SshKeyData {
                    public_key: public_key.clone(),
                    private_key: SecretString::new(private_key.clone()),
                    key_type: key_type.clone(),
                    fingerprint: fingerprint.clone(),
                    comment: comment.clone(),
                    certificate: self.ssh_certificate.clone(),
                })
            }
            KindDraft::BankAccount {
                bank_name,
                account_type,
                account_number,
                routing_number,
                expiry,
            } => ItemKind::BankAccount(BankAccountData {
                bank_name: bank_name.clone(),
                account_type: account_type.clone(),
                account_number: SecretString::new(account_number.clone()),
                routing_number: routing_number.clone(),
                expiry: expiry.clone(),
            }),
            KindDraft::DriversLicense {
                full_name,
                number,
                issuing_country,
                expiry_date,
            } => ItemKind::DriversLicense(DriversLicenseData {
                full_name: full_name.clone(),
                number: SecretString::new(number.clone()),
                issuing_country: issuing_country.clone(),
                expiry_date: expiry_date.clone(),
            }),
            KindDraft::Passport {
                full_name,
                number,
                issuing_country,
                nationality,
                expiry_date,
            } => ItemKind::Passport(PassportData {
                full_name: full_name.clone(),
                number: SecretString::new(number.clone()),
                issuing_country: issuing_country.clone(),
                nationality: nationality.clone(),
                expiry_date: expiry_date.clone(),
            }),
            KindDraft::GpgKey { public_pem, private_pem, fingerprint, key_type } => {
                ItemKind::GpgKey(GpgKeyData {
                    public_pem: public_pem.clone(),
                    private_pem: SecretString::new(private_pem.clone()),
                    fingerprint: fingerprint.clone(),
                    key_type: key_type.clone(),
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
}

#[path = "edit_dirty.rs"]
mod dirty;

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `edit::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "edit_tests.rs"]
mod tests;

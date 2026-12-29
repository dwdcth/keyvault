//! `edit` 单元测试（自 `edit.rs` 拆出，行数红线；`#[path]` 挂载为
//! `edit::tests`，`use super::*` 语义不变）。

    use super::*;
    use crate::views::modals_fields::FieldKindSel;
    use keyvault_core::model::{CustomField, FieldKind};
    use chrono::{DateTime, Utc};

    /// 测试固定时间戳。
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
    }

    /// 带「草稿外数据」的完整条目 fixture：自定义字段 / 附件 / 文件夹 /
    /// 过期时间 / 多 URL（含逐 URL 模式）/ 带参数 TOTP / 历史密码修改时间。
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
            fields: vec![CustomField {
                label: "自定义".to_owned(),
                value: SecretString::new("值"),
                hidden: true,
                kind: Default::default(),
            }],
            attachments: vec![keyvault_core::model::AttachmentMeta {
                id: "att-1".to_owned(),
                name: "file.bin".to_owned(),
                mime: "application/octet-stream".to_owned(),
                size_bytes: 42,
            }],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: Some("folder-9".to_owned()),
            favorite: true,
            deleted: false,
            deleted_at: None,
            expires_at: Some(ts(1_900_000_000)),
            password_changed_at: Some(ts(1_800_000_000)),
            created_at: ts(1_700_000_000),
            updated_at: ts(1_800_000_000),
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: [("https://a.example.com".to_owned(), 1u8)].into_iter().collect(),
            custom_icon: None,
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
        // 草稿外字段原样保留。
        assert_eq!(target.attachments.len(), 1);
        assert_eq!(target.created_at, ts(1_700_000_000));
        assert_eq!(target.account_id, "acc-1");
        assert!(target.favorite);
        // 密码未改 → password_changed_at 保留旧值、历史不入档。
        assert_eq!(target.password_changed_at, Some(ts(1_800_000_000)));
        assert!(target.password_history.is_empty());
        // URL / 模式 / 字段 / 文件夹 / 过期：草稿预填回写等值。
        assert_eq!(target.urls.len(), 2);
        assert_eq!(target.uri_match_mode("https://a.example.com"), Some(1));
        assert_eq!(target.fields.len(), 1);
        assert_eq!(target.fields[0].label, "自定义");
        assert_eq!(target.folder_id.as_deref(), Some("folder-9"));
        assert_eq!(target.expires_at, Some(ts(1_900_000_000)));
        // TOTP 未动 → 参数与 secret 完整保留。
        let totp = target.totp.as_ref().expect("TOTP 应保留");
        assert_eq!(totp.period, 60);
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.algorithm, keyvault_core::model::TotpAlgorithm::Sha512);
        assert_eq!(totp.issuer.as_deref(), Some("签发方"));
        assert_eq!(totp.secret.as_str(), "BASE32SECRET");
    }

    /// P1-2：改密自动压入历史（封顶 / 去重 / 空跳过语义来自
    /// `VaultItem::push_password_history`）。
    #[test]
    fn merge_advances_password_changed_at_and_pushes_history() {
        let item = rich_item();
        let mut draft = EditDraft::from_item(&item, "acc-1");
        draft.password = "全新密码".to_owned();
        draft.password_confirm = "全新密码".to_owned();
        let mut target = item.clone();
        let now = ts(1_950_000_000);
        draft.merge_into(&mut target, now);
        assert_eq!(target.password.as_str(), "全新密码");
        assert_eq!(target.password_changed_at, Some(now));
        assert_eq!(target.password_history.len(), 1);
        assert_eq!(target.password_history[0].password.as_str(), "原密码");
        assert_eq!(target.password_history[0].changed_at, now);
        // 再合并一次相同密码：不重复入档。
        draft.merge_into(&mut target, ts(1_960_000_000));
        assert_eq!(target.password_history.len(), 1);
    }

    /// P1-1：URL 整表重建（去重保序 + 模式同步 + 删除同步）。
    #[test]
    fn merge_rebuilds_urls_and_match_modes() {
        let item = rich_item();
        let mut draft = EditDraft::from_item(&item, "acc-1");
        draft.urls = vec![
            UrlDraft { url: "https://login.example.com".to_owned(), match_mode: Some(3) },
            UrlDraft { url: "https://a.example.com".to_owned(), match_mode: None },
            UrlDraft { url: "  ".to_owned(), match_mode: Some(2) },
            UrlDraft { url: "https://dup.com".to_owned(), match_mode: None },
            UrlDraft { url: "https://dup.com".to_owned(), match_mode: Some(4) },
        ];
        let mut target = item.clone();
        draft.merge_into(&mut target, ts(1_950_000_000));
        assert_eq!(
            target.urls,
            vec![
                "https://login.example.com".to_owned(),
                "https://a.example.com".to_owned(),
                "https://dup.com".to_owned(),
            ]
        );
        assert_eq!(target.uri_match_mode("https://login.example.com"), Some(3));
        assert_eq!(target.uri_match_mode("https://dup.com"), Some(4));
        // b.example.com 已从草稿移除 → 模式表随之清空该键。
        assert_eq!(target.uri_match_mode("https://b.example.com"), None);
        assert!(target.uri_match_mode("https://a.example.com").is_none());
    }

    /// P0-3：自定义字段草稿往返（Text / Hidden / Boolean / Linked）。
    #[test]
    fn field_draft_roundtrip_all_kinds() {
        let drafts = vec![
            FieldDraft {
                label: "文本".to_owned(),
                value: "v1".to_owned(),
                boolean: false,
                kind: FieldKindSel::Text,
                linked: 1,
            },
            FieldDraft {
                label: "隐藏".to_owned(),
                value: "sec".to_owned(),
                boolean: false,
                kind: FieldKindSel::Hidden,
                linked: 1,
            },
            FieldDraft {
                label: "布尔".to_owned(),
                value: String::new(),
                boolean: true,
                kind: FieldKindSel::Boolean,
                linked: 1,
            },
            FieldDraft {
                label: "链接".to_owned(),
                value: String::new(),
                boolean: false,
                kind: FieldKindSel::Linked,
                linked: 2,
            },
        ];
        for d in &drafts {
            let field = d.to_field();
            let back = FieldDraft::from_field(&field);
            assert_eq!(&back, d, "「{}」应无损往返", d.label);
        }
        // Linked 目标保真 + hidden 语义归一。
        let linked = drafts[3].to_field();
        assert_eq!(linked.kind, FieldKind::Linked(2));
        let hidden = drafts[1].to_field();
        assert_eq!(hidden.effective_kind(), FieldKind::Hidden);
        let boolean = drafts[2].to_field();
        assert_eq!(boolean.value.as_str(), "true");
    }

    /// P1-6 / P1-3：文件夹、过期日期与 reprompt 的合并语义。
    #[test]
    fn merge_folder_expires_reprompt() {
        let item = rich_item();
        let mut draft = EditDraft::from_item(&item, "acc-1");
        draft.folder = "folder-2".to_owned();
        draft.expires = "2030-06-15".to_owned();
        draft.reprompt = true;
        let mut target = item.clone();
        draft.merge_into(&mut target, ts(1_950_000_000));
        assert_eq!(target.folder_id.as_deref(), Some("folder-2"));
        assert_eq!(
            target.expires_at,
            chrono::NaiveDate::from_ymd_opt(2030, 6, 15)
                .unwrap()
                .and_hms_opt(23, 59, 59)
                .map(|dt| dt.and_utc())
        );
        assert!(target.reprompt);
        // 清空：文件夹 / 过期复位；非法日期 → None（UI 已拦截，这里兜底）。
        let mut clear = EditDraft::from_item(&item, "acc-1");
        clear.folder.clear();
        clear.expires = "2026/13/99".to_owned();
        clear.reprompt = false;
        let mut target2 = item.clone();
        clear.merge_into(&mut target2, ts(1_950_000_000));
        assert_eq!(target2.folder_id, None);
        assert_eq!(target2.expires_at, None);
        assert!(!target2.reprompt);
    }

    /// P1-5：4 个新类型的编辑往返（from_item → 改值 → merge 落库）。
    #[test]
    fn new_kind_drafts_roundtrip() {
        /// 测试用例四元组（类型名 / 基准载荷 / 期望载荷（含编辑）/ 草稿改写器）。
        type KindCase<'a> =
            (&'a str, ItemKind, Box<dyn Fn(&mut EditDraft) -> ItemKind>);
        let cases: Vec<KindCase> = vec![
            (
                "银行账户",
                ItemKind::BankAccount(BankAccountData {
                    bank_name: "工商银行".to_owned(),
                    account_type: "储蓄".to_owned(),
                    account_number: SecretString::new("6222-0000"),
                    routing_number: "SWIFT-ICBK".to_owned(),
                    expiry: "2030/12".to_owned(),
                }),
                Box::new(|d: &mut EditDraft| {
                    if let KindDraft::BankAccount { bank_name, .. } = &mut d.kind_draft {
                        bank_name.push_str("（工资）");
                    }
                    ItemKind::BankAccount(BankAccountData {
                        bank_name: "工商银行（工资）".to_owned(),
                        account_type: "储蓄".to_owned(),
                        account_number: SecretString::new("6222-0000"),
                        routing_number: "SWIFT-ICBK".to_owned(),
                        expiry: "2030/12".to_owned(),
                    })
                }),
            ),
            (
                "驾照",
                ItemKind::DriversLicense(DriversLicenseData {
                    full_name: "张三".to_owned(),
                    number: SecretString::new("3201-9999"),
                    issuing_country: "CN".to_owned(),
                    expiry_date: "2031-01-01".to_owned(),
                }),
                Box::new(|d: &mut EditDraft| {
                    if let KindDraft::DriversLicense { number, .. } = &mut d.kind_draft {
                        *number = "3201-8888".to_owned();
                    }
                    ItemKind::DriversLicense(DriversLicenseData {
                        full_name: "张三".to_owned(),
                        number: SecretString::new("3201-8888"),
                        issuing_country: "CN".to_owned(),
                        expiry_date: "2031-01-01".to_owned(),
                    })
                }),
            ),
            (
                "护照",
                ItemKind::Passport(PassportData {
                    full_name: "张三".to_owned(),
                    number: SecretString::new("E12345678"),
                    issuing_country: "CN".to_owned(),
                    nationality: "中国".to_owned(),
                    expiry_date: "2032-05-20".to_owned(),
                }),
                Box::new(|d: &mut EditDraft| {
                    if let KindDraft::Passport { nationality, .. } = &mut d.kind_draft {
                        *nationality = "CHINESE".to_owned();
                    }
                    ItemKind::Passport(PassportData {
                        full_name: "张三".to_owned(),
                        number: SecretString::new("E12345678"),
                        issuing_country: "CN".to_owned(),
                        nationality: "CHINESE".to_owned(),
                        expiry_date: "2032-05-20".to_owned(),
                    })
                }),
            ),
            (
                "GPG",
                ItemKind::GpgKey(GpgKeyData {
                    public_pem: "-----BEGIN PGP PUBLIC KEY BLOCK-----".to_owned(),
                    private_pem: SecretString::new("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
                    fingerprint: "ABCD".repeat(10),
                    key_type: "EdDSA-25519".to_owned(),
                }),
                Box::new(|d: &mut EditDraft| {
                    if let KindDraft::GpgKey { key_type, .. } = &mut d.kind_draft {
                        *key_type = "RSA-4096".to_owned();
                    }
                    ItemKind::GpgKey(GpgKeyData {
                        public_pem: "-----BEGIN PGP PUBLIC KEY BLOCK-----".to_owned(),
                        private_pem: SecretString::new("-----BEGIN PGP PRIVATE KEY BLOCK-----"),
                        fingerprint: "ABCD".repeat(10),
                        key_type: "RSA-4096".to_owned(),
                    })
                }),
            ),
        ];
        for (name, kind, edit) in cases {
            let mut item = rich_item();
            item.kind = kind;
            let mut draft = EditDraft::from_item(&item, "acc-1");
            assert!(!draft.kind_draft_is_blank(), "{name} 载荷应视为非空白");
            let expected = edit(&mut draft);
            let mut target = rich_item();
            target.kind = item.kind.clone();
            draft.merge_into(&mut target, ts(1_950_000_000));
            assert_eq!(target.kind, expected, "{name} 编辑后载荷应等于期望");
        }
    }

    /// TOTP secret 变化时保留既有参数；草稿清空时保留原配置整体。
    #[test]
    fn merge_totp_params_survive_secret_change_and_clear() {
        let item = rich_item();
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
        // SSH：key_type 默认值不算数据；证书算。
        let mut ssh = EditDraft::blank_with(String::new(), ItemKindTag::SshKey);
        assert!(ssh.kind_draft_is_blank());
        ssh.ssh_certificate = "ssh-ed25519-cert".to_owned();
        assert!(!ssh.kind_draft_is_blank());
        // 新类型：blank_with 产出空白。
        for tag in [
            ItemKindTag::BankAccount,
            ItemKindTag::DriversLicense,
            ItemKindTag::Passport,
            ItemKindTag::GpgKey,
        ] {
            assert!(
                EditDraft::blank_with(String::new(), tag).kind_draft_is_blank(),
                "{tag:?} 空白草稿应判定为空白"
            );
        }
    }

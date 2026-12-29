//! 演示保险库数据：贴近真实场景的中英文混排条目，供首启引导与离屏视觉验收使用。

use keyvault_core::model::{
    Account, AccountKind, AttachmentMeta, CardData, CustomField, EnvData, EnvVar, Folder,
    IdentityData, ItemKind, LoginData, SecretString, SendItem, SshKeyData, TotpAlgorithm,
    TotpConfig, Vault, VaultItem,
};

/// 演示主密码。
pub const DEMO_PASSWORD: &str = "demo-password-123456";

/// 演示 TOTP Base32 密钥（RFC 6238 附录 B 同款 20 字节秘密的 Base32 编码）。
const DEMO_TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// 构建演示保险库（三个账户 + 文件夹 + 各类条目 + 发送草稿）。
pub fn demo_vault() -> Vault {
    let now = chrono::Utc::now();
    let account_local = Account {
        id: Vault::new_uuid(),
        label: "本地保险库".to_owned(),
        kind: AccountKind::Local,
        color_seed: 0x3B63D6,
        locked: false,
        created_at: now,
        updated_at: now,
        last_sync_at: None,
    };
    let account_bw = Account {
        id: Vault::new_uuid(),
        label: "Vaultwarden · 个人".to_owned(),
        kind: AccountKind::Bitwarden {
            server_url: "https://vault.example.net".to_owned(),
            email: "banshan@example.net".to_owned(),
        },
        color_seed: 0x0D9488,
        locked: false,
        created_at: now,
        updated_at: now,
        last_sync_at: Some(now),
    };
    let local_id = account_local.id.clone();
    let bw_id = account_bw.id.clone();

    let folders = vec![
        Folder {
            id: Vault::new_uuid(),
            name: "工作".to_owned(),
            parent_id: None,
        },
        Folder {
            id: Vault::new_uuid(),
            name: "个人".to_owned(),
            parent_id: None,
        },
        Folder {
            id: Vault::new_uuid(),
            name: "开发".to_owned(),
            parent_id: None,
        },
    ];
    let folder_work = Some(folders[0].id.clone());
    let folder_dev = Some(folders[2].id.clone());

    let totp = Some(TotpConfig {
        algorithm: TotpAlgorithm::Sha1,
        digits: 6,
        period: 30,
        secret: SecretString::new(DEMO_TOTP_SECRET),
        issuer: Some("GitHub".to_owned()),
        account_name: Some("banshan@example.net".to_owned()),
    });

    let item = |name: &str,
                username: &str,
                password: &str,
                url: &str,
                tags: &[&str],
                favorite: bool,
                kind: ItemKind,
                folder: Option<String>,
                account: &str,
                days_ago: i64| {
        let at = now - chrono::Duration::days(days_ago);
        VaultItem {
            id: Vault::new_uuid(),
            account_id: account.to_owned(),
            name: name.to_owned(),
            username: username.to_owned(),
            password: SecretString::new(password),
            urls: if !url.is_empty() { vec![url.to_owned()] } else { Default::default() },
            totp: None,
            notes: String::new(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind,
            folder_id: folder,
            favorite,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: Some(at),
            created_at: at,
            updated_at: now - chrono::Duration::hours(days_ago * 3),
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    };

    let mut login_github = item(
        "GitHub",
        "banshan",
        "v9Xk-2mPz!Qw7#Rt4Ls",
        "https://github.com",
        &["代码", "工作"],
        true,
        ItemKind::Login(LoginData::default()),
        folder_work.clone(),
        &local_id,
        120,
    );
    login_github.totp = totp;

    let login_weak = item(
        "公司旧 OA 系统（内网）",
        "zhangbanshan",
        "12345678",
        "http://oa.internal.corp.cn",
        &["工作"],
        false,
        ItemKind::Login(LoginData::default()),
        folder_work.clone(),
        &local_id,
        400,
    );

    let login_dup = item(
        "测试环境控制台",
        "banshan",
        "v9Xk-2mPz!Qw7#Rt4Ls",
        "https://staging.example.net",
        &["开发"],
        false,
        ItemKind::Login(LoginData::default()),
        folder_dev.clone(),
        &local_id,
        45,
    );

    let login_bw = item(
        "Vaultwarden 管理台",
        "admin@example.net",
        "Hj8$wR3xLm9@Pq2!",
        "https://vault.example.net/admin",
        &["基础设施"],
        true,
        ItemKind::Login(LoginData::default()),
        None,
        &bw_id,
        20,
    );
    let login_bw = login_bw;

    let card = item(
        "招商银行信用卡",
        "Banshan Zhang",
        "6222 0212 3456 7890",
        "",
        &["个人", "金融"],
        false,
        ItemKind::Card(CardData {
            cardholder: "Zhang Banshan".to_owned(),
            number: SecretString::new("6222021234567890"),
            brand: "招商银行".to_owned(),
            expiry_month: "08".to_owned(),
            expiry_year: "2029".to_owned(),
            cvv: SecretString::new("321"),
        from_month: String::new(),
        from_year: String::new(),
        }),
        Some(folders[1].id.clone()),
        &local_id,
        260,
    );

    let identity = item(
        "个人身份（常用）",
        "Banshan",
        "",
        "",
        &["个人"],
        false,
        ItemKind::Identity(IdentityData {
            full_name: "张半山".to_owned(),
            email: "banshan@example.net".to_owned(),
            phone: "+86 138 0000 0000".to_owned(),
            address: "上海市徐汇区漕河泾开发区某路 88 弄 3 号 502 室".to_owned(),
            document: "310104199001011234".to_owned(),
        title: String::new(),
        middle_name: String::new(),
        last_name: String::new(),
        company: String::new(),
        ssn: Default::default(),
        username: String::new(),
        passport_number: Default::default(),
        license_number: Default::default(),
        address1: String::new(),
        address2: String::new(),
        address3: String::new(),
        city: String::new(),
        state: String::new(),
        postal_code: String::new(),
        country: String::new(),
        }),
        Some(folders[1].id.clone()),
        &local_id,
        500,
    );

    let note = item(
        "服务器灾备流程笔记",
        "",
        "",
        "",
        &["运维"],
        false,
        ItemKind::Note,
        folder_dev,
        &local_id,
        90,
    );

    let ssh = item(
        "开发机 SSH 密钥（Ed25519）",
        "banshan@devbox01",
        "",
        "",
        &["开发", "密钥"],
        true,
        ItemKind::SshKey(SshKeyData {
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH9kExampleExampleExampleExaBanshan \
                         banshan@devbox01"
                .to_owned(),
            private_key: SecretString::new(
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA...\n-----END OPENSSH PRIVATE KEY-----\n",
            ),
            key_type: "ssh-ed25519".to_owned(),
            fingerprint: "SHA256:ExampleExampleExampleExampleExampleExampleExaBANs".to_owned(),
            comment: "banshan@devbox01".to_owned(),
        certificate: String::new(),
        }),
        None,
        &local_id,
        30,
    );

    let env = item(
        "生产环境变量组（prod）",
        "app",
        "",
        "",
        &["开发", "基础设施"],
        false,
        ItemKind::Env(EnvData {
            variables: vec![
                EnvVar {
                    key: "DATABASE_URL".to_owned(),
                    value: SecretString::new("postgres://prod:9fJ2kL@db.internal:5432/app"),
                },
                EnvVar {
                    key: "REDIS_URL".to_owned(),
                    value: SecretString::new("redis://cache.internal:6379/0"),
                },
                EnvVar {
                    key: "SMTP_PASSWORD".to_owned(),
                    value: SecretString::new("Vx93mQ!pLw2"),
                },
            ],
        }),
        None,
        &local_id,
        15,
    );

    let deleted = VaultItem {
        deleted: true,
        deleted_at: Some(now - chrono::Duration::days(3)),
        ..item(
            "已弃用的旧路由器后台",
            "admin",
            "admin123456",
            "http://192.168.1.1",
            &["个人"],
            false,
            ItemKind::Login(LoginData::default()),
            None,
            &local_id,
            700,
        )
    };

    // 附带附件的条目。
    let login_with_attach = VaultItem {
        attachments: vec![AttachmentMeta {
            id: Vault::new_uuid(),
            name: "恢复码-recovery-codes.txt".to_owned(),
            mime: "text/plain".to_owned(),
            size_bytes: 28_240,
        }],
        notes: "双因素恢复码已下载，存于附件；纸质备份在保险柜。".to_owned(),
        ..item(
            "Microsoft 账户",
            "banshan@outlook.com",
            "Tr0ub4dor&3-Amp!",
            "https://account.microsoft.com",
            &["个人", "重要"],
            true,
            ItemKind::Login(LoginData::default()),
            Some(folders[1].id.clone()),
            &local_id,
            80,
        )
    };

    let mut login_no_tfa = item(
        "某某云服务商控制台",
        "banshan@example.net",
        "Kk8#2mPx9!Qw",
        "https://console.cloud-example.cn",
        &["工作"],
        false,
        ItemKind::Login(LoginData::default()),
        folder_work,
        &local_id,
        60,
    );
    login_no_tfa.notes = "重要：这个服务支持 2FA 但当前条目未配置 TOTP。".to_owned();
    login_no_tfa.totp = None;

    let sends = vec![SendItem {
        id: Vault::new_uuid(),
        name: "分享给同事的临时 Wi-Fi 密码".to_owned(),
        text: SecretString::new("Hotel-Guest-2026-Abc"),
        mime: "text/plain".to_owned(),
        notes: "24 小时有效，请阅后即焚".to_owned(),
        password: Some(SecretString::new("read-once")),
        max_accesses: Some(3),
        accessed: 1,
        expires_at: Some(now + chrono::Duration::hours(24)),
        created_at: now,
        disabled: false,
    }];

    Vault {
        accounts: vec![account_local, account_bw],
        folders,
        items: vec![
            login_github,
            login_bw,
            login_with_attach,
            login_dup,
            login_weak,
            login_no_tfa,
            card,
            identity,
            note,
            ssh,
            env,
            deleted,
        ],
        sends,
        sync_state: Default::default(),
        passkeys: Vec::new(),
        gen_history: Vec::new(),
        resource_key: None,
    }
}

/// 演示自定义字段（部分视图使用）。
#[allow(dead_code)]
pub fn demo_custom_fields() -> Vec<CustomField> {
    vec![
        CustomField {
            label: "客户编号".to_owned(),
            value: SecretString::new("C-20260918-0042"),
            hidden: false,
        kind: Default::default(),
        },
        CustomField {
            label: "API Token（隐藏）".to_owned(),
            value: SecretString::new("ghp_16charactertok3n"),
            hidden: true,
        kind: Default::default(),
        },
    ]
}
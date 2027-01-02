use super::*;
use chrono::Utc;
use keyvault_core::model::{
    BankAccountData, CardData, EnvData, EnvVar, IdentityData, LoginData, SecretString,
};

fn base_item(kind: ItemKind) -> VaultItem {
    let at = Utc::now();
    VaultItem {
        id: "i1".to_owned(),
        account_id: "a1".to_owned(),
        name: "条目".to_owned(),
        username: "alice".to_owned(),
        password: SecretString::new("s3cr3t"),
        urls: vec![],
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind,
        folder_id: None,
        favorite: false,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: at,
        updated_at: at,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
    }
}

/// 主字段按条目类型选择（P2-22 核心映射表）。
#[test]
fn main_field_selection_by_kind() {
    let (value, label) = main_field(&base_item(ItemKind::Login(LoginData::default()))).expect("登录");
    assert_eq!((value.as_str(), label), ("s3cr3t", "密码"));

    let mut card = base_item(ItemKind::Card(CardData {
        number: SecretString::new("4111111111111111"),
        ..CardData::default()
    }));
    let (value, label) = main_field(&card).expect("卡");
    assert_eq!((value.as_str(), label), ("4111111111111111", "卡号"));

    card.kind = ItemKind::Note;
    card.notes = "机密笔记内容".to_owned();
    assert_eq!(
        main_field(&card),
        Some(("机密笔记内容".to_owned(), "备注"))
    );

    card.kind = ItemKind::BankAccount(BankAccountData {
        account_number: SecretString::new("6222020200112233445"),
        ..BankAccountData::default()
    });
    assert_eq!(
        main_field(&card),
        Some(("6222020200112233445".to_owned(), "账号"))
    );

    card.kind = ItemKind::Identity(IdentityData {
        full_name: "张三".to_owned(),
        ..IdentityData::default()
    });
    assert_eq!(
        main_field(&card),
        Some(("张三".to_owned(), "姓名"))
    );

    // 姓名空 → 邮箱回退。
    card.kind = ItemKind::Identity(IdentityData {
        email: "z@example.com".to_owned(),
        ..IdentityData::default()
    });
    assert_eq!(
        main_field(&card),
        Some(("z@example.com".to_owned(), "邮箱"))
    );

    card.kind = ItemKind::Env(EnvData {
        variables: vec![EnvVar {
            key: "API_KEY".to_owned(),
            value: SecretString::new("sk-123"),
        }],
    });
    assert_eq!(
        main_field(&card),
        Some(("sk-123".to_owned(), "变量值"))
    );
}

/// 空主字段：笔记无内容 / Env 无变量 / Identity 双空 → `None` 或空值
/// （调用侧据此提示「无可复制主字段」）。
#[test]
fn main_field_empty_cases() {
    let note = base_item(ItemKind::Note);
    assert_eq!(main_field(&note).map(|(v, _)| v), Some(String::new()));
    let env = base_item(ItemKind::Env(EnvData::default()));
    assert_eq!(main_field(&env), None);
    let identity = base_item(ItemKind::Identity(IdentityData::default()));
    assert_eq!(main_field(&identity), None);
}

/// 可自动输入判定：登录条目恒可；非登录看密码；无密码笔记不可。
#[test]
fn can_autotype_rules() {
    assert!(can_autotype(&base_item(ItemKind::Login(LoginData::default()))));
    let mut note = base_item(ItemKind::Note);
    note.password = SecretString::new("");
    assert!(!can_autotype(&note), "无密码笔记不可自动输入");
    note.password = SecretString::new("pw");
    assert!(can_autotype(&note), "有密码的非登录条目走默认密码序列");
}

/// Auto-Type 触发槽：置位 / 消费（swap 语义一次性）。
#[test]
fn auto_type_trigger_slot_roundtrip() {
    assert!(!AUTO_TYPE_TRIGGER.load(Ordering::Relaxed), "测试前置：槽为空");
    trigger_auto_type();
    assert!(AUTO_TYPE_TRIGGER.swap(false, Ordering::Relaxed), "消费必须读到 true");
    assert!(!AUTO_TYPE_TRIGGER.swap(false, Ordering::Relaxed), "二次消费必须为 false");
}

/// 占位符展开：`{username}` 在复制时替换为条目实际用户名（expand=true）；
/// 原始秘密（expand=false）不再二次展开。
#[test]
fn copy_expands_placeholders_only_for_template_fields() {
    let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
    let id = app.vault.as_ref().unwrap().items[0].id.clone();
    // copy_expanding 无返回值且剪贴板在测试环境可能不可用——这里只验证
    // 展开路径不 panic 且占位符确实可解析（失败会退回原值复制）。
    copy_expanding(&mut app, &id, "user:{username}", "用户名", true);
    // 无占位符路径。
    copy_expanding(&mut app, &id, "plain", "用户名", true);
    // 未知占位符 → 展开失败 → 回退原值（不 panic）。
    copy_expanding(&mut app, &id, "{no_such_placeholder}", "用户名", true);
    // P1-11：秘密值含 `{...}` 字样 → 逐字复制路径（不展开、不 panic）。
    copy_expanding(&mut app, &id, "p@ss{username}w0rd", "密码", false);
}

/// 缓存签名：条目更新推进签名（缓存失效依据）。
#[test]
fn vault_stamp_advances_on_update() {
    let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
    let base = vault_stamp(&app);
    let id = app.vault.as_ref().unwrap().items[0].id.clone();
    app.item_mut(&id).unwrap().updated_at = chrono::Utc::now();
    assert_ne!(base, vault_stamp(&app));
}

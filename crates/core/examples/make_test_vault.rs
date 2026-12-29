//! 开发工具：无头创建测试保险库（keyvaultd 内存实测 / 手工联调用，Wave 5）。
//!
//! 用法：`cargo run -p keyvault-core --example make_test_vault -- <vault.kvlt> [password]`
//!
//! 造出的库含 1 个本地账户 + 3 条目（带 TOTP 的 GitHub 登录、中文银行登录、
//! 安全笔记），KDF 用 `crypto::ARGON2_DEFAULT`。

use std::path::Path;

use chrono::{DateTime, Utc};
use keyvault_core::model::{
    Account, AccountKind, ItemKind, LoginData, SecretString, TotpConfig, Vault, VaultItem,
};
use keyvault_core::store;

/// 全字段显式的基准条目（三个条目经 struct-update 覆写差异化字段）。
fn base_item(account_id: &str, now: DateTime<Utc>) -> VaultItem {
    VaultItem {
        id: Vault::new_uuid(),
        account_id: account_id.to_owned(),
        name: String::new(),
        username: String::new(),
        password: SecretString::new(""),
        urls: Vec::new(),
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: ItemKind::Login(LoginData::default()),
        folder_id: None,
        favorite: false,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: now,
        updated_at: now,
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().unwrap_or_else(|| "vault.kvlt".to_owned());
    let password = args.next().unwrap_or_else(|| "test-password-123".to_owned());
    let now = chrono::Utc::now();
    let account_id = Vault::new_uuid();

    let mut vault = Vault::default();
    vault.accounts.push(Account {
        id: account_id.clone(),
        label: "本地保险库".to_owned(),
        kind: AccountKind::Local,
        color_seed: 0x3B63D6,
        locked: false,
        created_at: now,
        updated_at: now,
        last_sync_at: None,
    });
    vault.items.push(VaultItem {
        name: "GitHub".to_owned(),
        username: "banshan@example.com".to_owned(),
        password: SecretString::new("gh-S3cret-密码-993"),
        urls: vec!["https://github.com/login".to_owned()],
        totp: Some(TotpConfig {
            secret: SecretString::new("JBSWY3DPEHPK3PXP"),
            issuer: Some("GitHub".to_owned()),
            account_name: Some("banshan@example.com".to_owned()),
            ..TotpConfig::default()
        }),
        notes: "开发账号".to_owned(),
        tags: vec!["dev".to_owned()],
        favorite: true,
        ..base_item(&account_id, now)
    });
    vault.items.push(VaultItem {
        name: "招商银行".to_owned(),
        username: "6225880130000000".to_owned(),
        password: SecretString::new("中文测试-银行卡密码"),
        urls: vec!["https://www.cmbchina.com".to_owned()],
        notes: "常用卡".to_owned(),
        ..base_item(&account_id, now)
    });
    vault.items.push(VaultItem {
        name: "服务器恢复码".to_owned(),
        password: SecretString::new("note-secret"),
        notes: "纯文本安全笔记条目".to_owned(),
        kind: ItemKind::Note,
        ..base_item(&account_id, now)
    });

    store::create(Path::new(&path), &password, &vault).expect("创建保险库失败");
    println!(
        "已创建测试保险库 {}（账户 1 / 条目 {}，主密码 {}）",
        path,
        vault.items.len(),
        password
    );
}

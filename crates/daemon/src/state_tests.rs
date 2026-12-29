//! `daemon::state` 单元测试（拆分自 `state.rs` 以控行数红线）。
use super::*;
use keyvault_browser_bridge::passkeys::PasskeysPayload;
use keyvault_core::config::BackupConfig;
use keyvault_core::model::{Account, AccountKind, Vault};

/// 最小可解锁保险库（一个本地账户，零条目）。
fn minimal_vault() -> Vault {
    let now = Utc::now();
    Vault {
        accounts: vec![Account {
            id: "acct-local".to_owned(),
            label: "本地保险库".to_owned(),
            kind: AccountKind::Local,
            color_seed: 7,
            locked: false,
            created_at: now,
            updated_at: now,
            last_sync_at: None,
        }],
        folders: Vec::new(),
        items: Vec::new(),
        sends: Vec::new(),
        sync_state: Default::default(),
        passkeys: Vec::new(),
        gen_history: Vec::new(),
        resource_key: None,
    }
}

/// 注册请求载荷（example.com / alice）。
fn register_payload() -> PasskeysPayload {
    PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        user_name: Some("alice".to_owned()),
        ..PasskeysPayload::default()
    }
}

/// 断言请求载荷（credential_ids 空 = 该 RP 首条）。
fn get_payload() -> PasskeysPayload {
    PasskeysPayload {
        url: Some("https://example.com".to_owned()),
        rp_id: Some("example.com".to_owned()),
        ..PasskeysPayload::default()
    }
}

/// 临时目录里建一个最小保险库并返回路径。
fn make_vault(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("passkeys.kvlt");
    store::create(&path, "pw", &minimal_vault()).expect("建库失败");
    path
}

#[test]
fn passkeys_register_get_and_persistence() {
    let dir = tempfile::tempdir().expect("tempdir 失败");
    let path = make_vault(dir.path());
    let state = DaemonState::new(&path, 15, BackupConfig::default()).expect("状态构建失败");

    // 未解锁：register / get 均拒绝且文案为协议契约的 "Database not opened"。
    assert_eq!(
        state.passkeys_register(&register_payload()).unwrap_err(),
        "Database not opened"
    );
    assert_eq!(
        state.passkeys_get(&get_payload()).unwrap_err(),
        "Database not opened"
    );

    // 解锁后注册成功。
    state.unlock("pw").expect("解锁失败");
    let reg = state.passkeys_register(&register_payload()).expect("注册失败");
    assert!(!reg.credential_id.is_empty());
    assert!(reg.attestation_object.is_some());
    assert!(reg.client_data_json.is_some());

    // 断言成功且 sign_count 逐次递增（1 → 2）。
    let got1 = state.passkeys_get(&get_payload()).expect("断言 1 失败");
    assert_eq!(got1.sign_count, Some(1));
    assert!(got1.signature.is_some());
    let got2 = state.passkeys_get(&get_payload()).expect("断言 2 失败");
    assert_eq!(got2.sign_count, Some(2));

    // 持久化：重开保险库文件解锁后仍能看到该 passkey。
    drop(state);
    let vault = store::open(&path)
        .expect("重开保险库失败")
        .unlock("pw")
        .expect("二次解锁失败");
    assert_eq!(vault.passkeys.len(), 1);
    assert_eq!(vault.passkeys[0].rp_id, "example.com");
    assert_eq!(vault.passkeys[0].user_name, "alice");
    assert_eq!(vault.passkeys[0].sign_count, 2);
}

#[test]
fn passkeys_handler_blocks_blacklisted_origin() {
    use keyvault_browser_bridge::SessionHandler;

    use crate::browser_host::DaemonBridgeHandler;
    use crate::prompt::{PromptHub, SpawnConfig};

    let dir = tempfile::tempdir().expect("tempdir 失败");
    let path = make_vault(dir.path());
    let state = std::sync::Arc::new(
        DaemonState::new(&path, 15, BackupConfig::default()).expect("状态构建失败"),
    );
    let handler = DaemonBridgeHandler::new(
        state,
        std::sync::Arc::new(PromptHub::new()),
        SpawnConfig::default(),
        vec!["https://example.com".to_owned()],
    );
    // 黑名单 origin → "Site is blocked"（先于解锁态检查）。
    let mut req = register_payload();
    req.url = Some("https://example.com/login".to_owned());
    assert_eq!(handler.passkeys_register(&req).unwrap_err(), "Site is blocked");
    assert_eq!(handler.passkeys_get(&req).unwrap_err(), "Site is blocked");
    // 非黑名单 origin → 不被黑名单拦截（此时未解锁 → Database not opened）。
    let mut ok_req = register_payload();
    ok_req.url = Some("https://other.org".to_owned());
    ok_req.rp_id = Some("other.org".to_owned());
    assert_eq!(
        handler.passkeys_register(&ok_req).unwrap_err(),
        "Database not opened"
    );
}

#[test]
fn groups_tree_and_create_new_group_roundtrip() {
    let dir = tempfile::tempdir().expect("tempdir 失败");
    let path = make_vault(dir.path());
    let state = DaemonState::new(&path, 15, BackupConfig::default()).expect("状态构建失败");
    state.unlock("pw").expect("解锁失败");

    let (name, uuid) = state.create_new_group("工作/后端").expect("建组失败");
    assert_eq!(name, "后端");
    assert!(!uuid.is_empty());

    // 幂等：重复路径返回已有 uuid。
    let (_, uuid2) = state.create_new_group("工作/后端").expect("幂等建组失败");
    assert_eq!(uuid, uuid2);

    let groups = state.database_groups().expect("分组树应存在");
    let children = groups[0]["children"].as_array().expect("children 应为数组");
    assert_eq!(children.len(), 1);
    assert_eq!(children[0]["name"], "工作");
    assert_eq!(children[0]["children"][0]["name"], "后端");
    assert_eq!(children[0]["children"][0]["uuid"], uuid);
}

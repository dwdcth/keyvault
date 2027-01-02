use super::*;
use keyvault_core::model::{ItemKind, LoginData, SecretString, VaultItem};

fn folder(id: &str, name: &str, parent: Option<&str>) -> Folder {
    Folder {
        id: id.to_owned(),
        name: name.to_owned(),
        parent_id: parent.map(str::to_owned),
    }
}

fn item(id: &str, fid: Option<&str>) -> VaultItem {
    VaultItem {
        id: id.to_owned(),
        account_id: "a".to_owned(),
        name: format!("条目{id}"),
        username: String::new(),
        password: SecretString::new("x"),
        urls: vec![],
        totp: None,
        notes: String::new(),
        tags: vec![],
        fields: vec![],
        attachments: vec![],
        kind: ItemKind::Login(LoginData::default()),
        folder_id: fid.map(str::to_owned),
        favorite: false,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
    }
}

fn vault() -> Vault {
    Vault {
        folders: vec![
            folder("f1", "工作", None),
            folder("f2", "客户", Some("f1")),
            folder("f3", "私人", None),
        ],
        items: vec![item("i1", Some("f1")), item("i2", Some("f2")), item("i3", None)],
        ..Vault::default()
    }
}

#[test]
fn flatten_orders_by_depth() {
    let rows = flatten(&vault());
    let ids: Vec<&str> = rows.iter().map(|(_, f, _)| f.id.as_str()).collect();
    assert_eq!(ids, ["f1", "f2", "f3"], "DFS 先根后子");
    assert_eq!(rows[1].0, 1, "f2 深度为 1");
    assert_eq!(rows[0].2, 1, "f1 直挂条目 1 项");
}

#[test]
fn cycle_detection() {
    let v = vault();
    assert!(would_cycle(&v, "f1", "f2"), "父级挂到自己的子文件夹 = 成环");
    assert!(would_cycle(&v, "f1", "f1"), "自指 = 成环");
    assert!(!would_cycle(&v, "f2", "f1"), "子挂回父 = 合法");
    assert!(!would_cycle(&v, "f2", ""), "挂到根 = 合法");
    assert!(!would_cycle(&v, "f1", "f3"), "平级 = 合法");
    let mut dirty = vault();
    dirty.folders[0].parent_id = Some("f2".to_owned());
    assert!(would_cycle(&dirty, "f1", "f2"));
}

#[test]
fn descendants_exclude_self() {
    let v = vault();
    assert_eq!(descendants(&v, "f1"), ["f2".to_owned()]);
    assert!(descendants(&v, "f3").is_empty());
}

#[test]
fn merge_moves_items_and_children() {
    let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
    let mut v = vault();
    v.sync_state.mappings.insert(
        "i1".to_owned(),
        keyvault_core::model::CipherMapping {
            cipher_id: "c1".to_owned(),
            revision_date: chrono::Utc::now(),
            dirty: false,
        },
    );
    app.vault = Some(v);
    merge_folder_impl(&mut app, "f1", "f3");
    let v = app.vault.as_ref().unwrap();
    assert!(v.folders.iter().all(|f| f.id != "f1"), "源文件夹已删除");
    let f2 = v.folders.iter().find(|f| f.id == "f2").unwrap();
    assert_eq!(f2.parent_id.as_deref(), Some("f3"), "子文件夹挂到目标下");
    assert_eq!(v.item("i1").unwrap().folder_id.as_deref(), Some("f3"));
    assert_eq!(v.item("i2").unwrap().folder_id.as_deref(), Some("f2"));
    assert!(v.sync_state.mappings.get("i1").is_some_and(|m| m.dirty), "迁移条目应打脏标记");
}

#[test]
fn delete_promotes_children() {
    let mut v = vault();
    let parent = v.folders.iter().find(|f| f.id == "f1").unwrap().parent_id.clone();
    for item in &mut v.items {
        if item.folder_id.as_deref() == Some("f1") {
            item.folder_id = parent.clone();
        }
    }
    for f in &mut v.folders {
        if f.parent_id.as_deref() == Some("f1") {
            f.parent_id = parent.clone();
        }
    }
    v.folders.retain(|f| f.id != "f1");
    assert!(v.item("i1").unwrap().folder_id.is_none(), "上移到根");
    assert_eq!(v.folders.iter().find(|f| f.id == "f2").unwrap().parent_id, None);
}

#[test]
fn remote_folder_id_remapped_everywhere() {
    let mut v = vault();
    assert!(apply_remote_folder_id(&mut v, "f1", "remote-uuid-1"));
    assert!(v.folders.iter().all(|f| f.id != "f1"), "本地 id 已替换");
    let f2 = v.folders.iter().find(|f| f.id == "f2").unwrap();
    assert_eq!(f2.parent_id.as_deref(), Some("remote-uuid-1"), "子文件夹 parent 改写");
    assert_eq!(v.item("i1").unwrap().folder_id.as_deref(), Some("remote-uuid-1"), "条目归属改写");
    assert!(!apply_remote_folder_id(&mut v, "f3", "f3"), "同 ID 不改写");
    assert!(!apply_remote_folder_id(&mut v, "missing", "x"), "不存在不改写");
    assert!(!apply_remote_folder_id(&mut v, "f3", ""), "空远端 ID 拒绝");
}

#[test]
fn remote_outcomes_drained_and_applied() {
    let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
    app.vault = Some(vault());
    app.vault_folder = Some("f1".to_owned());
    REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).push(RemoteDone {
        op: RemoteOp::Create,
        local_id: "f1".to_owned(),
        remote_id: Some("remote-uuid-1".to_owned()),
        error: None,
    });
    REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).push(RemoteDone {
        op: RemoteOp::Rename,
        local_id: "f3".to_owned(),
        remote_id: None,
        error: Some("network down".to_owned()),
    });
    let toasts0 = app.toasts.len();
    apply_remote_outcomes(&mut app);
    let v = app.vault.as_ref().unwrap();
    assert!(v.folders.iter().all(|f| f.id != "f1"), "本地 id 已回写远端 UUID");
    assert_eq!(app.vault_folder.as_deref(), Some("remote-uuid-1"), "当前筛选同步改写");
    assert_eq!(app.toasts.len(), toasts0 + 1, "仅失败项产生 Toast");
    assert!(REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).is_empty(), "队列已清空");
    apply_remote_outcomes(&mut app);
    assert_eq!(app.toasts.len(), toasts0 + 1);
}

#[test]
fn remote_folder_path_and_readonly_guard() {
    let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
    app.vault = Some(vault());
    assert_eq!(remote_folder_path(&app, "f2", "fallback"), "工作/客户");
    assert_eq!(remote_folder_path(&app, "f1", "fallback"), "工作");
    assert_eq!(remote_folder_path(&app, "missing", "fallback"), "fallback");

    // ReadOnly 模式下 spawn_remote_op 不应投递远端任务。
    let (tx, _rx) = std::sync::mpsc::channel();
    app.bus = Some(crate::bus::UiBus::new(tx, cpui::Waker::new(|| {})));
    let acc_id = "bw-ro".to_owned();
    app.bw_session_account = Some(acc_id.clone());
    app.bw_session = Some(keyvault_core::bitwarden::BitwardenClient::new("http://127.0.0.1:1").unwrap());
    app.vault.as_mut().unwrap().set_sync_mode(&acc_id, keyvault_core::model::SyncMode::ReadOnly);
    let before = REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).len();
    spawn_remote_op(&app, RemoteOp::Create, "f1", "工作");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let after = REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).len();
    assert_eq!(before, after, "只读模式绝不发起远端文件夹修改");
}

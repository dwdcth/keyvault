use super::*;
use crate::kdbx::import::import_kdbx_ex;
use crate::model::SecretString;
use keepass::db::fields;
use keepass::{Database, DatabaseKey};

/// 测试主密码。
const PW: &str = "同步口令-2026";
/// 测试账户 ID。
const ACCOUNT: &str = "acc-sync";

/// 把 `SystemTime` 定值写进文件的 mtime（测试确定性；需写权限句柄）。
fn force_mtime(path: &Path, secs: u64) {
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("打开文件失败");
    file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(secs))
        .expect("设置 mtime 失败");
}

/// 构造含 2 条条目（1 条在「工作」组）的手工库（无锚点，模拟外部
/// KeePass 客户端创建的文件）并落盘。
fn write_foreign_db(path: &Path) {
    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        root.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "外部条目");
            entry.set_unprotected(fields::USERNAME, "ext-user");
            entry.set_protected(fields::PASSWORD, "ext-pw");
            entry.set_unprotected(fields::URL, "https://ext.example.com");
        });
        let mut work = root.add_group();
        work.name = "工作".into();
        work.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "组内条目");
            entry.set_unprotected(fields::USERNAME, "grouped-user");
            entry.set_protected(fields::PASSWORD, "grouped-pw");
        });
    }
    let mut buffer = Vec::new();
    database
        .save(&mut buffer, DatabaseKey::new().with_password(PW))
        .expect("保存测试库失败");
    fs::write(path, &buffer).expect("写盘失败");
}

/// 用 keepass 打开文件加 1 条新条目再保存（模拟外部编辑）。
fn externally_add_entry(path: &Path, title: &str) {
    let mut file = fs::File::open(path).expect("打开失败");
    let mut database =
        Database::open(&mut file, DatabaseKey::new().with_password(PW)).expect("解析失败");
    database.root_mut().add_entry().edit(|entry| {
        entry.set_unprotected(fields::TITLE, title);
        entry.set_unprotected(fields::USERNAME, "newcomer");
        entry.set_protected(fields::PASSWORD, "new-pw");
    });
    let mut buffer = Vec::new();
    database
        .save(&mut buffer, DatabaseKey::new().with_password(PW))
        .expect("保存失败");
    fs::write(path, &buffer).expect("写盘失败");
    // 推后 mtime，确保与上次快照可区分（同秒同纳秒的极端情形）。
    force_mtime(path, 2_000_000_000);
}

// ===== 变更检测 =====

#[test]
fn detect_change_first_unchanged_and_changed() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let kdbx = dir.path().join("vault.kdbx");
    let sidecar = default_sidecar_path(&kdbx);
    fs::write(&kdbx, b"dummy").expect("写盘失败");
    force_mtime(&kdbx, 1_000_000_000);

    // 无 sidecar → First。
    assert_eq!(detect_change(&kdbx, &sidecar), FileChange::First);
    // 垃圾 sidecar → 同 First（解析失败安全降级）。
    fs::write(&sidecar, b"not-json{{{").expect("写盘失败");
    assert_eq!(detect_change(&kdbx, &sidecar), FileChange::First);

    // 存入快照 → Unchanged；sidecar JSON 可往返。
    let state = snapshot(&kdbx).expect("快照失败");
    store_state(&sidecar, &state).expect("写 sidecar 失败");
    assert_eq!(load_state(&sidecar), Some(state.clone()));
    assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Unchanged);

    // 仅 mtime 变 → Changed。
    force_mtime(&kdbx, 1_000_000_001);
    assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Changed);

    // mtime 还原 + size 变 → Changed。
    force_mtime(&kdbx, 1_000_000_000);
    fs::write(&kdbx, b"dummy-longer").expect("写盘失败");
    force_mtime(&kdbx, 1_000_000_000);
    assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Changed);

    // sidecar 未知字段向前兼容（多字段 JSON 仍可解析）。
    fs::write(
        &sidecar,
        format!(
            "{{\"mtime_secs\":{},\"mtime_nanos\":{},\"size\":{},\"future_field\":true}}",
            state.mtime_secs, state.mtime_nanos, state.size
        ),
    )
    .expect("写盘失败");
    assert_eq!(detect_change(&kdbx, &sidecar), FileChange::Changed);
}

#[test]
fn default_sidecar_path_rule() {
    assert_eq!(
        default_sidecar_path(Path::new("/x/vault.kdbx")),
        PathBuf::from("/x/vault.kvsync.json")
    );
    assert_eq!(
        default_sidecar_path(Path::new("/x/noext")),
        PathBuf::from("/x/noext.kvsync.json")
    );
}

// ===== 同步闭环 =====

/// 构造本地条目 fixture（完整字段显式构造；VaultItem 无 Default）。
fn local_item(id: &str, name: &str, username: &str, url: Option<&str>) -> VaultItem {
    let now = chrono::Utc::now();
    VaultItem {
        id: id.into(),
        account_id: ACCOUNT.into(),
        name: name.into(),
        username: username.into(),
        password: SecretString::new("pw"),
        urls: url.map(|u| vec![u.into()]).unwrap_or_default(),
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: crate::model::ItemKind::Login(crate::model::LoginData::default()),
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

/// 首次同步：本地已有条目（旧导入路径，无锚点文件）→ 三元组去重不重复
/// 拉取；回写给全部条目打锚；sidecar 落盘后二次同步 Unchanged 零拉取。
#[test]
fn first_sync_dedups_and_establishes_anchors() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let kdbx = dir.path().join("库.kdbx");
    write_foreign_db(&kdbx);

    // 本地：镜像外部条目（同名称/用户名/URL = 三元组重复）+ 1 条本地独有。
    let mut vault = Vault::default();
    let mirror = local_item("local-1", "外部条目", "ext-user", Some("https://ext.example.com"));
    let solo = local_item("local-2", "本地独有条目", "me", None);
    vault.items = vec![mirror, solo];

    let (outcome, pulled) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("同步失败");
    assert_eq!(outcome.change, FileChange::First);
    // 外部条目三元组重复跳过；组内条目（本地没有）拉取 1 条。
    assert_eq!(outcome.pulled, 1, "拉取数不符: {:?}", pulled.items);
    assert_eq!(pulled.items[0].name, "组内条目");
    assert_eq!(pulled.items[0].account_id, ACCOUNT);
    // 组链折叠出「工作」文件夹。
    assert_eq!(pulled.folders.len(), 1);
    assert_eq!(pulled.folders[0].name, "工作");
    assert_eq!(pulled.items[0].folder_id.as_deref(), Some(pulled.folders[0].id.as_str()));
    assert!(outcome.state_saved, "sidecar 应成功落盘");
    assert_eq!(pulled.label, "库");

    // 文件侧：外部条目（补锚覆盖）+ 组内条目（拉取同时补锚，不重复插入）+ 本地独有 1 条 = 3 条，全部带锚。
    let reopened = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
    assert_eq!(reopened.items.len(), 3);
    let anchored = reopened
        .items
        .iter()
        .filter(|item| {
            item.fields
                .iter()
                .any(|f| f.label == ANCHOR_FIELD && !f.value.as_str().is_empty())
        })
        .count();
    assert_eq!(anchored, 3, "全部 3 条均应带锚: {anchored}");

    // 模拟 UI 合并后的本地态（拉取条目 + 文件夹并入）再同步：
    // Unchanged、零拉取。
    vault.items.extend(pulled.items.iter().cloned());
    vault.folders.extend(pulled.folders.iter().cloned());
    let (outcome2, pulled2) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("二次同步失败");
    assert_eq!(outcome2.change, FileChange::Unchanged);
    assert_eq!(pulled2.items.len(), 0);

    // 本地新条目在 Unchanged 同步下也会回写（新 local-3）。
    vault.items.push(local_item("local-3", "离线新增", "me", None));
    let (outcome3, pulled3) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("三次同步失败");
    assert_eq!(outcome3.change, FileChange::Unchanged);
    assert_eq!(pulled3.items.len(), 0);
    let reopened3 = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
    // 外部条目 + 组内条目（均已补锚无副本）+ local-2 + local-3 = 4 条。
    assert_eq!(reopened3.items.len(), 4, "本地新条目应随回写入库且无重复副本");
}

/// 外部变更：外部新增条目 → 检测 Changed → 拉取 1 条 → 下次同步该条
/// 已有锚不再拉取（锚点闭环）。
#[test]
fn changed_sync_pulls_new_remote_entries() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let kdbx = dir.path().join("库.kdbx");
    write_foreign_db(&kdbx);
    force_mtime(&kdbx, 1_500_000_000);

    // 空本地账户：First 同步拉全量（2 条）。
    let mut vault = Vault::default();
    let (outcome, pulled) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("同步失败");
    assert_eq!(outcome.change, FileChange::First);
    assert_eq!(pulled.items.len(), 2, "全量拉取数不符: {pulled:?}");

    // 模拟 UI 合并（拉取条目 / 文件夹并入本地态）。
    vault.items.extend(pulled.items.iter().cloned());
    vault.folders.extend(pulled.folders.iter().cloned());

    // 外部编辑：新增 1 条（模拟另一个 KeePass 客户端改动文件）。
    externally_add_entry(&kdbx, "外部新增");

    // 二次同步：Changed；文件里的 2 条原件被三元组去重，只拉真新增 1 条。
    let (outcome2, pulled2) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("二次同步失败");
    assert_eq!(outcome2.change, FileChange::Changed, "外部修改应检测为 Changed");
    assert_eq!(pulled2.items.len(), 1, "只拉新增: {pulled2:?}");
    assert_eq!(pulled2.items[0].name, "外部新增");
    assert_eq!(pulled2.items[0].username, "newcomer");
    assert_eq!(pulled2.items[0].password.as_str(), "new-pw");

    // 三次同步（合并后本地态）：拉取条目已打锚 + 原件三元组去重 → 零拉取。
    vault.items.extend(pulled2.items.iter().cloned());
    let (outcome3, pulled3) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("三次同步失败");
    assert_eq!(outcome3.change, FileChange::Unchanged);
    assert_eq!(pulled3.items.len(), 0);
}

/// 本地为准：本地改名 + Unchanged 文件 → 回写覆盖远端同名条目。
#[test]
fn local_changes_win_write_back() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let kdbx = dir.path().join("库.kdbx");
    write_foreign_db(&kdbx);
    force_mtime(&kdbx, 1_800_000_000);

    let vault = Vault::default();
    let (_, pulled) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, None).expect("同步失败");
    assert_eq!(pulled.items.len(), 2);

    // 模拟 UI 合并后的本地态：拉取条目并入 + 其中一条改名。
    let mut local = vault.clone();
    local.items = pulled.items.clone();
    local.folders = pulled.folders.clone();
    let renamed = local.item_mut(&pulled.items[0].id).expect("缺条目");
    renamed.name = "本地改名后".into();
    renamed.password = SecretString::new("本地新密码");

    let (outcome2, pulled2) =
        sync_kdbx_account(&kdbx, PW, None, &local, ACCOUNT, None, None).expect("二次同步失败");
    assert_eq!(outcome2.change, FileChange::Unchanged);
    assert_eq!(pulled2.items.len(), 0, "无外部变更零拉取");

    let reopened = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
    let renamed_item = reopened
        .items
        .iter()
        .find(|item| item.name == "本地改名后")
        .expect("远端应被本地覆盖");
    assert_eq!(renamed_item.password.as_str(), "本地新密码");
    // 另一条不受影响。
    assert!(reopened.items.iter().any(|item| item.name == "组内条目"));
}

/// 错误路径：文件缺失 → Io；口令错误 → Kdbx。
#[test]
fn sync_error_paths() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let missing = dir.path().join("无.kdbx");
    let err =
        sync_kdbx_account(&missing, PW, None, &Vault::default(), ACCOUNT, None, None)
            .unwrap_err();
    assert!(matches!(err, CoreError::Io(_)), "实际: {err:?}");

    let kdbx = dir.path().join("库.kdbx");
    write_foreign_db(&kdbx);
    let err =
        sync_kdbx_account(&kdbx, "错误口令", None, &Vault::default(), ACCOUNT, None, None)
            .unwrap_err();
    assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
}

/// P1-10：外部回收站组内的无锚条目以 `deleted = true` 拉取
/// （不复活进本地主列表）。
#[test]
fn pull_propagates_deleted_from_recycle_bin() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let kdbx = dir.path().join("库.kdbx");
    let mut database = Database::new();
    let bin_uuid;
    {
        let mut root = database.root_mut();
        root.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "存活条目");
            entry.set_unprotected(fields::USERNAME, "alive-user");
            entry.set_protected(fields::PASSWORD, "pw");
        });
        let mut bin = root.add_group();
        bin.name = "回收站".into();
        bin_uuid = bin.id().uuid();
        bin.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "已删条目");
            entry.set_unprotected(fields::USERNAME, "ghost-user");
            entry.set_protected(fields::PASSWORD, "pw");
        });
    }
    database.meta.recyclebin_uuid = Some(bin_uuid);
    database.meta.recyclebin_enabled = Some(true);
    let mut buffer = Vec::new();
    database
        .save(&mut buffer, DatabaseKey::new().with_password(PW))
        .expect("保存测试库失败");
    fs::write(&kdbx, &buffer).expect("写盘失败");

    let (outcome, pulled) =
        sync_kdbx_account(&kdbx, PW, None, &Vault::default(), ACCOUNT, None, None)
            .expect("同步失败");
    assert_eq!(outcome.pulled, 2);
    let ghost = pulled.items.iter().find(|i| i.name == "已删条目").expect("缺已删条目");
    assert!(ghost.deleted, "回收站条目必须以 deleted=true 拉取（不复活）");
    let alive = pulled.items.iter().find(|i| i.name == "存活条目").expect("缺存活条目");
    assert!(!alive.deleted);
}

/// P1-10：三元组命中本地的条目**不迁移附件**（判重前置）——外部条目
/// 带附件 + 本地已有同（名称/用户名/URL）条目时，`.kvlt.attachments`
/// 不得泄漏孤儿密文。
#[test]
fn pull_skips_attachment_migration_for_duplicates() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let kdbx = dir.path().join("库.kdbx");
    let vault_path = dir.path().join("vault.kvlt");
    let key = [7_u8; 32];
    let sink = AttachmentSink { vault_path: &vault_path, key: &key, pack: None };

    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "带附件条目");
        entry.set_unprotected(fields::USERNAME, "att-user");
        entry.set_protected(fields::PASSWORD, "pw");
        entry.set_unprotected(fields::URL, "https://att.example.com");
        let _ = entry.add_attachment("机密.png", keepass::db::Value::protected(vec![9, 9, 9]));
    }
    let mut buffer = Vec::new();
    database
        .save(&mut buffer, DatabaseKey::new().with_password(PW))
        .expect("保存测试库失败");
    fs::write(&kdbx, &buffer).expect("写盘失败");

    // 本地已有同三元组条目（无锚镜像，旧导入路径形态）。
    let vault = Vault {
        items: vec![local_item(
            "local-att",
            "带附件条目",
            "att-user",
            Some("https://att.example.com"),
        )],
        ..Vault::default()
    };

    let (outcome, pulled) =
        sync_kdbx_account(&kdbx, PW, None, &vault, ACCOUNT, None, Some(&sink))
            .expect("同步失败");
    assert_eq!(outcome.pulled, 0, "三元组命中不应拉取: {pulled:?}");
    // 判重前置：附件密文绝不为命中条目落盘（防孤儿泄漏）。
    assert!(
        !crate::attachments::attachments_dir(&vault_path).exists(),
        "重复条目的附件不得迁移落盘"
    );
    // 补锚生效：原件被就地打上本地条目锚（回写覆盖而非新增副本）。
    let reopened = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
    assert_eq!(reopened.items.len(), 1, "不应出现重复副本: {:?}", reopened.items);
    assert!(
        reopened.items[0]
            .fields
            .iter()
            .any(|f| f.label == ANCHOR_FIELD && f.value.as_str() == "local-att"),
        "命中条目应被原地补锚"
    );
}

#[test]
fn sync_kdbx_mode_read_only_vs_bidirectional_full_pool() {
    let dir = tempfile::tempdir().expect("临时目录");
    let kdbx = dir.path().join("mode.kdbx");
    write_foreign_db(&kdbx);
    let before = fs::read(&kdbx).expect("读取初始字节");

    let mut local_other = local_item("other-1", "其他账户条目", "alice", Some("https://alice.example"));
    local_other.account_id = "other-acc".to_owned();
    let vault = Vault {
        items: vec![local_other],
        ..Vault::default()
    };

    // 单向（只读）：拉取 2 条，但不改动磁盘 .kdbx 文件字节。
    let (ro_out, ro_pulled) = sync_kdbx_account_with_mode(
        &kdbx,
        PW,
        None,
        &vault,
        ACCOUNT,
        crate::model::SyncMode::ReadOnly,
        false,
        None,
        None,
    )
    .expect("只读同步失败");
    assert_eq!(ro_out.pulled, 2);
    assert_eq!(ro_pulled.items.len(), 2);
    assert_eq!(fs::read(&kdbx).expect("重读字节"), before, "只读模式不得改写 .kdbx");

    // 双向（全库）：写出全部未删除条目（含 other-acc 的「其他账户条目」）。
    let (bi_out, _) = sync_kdbx_account_with_mode(
        &kdbx,
        PW,
        None,
        &vault,
        ACCOUNT,
        crate::model::SyncMode::Bidirectional,
        true,
        None,
        None,
    )
    .expect("双向同步失败");
    assert_eq!(bi_out.pulled, 2);
    let reopened = import_kdbx_ex(&kdbx, Some(PW), None, None).expect("重开失败");
    assert!(
        reopened.items.iter().any(|i| i.name == "其他账户条目"),
        "双向模式应将全库条目写入 .kdbx: {:?}",
        reopened.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>()
    );
    assert_eq!(reopened.items.len(), 3);
}

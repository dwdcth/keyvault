//! `kdbx::export` 内联测试（Wave 8 起拆分为独立文件，行数红线；
//! `#[path]` 挂载为 `export::tests`，`use super::*` 语义不变）。
use super::*;
use keepass::DatabaseKey;
use crate::kdbx::import_kdbx;
use crate::model::{CustomField, ItemKind, LoginData, SecretString, TotpAlgorithm, TotpConfig};
use chrono::{DateTime, Utc};

/// 测试账户 ID（所有 fixture 条目归属）。
const ACCOUNT: &str = "acc-kdbx";
/// 导出 / 回写主密码（含中文，顺带覆盖非 ASCII 口令）。
const MASTER_PW: &str = "主密码-2026";
/// RFC 6238 共享密钥的 Base32（20 字节）。
const RFC_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
/// 悬空父文件夹引用（不在 folders 里）。
const MISSING_PARENT: &str = "f-missing";

/// 文件夹 fixture 简写。
fn folder(id: &str, name: &str, parent: Option<&str>) -> Folder {
    Folder {
        id: id.into(),
        name: name.into(),
        parent_id: parent.map(str::to_owned),
    }
}

/// 自定义字段 fixture 简写。
fn custom(label: &str, value: &str, hidden: bool) -> CustomField {
    CustomField {
        label: label.into(),
        value: SecretString::new(value),
        hidden,
    kind: Default::default(),
    }
}

/// 裸条目底稿（默认 Note、无凭证，测试里逐个加字段）。
fn item(id: &str, name: &str) -> VaultItem {
    VaultItem {
        id: id.into(),
        account_id: ACCOUNT.into(),
        name: name.into(),
        username: String::new(),
        password: SecretString::new(""),
        urls: vec![],
        totp: None,
        notes: String::new(),
        tags: vec![],
        fields: vec![],
        attachments: vec![],
        kind: ItemKind::Note,
        folder_id: None,
        favorite: false,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: ts("2026-01-02T03:04:05Z"),
        updated_at: ts("2026-01-02T03:04:05Z"),
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    }
}

/// 秒精度测试时间（KeePass Times 无亚秒，往返一致依赖秒精度）。
fn ts(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("构造测试时间失败")
        .with_timezone(&Utc)
}

/// 主 fixture：登录条目（全字段）+ 子文件夹笔记 + 悬空父文件夹条目 + 回收站条目。
fn fixture_vault() -> Vault {
    let folders = vec![
        folder("f-work", "工作", None),
        folder("f-sub", "子文件夹", Some("f-work")),
        folder("f-ghost", "幽灵父", Some(MISSING_PARENT)),
    ];
    let mut vault = Vault { folders, ..Vault::default() };

    // 登录条目：中文标题 / 密码 / URL / 备注 / 标签 / TOTP / 自定义字段（明文 + 隐藏）。
    let mut bank = item("bank-1", "银行·社保");
    bank.username = "张三@example.com".into();
    bank.password = SecretString::new("P@ssw0rd·银行");
    bank.urls = vec!["https://www.bank.example.cn".into()];
    bank.totp = Some(TotpConfig {
        algorithm: TotpAlgorithm::Sha1,
        digits: 8,
        period: 60,
        secret: SecretString::new(RFC_SECRET_B32),
        issuer: Some("银行".into()),
        account_name: Some("张三@example.com".into()),
    });
    bank.notes = "工资卡 + 社保账号备注".into();
    bank.tags = vec!["财务".into(), "重要".into()];
    bank.fields = vec![
        custom("PIN", "123456", true),
        custom("开户网点", "市中心支行", false),
    ];
    bank.kind = ItemKind::Login(LoginData::default());
    bank.folder_id = Some("f-work".into());
    bank.expires_at = Some(ts("2027-06-30T00:00:00Z"));

    // 子文件夹笔记条目（无凭证要素 → Note）。
    let mut note = item("note-1", "服务器备忘");
    note.notes = "root 只允许密钥登录".into();
    note.folder_id = Some("f-sub".into());

    // 悬空父文件夹条目：父文件夹不存在 → 自身挂根。
    let mut ghost = item("ghost-1", "悬空父条目");
    ghost.username = "ghost-user".into();
    ghost.password = SecretString::new("ghost-pw");
    ghost.kind = ItemKind::Login(LoginData::default());
    ghost.folder_id = Some("f-ghost".into());

    // 回收站条目。
    let mut old = item("old-1", "旧密码");
    old.username = "old-user".into();
    old.password = SecretString::new("旧密码值");
    old.kind = ItemKind::Login(LoginData::default());
    old.deleted = true;
    old.deleted_at = Some(ts("2026-01-02T03:04:05Z"));

    vault.items = vec![bank, note, ghost, old];
    vault
}

/// 在导入条目里按 `kv:id` 锚点找原条目（锚点随自定义字段往返）。
fn by_kv_id<'a>(items: &'a [VaultItem], vault_id: &str) -> &'a VaultItem {
    items
        .iter()
        .find(|item| {
            item.fields
                .iter()
                .any(|field| field.label == ANCHOR_FIELD && field.value.as_str() == vault_id)
        })
        .unwrap_or_else(|| panic!("找不到锚点为 {vault_id} 的条目"))
}

/// 重新打开导出的 `.kdbx`（结构断言用）。
fn open_saved(path: &Path, password: &str) -> Database {
    let mut file = fs::File::open(path).expect("打开导出文件失败");
    Database::open(&mut file, DatabaseKey::new().with_password(password))
        .expect("重新打开导出库失败")
}

/// 从条目自定义字段表里取值（按标签）。
fn field_value<'a>(item: &'a VaultItem, label: &str) -> Option<&'a str> {
    item.fields
        .iter()
        .find(|field| field.label == label)
        .map(|field| field.value.as_str())
}

/// 从条目自定义字段表里取 hidden 标志。
fn field_hidden(item: &VaultItem, label: &str) -> bool {
    item.fields
        .iter()
        .find(|field| field.label == label)
        .map(|field| field.hidden)
        .unwrap_or(false)
}

/// 往返一致：export → import → 全字段断言 + 导出库结构断言。
#[test]
fn roundtrip_export_then_import() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("往返库.kdbx");
    let vault = fixture_vault();
    export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");
    // P0-8：落盘文件强制 0o600（Unix）。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).expect("读取导出文件元数据失败").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "导出文件权限过宽: {mode:o}");
    }

    // ---- 导入侧：全字段一致（锚点 kv:id 随自定义字段往返）----
    let (_, items) = import_kdbx(&path, Some(MASTER_PW)).expect("导入失败");
    assert_eq!(items.len(), 4, "条目数不符: {items:?}");

    let bank = by_kv_id(&items, "bank-1");
    assert_eq!(bank.name, "银行·社保");
    assert_eq!(bank.username, "张三@example.com");
    assert_eq!(bank.password.as_str(), "P@ssw0rd·银行");
    assert_eq!(bank.urls, ["https://www.bank.example.cn".to_owned()]);
    assert_eq!(bank.notes, "工资卡 + 社保账号备注");
    assert_eq!(bank.tags, ["财务".to_owned(), "重要".to_owned()]);
    assert!(matches!(bank.kind, ItemKind::Login(_)));
    assert!(!bank.deleted);
    let totp = bank.totp.as_ref().expect("TOTP 未映射");
    assert_eq!(totp.algorithm, TotpAlgorithm::Sha1);
    assert_eq!(totp.secret.as_str(), RFC_SECRET_B32);
    assert_eq!(totp.digits, 8);
    assert_eq!(totp.period, 60);
    assert_eq!(totp.issuer.as_deref(), Some("银行"));
    // 自定义字段（label + value + hidden）+ 锚点字段。
    assert_eq!(field_value(bank, "PIN"), Some("123456"));
    assert!(field_hidden(bank, "PIN"), "PIN 应为隐藏字段");
    assert_eq!(field_value(bank, "开户网点"), Some("市中心支行"));
    assert!(!field_hidden(bank, "开户网点"), "开户网点应为明文字段");
    assert_eq!(field_value(bank, ANCHOR_FIELD), Some("bank-1"));
    assert!(field_hidden(bank, ANCHOR_FIELD), "kv:id 锚点应为隐藏字段");
    // 时间字段（KeePass Times 秒精度往返）。
    assert_eq!(bank.created_at, ts("2026-01-02T03:04:05Z"));
    assert_eq!(bank.updated_at, ts("2026-01-02T03:04:05Z"));
    assert_eq!(bank.expires_at, Some(ts("2027-06-30T00:00:00Z")));
    // 导入侧不映射 KeePass 组 → 文件夹为空（既有契约行为）。
    assert_eq!(bank.folder_id, None);

    let note = by_kv_id(&items, "note-1");
    assert!(matches!(note.kind, ItemKind::Note));
    assert_eq!(note.notes, "root 只允许密钥登录");
    assert_eq!(field_value(note, ANCHOR_FIELD), Some("note-1"));

    let ghost = by_kv_id(&items, "ghost-1");
    assert!(matches!(ghost.kind, ItemKind::Login(_)));
    assert_eq!(ghost.username, "ghost-user");
    assert_eq!(field_value(ghost, ANCHOR_FIELD), Some("ghost-1"));

    let old = by_kv_id(&items, "old-1");
    assert!(old.deleted, "回收站条目应 deleted=true");
    assert_eq!(old.username, "old-user");

    // ---- 结构侧：文件夹树 / 悬空父挂根 / 回收站组 ----
    let database = open_saved(&path, MASTER_PW);
    let root = database.root();
    assert_eq!(root.entries().count(), 0, "所有条目都应挂组，根组无直接条目");
    let root_child_names: HashSet<String> =
        root.groups().map(|g| g.name.clone()).collect();
    let expected: HashSet<String> = ["工作", "幽灵父", RECYCLE_BIN_NAME]
        .iter()
        .map(|name| name.to_string())
        .collect();
    assert_eq!(root_child_names, expected, "根组直接子组不符");

    let work = root
        .groups()
        .find(|g| g.name == "工作")
        .expect("缺 工作 组");
    assert!(work
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("bank-1")), "bank-1 应在 工作 组");
    let sub = work
        .groups()
        .find(|g| g.name == "子文件夹")
        .expect("缺 子文件夹 组");
    assert!(sub
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("note-1")), "note-1 应在 子文件夹 组");

    let ghost_group = root
        .groups()
        .find(|g| g.name == "幽灵父")
        .expect("悬空父文件夹应挂根");
    assert!(ghost_group
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("ghost-1")), "ghost-1 应在 幽灵父 组");

    let bin = database.recycle_bin().expect("回收站组应存在");
    assert!(bin
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("old-1")), "old-1 应在回收站组");
    assert_eq!(
        Some(bin.id().uuid()),
        database.meta.recyclebin_uuid,
        "meta.recyclebin_uuid 应指向回收站组"
    );
}

/// 环引用文件夹断链挂根（f-ca ↔ f-cb 互为父子）。
#[test]
fn cycle_folders_break_to_root() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("环引用库.kdbx");
    let folders = vec![
        folder("f-ca", "环A", Some("f-cb")),
        folder("f-cb", "环B", Some("f-ca")),
    ];
    let mut vault = Vault { folders, ..Vault::default() };
    let mut a = item("cyc-1", "环条目A");
    a.username = "user-a".into();
    a.password = SecretString::new("pw-a");
    a.kind = ItemKind::Login(LoginData::default());
    a.folder_id = Some("f-ca".into());
    let mut b = item("cyc-2", "环条目B");
    b.username = "user-b".into();
    b.password = SecretString::new("pw-b");
    b.kind = ItemKind::Login(LoginData::default());
    b.folder_id = Some("f-cb".into());
    vault.items = vec![a, b];
    export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");

    let database = open_saved(&path, MASTER_PW);
    let root = database.root();
    // 断环挂根：环A / 环B 都是根级组，不再互相嵌套。
    let names: HashSet<String> = root.groups().map(|g| g.name.clone()).collect();
    let expected: HashSet<String> = ["环A", "环B"]
        .iter()
        .map(|name| name.to_string())
        .collect();
    assert_eq!(names, expected, "环文件夹应各自挂根: {names:?}");
    let g_a = root.groups().find(|g| g.name == "环A").expect("缺 环A 组");
    assert_eq!(g_a.groups().count(), 0, "环A 不应再嵌套子组");
    assert!(g_a
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("cyc-1")), "cyc-1 应在 环A 组");
    let g_b = root.groups().find(|g| g.name == "环B").expect("缺 环B 组");
    assert_eq!(g_b.groups().count(), 0, "环B 不应再嵌套子组");
    assert!(g_b
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("cyc-2")), "cyc-2 应在 环B 组");

    // 导入侧不受影响（无死循环）。
    let (_, items) = import_kdbx(&path, Some(MASTER_PW)).expect("导入失败");
    assert_eq!(items.len(), 2);
}

/// 回写生效：export → 修改 vault（改名 / 改密码 / 新增 / 删除→回收站 / 还原）
/// → write_back → 再 import 断言变更生效、未提及条目保留。
#[test]
fn write_back_applies_changes() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("回写库.kdbx");
    let mut vault = fixture_vault();
    export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");

    // bank-1：改名 + 改密码 + 改备注（其余字段不动，验证全量覆盖映射）。
    let bank = vault.item_mut("bank-1").expect("底稿缺 bank-1");
    bank.name = "银行·社保2".into();
    bank.password = SecretString::new("新密码·2026");
    bank.notes = "改后的备注".into();

    // 新增条目（无锚点 → 应新增进根组）。
    let mut fresh = item("fresh-1", "新增条目");
    fresh.username = "new-user".into();
    fresh.password = SecretString::new("fresh-pw");
    fresh.kind = ItemKind::Login(LoginData::default());
    vault.items.push(fresh);

    // note-1：本地删除 → 回收站。
    vault.item_mut("note-1").expect("底稿缺 note-1").deleted = true;
    // old-1：从回收站还原。
    vault.item_mut("old-1").expect("底稿缺 old-1").deleted = false;

    write_back_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("回写失败");

    // ---- 导入侧：变更全部生效 ----
    let (_, items) = import_kdbx(&path, Some(MASTER_PW)).expect("回写后导入失败");
    assert_eq!(items.len(), 5, "4 原有条目 + 1 新增: {items:?}");

    let bank = by_kv_id(&items, "bank-1");
    assert_eq!(bank.name, "银行·社保2");
    assert_eq!(bank.password.as_str(), "新密码·2026");
    assert_eq!(bank.notes, "改后的备注");
    assert!(!bank.deleted);
    // 全量覆盖映射：其余字段按 vault 当前值保留。
    assert_eq!(bank.username, "张三@example.com");
    assert_eq!(bank.urls, ["https://www.bank.example.cn".to_owned()]);
    assert_eq!(bank.tags, ["财务".to_owned(), "重要".to_owned()]);
    assert!(bank.totp.is_some(), "TOTP 应保留");

    let fresh = by_kv_id(&items, "fresh-1");
    assert_eq!(fresh.username, "new-user");
    assert_eq!(fresh.password.as_str(), "fresh-pw");
    assert!(!fresh.deleted, "新增条目应在根组（非回收站）");

    assert!(
        by_kv_id(&items, "note-1").deleted,
        "本地删除条目应移入回收站"
    );
    assert!(
        !by_kv_id(&items, "old-1").deleted,
        "还原条目应移出回收站"
    );
    // 未提及的旧条目保留。
    assert_eq!(by_kv_id(&items, "ghost-1").username, "ghost-user");

    // ---- 结构侧：删除/还原/新增的组归位 ----
    let database = open_saved(&path, MASTER_PW);
    let bin = database.recycle_bin().expect("回收站组应存在");
    assert!(bin.entries().any(|e| e.get(ANCHOR_FIELD) == Some("note-1")));
    assert!(
        !bin.entries().any(|e| e.get(ANCHOR_FIELD) == Some("old-1")),
        "还原条目不应留在回收站"
    );
    assert!(
        !bin.entries().any(|e| e.get(ANCHOR_FIELD) == Some("bank-1")),
        "未删除条目不应进回收站"
    );
    let root = database.root();
    assert!(root
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("fresh-1")), "新增条目应挂根组");
    assert!(root
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("old-1")), "还原条目应挂根组");
    // 未动条目仍在原文件夹组。
    let work = root
        .groups()
        .find(|g| g.name == "工作")
        .expect("缺 工作 组");
    assert!(work
        .entries()
        .any(|e| e.get(ANCHOR_FIELD) == Some("bank-1")), "bank-1 应仍在 工作 组");
}

/// 锚点指向 vault 已不存在的条目 / 无锚点条目 → 保守不动。
#[test]
fn write_back_leaves_unrelated_entries_untouched() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("外来库.kdbx");
    // 手工构造既有库：根组 1 条无锚条目 + 别组 1 条幽灵锚点条目。
    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        root.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "无锚条目");
            entry.set_unprotected(fields::USERNAME, "someone");
        });
        let mut other = root.add_group();
        other.name = "别组".into();
        other.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "幽灵锚点");
            entry.set_protected(fields::PASSWORD, "幽灵密码");
            entry.set_protected(ANCHOR_FIELD, "ghost-id-404");
            entry.tags.push("幽灵标签".into());
        });
    }
    save_database(&database, &path, MASTER_PW, None).expect("写盘失败");

    // 本账户零条目：回写不应动任何现有条目。
    let vault = Vault::default();
    write_back_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("回写失败");

    let reopened = open_saved(&path, MASTER_PW);
    let root = reopened.root();
    assert_eq!(root.entries().count(), 1, "无锚条目应原样保留在根组");
    let no_anchor = root
        .entries()
        .find(|e| e.get(fields::TITLE) == Some("无锚条目"))
        .expect("缺 无锚条目");
    assert_eq!(no_anchor.get(fields::USERNAME), Some("someone"));
    assert_eq!(no_anchor.get(ANCHOR_FIELD), None, "不应被凭空打上锚点");

    let other = root
        .groups()
        .find(|g| g.name == "别组")
        .expect("缺 别组");
    assert_eq!(other.entries().count(), 1, "幽灵锚点条目应原样保留");
    let ghost = other.entries().next().expect("缺幽灵条目");
    assert_eq!(ghost.get(ANCHOR_FIELD), Some("ghost-id-404"));
    assert_eq!(ghost.get_password(), Some("幽灵密码"));
    assert_eq!(ghost.get(fields::TITLE), Some("幽灵锚点"));
    assert_eq!(ghost.tags, ["幽灵标签".to_owned()]);
}

/// 错误路径：export 父目录不存在 → Io；write_back 文件缺失 → Io、口令错误 → Kdbx。
#[test]
fn error_paths_io_and_kdbx() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let vault = fixture_vault();

    let err = export_kdbx(
        &dir.path().join("no/such/dir/vault.kdbx"),
        MASTER_PW,
        &vault,
        ACCOUNT,
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::Io(_)), "导出到不存在的目录应为 Io，实际: {err:?}");

    let err = write_back_kdbx(&dir.path().join("nope.kdbx"), MASTER_PW, &vault, ACCOUNT)
        .unwrap_err();
    assert!(matches!(err, CoreError::Io(_)), "文件不存在应为 Io，实际: {err:?}");

    let path = dir.path().join("错误口令库.kdbx");
    export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");
    let err = write_back_kdbx(&path, "错误口令", &vault, ACCOUNT).unwrap_err();
    assert!(matches!(err, CoreError::Kdbx(_)), "口令错误应为 Kdbx，实际: {err:?}");
}

/// KDBX4 `<AutoType>` 导入导出往返保留（禁用状态 / 默认序列 / 窗口关联规则）。
#[test]
fn autotype_metadata_roundtrips_through_kdbx4() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("autotype.kdbx");
    let mut vault = fixture_vault();
    let item = vault.items.iter_mut().find(|i| !i.deleted).expect("条目");
    crate::autotype_meta::set_enabled(item, false);
    crate::autotype_meta::set_sequence(item, Some("{USERNAME}{TAB}{PASSWORD}{TAB}{TOTP}{ENTER}"));
    crate::autotype_meta::set_associations(
        item,
        &[crate::autotype_meta::AutoTypeAssociation {
            window: "*GitHub*".to_owned(),
            sequence: "{PASSWORD}{ENTER}".to_owned(),
        }],
    );
    let target_name = item.name.clone();
    export_kdbx(&path, MASTER_PW, &vault, ACCOUNT).expect("导出失败");

    let (_label, imported) = import_kdbx(&path, Some(MASTER_PW)).expect("导入失败");
    let back = imported.iter().find(|i| i.name == target_name).expect("找回条目");
    assert!(!crate::autotype_meta::is_enabled(back));
    assert_eq!(
        crate::autotype_meta::item_sequence(back).as_deref(),
        Some("{USERNAME}{TAB}{PASSWORD}{TAB}{TOTP}{ENTER}")
    );
    assert_eq!(
        crate::autotype_meta::associations(back),
        vec![crate::autotype_meta::AutoTypeAssociation {
            window: "*GitHub*".to_owned(),
            sequence: "{PASSWORD}{ENTER}".to_owned(),
        }]
    );
}

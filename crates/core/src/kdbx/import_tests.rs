//! `kdbx::import` 内联测试拆分（Wave 10 行数红线；`#[path]` 挂载为
//! `import::tests`，`use super::*` 语义不变）。
use super::*;

/// 构造测试数据库：1 个登录条目（全字段）+ 1 个纯笔记条目 + 回收站组内
/// 1 个已删条目（`meta.recyclebin_uuid` 指向该组）。
fn fixture_database() -> Database {
    let mut database = Database::new();
    let bin_id;
    {
        let mut root = database.root_mut();
        root.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "GitHub");
            entry.set_unprotected(fields::USERNAME, "octocat");
            entry.set_protected(fields::PASSWORD, "hunter2");
            entry.set_unprotected(fields::URL, "https://github.com");
            entry.set_unprotected(fields::NOTES, "工作账号");
            entry.set_unprotected(
                fields::OTP,
                "otpauth://totp/GitHub:octocat?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA1&digits=6&period=30",
            );
            entry.set_unprotected("自定义字段", "值");
            entry.tags.push("dev".into());
        });
        // 纯笔记条目：只有标题 + 备注（类型启发应判为 Note）。
        root.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "服务器备忘");
            entry.set_unprotected(fields::NOTES, "root 只允许密钥登录");
        });
        // 回收站组与其中的条目。
        let mut bin = root.add_group();
        bin.name = "回收站".into();
        bin_id = bin.id();
        bin.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "旧账号");
            entry.set_unprotected(fields::USERNAME, "old-user");
        });
    }
    // 标记回收站组（保存后随 XML 元数据往返）。
    database.meta.recyclebin_uuid = Some(bin_id.uuid());
    database
}

/// 用 keepass 自身（`save_kdbx4` feature）把测试库写成真实 `.kdbx` 文件。
fn write_fixture(path: &Path) {
    // save 只需 &self，无需 mut 绑定。
    let database = fixture_database();
    let mut buffer = Vec::new();
    database
        .save(
            &mut buffer,
            DatabaseKey::new().with_password("主密码"),
        )
        .expect("保存测试库失败");
    fs::write(path, &buffer).expect("写盘失败");
}

#[test]
fn roundtrip_real_kdbx_file() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("示例库.kdbx");
    write_fixture(&path);

    let (label, items) = import_kdbx(&path, Some("主密码")).expect("导入失败");
    // 账户标签 = 文件名主干。
    assert_eq!(label, "示例库");
    assert_eq!(items.len(), 3);
    assert!(items.iter().all(|item| item.account_id.is_empty()));

    // ---- 登录条目：全字段映射 ----
    let login = items
        .iter()
        .find(|item| item.name == "GitHub")
        .expect("缺登录条目");
    assert!(matches!(login.kind, ItemKind::Login(_)));
    assert_eq!(login.username, "octocat");
    assert_eq!(login.password.as_str(), "hunter2");
    assert_eq!(login.urls, ["https://github.com".to_owned()]);
    assert_eq!(login.notes, "工作账号");
    assert_eq!(login.tags, ["dev".to_owned()]);
    let totp = login.totp.as_ref().expect("TOTP 未映射");
    assert_eq!(totp.secret.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(totp.digits, 6);
    assert_eq!(totp.period, 30);
    // 自定义字段（内建字段全部跳过）。
    assert_eq!(login.fields.len(), 1);
    assert_eq!(login.fields[0].label, "自定义字段");
    assert_eq!(login.fields[0].value.as_str(), "值");
    assert!(!login.deleted);
    // 冻结签名包装：不建文件夹。
    assert_eq!(login.folder_id, None);
    // 时间字段来自 KeePass Times（秒精度，不晚于现在）。
    assert!(login.created_at <= Utc::now());
    assert!(login.updated_at <= Utc::now());

    // ---- 纯笔记条目：无凭证要素 → Note ----
    let note = items
        .iter()
        .find(|item| item.name == "服务器备忘")
        .expect("缺笔记条目");
    assert!(matches!(note.kind, ItemKind::Note));
    assert_eq!(note.notes, "root 只允许密钥登录");
    assert_eq!(note.username, "");
    assert!(note.totp.is_none());

    // ---- 回收站条目：deleted 标记 ----
    let trashed = items
        .iter()
        .find(|item| item.name == "旧账号")
        .expect("缺回收站条目");
    assert!(trashed.deleted);
    assert_eq!(trashed.username, "old-user");
}

#[test]
fn missing_file_is_io_error() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let err =
        import_kdbx(&dir.path().join("nope.kdbx"), Some("pw")).unwrap_err();
    assert!(matches!(err, CoreError::Io(_)), "实际: {err:?}");
}

#[test]
fn garbage_bytes_is_kdbx_error() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("garbage.kdbx");
    // 垃圾字节（不是任何合法的 KDB/KDBX 版本签名）→ VersionParse 失败。
    let garbage = [0xDEu8, 0xAD, 0xBE, 0xEF].repeat(32);
    fs::write(&path, &garbage).expect("写入失败");
    let err = import_kdbx(&path, Some("pw")).unwrap_err();
    assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
}

#[test]
fn wrong_password_is_kdbx_error() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kdbx");
    write_fixture(&path);
    let err = import_kdbx(&path, Some("错误口令")).unwrap_err();
    assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
}

#[test]
fn missing_or_blank_password_is_kdbx_error() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("vault.kdbx");
    write_fixture(&path);
    // 未提供口令：空密钥组件错误（DatabaseOpenError::Key）。
    let err = import_kdbx(&path, None).unwrap_err();
    assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
    // 空白口令与未提供同语义。
    let err = import_kdbx(&path, Some("   ")).unwrap_err();
    assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
}

#[test]
fn account_label_falls_back_to_full_path() {
    assert_eq!(account_label(Path::new("/x/vault.kdbx")), "vault");
    assert_eq!(account_label(Path::new("多段 名.kdbx")), "多段 名");
    // 无主干（如 `..`）→ 退回整段路径。
    assert_eq!(account_label(Path::new("..")), "..");
}

// ===== Wave 10 Track D：组链 → 文件夹 / 密码历史 / 附件 / 密钥文件 =====

/// 组链 fixture：根直接条目 +「工作」组条目 +「工作/子文件夹」组条目
/// +「回收站/子组」条目（回收站整棵子树 deleted 且不建文件夹）。
fn fixture_database_with_groups() -> Database {
    let mut database = Database::new();
    let bin_id;
    {
        let mut root = database.root_mut();
        root.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "根条目");
            entry.set_unprotected(fields::USERNAME, "root-user");
        });
        let mut work = root.add_group();
        work.name = "工作".into();
        work.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "工作条目");
            entry.set_unprotected(fields::USERNAME, "work-user");
        });
        let mut sub = work.add_group();
        sub.name = "子文件夹".into();
        sub.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "深层条目");
            entry.set_unprotected(fields::USERNAME, "deep-user");
        });
        let mut bin = root.add_group();
        bin.name = "回收站".into();
        bin_id = bin.id();
        let mut bin_sub = bin.add_group();
        bin_sub.name = "回收站的子组".into();
        bin_sub.add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, "回收站子组条目");
            entry.set_unprotected(fields::USERNAME, "bin-user");
        });
    }
    database.meta.recyclebin_uuid = Some(bin_id.uuid());
    database
}

fn write_group_fixture(path: &Path, password: &str) {
    let database = fixture_database_with_groups();
    let mut buffer = Vec::new();
    database
        .save(&mut buffer, DatabaseKey::new().with_password(password))
        .expect("保存测试库失败");
    fs::write(path, &buffer).expect("写盘失败");
}

/// 组链折叠为 Folder 层级；回收站组（含子组）不建文件夹、条目 deleted。
#[test]
fn group_chains_fold_into_folder_hierarchy() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("分组库.kdbx");
    write_group_fixture(&path, "口令");

    let import = import_kdbx_ex(&path, Some("口令"), None, None).expect("导入失败");
    assert_eq!(import.items.len(), 4);
    // 两个文件夹：工作（根）+ 子文件夹（父=工作）。
    assert_eq!(import.folders.len(), 2, "文件夹数不符: {:?}", import.folders);
    let work = import
        .folders
        .iter()
        .find(|f| f.name == "工作")
        .expect("缺 工作 文件夹");
    assert_eq!(work.parent_id, None);
    let sub = import
        .folders
        .iter()
        .find(|f| f.name == "子文件夹")
        .expect("缺 子文件夹 文件夹");
    assert_eq!(
        sub.parent_id.as_deref(),
        Some(work.id.as_str()),
        "子文件夹应挂在 工作 下"
    );

    let folder_of = |name: &str| {
        import
            .items
            .iter()
            .find(|item| item.name == name)
            .unwrap_or_else(|| panic!("缺条目 {name}"))
    };
    // 根条目：无文件夹。
    assert_eq!(folder_of("根条目").folder_id, None);
    // 工作条目 → 工作文件夹；深层条目 → 子文件夹。
    assert_eq!(folder_of("工作条目").folder_id.as_deref(), Some(work.id.as_str()));
    assert_eq!(folder_of("深层条目").folder_id.as_deref(), Some(sub.id.as_str()));
    // 回收站子组条目：deleted 且不建文件夹。
    let binned = folder_of("回收站子组条目");
    assert!(binned.deleted);
    assert_eq!(binned.folder_id, None);
}

/// 密钥文件往返：口令 + 密钥文件打开成功；缺密钥文件 / 密钥文件缺失路径
/// 分别报 Kdbx / Io。
#[test]
fn keyfile_roundtrip() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("密钥库.kdbx");
    let keyfile = dir.path().join("secret.key");
    // 裸字节密钥文件（keepass 亦接受 v1/v2 XML 形态；此处取 32 字节随机串）。
    fs::write(&keyfile, [0xA5u8; 32]).expect("写密钥文件失败");

    let database = fixture_database();
    let mut key = DatabaseKey::new().with_password("口令");
    let mut reader = fs::File::open(&keyfile).unwrap();
    key = key.with_keyfile(&mut reader).expect("组装密钥失败");
    let mut buffer = Vec::new();
    database.save(&mut buffer, key).expect("保存失败");
    fs::write(&path, &buffer).expect("写盘失败");

    // 口令 + 密钥文件 → 成功。
    let import =
        import_kdbx_ex(&path, Some("口令"), Some(&keyfile), None).expect("带密钥文件导入失败");
    assert_eq!(import.items.len(), 3);
    // 缺密钥文件 → Kdbx 错误（密钥不匹配）。
    let err = import_kdbx_ex(&path, Some("口令"), None, None).unwrap_err();
    assert!(matches!(err, CoreError::Kdbx(_)), "实际: {err:?}");
    // 密钥文件不存在 → Io 错误。
    let err =
        import_kdbx_ex(&path, Some("口令"), Some(&dir.path().join("无.key")), None).unwrap_err();
    assert!(matches!(err, CoreError::Io(_)), "实际: {err:?}");
}

/// 密码历史：keepass entry history → `password_history`（最旧在前），
/// 跳过空密码与相邻重复快照，时间取各历史版本 `last_modification`。
#[test]
fn entry_history_maps_to_password_history() {
    use chrono::TimeZone;
    let day = |d: u32| chrono::NaiveDate::from_ymd_opt(2026, 1, d).unwrap().and_hms_opt(0, 0, 0).unwrap();

    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "带历史");
        entry.set_unprotected(fields::USERNAME, "u");
        // 轨迹（旧 → 新）：第一代(d1) → 第二代(d2) → 重复(d3，密码未变的
        // 编辑快照) → 重复(d4，再编辑) → 空(d5，清空密码)。
        entry.set_protected(fields::PASSWORD, "第一代");
        entry.times.last_modification = Some(day(1));
        entry.edit_tracking(|e| {
            e.set_protected(fields::PASSWORD, "第二代");
            e.times.last_modification = Some(day(2));
        });
        entry.edit_tracking(|e| {
            e.times.last_modification = Some(day(3)); // 密码未变，仅备注类编辑
        });
        entry.edit_tracking(|e| {
            e.set_protected(fields::PASSWORD, "重复");
            e.times.last_modification = Some(day(4));
        });
        entry.edit_tracking(|e| {
            e.set_protected(fields::PASSWORD, "");
            e.times.last_modification = Some(day(5));
        });
    }

    let import = collect_import(&database, None);
    assert_eq!(import.items.len(), 1);
    let history = &import.items[0].password_history;
    // 保留：第一代(d1)、第二代(d2)、重复(d4)；空与相邻重复快照跳过。
    assert_eq!(history.len(), 3, "历史数不符: {history:?}");
    assert_eq!(history[0].password.as_str(), "第一代");
    assert_eq!(history[1].password.as_str(), "第二代");
    assert_eq!(history[2].password.as_str(), "重复");
    assert_eq!(history[0].changed_at, Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap());
    // 相邻重复快照保留较新一份（d3 而非 d2）。
    assert_eq!(history[1].changed_at, Utc.with_ymd_and_hms(2026, 1, 3, 0, 0, 0).unwrap());
    assert_eq!(history[2].changed_at, Utc.with_ymd_and_hms(2026, 1, 4, 0, 0, 0).unwrap());
}

/// 附件迁移：tempdir 保险库 + keepass 附件 → `.kvlt.attachments` 密文
/// 落盘 + 元数据记录 + 同密钥可解回；无 sink 时不迁移。
#[test]
fn attachments_migrate_into_kvlt_dir() {
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let vault_path = dir.path().join("vault.kvlt");
    // 附件密钥与库密钥同源（测试直接取固定密钥）。
    let key = [7u8; 32];
    let sink = AttachmentSink {
        vault_path: &vault_path,
        key: &key,
        pack: None,
    };

    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, "带附件");
        entry.set_unprotected(fields::USERNAME, "u");
        let _attachment =
            entry.add_attachment("发票.png", keepass::db::Value::protected(vec![1, 2, 3, 4]));
    }

    let import = collect_import(&database, Some(&sink));
    assert_eq!(import.items.len(), 1);
    let item = &import.items[0];
    assert_eq!(item.attachments.len(), 1, "附件应迁移: {:?}", item.attachments);
    let meta = &item.attachments[0];
    assert_eq!(meta.name, "发票.png");
    assert_eq!(meta.mime, "image/png");
    assert_eq!(meta.size_bytes, 4);
    // 密文落盘在 .kvlt.attachments 目录（不是明文原字节）。
    let sealed =
        fs::read(crate::attachments::attachments_dir(&vault_path).join(&meta.id))
            .expect("密文文件应存在");
    assert_ne!(sealed, vec![1, 2, 3, 4], "落盘必须是密文");
    assert!(sealed.len() > 4, "密文应含 nonce + tag 开销");
    // 密文可用同密钥解回（upload 与 read 同源）。
    let opened = crate::attachments::read(&vault_path, &key, meta).expect("解密失败");
    assert_eq!(opened, vec![1, 2, 3, 4]);

    // 无 sink：附件不迁移，条目照常。
    let plain = collect_import(&database, None);
    assert_eq!(plain.items[0].attachments.len(), 0);
}

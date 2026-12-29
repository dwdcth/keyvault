//! `bitwarden::sync` 内联测试（Wave 8 起拆分为独立文件，行数红线；
//! `#[path]` 挂载为 `sync::tests`，`use super::*` 语义不变）。
use super::*;

const TOTP_URI: &str =
    "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA1&digits=6&period=30";

fn test_key() -> UserKey {
    UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("测试密钥构造失败")
}

/// 测试用固定时间戳（Unix 秒）。
fn ts(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
}

fn org_key() -> UserKey {
    UserKey::from_raw_64(&(100u8..164).collect::<Vec<u8>>()).expect("组织密钥构造失败")
}

/// 用真实加密把明文字段包成 EncString 字符串（动态 fixture，非字面量）。
fn enc(key: &UserKey, plaintext: &str) -> String {
    key.encrypt_str(plaintext).expect("加密失败").to_ciphertext()
}

/// 带真实加密数据的 sync 响应 fixture（个人 / 组织 / 已删 / 未知类型 / 脏数据）。
fn fixture_sync_response() -> SyncResponse {
    let key = test_key();
    let org = org_key();
    let json = serde_json::json!({
        "profile": { "id": "prof-1", "email": "alice@example.com", "name": "Alice" },
        "folders": [
            { "id": "f-1", "name": enc(&key, "工作") },
            { "id": "f-2", "name": "not-an-encstring!!" }
        ],
        "ciphers": [
            {
                "id": "c-1", "type": 1, "name": enc(&key, "GitHub 账号"),
                "login": {
                    "username": enc(&key, "alice"),
                    "password": enc(&key, "hunter2!中文密码"),
                    "uris": [ { "uri": enc(&key, "https://github.com") } ],
                    "totp": enc(&key, TOTP_URI)
                },
                "notes": enc(&key, "工作账号备注"), "favorite": true, "folderId": "f-1",
                "revisionDate": "2026-01-15T10:00:00.000Z"
            },
            { "id": "c-2", "type": 2, "name": enc(&key, "服务器备忘"),
              "notes": enc(&key, "root 只允许密钥登录") },
            // Wave 10：type 5 已建模 SSH 密钥（专项测试见 sync_extra_tests）；
            // 此处用真正未知的服务器实验类型（99）覆盖「未知类型跳过」分支。
            { "id": "c-3", "type": 99, "name": enc(&key, "未知类型条目") },
            { "id": "c-4", "type": 1, "name": "损坏的密文@@@",
              "login": { "username": enc(&key, "x"), "password": enc(&key, "y") } },
            { "id": "c-5", "type": 1, "name": enc(&key, "已删条目"),
              "login": { "username": enc(&key, "ghost"), "password": enc(&key, "boo") },
              "deleted": true, "deletedDate": "2026-02-02T03:04:05.000Z" },
            { "id": "c-6", "type": 1, "name": enc(&org, "组织共享条目"),
              "login": { "username": enc(&org, "org-user"), "password": enc(&org, "org-pass") },
              "organizationId": "org-1", "revisionDate": "2026-01-16T10:00:00.000Z" }
        ],
        "organizations": [ { "id": "org-1", "key": "4.org-key-wrapped" } ],
        "collections": [ { "id": "col-1", "name": enc(&key, "集合1") } ]
    })
    .to_string();
    super::super::models::parse_sync_response(&json).expect("fixture 解析失败")
}

#[test]
fn decrypt_sync_maps_fields_and_skips_dirty_ciphers() {
    let response = fixture_sync_response();
    let user_key = test_key();
    let mut org_keys = BTreeMap::new();
    org_keys.insert("org-1".to_owned(), org_key());

    let decrypted = decrypt_sync(&response, &user_key, &org_keys);
    assert_eq!(decrypted.profile_id, "prof-1");
    // 6 个 cipher：1 未知类型跳过 + 1 脏密文跳过 + 1 坏文件夹跳过 → 4 条目 / 1 文件夹。
    assert_eq!(decrypted.items.len(), 4);
    assert_eq!(decrypted.mappings.len(), 4);
    assert_eq!(decrypted.folders.len(), 1);
    assert_eq!(decrypted.folders[0].name, "工作");
    assert_eq!(decrypted.folders[0].parent_id, None);

    // 个人登录条目：字段全量映射（中文 / 特殊字符密码 / TOTP 解析 / 首个 uri）。
    let login = decrypted.items.iter().find(|i| i.name == "GitHub 账号").expect("条目缺失");
    assert_eq!(login.username, "alice");
    assert_eq!(login.password.as_str(), "hunter2!中文密码");
    assert_eq!(login.urls, ["https://github.com".to_owned()]);
    let totp = login.totp.as_ref().expect("TOTP 未解析");
    assert_eq!(totp.secret.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    assert_eq!(login.notes, "工作账号备注");
    assert!(login.favorite);
    assert_eq!(login.folder_id.as_deref(), Some("f-1"));
    // 映射同下标对应：cipher_id + revisionDate。
    let idx = decrypted.items.iter().position(|i| i.name == "GitHub 账号").unwrap();
    assert_eq!(decrypted.mappings[idx].cipher_id, "c-1");
    assert_eq!(
        decrypted.mappings[idx].revision_date.to_rfc3339(),
        "2026-01-15T10:00:00+00:00"
    );
    assert!(!decrypted.mappings[idx].dirty);

    // 笔记条目：revisionDate 缺省 → Unix epoch。
    let note = decrypted.items.iter().find(|i| i.name == "服务器备忘").unwrap();
    let idx = decrypted.items.iter().position(|i| i.name == "服务器备忘").unwrap();
    assert_eq!(decrypted.mappings[idx].cipher_id, "c-2");
    assert_eq!(decrypted.mappings[idx].revision_date, DateTime::<Utc>::UNIX_EPOCH);
    assert_eq!(note.notes, "root 只允许密钥登录");

    // 已删条目：deleted 透传 + deleted_at = deletedDate。
    let ghost = decrypted.items.iter().find(|i| i.name == "已删条目").unwrap();
    assert!(ghost.deleted);
    assert_eq!(
        ghost.deleted_at.unwrap().to_rfc3339(),
        "2026-02-02T03:04:05+00:00"
    );

    // 组织条目：组织密钥解密成功。
    let org_item = decrypted.items.iter().find(|i| i.name == "组织共享条目").unwrap();
    assert_eq!(org_item.username, "org-user");
    assert_eq!(org_item.password.as_str(), "org-pass");

    // 跳过项不在结果中：未知类型 / 脏密文。
    assert!(!decrypted.items.iter().any(|i| i.name == "未知类型条目"));
    assert!(!decrypted.items.iter().any(|i| i.name == "损坏的密文@@@"));
    // 全部条目 account_id = profile.email（apply_sync 新增时会覆盖为本地账户）。
    assert!(decrypted.items.iter().all(|i| i.account_id == "alice@example.com"));
}

#[test]
fn decrypt_sync_skips_org_cipher_without_org_key() {
    let response = fixture_sync_response();
    let user_key = test_key();
    // 组织密钥缺失 → 组织条目跳过（其余正常）。
    let decrypted = decrypt_sync(&response, &user_key, &BTreeMap::new());
    assert_eq!(decrypted.items.len(), 3);
    assert!(!decrypted.items.iter().any(|i| i.name == "组织共享条目"));
}

/// P0-11：次要 URI 全量导入（不再只取首个）。
#[test]
fn decrypt_sync_imports_secondary_uris() {
    let key = test_key();
    let json = serde_json::json!({
        "profile": { "id": "prof-1", "email": "alice@example.com", "name": "Alice" },
        "folders": [],
        "ciphers": [
            {
                "id": "c-multi", "type": 1, "name": enc(&key, "多 URI 条目"),
                "login": {
                    "username": enc(&key, "alice"),
                    "password": enc(&key, "pw"),
                    "uris": [
                        { "uri": enc(&key, "https://example.com") },
                        { "uri": enc(&key, "https://www.example.org/login") },
                        { "uri": enc(&key, "") },
                        { "uri": "损坏的密文@@@" }
                    ]
                }
            }
        ],
        "organizations": [],
        "collections": []
    })
    .to_string();
    let response = super::super::models::parse_sync_response(&json).expect("fixture 解析失败");
    let decrypted = decrypt_sync(&response, &key, &BTreeMap::new());
    assert_eq!(decrypted.items.len(), 1);
    // 两条非空 URI 依序保留（空串与损坏密文跳过，不毁条目）。
    assert_eq!(
        decrypted.items[0].urls,
        [
            "https://example.com".to_owned(),
            "https://www.example.org/login".to_owned()
        ]
    );
}

// ===== apply_sync 合并分支 =====

fn vault_with_account() -> Vault {
    let account = crate::model::Account {
        id: "local-acc".to_owned(),
        label: "本地保险库".to_owned(),
        kind: crate::model::AccountKind::Local,
        color_seed: 0,
        locked: false,
        created_at: DateTime::<Utc>::UNIX_EPOCH,
        updated_at: DateTime::<Utc>::UNIX_EPOCH,
        last_sync_at: None,
    };
    Vault { accounts: vec![account], ..Vault::default() }
}

/// 构造单条目远端载荷。
fn remote_of(item: &VaultItem, cipher_id: &str, revision: DateTime<Utc>) -> DecryptedSync {
    DecryptedSync {
        profile_id: "prof-1".to_owned(),
        folders: vec![Folder {
            id: "f-1".to_owned(),
            name: "远端文件夹".to_owned(),
            parent_id: None,
        }],
        items: vec![item.clone()],
        mappings: vec![CipherMapping {
            cipher_id: cipher_id.to_owned(),
            revision_date: revision,
            dirty: false,
        }],
        passkeys: Vec::new(),
        equivalent_domains: Vec::new(),
        domains_from_remote: false,
        skipped_ciphers: 0,
    }
}

fn plain_item(name: &str) -> VaultItem {
    let now = Utc::now();
    VaultItem {
        id: Vault::new_uuid(),
        account_id: "alice@example.com".to_owned(),
        name: name.to_owned(),
        username: "user".to_owned(),
        password: SecretString::new("pass"),
        urls: vec!["https://example.com".to_owned()],
        totp: None,
        notes: "notes".to_owned(),
        tags: vec![],
        fields: vec![],
        attachments: vec![],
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

#[test]
fn apply_sync_adds_and_sets_mapping() {
    let mut vault = vault_with_account();
    let item = plain_item("新增条目");
    let remote = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!(report.added, 1);
    assert_eq!(report.updated, 0);
    assert_eq!(report.conflicted, 0);
    assert_eq!(report.trashed, 0);
    assert_eq!(report.unchanged, 0);
    // 本地条目 account_id 覆盖为保险库账户 id。
    assert_eq!(vault.items.len(), 1);
    assert_eq!(vault.items[0].name, "新增条目");
    assert_eq!(vault.items[0].account_id, "local-acc");
    // 映射：本地条目 id ↔ cipher_id。
    let mapping = vault.sync_state.mappings.get(&vault.items[0].id).expect("映射缺失");
    assert_eq!(mapping.cipher_id, "cipher-1");
    assert_eq!(mapping.revision_date, DateTime::<Utc>::UNIX_EPOCH);
    assert!(!mapping.dirty);
    // 文件夹按 id upsert。
    assert!(vault.folders.iter().any(|f| f.id == "f-1" && f.name == "远端文件夹"));
}

#[test]
fn apply_sync_updates_when_local_not_dirty() {
    let mut vault = vault_with_account();
    let item = plain_item("条目");
    let remote_v1 = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
    apply_sync(&mut vault, "local-acc", &remote_v1);
    let local_id = vault.items[0].id.clone();
    let local_created_at = vault.items[0].created_at;

    // 远端更新：新名字 + 新 revisionDate。
    let mut updated_item = plain_item("远端新名字");
    updated_item.username = "new-user".to_owned();
    let new_revision = ts(1_800_000_000);
    let remote_v2 = remote_of(&updated_item, "cipher-1", new_revision);
    let report = apply_sync(&mut vault, "local-acc", &remote_v2);

    assert_eq!(report.updated, 1);
    assert_eq!(report.conflicted, 0);
    // 字段覆盖，但保留本地 id / created_at / account_id。
    assert_eq!(vault.items[0].id, local_id);
    assert_eq!(vault.items[0].created_at, local_created_at);
    assert_eq!(vault.items[0].account_id, "local-acc");
    assert_eq!(vault.items[0].name, "远端新名字");
    assert_eq!(vault.items[0].username, "new-user");
    // 映射推进。
    let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
    assert_eq!(mapping.revision_date, new_revision);
    assert!(!mapping.dirty);

    // 再来一次同 revision 的 sync → unchanged。
    let report = apply_sync(&mut vault, "local-acc", &remote_v2);
    assert_eq!(report.unchanged, 1);
    assert_eq!(report.updated, 0);
}

/// P0-11（Wave 10 修订）：远端缺省（空集合 / None）时保留本地 `attachments` /
/// `tags` / `expires_at` / `password_changed_at` 四项本地专属元数据；
/// `fields` 自 Wave 10 起由 Bitwarden 载荷全量承载 → 无条件覆盖
/// （远端清空即本地清空）。
#[test]
fn apply_sync_preserves_local_only_metadata_on_update() {
    let mut vault = vault_with_account();
    let item = plain_item("条目");
    let remote_v1 = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
    apply_sync(&mut vault, "local-acc", &remote_v1);
    let local_id = vault.items[0].id.clone();

    // 本地 enrich：标签 / 自定义字段 / 附件 / 过期与改密时间。
    let local_item = vault.items[0].clone();
    vault.items[0].tags = vec!["工作".to_owned()];
    vault.items[0].fields = vec![crate::model::CustomField {
        label: "PIN".to_owned(),
        value: SecretString::new("123456"),
        hidden: true,
    kind: Default::default(),
    }];
    vault.items[0].attachments = vec![crate::model::AttachmentMeta {
        id: "att-1".to_owned(),
        name: "凭证.png".to_owned(),
        mime: "image/png".to_owned(),
        size_bytes: 1024,
    }];
    let expires = ts(1_900_000_000);
    let changed = ts(1_800_000_000);
    vault.items[0].expires_at = Some(expires);
    vault.items[0].password_changed_at = Some(changed);
    // 次要 URL 也属本地增量（远端载荷只有一个）。
    vault.items[0].urls.push("https://mirror.example.net".to_owned());
    let _ = local_item;

    // 远端更新（解密层从不携带这四项 + 只有首个 URI；fields 为空 = 远端已清空）。
    let mut updated = plain_item("远端新名字");
    updated.urls = vec!["https://example.com".to_owned()];
    let remote_v2 = remote_of(&updated, "cipher-1", ts(1_800_000_500));
    let report = apply_sync(&mut vault, "local-acc", &remote_v2);
    assert_eq!(report.updated, 1);

    let item = &vault.items[0];
    assert_eq!(item.id, local_id);
    assert_eq!(item.name, "远端新名字");
    // 本地专属元数据全部保留。
    assert_eq!(item.tags, ["工作".to_owned()]);
    assert_eq!(item.attachments.len(), 1);
    assert_eq!(item.attachments[0].id, "att-1");
    assert_eq!(item.expires_at, Some(expires));
    assert_eq!(item.password_changed_at, Some(changed));
    // fields 已由远端全量承载：远端空 → 本地清空（不再保留本地值）。
    assert!(item.fields.is_empty(), "远端 fields 应覆盖本地：{item:?}");
    // URL 覆盖为远端值（URL 是远端承载字段）。
    assert_eq!(item.urls, ["https://example.com".to_owned()]);

    // 反向：远端带 fields（含 Hidden 类型）→ 覆盖本地。
    let mut with_fields = plain_item("远端带字段");
    with_fields.fields = vec![crate::model::CustomField {
        label: "OTP 备用".to_owned(),
        value: SecretString::new("998877"),
        hidden: true,
    kind: Default::default(),
    }];
    let remote_v3 = remote_of(&with_fields, "cipher-1", ts(1_800_000_900));
    let report = apply_sync(&mut vault, "local-acc", &remote_v3);
    assert_eq!(report.updated, 1);
    assert_eq!(vault.items[0].fields[0].label, "OTP 备用");
    assert_eq!(vault.items[0].fields[0].value.as_str(), "998877");
}

#[test]
fn apply_sync_conflict_captures_pair_and_keeps_local() {
    let mut vault = vault_with_account();
    let item = plain_item("初始条目");
    let remote_v1 = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
    apply_sync(&mut vault, "local-acc", &remote_v1);
    let local_id = vault.items[0].id.clone();

    // 本地编辑 → 脏；远端也更新（新 revision）。
    vault.items[0].name = "本地修改".to_owned();
    vault.items[0].username = "local-user".to_owned();
    mark_dirty(&mut vault, &local_id);

    let mut remote_item = plain_item("远端修改");
    remote_item.username = "remote-user".to_owned();
    let new_revision = ts(1_800_000_000);
    let old_mapping = vault.sync_state.mappings.get(&local_id).cloned().unwrap();
    let remote_v2 = remote_of(&remote_item, "cipher-1", new_revision);

    let report = apply_sync(&mut vault, "local-acc", &remote_v2);
    assert_eq!(report.conflicted, 1);
    assert_eq!(report.updated, 0);
    assert_eq!(report.conflicts.len(), 1);
    // 本地条目与映射都未动。
    assert_eq!(vault.items[0].name, "本地修改");
    assert_eq!(vault.items[0].username, "local-user");
    let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
    assert_eq!(mapping.revision_date, old_mapping.revision_date);
    assert!(mapping.dirty);
    // ConflictPair 双方快照正确。
    let pair = &report.conflicts[0];
    assert_eq!(pair.local.name, "本地修改");
    assert_eq!(pair.local.id, local_id);
    assert_eq!(pair.remote.name, "远端修改");
    assert_eq!(pair.remote.username, "remote-user");
    assert_eq!(pair.mapping.cipher_id, "cipher-1");
    assert_eq!(pair.mapping.revision_date, DateTime::<Utc>::UNIX_EPOCH);
    assert_eq!(pair.remote_revision, new_revision);
}

#[test]
fn apply_sync_trashes_remote_deleted() {
    let mut vault = vault_with_account();
    let item = plain_item("待删条目");
    let remote_v1 = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
    apply_sync(&mut vault, "local-acc", &remote_v1);
    let local_id = vault.items[0].id.clone();
    assert!(!vault.items[0].deleted);

    // 远端软删除（deleted + deletedDate）。
    let mut ghost = plain_item("待删条目");
    ghost.deleted = true;
    ghost.deleted_at = Some(ts(1_800_000_000));
    let remote_v2 = remote_of(&ghost, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
    let report = apply_sync(&mut vault, "local-acc", &remote_v2);

    assert_eq!(report.trashed, 1);
    assert!(vault.items[0].deleted);
    assert_eq!(vault.items[0].deleted_at.unwrap(), ts(1_800_000_000));
    // 映射保留（本地不再推送已删条目：dirty 清零）。
    let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
    assert!(!mapping.dirty);
}

#[test]
fn apply_sync_unchanged_when_local_dirty_and_remote_same() {
    let mut vault = vault_with_account();
    let item = plain_item("脏条目");
    let same_revision = ts(1_700_000_000);
    let remote = remote_of(&item, "cipher-1", same_revision);
    apply_sync(&mut vault, "local-acc", &remote);
    let local_id = vault.items[0].id.clone();

    // 本地脏但远端同版本 → unchanged（等本地推送）。
    mark_dirty(&mut vault, &local_id);
    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!(report.unchanged, 1);
    assert_eq!(report.conflicted, 0);
    assert!(vault.sync_state.mappings.get(&local_id).unwrap().dirty);
}

/// P0-11：HashMap 索引路径下多远端条目批量合并仍逐条正确
///（新增 / 更新 / 冲突 / 软删除混合，防止索引错位）。
#[test]
fn apply_sync_mixed_batch_with_indexed_lookup() {
    let mut vault = vault_with_account();
    // 预置三条已映射条目（different ciphers + 本地条目乱序插入干扰索引）。
    let items: Vec<VaultItem> =
        (0..3).map(|i| plain_item(&format!("条目{i}"))).collect();
    let ciphers = ["cipher-a", "cipher-b", "cipher-c"];
    let mut remote_items = Vec::new();
    let mut remote_mappings = Vec::new();
    for ((item, cipher), idx) in items.iter().zip(ciphers.iter()).zip(0..) {
        apply_sync(&mut vault, "local-acc", &remote_of(item, cipher, DateTime::<Utc>::UNIX_EPOCH));
        remote_items.push(plain_item(&format!("条目{idx}")));
        remote_mappings.push(CipherMapping {
            cipher_id: (*cipher).to_owned(),
            revision_date: DateTime::<Utc>::UNIX_EPOCH,
            dirty: false,
        });
        let _ = idx;
    }
    assert_eq!(vault.items.len(), 3);
    // 本地反向打乱顺序（非零开销验证索引按 id 而非下标）。
    vault.items.reverse();

    // 远端三条同时推进：a 更新、b 软删、c 不变；另带一条全新 d。
    let revision2 = ts(1_750_000_000);
    remote_items[0].name = "条目0-更新".to_owned();
    remote_mappings[0].revision_date = revision2;
    remote_items[1].deleted = true;
    remote_items[1].deleted_at = Some(revision2);
    remote_mappings[1].revision_date = revision2;
    let fresh = plain_item("全新条目");
    remote_items.push(fresh);
    remote_mappings.push(CipherMapping {
        cipher_id: "cipher-d".to_owned(),
        revision_date: revision2,
        dirty: false,
    });
    let remote = DecryptedSync {
        profile_id: "prof-1".to_owned(),
        folders: vec![],
        items: remote_items,
        mappings: remote_mappings,
        passkeys: Vec::new(),
        equivalent_domains: Vec::new(),
        domains_from_remote: false,
        skipped_ciphers: 0,
    };
    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!((report.added, report.updated, report.trashed, report.unchanged), (1, 1, 1, 1));

    let by_name = |name: &str| vault.items.iter().find(|i| i.name == name).unwrap();
    assert_eq!(by_name("条目0-更新").name, "条目0-更新");
    assert!(by_name("条目1").deleted, "cipher-b 软删应落到正确条目");
    assert!(!by_name("条目2").deleted, "cipher-c 不变");
    assert!(vault.items.iter().any(|i| i.name == "全新条目"));
}

/// Bitwarden `login.fido2Credentials` 端到端解密 + 合并进 `vault.passkeys`（含签名计数不回退）。
#[test]
fn decrypt_sync_and_apply_imports_fido2_passkeys() {
    use base64::Engine as _;
    use p256::pkcs8::EncodePrivateKey as _;

    let user_key = UserKey::from_raw_64(&[7_u8; 64]).expect("user key");
    let enc = |plain: &str| user_key.encrypt_str(plain).expect("encrypt").to_ciphertext();

    // 生成真实 P-256 私钥，编码为 Bitwarden 的 base64url PKCS#8 DER。
    let mut seed_rng = rand::rng();
    use p256::elliptic_curve::Generate as _;
    let signing_key = p256::ecdsa::SigningKey::generate_from_rng(&mut seed_rng);
    let pkcs8_der = signing_key.to_pkcs8_der().expect("pkcs8 der");
    let key_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pkcs8_der.as_bytes());
    let handle_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"user-handle-42");

    let json = serde_json::json!({
        "profile": { "id": "p-1", "email": "alice@example.com", "name": "Alice" },
        "folders": [],
        "ciphers": [{
            "id": "c-passkey",
            "type": 1,
            "name": enc("GitHub"),
            "login": {
                "username": enc("alice"),
                "uris": [{ "uri": enc("https://github.com") }],
                "fido2Credentials": [{
                    "credentialId": enc("cred-bw-1"),
                    "keyType": enc("public-key"),
                    "keyAlgorithm": enc("ECDSA"),
                    "keyCurve": enc("P-256"),
                    "keyValue": enc(&key_b64url),
                    "rpId": enc("github.com"),
                    "userHandle": enc(&handle_b64url),
                    "userName": enc("alice"),
                    "userDisplayName": enc("Alice W"),
                    "counter": enc("7"),
                    "creationDate": "2025-06-01T12:00:00Z"
                }]
            }
        }]
    });
    let sync_resp: SyncResponse = serde_json::from_value(json).expect("parse sync json");
    let decrypted = decrypt_sync(&sync_resp, &user_key, &BTreeMap::new());
    assert_eq!(decrypted.passkeys.len(), 1);
    let pk = &decrypted.passkeys[0];
    assert_eq!(pk.id, "cred-bw-1");
    assert_eq!(pk.rp_id, "github.com");
    assert_eq!(pk.user_name, "alice");
    assert_eq!(pk.user_display_name, "Alice W");
    assert_eq!(pk.user_id, b"user-handle-42");
    assert_eq!(pk.alg, PasskeyAlg::Es256);
    assert_eq!(pk.sign_count, 7);

    // 验证签名 & 验签闭环真实可用。
    let auth_data = crate::passkeys::authenticator_data("github.com", 7, None);
    let client_json = r#"{"type":"webauthn.get","challenge":"abc"}"#;
    let sig = crate::passkeys::sign_assertion(pk, &auth_data, client_json).expect("sign");
    assert!(crate::passkeys::verify_assertion(pk, &auth_data, client_json, &sig));

    // 合并入库 + 第二次远端 counter 较小时不回退。
    let mut vault = vault_with_account();
    apply_sync(&mut vault, "local-acc", &decrypted);
    assert_eq!(vault.passkeys.len(), 1);
    vault.passkeys[0].sign_count = 12;
    apply_sync(&mut vault, "local-acc", &decrypted);
    assert_eq!(vault.passkeys[0].sign_count, 12, "签名计数不应被较小的远端值回退");
}

#[test]
fn decrypt_fido2_decodes_b64_and_uuid_raw_ids() {
    use base64::Engine as _;
    use p256::elliptic_curve::Generate as _;
    use p256::pkcs8::EncodePrivateKey as _;

    let user_key = UserKey::from_raw_64(&[9_u8; 64]).expect("user key");
    let enc = |plain: &str| user_key.encrypt_str(plain).expect("encrypt").to_ciphertext();
    let mut rng = rand::rng();
    let signing_key = p256::ecdsa::SigningKey::generate_from_rng(&mut rng);
    let pkcs8_der = signing_key.to_pkcs8_der().expect("pkcs8 der");
    let key_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pkcs8_der.as_bytes());

    let raw_bytes = [0xDE_u8, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40];
    let b64_id = format!(
        "b64.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_bytes)
    );
    let uuid_str = "550e8400-e29b-41d4-a716-446655440000";
    let expected_uuid = uuid::Uuid::parse_str(uuid_str).expect("uuid").as_bytes().to_vec();

    let json = serde_json::json!({
        "profile": { "id": "p-1", "email": "alice@example.com" },
        "folders": [],
        "ciphers": [
            {
                "id": "c-b64",
                "type": 1,
                "name": enc("B64 Site"),
                "login": {
                    "fido2Credentials": [
                        {
                            "credentialId": enc(&b64_id),
                            "keyValue": enc(&key_b64url),
                            "rpId": enc("b64.example.com")
                        },
                        {
                            "credentialId": enc(uuid_str),
                            "keyValue": enc(&key_b64url),
                            "rpId": enc("uuid.example.com")
                        }
                    ]
                }
            },
            {
                "id": "c-deleted",
                "type": 1,
                "name": enc("Deleted Site"),
                "deletedDate": "2026-02-01T00:00:00Z",
                "login": {
                    "fido2Credentials": [{
                        "credentialId": enc("cred-deleted"),
                        "keyValue": enc(&key_b64url),
                        "rpId": enc("deleted.example.com")
                    }]
                }
            },
            {
                "id": "c-bad-b64",
                "type": 1,
                "name": enc("Bad B64 Site"),
                "login": {
                    "fido2Credentials": [{
                        "credentialId": enc("b64.!!!"),
                        "keyValue": enc(&key_b64url),
                        "rpId": enc("bad.example.com")
                    }]
                }
            }
        ]
    });
    let sync_resp: SyncResponse = serde_json::from_value(json).expect("parse sync json");
    let decrypted = decrypt_sync(&sync_resp, &user_key, &BTreeMap::new());
    assert_eq!(decrypted.passkeys.len(), 2, "已删除条目与损坏 b64. 凭据应跳过");

    let b64_pk = decrypted.passkeys.iter().find(|p| p.id == b64_id).expect("b64 passkey");
    assert_eq!(b64_pk.raw_id, raw_bytes);
    assert_eq!(b64_pk.wire_id(), &raw_bytes[..]);

    let uuid_pk = decrypted.passkeys.iter().find(|p| p.id == uuid_str).expect("uuid passkey");
    assert_eq!(uuid_pk.raw_id, expected_uuid);
    assert_eq!(uuid_pk.wire_id(), expected_uuid.as_slice());

    // 墓碑过滤：deleted_passkey_ids 中的凭据不得被重新插入或更新。
    let mut vault = vault_with_account();
    vault.sync_state.deleted_passkey_ids.insert(b64_id.clone());
    apply_sync(&mut vault, "local-acc", &decrypted);
    assert_eq!(vault.passkeys.len(), 1);
    assert_eq!(vault.passkeys[0].id, uuid_str);

    // 账户不存在时安全早退，不插入条目/passkeys/映射。
    let mut empty_vault = Vault::default();
    let report = apply_sync(&mut empty_vault, "deleted-acc", &decrypted);
    assert_eq!(report.added, 0);
    assert!(empty_vault.items.is_empty());
    assert!(empty_vault.passkeys.is_empty());
    assert!(empty_vault.sync_state.mappings.is_empty());
}

#[test]
fn decrypt_fido2_supports_b64_colon_ed25519_and_plain_counter() {
    use base64::Engine as _;

    let user_key = UserKey::from_raw_64(&[11_u8; 64]).expect("user key");
    let enc = |plain: &str| user_key.encrypt_str(plain).expect("encrypt").to_ciphertext();

    const ED25519_PKCS8_PREFIX: [u8; 16] = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    ];
    let seed = [0x42_u8; 32];
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8.extend_from_slice(&seed);
    let key_b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pkcs8);
    let raw_bytes = [0xCA_u8, 0xFE, 0xBA, 0xBE, 0x01, 0x02];
    let b64_colon_id = format!(
        "b64:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_bytes)
    );

    let json = serde_json::json!({
        "profile": { "id": "p-1", "email": "ed@example.com" },
        "folders": [],
        "ciphers": [{
            "id": "c-ed",
            "type": 1,
            "name": enc("EdDSA Site"),
            "login": {
                "fido2Credentials": [{
                    "credentialId": enc(&b64_colon_id),
                    "keyAlgorithm": enc("EdDSA"),
                    "keyCurve": enc("Ed25519"),
                    "keyValue": enc(&key_b64url),
                    "rpId": enc("ed.example.com"),
                    "counter": 3,
                    "creationDate": "2025-04-01T10:20:30"
                }]
            }
        }]
    });
    let sync_resp: SyncResponse = serde_json::from_value(json).expect("parse sync json");
    let decrypted = decrypt_sync(&sync_resp, &user_key, &BTreeMap::new());
    assert_eq!(decrypted.passkeys.len(), 1);
    let pk = &decrypted.passkeys[0];
    assert_eq!(pk.raw_id, raw_bytes);
    assert_eq!(pk.alg, PasskeyAlg::EdDsa);
    assert_eq!(pk.sign_count, 3);

    let auth_data = crate::passkeys::authenticator_data("ed.example.com", 3, None);
    let client_json = r#"{"type":"webauthn.get","challenge":"xyz"}"#;
    let sig = crate::passkeys::sign_assertion(pk, &auth_data, client_json).expect("sign ed");
    assert!(crate::passkeys::verify_assertion(pk, &auth_data, client_json, &sig));
}

#[test]
fn mark_dirty_dirty_items_and_set_mapping() {
    let mut vault = vault_with_account();
    let item_a = plain_item("A");
    let item_b = plain_item("B");
    vault.items.push(item_a.clone());
    vault.items.push(item_b.clone());

    // 未映射条目：mark_dirty 无效果，dirty_items 不含。
    mark_dirty(&mut vault, &item_a.id);
    assert!(dirty_items(&vault, "alice@example.com").is_empty());

    // set_mapping 建映射（dirty=false）。
    set_mapping(&mut vault, &item_a.id, "cipher-a", DateTime::<Utc>::UNIX_EPOCH);
    let mapping = vault.sync_state.mappings.get(&item_a.id).unwrap();
    assert_eq!(mapping.cipher_id, "cipher-a");
    assert!(!mapping.dirty);

    // mark_dirty → 该账户脏条目列表；其他账户条目不在内。
    mark_dirty(&mut vault, &item_a.id);
    let dirty = dirty_items(&vault, "alice@example.com");
    assert_eq!(dirty.len(), 1);
    assert_eq!(dirty[0].id, item_a.id);
    assert!(vault.sync_state.mappings.get(&item_a.id).unwrap().dirty);
    // 条目属于别的账户 → 不在列表。
    let other_id = vault.items[1].id.clone();
    vault.items[1].account_id = "其他账户".to_owned();
    mark_dirty(&mut vault, &other_id);
    assert_eq!(dirty_items(&vault, "alice@example.com").len(), 1);

    // 再 set_mapping（写回成功后）→ dirty 清零。
    set_mapping(&mut vault, &item_a.id, "cipher-a", ts(1_800_000_000));
    assert!(!vault.sync_state.mappings.get(&item_a.id).unwrap().dirty);
}


// Wave 10.1 追加测试整体拆分至子模块文件（行数红线；`use super::*`
// 经父 tests 模块可达全部 helper——子模块可见祖先私有项）。
#[path = "sync_wave10_tests.rs"]
mod wave10;

//! `bitwarden::sync` Wave 10.1 追加测试（自 `sync_tests` 拆出，行数红线）。
use super::*;

/// Wave 10.1 P1-9：核心凭据字段（username / password / notes / totp）密文
/// **存在但解密失败** → 跳过整条目（不以空串覆盖本地有效值、不推进
/// revision_date）；字段缺失仍按空值导入。
#[test]
fn decrypt_sync_skips_cipher_with_corrupt_credential_ciphertext() {
    let user_key = test_key();
    let corrupt = "2.损坏@@@";
    let json = serde_json::json!({
        "profile": { "id": "p", "email": "e@x.com" },
        "folders": [],
        "ciphers": [
            // name 合法、username 密文损坏 → 整条跳过。
            { "id": "c-badu", "type": 1, "name": enc(&user_key, "用户名损坏条目"),
              "login": { "username": corrupt, "password": enc(&user_key, "pw") } },
            // name 合法、password 密文损坏 → 整条跳过。
            { "id": "c-badp", "type": 1, "name": enc(&user_key, "密码损坏条目"),
              "login": { "username": enc(&user_key, "u"), "password": corrupt } },
            // notes 密文损坏 → 整条跳过。
            { "id": "c-badn", "type": 1, "name": enc(&user_key, "备注损坏条目"),
              "login": {}, "notes": corrupt },
            // totp 密文损坏 → 整条跳过（防本地 TOTP 被静默清空）。
            { "id": "c-badt", "type": 1, "name": enc(&user_key, "TOTP损坏条目"),
              "login": { "totp": corrupt } },
            // 字段缺失（而非损坏）→ 正常导入空值。
            { "id": "c-ok", "type": 1, "name": enc(&user_key, "无凭据条目"), "login": {} }
        ],
        "organizations": []
    })
    .to_string();
    let response =
        crate::bitwarden::models::parse_sync_response(&json).expect("fixture 解析失败");
    let decrypted = decrypt_sync(&response, &user_key, &BTreeMap::new());
    assert_eq!(
        decrypted.items.len(),
        1,
        "四个损坏条目应全部跳过: {:?}",
        decrypted.items.iter().map(|i| i.name.as_str()).collect::<Vec<_>>()
    );
    assert_eq!(decrypted.items[0].name, "无凭据条目");
    assert_eq!(decrypted.mappings[0].cipher_id, "c-ok");
}

/// Wave 10.1 P2：远端软删除撞上本地 dirty 且远端更新 → 冲突提示
/// （保本地、映射不动），不再静默吞掉本地编辑。
#[test]
fn apply_sync_soft_delete_vs_dirty_reports_conflict() {
    let mut vault = vault_with_account();
    let mut item = plain_item("本地编辑中的条目");
    item.id = "local-softdel".to_owned();
    item.account_id = "local-acc".to_owned();
    vault.items.push(item.clone());
    vault.sync_state.mappings.insert(
        "local-softdel".to_owned(),
        CipherMapping {
            cipher_id: "cipher-softdel".to_owned(),
            revision_date: DateTime::<Utc>::UNIX_EPOCH,
            dirty: true,
        },
    );

    let mut remote_item = plain_item("远端已删条目");
    remote_item.deleted = true;
    remote_item.deleted_at = Some(ts(1_900_000_000));
    let remote = DecryptedSync {
        profile_id: "prof-1".to_owned(),
        folders: vec![],
        items: vec![remote_item.clone()],
        mappings: vec![CipherMapping {
            cipher_id: "cipher-softdel".to_owned(),
            revision_date: ts(1_900_000_000),
            dirty: false,
        }],
        passkeys: Vec::new(),
        equivalent_domains: Vec::new(),
        domains_from_remote: false,
    };
    let report = apply_sync(&mut vault, "local-acc", &remote);
    assert_eq!(report.conflicted, 1, "软删撞 dirty 应报冲突");
    assert_eq!(report.trashed, 0);
    assert_eq!(report.conflicts.len(), 1);
    // 本地条目保持未删（保本地编辑）。
    let kept = vault.items.iter().find(|i| i.id == "local-softdel").unwrap();
    assert!(!kept.deleted);
    // 映射不动（dirty 保持，revision 不推进）。
    let mapping = vault.sync_state.mappings.get("local-softdel").unwrap();
    assert!(mapping.dirty);
    assert_eq!(mapping.revision_date, DateTime::<Utc>::UNIX_EPOCH);
}

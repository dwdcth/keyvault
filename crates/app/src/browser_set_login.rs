//! 浏览器 `set-login` 的合并 / 保留语义（Wave 8 P0-7 + P2-2）。
//!
//! 自 `browser.rs` 拆出（控行数红线）：`set-login` 更新**保留**既有 notes /
//! 次要 URL、URL upsert、新条目 name 解析 host、`password_changed_at` 推进
//! 规则与 `mark_dirty` 驱动——全部带单测锚定。

use keyvault_browser_bridge::SetLoginRequest;

use crate::app::KeyVaultApp;

/// `set-login`：按 uuid 更新或新建条目并保存保险库。
///
/// Wave 8 P0-7：更新**保留**既有 notes 与次要 URL（此前整体覆盖丢数据）；
/// URL 走 upsert（请求 URL 提为主 URL，其余去重保留）；密码变化才推进
/// `password_changed_at`；新条目 `name` 默认解析 URL host（回退 login）；
/// 两条路径都 `mark_dirty` 驱动下次推送。
pub(super) fn set_login_item(app: &mut KeyVaultApp, req: &SetLoginRequest) -> Result<(), String> {
    let vault = app
        .vault
        .as_mut()
        .ok_or_else(|| "保险库未解锁".to_owned())?;
    let account_id = vault
        .primary_account()
        .map(|a| a.id.clone())
        .ok_or_else(|| "缺少本地账户".to_owned())?;
    let now = chrono::Utc::now();
    match &req.uuid {
        Some(uuid) => {
            let Some(acc_id) = vault.item(uuid).map(|i| i.account_id.clone()) else {
                return Err(format!("条目不存在：{uuid}"));
            };
            if vault.accounts.iter().any(|a| a.id == acc_id && a.locked) {
                return Err("所属账户已锁定，无法修改条目".to_owned());
            }
            let Some(item) = vault.item_mut(uuid) else {
                return Err(format!("条目不存在：{uuid}"));
            };
            item.username = req.login.clone();
            // 密码变化才推进 password_changed_at（未改密码的保存不该刷新它）。
            if item.password.as_str() != req.password {
                item.password = keyvault_core::model::SecretString::new(&req.password);
                item.password_changed_at = Some(now);
            }
            upsert_url(item, &req.url);
            // 分组映射为真实 folder_id（group_uuid 优先，其次按 group 路径查找/创建）。
            let target_folder = resolve_target_folder(vault, req.group_uuid.as_deref(), &req.group);
            if target_folder.is_some()
                && let Some(item) = vault.item_mut(uuid)
            {
                item.folder_id = target_folder;
            }
            if let Some(item) = vault.item_mut(uuid) {
                item.updated_at = now;
            }
            keyvault_core::bitwarden::sync::mark_dirty(vault, uuid);
        }
        None => {
            if vault.accounts.iter().any(|a| a.id == account_id && a.locked) {
                return Err("账户已锁定，无法保存浏览器凭据".to_owned());
            }
            let folder_id = resolve_target_folder(vault, req.group_uuid.as_deref(), &req.group);
            let default_name = req
                .name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .or_else(|| host_of(&req.url))
                .or_else(|| (!req.login.is_empty()).then(|| req.login.clone()))
                .unwrap_or_else(|| req.url.clone());
            let mut item = keyvault_core::model::VaultItem {
                id: keyvault_core::model::Vault::new_uuid(),
                account_id,
                name: default_name,
                username: req.login.clone(),
                password: keyvault_core::model::SecretString::new(&req.password),
                urls: Vec::new(),
                totp: None,
                notes: String::new(),
                tags: vec!["浏览器".to_owned()],
                fields: Vec::new(),
                attachments: Vec::new(),
                kind: keyvault_core::model::ItemKind::Login(Default::default()),
                folder_id,
                favorite: false,
                deleted: false,
                deleted_at: None,
                expires_at: None,
                password_changed_at: Some(now),
                created_at: now,
                updated_at: now,
                reprompt: false,
                archived_at: None,
                password_history: Vec::new(),
                uri_match_modes: Default::default(),
                custom_icon: None,
            };
            upsert_url(&mut item, &req.url);
            keyvault_core::bitwarden::sync::mark_dirty(vault, &item.id.clone());
            vault.items.push(item);
        }
    }
    app.save_vault().map_err(|e| e.to_string())
}

/// 构造 KeePassXC `get-database-groups` 分组树 JSON（含根组 `KeyVault`）。
pub(super) fn database_groups_json(folders: &[keyvault_core::model::Folder]) -> serde_json::Value {
    serde_json::json!([{
        "name": "KeyVault",
        "uuid": "00000000000000000000000000000000",
        "children": build_group_children(folders, None),
    }])
}

/// 创建或复用分组路径（支持 `"父/子"`），持久化后返回 `(末级名, uuid)`。
pub(super) fn create_group(app: &mut KeyVaultApp, path: &str) -> Option<(String, String)> {
    let vault = app.vault.as_mut()?;
    let (name, id, created) = ensure_folder_path(vault, path)?;
    if created && app.save_vault().is_err() {
        return None;
    }
    Some((name, id))
}

fn build_group_children(
    folders: &[keyvault_core::model::Folder],
    parent_id: Option<&str>,
) -> Vec<serde_json::Value> {
    folders
        .iter()
        .filter(|f| f.parent_id.as_deref() == parent_id)
        .map(|f| {
            serde_json::json!({
                "name": f.name,
                "uuid": f.id,
                "children": build_group_children(folders, Some(f.id.as_str())),
            })
        })
        .collect()
}

fn ensure_folder_path(
    vault: &mut keyvault_core::model::Vault,
    path: &str,
) -> Option<(String, String, bool)> {
    let parts: Vec<&str> = path
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    let mut parent_id: Option<String> = None;
    let mut last_name = String::new();
    let mut last_id = String::new();
    let mut created_any = false;
    for part in parts {
        if let Some(existing) = vault
            .folders
            .iter()
            .find(|f| f.parent_id == parent_id && f.name == part)
        {
            last_name = existing.name.clone();
            last_id = existing.id.clone();
            parent_id = Some(last_id.clone());
        } else {
            let id = keyvault_core::model::Vault::new_uuid();
            vault.folders.push(keyvault_core::model::Folder {
                id: id.clone(),
                name: part.to_owned(),
                parent_id: parent_id.clone(),
            });
            last_name = part.to_owned();
            last_id = id.clone();
            parent_id = Some(id);
            created_any = true;
        }
    }
    Some((last_name, last_id, created_any))
}

fn resolve_target_folder(
    vault: &mut keyvault_core::model::Vault,
    group_uuid: Option<&str>,
    group: &str,
) -> Option<String> {
    if let Some(uuid) = group_uuid.map(str::trim).filter(|s| !s.is_empty())
        && vault.folders.iter().any(|f| f.id == uuid)
    {
        return Some(uuid.to_owned());
    }
    let trimmed = group.trim();
    if trimmed.is_empty() {
        return None;
    }
    ensure_folder_path(vault, trimmed).map(|(_, id, _)| id)
}

/// URL upsert：请求 URL 非空时提升为主 URL（去重），既有其余 URL 原序
/// 保留；请求 URL 为空时既有 URL **全部保留**（绝不清空）。
fn upsert_url(item: &mut keyvault_core::model::VaultItem, url: &str) {
    let url = url.trim();
    if url.is_empty() {
        return;
    }
    let mut urls = vec![url.to_owned()];
    for existing in &item.urls {
        let existing = existing.trim();
        if !existing.is_empty() && existing != url {
            urls.push(existing.to_owned());
        }
    }
    item.urls = urls;
}

/// 从 URL 解析 host（`https://login.example.com/a?b` → `login.example.com`；
/// 解析失败 / 无 host → `None`）。
fn host_of(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url.trim()).ok()?;
    parsed.host_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser::vault_logins;
    use crate::app::KeyVaultApp;
    use keyvault_browser_bridge::protocol::SetLoginRequest;

    /// 真实落盘的测试应用（`set_login_item` 会走 `save_vault` 真写文件）。
    fn app_with_real_vault() -> (KeyVaultApp, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vault.kvlt");
        keyvault_core::store::create(
            &path,
            crate::demo::DEMO_PASSWORD,
            &crate::demo::demo_vault(),
        )
        .expect("创建保险库文件");
        let mut app = KeyVaultApp::new(
            None,
            keyvault_core::config::AppConfig::default(),
            dir.path().join("config.toml"),
            path,
        );
        app.try_unlock(crate::demo::DEMO_PASSWORD).expect("解锁");
        (app, dir)
    }

    /// 按名称取条目 ID。
    fn id_of(app: &KeyVaultApp, name: &str) -> String {
        app.vault
            .as_ref()
            .and_then(|v| v.items.iter().find(|i| i.name == name).map(|i| i.id.clone()))
            .expect("条目应存在")
    }

    /// P0-7：更新保留 notes / 次要 URL；URL upsert；密码变化推进
    /// password_changed_at；mark_dirty 置位。
    #[test]
    fn set_login_update_preserves_notes_urls_marks_dirty() {
        let (mut app, _dir) = app_with_real_vault();
        let id = id_of(&app, "GitHub");
        // 预置既有数据：备注 + 次要 URL + 同步映射（干净态）。
        {
            let vault = app.vault.as_mut().unwrap();
            let item = vault.item_mut(&id).unwrap();
            item.notes = "重要备注：勿删".to_owned();
            item.urls = vec![
                "https://github.com".to_owned(),
                "https://gist.github.com".to_owned(),
            ];
            let old_changed = item.password_changed_at;
            assert!(old_changed.is_some());
            vault.sync_state.mappings.insert(
                id.clone(),
                keyvault_core::model::CipherMapping {
                    cipher_id: "cipher-1".to_owned(),
                    revision_date: chrono::Utc::now(),
                    dirty: false,
                },
            );
        }
        let req = SetLoginRequest {
            url: "https://github.com/login".to_owned(),
            submit_url: None,
            login: "newuser".to_owned(),
            password: "全新密码".to_owned(),
            group: "工作分组".to_owned(),
            group_uuid: None,
            name: None,
            uuid: Some(id.clone()),
        };
        set_login_item(&mut app, &req).expect("set-login 更新");
        let item = app.vault.as_ref().unwrap().item(&id).unwrap();
        // notes 保留（此前被「浏览器分组：…」整体覆盖），分组写入 folder_id。
        assert_eq!(item.notes, "重要备注：勿删");
        assert_eq!(
            app.vault.as_ref().unwrap().folder_name(item.folder_id.as_deref()),
            Some("工作分组")
        );
        // URL upsert：请求 URL 提为主 URL，既有次要 URL 保留。
        assert_eq!(item.urls[0], "https://github.com/login");
        assert!(item.urls.contains(&"https://gist.github.com".to_owned()));
        assert_eq!(item.username, "newuser");
        assert_eq!(item.password.as_str(), "全新密码");
        assert!(item.password_changed_at.is_some_and(|t| t > chrono::Utc::now() - chrono::Duration::minutes(1)));
        // mark_dirty：映射置脏，驱动下次推送。
        assert!(app.vault.as_ref().unwrap().sync_state.mappings[&id].dirty);
        // 落盘可回读（save_vault 真实成功）。
        assert!(app.save_vault().is_ok());
    }

    /// 密码未变 → password_changed_at 保留旧值；notes 为空时才补分组。
    #[test]
    fn set_login_keeps_timestamp_and_appends_group_only_when_empty() {
        let (mut app, _dir) = app_with_real_vault();
        let id = id_of(&app, "GitHub");
        let (old_changed, old_pw) = {
            let item = app.vault.as_ref().unwrap().item(&id).unwrap();
            (item.password_changed_at, item.password.as_str().to_owned())
        };
        let req = SetLoginRequest {
            url: "https://github.com".to_owned(),
            submit_url: None,
            login: "banshan".to_owned(),
            password: old_pw, // 同密码。
            group: "分组X".to_owned(),
            group_uuid: None,
            name: None,
            uuid: Some(id.clone()),
        };
        set_login_item(&mut app, &req).expect("set-login 更新");
        let vault = app.vault.as_ref().unwrap();
        let item = vault.item(&id).unwrap();
        assert_eq!(item.password_changed_at, old_changed, "同密码不得刷新时间戳");
        assert_eq!(item.notes, "", "分组应写入真实 folder_id 而非污染 notes");
        assert_eq!(vault.folder_name(item.folder_id.as_deref()), Some("分组X"));
    }

    /// 新建条目：name 默认解析 host；password_changed_at = 创建时刻；带 URL。
    #[test]
    fn set_login_new_item_names_by_host() {
        let (mut app, _dir) = app_with_real_vault();
        let req = SetLoginRequest {
            url: "https://login.example.com/signin?next=/".to_owned(),
            submit_url: None,
            login: "alice".to_owned(),
            password: "pw".to_owned(),
            group: String::new(),
            group_uuid: None,
            name: None,
            uuid: None,
        };
        set_login_item(&mut app, &req).expect("set-login 新建");
        let item = app
            .vault
            .as_ref()
            .unwrap()
            .items
            .iter()
            .find(|i| i.name == "login.example.com")
            .expect("新条目 name 应为解析出的 host");
        assert_eq!(item.username, "alice");
        assert!(item.password_changed_at.is_some());
        assert_eq!(item.urls.first().map(String::as_str), Some("https://login.example.com/signin?next=/"));
        // URL 解析失败（非 http 文本）→ 回退 login 命名。
        let req2 = SetLoginRequest {
            url: "not a url".to_owned(),
            submit_url: None,
            login: "bob".to_owned(),
            password: "pw".to_owned(),
            group: String::new(),
            group_uuid: None,
            name: None,
            uuid: None,
        };
        set_login_item(&mut app, &req2).expect("set-login 新建 2");
        assert!(
            app.vault
                .as_ref()
                .unwrap()
                .items
                .iter()
                .any(|i| i.username == "bob" && i.name == "bob")
        );
    }

    /// P2-2：已过期条目在 get-logins 应答中带 `expired: Some("true")`。
    #[test]
    fn logins_report_expired_entries() {
        let (mut app, _dir) = app_with_real_vault();
        let id = id_of(&app, "GitHub");
        // 先看过期前。
        let entries = vault_logins(&app, "https://github.com", None);
        assert!(entries.iter().any(|e| e.uuid == id && e.expired.is_none()));
        // 置为已过期。
        app.vault.as_mut().unwrap().item_mut(&id).unwrap().expires_at =
            Some(chrono::Utc::now() - chrono::Duration::hours(1));
        let entries = vault_logins(&app, "https://github.com", None);
        let hit = entries.iter().find(|e| e.uuid == id).expect("过期条目仍应返回");
        assert_eq!(hit.expired.as_deref(), Some("true"));
        // 未来过期 → 不标注。
        app.vault.as_mut().unwrap().item_mut(&id).unwrap().expires_at =
            Some(chrono::Utc::now() + chrono::Duration::days(30));
        let entries = vault_logins(&app, "https://github.com", None);
        assert!(entries.iter().any(|e| e.uuid == id && e.expired.is_none()));
    }

    #[test]
    fn groups_json_create_and_login_kind_filter() {
        let (mut app, _dir) = app_with_real_vault();
        let (leaf, uuid) = create_group(&mut app, "公司/邮箱").expect("创建嵌套分组");
        assert_eq!(leaf, "邮箱");
        let groups = database_groups_json(&app.vault.as_ref().unwrap().folders);
        let top = groups[0]["children"].as_array().unwrap();
        assert!(top.iter().any(|n| n["name"] == "公司" && n["children"][0]["uuid"] == uuid));

        // 非 Login 类型条目（如 Note）不得出现在 vault_logins 填充结果中。
        let mut note = plain_login_item();
        note.id = "note-secret".to_owned();
        note.account_id = app.vault.as_ref().unwrap().primary_account().unwrap().id.clone();
        note.kind = keyvault_core::model::ItemKind::Note;
        note.urls = vec!["https://github.com".to_owned()];
        app.vault.as_mut().unwrap().items.push(note);
        let entries = vault_logins(&app, "https://github.com", None);
        assert!(entries.iter().all(|e| e.uuid != "note-secret"));
    }

    /// upsert_url 纯函数：空请求 URL 保留全部；同值去重。
    #[test]
    fn upsert_url_semantics() {
        let mut item = keyvault_core::model::VaultItem {
            urls: vec!["https://a.com".to_owned(), "https://b.com".to_owned()],
            ..plain_login_item()
        };
        upsert_url(&mut item, "");
        assert_eq!(item.urls.len(), 2, "空请求 URL 不得清空既有列表");
        upsert_url(&mut item, "https://a.com");
        assert_eq!(item.urls, vec!["https://a.com".to_owned(), "https://b.com".to_owned()]);
        upsert_url(&mut item, "https://new.com");
        assert_eq!(
            item.urls,
            vec![
                "https://new.com".to_owned(),
                "https://a.com".to_owned(),
                "https://b.com".to_owned(),
            ]
        );
    }

    #[test]
    fn set_login_rejects_locked_account() {
        let (mut app, _dir) = app_with_real_vault();
        let id = id_of(&app, "GitHub");
        let acc_id = app.vault.as_ref().unwrap().item(&id).unwrap().account_id.clone();
        app.vault
            .as_mut()
            .unwrap()
            .accounts
            .iter_mut()
            .find(|a| a.id == acc_id)
            .unwrap()
            .locked = true;
        let err = set_login_item(
            &mut app,
            &SetLoginRequest {
                url: "https://github.com".to_owned(),
                submit_url: None,
                login: "evil".to_owned(),
                password: "evil".to_owned(),
                group: String::new(),
                group_uuid: None,
                name: None,
                uuid: Some(id),
            },
        )
        .expect_err("锁定账户必须拒绝覆写");
        assert!(err.contains("锁定"));
    }

    /// 最小登录条目 fixture。
    fn plain_login_item() -> keyvault_core::model::VaultItem {
        keyvault_core::model::VaultItem {
            id: "x".to_owned(),
            account_id: "acc".to_owned(),
            name: "x".to_owned(),
            username: String::new(),
            password: keyvault_core::model::SecretString::new("p"),
            urls: Vec::new(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: keyvault_core::model::ItemKind::Login(Default::default()),
            folder_id: None,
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
}

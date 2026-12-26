//! 7 家导入器中的 JSON 家族（Wave 10 Track D）：Dashlane JSON、Enpass JSON、
//! Keeper JSON、Proton Pass JSON（CSV 家族与格式取证链见
//! [`super::extra_sources`] 模块文档；公共 API 经 `importers/mod.rs` 导出）。

use std::collections::HashMap;

use serde_json::Value;

use crate::error::CoreError;
use crate::model::{CustomField, ItemKind, LoginData, SecretString};

use super::extra_sources::{FolderSep, FolderTree, jstr, jstr_array, jtime, kind_for, split_folder_path};
use super::{apply_totp, base_item, ImportResult, strip_bom};

/// 导入 Dashlane JSON（顶层类型 map：`AUTHENTIFIANT` + `SECURENOTE`；
/// BOM 统一剥离）。
pub fn import_dashlane_json(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let root: Value = serde_json::from_str(strip_bom(text))?;
    let empty = Vec::new();
    let logins = root
        .get("AUTHENTIFIANT")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    let notes = root
        .get("SECURENOTE")
        .and_then(Value::as_array)
        .unwrap_or(&empty);
    if logins.is_empty() && notes.is_empty() {
        return Err(CoreError::Format(
            "Dashlane JSON 缺少 AUTHENTIFIANT / SECURENOTE 数组".into(),
        ));
    }

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for (entry, from_notes_array) in logins
        .iter()
        .map(|entry| (entry, false))
        .chain(notes.iter().map(|entry| (entry, true)))
    {
        // P1-11：笔记判定按**来源数组**（SECURENOTE）而非探测 `content` 键——
        // AUTHENTIFIANT 条目也可能带 content 类键，探测法会误判丢登录字段。
        let is_note = from_notes_array;
        let mut item = base_item(account_id);
        item.name = jstr(entry, "title");
        if is_note {
            item.notes = jstr(entry, "content");
            item.kind = ItemKind::Note;
        } else {
            // 用户名：login → secondaryLogin → email（Bitwarden 同序）。
            item.username = [
                jstr(entry, "login"),
                jstr(entry, "secondaryLogin"),
                jstr(entry, "email"),
            ]
            .into_iter()
            .find(|s| !s.is_empty())
            .unwrap_or_default();
            item.password = SecretString::new(jstr(entry, "password"));
            item.notes = jstr(entry, "note");
            let domain = jstr(entry, "domain");
            if !domain.is_empty() {
                item.urls.push(domain);
            }
            item.kind = kind_for(&item.username, &item.password, &item.urls, &item.totp);
        }
        let category = jstr(entry, "category");
        item.folder_id = if category.is_empty() { None } else { tree.ensure_path(&[category]) };
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}

// ============================ Enpass JSON ============================

/// 导入 Enpass JSON（明文导出；加密 `.enpassbackup` 不支持；BOM 剥离）。
pub fn import_enpass_json(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let root: Value = serde_json::from_str(strip_bom(text))?;
    let Some(entries) = root.get("items").and_then(Value::as_array) else {
        return Err(CoreError::Format("Enpass JSON 缺少 items 数组".into()));
    };

    // folders：uuid → 根到叶名字链（parent_uuid 构树，环引用断链）。
    let mut chains: HashMap<String, Vec<String>> = HashMap::new();
    let folders_json = root.get("folders").and_then(Value::as_array);
    if let Some(folders_json) = folders_json {
        for folder in folders_json {
            let uuid = jstr(folder, "uuid");
            if uuid.is_empty() {
                continue;
            }
            let mut chain = vec![jstr(folder, "title")];
            let mut visited: Vec<String> = vec![uuid.clone()];
            let mut parent = folder.get("parent_uuid").and_then(Value::as_str);
            while let Some(pid) = parent.filter(|p| !p.is_empty()) {
                if visited.iter().any(|v| v == pid) {
                    break; // 环引用：断链。
                }
                visited.push(pid.to_owned());
                let parent_folder = folders_json
                    .iter()
                    .find(|f| jstr(f, "uuid") == pid);
                match parent_folder {
                    Some(pf) => {
                        chain.push(jstr(pf, "title"));
                        parent = pf.get("parent_uuid").and_then(Value::as_str);
                    }
                    None => break, // 悬空父引用：断链。
                }
            }
            chain.reverse();
            chains.insert(uuid, chain);
        }
    }

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for entry in entries {
        let mut item = base_item(account_id);
        item.name = jstr(entry, "title");
        item.notes = jstr(entry, "note");
        item.favorite = entry.get("favorite").and_then(Value::as_i64) == Some(1);
        // trashed → 回收站；archived 归档语义按 Note 侧不额外建模（保留导入）。
        item.deleted = entry.get("trashed").and_then(Value::as_i64) == Some(1);
        if let Some(time) = jtime(entry, "createdAt") {
            item.created_at = time;
        }
        if let Some(time) = jtime(entry, "updated_at") {
            item.updated_at = time;
        }

        let mut username = String::new();
        let mut password = SecretString::default();
        let empty = Vec::new();
        let fields = entry.get("fields").and_then(Value::as_array).unwrap_or(&empty);
        for field in fields {
            if field.get("deleted").and_then(Value::as_i64) == Some(1) {
                continue;
            }
            let ftype = jstr(field, "type");
            let label = jstr(field, "label");
            let value = jstr(field, "value");
            if value.is_empty() || ftype == "section" {
                continue; // 分节标题不是数据字段。
            }
            match ftype.as_str() {
                "username" | "email" if username.is_empty() => username = value,
                "password" if password.is_empty() => password = SecretString::new(value),
                "url" => item.urls.push(value),
                "totp" if item.totp.is_none() => apply_totp(&mut item, &value),
                _ => item.fields.push(CustomField {
                    label: if label.is_empty() { ftype } else { label },
                    value: SecretString::new(value),
                    hidden: field.get("sensitive").and_then(Value::as_i64) == Some(1),
                    kind: Default::default(),
                }),
            }
        }
        // subtitle 通常就是用户名（无 username 字段时兜底）。
        if username.is_empty() {
            username = jstr(entry, "subtitle");
        }
        item.username = username;
        item.password = password;
        item.kind = kind_for(&item.username, &item.password, &item.urls, &item.totp);

        // item.folders: [uuid] → 链 → 叶 id（取第一个）。
        if let Some(uuid) = entry
            .get("folders")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            && let Some(chain) = chains.get(uuid)
        {
            item.folder_id = tree.ensure_path(chain);
        }
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}


/// 导入 Keeper JSON（`records` 布局，见 `extra_sources` 模块文档；BOM 剥离）。
pub fn import_keeper_json(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let root: Value = serde_json::from_str(strip_bom(text))?;
    let Some(records) = root.get("records").and_then(Value::as_array) else {
        return Err(CoreError::Format("Keeper JSON 缺少 records 数组".into()));
    };

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for record in records {
        let title = jstr(record, "title");
        let login = jstr(record, "login");
        let password = jstr(record, "password");
        let url = jstr(record, "login_url");
        let notes = jstr(record, "notes");
        if title.is_empty() && login.is_empty() && password.is_empty() && url.is_empty() && notes.is_empty()
        {
            continue;
        }
        let mut item = base_item(account_id);
        item.name = title;
        item.username = login;
        item.password = SecretString::new(password);
        item.notes = notes;
        if !url.is_empty() {
            item.urls.push(url);
        }
        if let Some(time) = record
            .get("last_modified")
            .and_then(Value::as_u64)
            .and_then(|ms| chrono::DateTime::from_timestamp_millis(ms as i64))
        {
            item.updated_at = time;
        }

        // custom_fields（map）：字符串 / 字符串数组进自定义字段；
        // `$oneTimeCode`（可带 `:标签` 后缀）为 TOTP；对象值（$paymentCard
        // 等复合类型）不展开（避免臆造键语义）。
        if let Some(fields) = record.get("custom_fields").and_then(Value::as_object) {
            for (key, value) in fields {
                let is_totp_key = key == "$oneTimeCode"
                    || key.starts_with("$oneTimeCode:")
                    || key.eq_ignore_ascii_case("TFC:Keeper");
                let strings: Vec<String> = match value {
                    Value::String(s) => vec![s.clone()],
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect(),
                    _ => Vec::new(),
                };
                if is_totp_key {
                    for uri in strings {
                        if item.totp.is_none() {
                            // P1-11：无法解析的 TOTP 原值保留为隐藏自定义字段。
                            apply_totp(&mut item, &uri);
                        } else {
                            item.fields.push(CustomField {
                                label: "TOTP".into(),
                                value: SecretString::new(uri),
                                hidden: true,
                                kind: Default::default(),
                            });
                        }
                    }
                } else if strings.iter().any(|s| !s.is_empty()) {
                    // `$text:API Key` 风格标签 → 显示名取 `:` 之后。
                    let label = key
                        .strip_prefix('$')
                        .and_then(|rest| rest.split_once(':').map(|(_, label)| label))
                        .unwrap_or(key)
                        .to_owned();
                    // P1-11：多值字段全量保留——数组值以换行合并进同一字段
                    //（不丢后续值；`$oneTimeCode` 之外的数组多值罕见但存在）。
                    let joined = strings
                        .iter()
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n");
                    item.fields.push(CustomField {
                        label,
                        value: SecretString::new(joined),
                        hidden: false,
                        kind: Default::default(),
                    });
                }
            }
        }
        item.kind = kind_for(&item.username, &item.password, &item.urls, &item.totp);
        // folders: [{folder, shared_folder}] → 取第一个元素拼路径。
        let folder_entry = record
            .get("folders")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first());
        if let Some(entry) = folder_entry {
            let inner = jstr(entry, "folder");
            let shared = jstr(entry, "shared_folder");
            let path = if inner.is_empty() {
                shared
            } else if shared.is_empty() {
                inner
            } else {
                format!("{shared}\\{inner}")
            };
            item.folder_id = tree.ensure_path(&split_folder_path(&path, FolderSep::Backslash));
        }
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}


/// 导入 Proton Pass JSON（`vaults` 布局，见 `extra_sources` 模块文档；
/// 加密导出不支持；BOM 剥离）。
pub fn import_protonpass_json(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let root: Value = serde_json::from_str(strip_bom(text))?;
    if root.get("encrypted") == Some(&Value::Bool(true)) {
        return Err(CoreError::Unsupported(
            "Proton Pass 加密导出暂不支持（请用未加密 JSON / CSV 导出）".into(),
        ));
    }
    let Some(vaults) = root.get("vaults").and_then(Value::as_object) else {
        return Err(CoreError::Format("Proton Pass JSON 缺少 vaults 对象".into()));
    };

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for (_vault_id, vault) in vaults {
        let vault_name = jstr(vault, "name");
        let empty = Vec::new();
        let entries = vault.get("items").and_then(Value::as_array).unwrap_or(&empty);
        for entry in entries {
            // state == 2：回收站条目（Bitwarden 同策略跳过）。
            if entry.get("state").and_then(Value::as_i64) == Some(2) {
                continue;
            }
            let mut item = base_item(account_id);
            item.favorite = entry.get("pinned") == Some(&Value::Bool(true));
            if let Some(time) = jtime(entry, "createTime") {
                item.created_at = time;
            }
            if let Some(time) = jtime(entry, "modifyTime") {
                item.updated_at = time;
            }

            let data = entry.get("data").cloned().unwrap_or(Value::Null);
            let item_type = jstr(&data, "type");
            // P1-11：alias 类型跳过（与 CSV 侧同策略——别名无独立凭据）。
            if item_type == "alias" {
                continue;
            }
            item.name = jstr(data.get("metadata").unwrap_or(&Value::Null), "name");
            item.notes = jstr(data.get("metadata").unwrap_or(&Value::Null), "note");

            let content = data.get("content").cloned().unwrap_or(Value::Null);
            match item_type.as_str() {
                "login" => {
                    // P1-11：username 回退链 itemUsername → username → itemEmail
                    //（部分导出把登录名放 content.username）。
                    item.username = [
                        jstr(&content, "itemUsername"),
                        jstr(&content, "username"),
                        jstr(&content, "itemEmail"),
                    ]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                    item.password = SecretString::new(jstr(&content, "password"));
                    item.urls = jstr_array(&content, "urls")
                        .into_iter()
                        .filter(|u| !u.is_empty())
                        .collect();
                    apply_totp(&mut item, &jstr(&content, "totpUri"));
                    item.kind = ItemKind::Login(LoginData::default());
                }
                // 非 login 类型（note / custom / creditCard / identity / ...）：
                // 按 Note 导入，content 的字符串叶子进自定义字段（键即标签）。
                _ => {
                    if let Some(obj) = content.as_object() {
                        for (key, value) in obj {
                            if let Some(text) = value.as_str().filter(|s| !s.is_empty()) {
                                item.fields.push(CustomField {
                                    label: key.clone(),
                                    value: SecretString::new(text),
                                    hidden: false,
                                    kind: Default::default(),
                                });
                            }
                        }
                    }
                    item.kind = ItemKind::Note;
                }
            }

            // extraFields：text / hidden / totp / timestamp。
            let empty = Vec::new();
            let extras = data.get("extraFields").and_then(Value::as_array).unwrap_or(&empty);
            for extra in extras {
                let label = jstr(extra, "fieldName");
                if label.is_empty() {
                    continue;
                }
                let extra_data = extra.get("data").cloned().unwrap_or(Value::Null);
                match jstr(extra, "type").as_str() {
                    "totp" => {
                        let uri = jstr(&extra_data, "totpUri");
                        if !uri.is_empty() && item.totp.is_none() {
                            apply_totp(&mut item, &uri);
                        } else if !uri.is_empty() {
                            item.fields.push(CustomField {
                                label,
                                value: SecretString::new(uri),
                                hidden: true,
                                kind: Default::default(),
                            });
                        }
                    }
                    "timestamp" => {
                        let ts = jstr(&extra_data, "timestamp");
                        if !ts.is_empty() {
                            item.fields.push(CustomField {
                                label,
                                value: SecretString::new(ts),
                                hidden: false,
                                kind: Default::default(),
                            });
                        }
                    }
                    // text / hidden / 未知：字符串值进字段（hidden 隐藏）。
                    _ => {
                        let value = jstr(&extra_data, "content");
                        if !value.is_empty() {
                            item.fields.push(CustomField {
                                label,
                                value: SecretString::new(value),
                                hidden: jstr(extra, "type") == "hidden",
                                kind: Default::default(),
                            });
                        }
                    }
                }
            }
            item.folder_id = if vault_name.is_empty() { None } else { tree.ensure_path(std::slice::from_ref(&vault_name)) };
            items.push(item);
        }
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}


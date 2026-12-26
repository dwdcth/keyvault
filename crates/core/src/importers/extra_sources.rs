//! 7 家密码管理器导出导入（Wave 10 Track D，P1-20）：LastPass CSV、
//! Dashlane CSV/JSON、Enpass JSON、Keeper CSV/JSON、NordPass CSV、
//! Proton Pass CSV/JSON、Safari CSV。
//!
//! **格式证据链**（列名 / JSON 键均按公开导出源码取证，不凭印象编造）：
//! - LastPass CSV 表头 `url,username,password,totp,extra,name,grouping,fav`
//!   （旧导出 / Safari 扩展无 `totp` 列——宽松匹配）；`url == "http://sn"`
//!   行是安全笔记；`grouping` 为 `\` 分隔的文件夹路径（Bitwarden importer
//!   + keyguard `LastPassCsvImporter` 取证）。
//! - Dashlane CSV 表头 `username,username2,username3,title,password,note,url,
//!   category,otpUrl`（Dashlane 官方导出源码取证；Android 变体 `user_name`，
//!   旧列 `otpSecret` 为裸种子）。
//! - Dashlane JSON 顶层是「类型 → 数组」map：`AUTHENTIFIANT`（登录，字段
//!   title/login/secondaryLogin/email/password/domain/note）与 `SECURENOTE`
//!   （title/content/category）（Bitwarden `dashlane-json-importer` + KeeVault
//!   真实夹具取证）。
//! - Enpass JSON（明文）：`{"folders":[{"uuid","parent_uuid","title"}],
//!   "items":[...]}`；item 含 title/subtitle/note/category/favorite/archived/
//!   trashed/folders/fields；field 含 label/value/type/sensitive/deleted
//!   （Bitwarden `enpass-json-importer` + 夹具取证）。
//! - Keeper CSV **无表头**纯位置列（官方 Commander `csv.py` 注释取证）：
//!   `0 folder,1 title,2 login,3 password,4 url,5 notes,6 shared_folder,
//!   7+ 自定义字段成对(名称,值)`；TOTP 字段名 `TFC:Keeper` / `$oneTimeCode`
//!   （值为完整 otpauth URI）；文件夹路径 `\` 分隔（`\\` 为字面反斜杠）。
//! - Keeper JSON：`{"records":[...]}`；record 含 title/login/password/
//!   login_url/notes/folders(数组，元素 {folder,shared_folder})/custom_fields
//!   (map)；TOTP 在 custom_fields 键 `$oneTimeCode`（值可为字符串或数组）。
//! - NordPass CSV 表头（夹具原文取证）：`name,url,additional_urls,username,
//!   password,note,...,folder,...,type,custom_fields`；additional_urls 与
//!   custom_fields 为 JSON 字符串。
//! - Proton Pass CSV（官方导出源码取证）：`type,name,url,autofillUrls,email,
//!   username,password,note,totp,createTime,modifyTime,vault`；无 extra 列；
//!   `autofillUrls` 为 JSON 数组（优先于 `url` 列，`url` 列以 `", "` 连接）；
//!   `alias` 类型跳过（Proton 自家导入亦跳过）。
//! - Proton Pass JSON（Bitwarden importer + 夹具取证）：顶层 `version` /
//!   `encrypted: false` / `vaults: {id: {name, items}}`；item 的
//!   `data.metadata.name/note`、`data.content.{itemUsername,itemEmail,
//!   password,urls,totpUri}`、`data.extraFields[{fieldName,type,data}]`、
//!   `state==2` 为回收站（跳过）、`pinned` 为收藏。
//! - Safari CSV 表头 `Title,URL,Username,Password,Notes,OTPAuth`（旧版
//!   `Title,Url,Username,Password`——大小写宽松匹配覆盖两代）。
//!
//! 统一纪律：行级坏数据跳过不报错；整体非 CSV/JSON → `Err(Format)`；
//! 加密导出 → `Err(Unsupported)`；TOTP 经 [`super::parse_totp_field`]
//! 兼容 otpauth URI 与裸 Base32。

use std::collections::HashMap;

use serde_json::Value;

use crate::error::CoreError;
use crate::model::{CustomField, Folder, ItemKind, LoginData, SecretString, Vault};

use super::csv_sources::{cell, column, read_csv};
use super::{apply_totp, base_item, ImportResult, strip_bom};

/// 类型启发：有任一凭证要素（用户名 / 密码 / URL / TOTP）→ Login，否则 Note。
pub(crate) fn kind_for(
    username: &str,
    password: &SecretString,
    urls: &[String],
    totp: &Option<crate::model::TotpConfig>,
) -> ItemKind {
    if !username.is_empty()
        || !password.is_empty()
        || urls.iter().any(|u| !u.is_empty())
        || totp.is_some()
    {
        ItemKind::Login(LoginData::default())
    } else {
        ItemKind::Note
    }
}

/// 文件夹树（链 → folder，逐级建 `parent_id` 层级；导入器共用）。
#[derive(Default)]
pub(crate) struct FolderTree {
    pub(crate) folders: Vec<Folder>,
    ids: HashMap<Vec<String>, String>,
}

impl FolderTree {
    /// 登记一条根→叶名字链（逐级前缀），返回叶 folder id（空链 → `None`）。
    pub(crate) fn ensure_path(&mut self, chain: &[String]) -> Option<String> {
        if chain.is_empty() {
            return None;
        }
        for depth in 1..=chain.len() {
            let prefix = chain[..depth].to_vec();
            if !self.ids.contains_key(&prefix) {
                let id = Vault::new_uuid();
                let parent_id = if depth > 1 {
                    self.ids.get(&chain[..depth - 1]).cloned()
                } else {
                    None
                };
                self.folders.push(Folder {
                    id: id.clone(),
                    name: chain[depth - 1].clone(),
                    parent_id,
                });
                self.ids.insert(prefix, id);
            }
        }
        self.ids.get(chain).cloned()
    }
}

/// 文件夹路径分隔符（P1-11：按来源拆分，不再 `\` / `/` 通吃——URL 样式
/// 的文件夹名如 `docs/github.com` 不应被 `/` 拆碎）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FolderSep {
    /// 仅 `\` 分隔（LastPass `grouping`、Keeper 文件夹路径；`\\` 为字面反斜杠）。
    Backslash,
    /// 两种都分隔（宽松兜底，兼容来源不明的路径）。
    Both,
}

/// 拆文件夹路径（`\\` 在两种模式下均为字面反斜杠，Keeper 转义）。
pub(crate) fn split_folder_path(path: &str, sep: FolderSep) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = path.chars().peekable();
    while let Some(c) = chars.next() {
        let is_sep = match c {
            '\\' => true,
            '/' => sep == FolderSep::Both,
            _ => false,
        };
        if !is_sep {
            current.push(c);
            continue;
        }
        // `\\` 字面反斜杠（Keeper 转义，两模式同语义）。
        if chars.peek() == Some(&'\\') {
            current.push('\\');
            chars.next();
            continue;
        }
        if !current.trim().is_empty() {
            parts.push(current.trim().to_owned());
        }
        current.clear();
    }
    if !current.trim().is_empty() {
        parts.push(current.trim().to_owned());
    }
    parts
}

/// JSON 对象取字符串字段（缺键 / 非字符串 → 空串）。
pub(crate) fn jstr(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// JSON UNIX 秒时间戳 → `DateTime<Utc>`（非法 / 缺失 → `None`）。
pub(crate) fn jtime(value: &Value, key: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    value
        .get(key)
        .and_then(Value::as_i64)
        .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
}

/// JSON 字符串数组字段（非数组 / 元素非字符串 → 空列表）。
pub(crate) fn jstr_array(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

// ============================ LastPass CSV ============================

/// 导入 LastPass CSV（表头与语义见模块文档；`http://sn` 行 → Note）。
pub fn import_lastpass_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    let c_url = column(&headers, "url");
    let c_user = column(&headers, "username");
    let c_pass = column(&headers, "password");
    let c_totp = column(&headers, "totp");
    let c_extra = column(&headers, "extra");
    let c_name = column(&headers, "name");
    let c_group = column(&headers, "grouping");
    let c_fav = column(&headers, "fav");

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for record in &rows {
        let url = cell(record, c_url);
        let username = cell(record, c_user);
        let password = cell(record, c_pass);
        let name = cell(record, c_name);
        let notes = cell(record, c_extra);
        // 空行跳过。
        if url.is_empty()
            && username.is_empty()
            && password.is_empty()
            && name.is_empty()
            && notes.is_empty()
        {
            continue;
        }
        let mut item = base_item(account_id);
        item.name = name;
        item.username = username;
        item.password = SecretString::new(password);
        item.notes = notes;
        // `http://sn` 是安全笔记标记，不作为 URL 导入。
        let is_note = url == "http://sn";
        if !is_note && !url.is_empty() {
            item.urls.push(url);
        }
        apply_totp(&mut item, &cell(record, c_totp));
        item.favorite = cell(record, c_fav) == "1";
        item.kind = if is_note {
            ItemKind::Note
        } else {
            kind_for(&item.username, &item.password, &item.urls, &item.totp)
        };
        // LastPass `grouping` 官方分隔符为 `\`（P1-11：`/` 不再拆分）。
        item.folder_id =
            tree.ensure_path(&split_folder_path(&cell(record, c_group), FolderSep::Backslash));
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}

// ============================ Dashlane ============================

/// 导入 Dashlane（自动识别 CSV / JSON：剥 BOM 后首非空白字符 `{` → JSON）。
pub fn import_dashlane(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let text = strip_bom(text);
    if text.trim_start().starts_with('{') {
        super::extra_sources_json::import_dashlane_json(text, account_id)
    } else {
        import_dashlane_csv(text, account_id)
    }
}

/// 导入 Dashlane CSV（官方 credentials.csv 布局，见模块文档）。
pub fn import_dashlane_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    // 用户名列：username → user_name（Android 变体）；行级回退
    // username2 / username3（P1-11：官方多用户名槽，主槽空时不丢备用登录名）。
    let c_user = column(&headers, "username").or_else(|| column(&headers, "user_name"));
    let c_user2 = column(&headers, "username2");
    let c_user3 = column(&headers, "username3");
    let c_title = column(&headers, "title");
    let c_pass = column(&headers, "password");
    let c_note = column(&headers, "note");
    let c_url = column(&headers, "url");
    let c_cat = column(&headers, "category");
    // 官方现行 otpUrl（完整 otpauth URI）；旧变体 otpSecret（裸种子）。
    let c_otp = column(&headers, "otpurl").or_else(|| column(&headers, "otpsecret"));

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for record in &rows {
        let name = cell(record, c_title);
        // 行级用户名回退：主槽 → username2 → username3。
        let username = {
            let primary = cell(record, c_user);
            if !primary.is_empty() {
                primary
            } else {
                let second = cell(record, c_user2);
                if !second.is_empty() { second } else { cell(record, c_user3) }
            }
        };
        let password = cell(record, c_pass);
        let url = cell(record, c_url);
        let notes = cell(record, c_note);
        if name.is_empty() && username.is_empty() && password.is_empty() && url.is_empty() {
            continue;
        }
        let mut item = base_item(account_id);
        item.name = name;
        item.username = username;
        item.password = SecretString::new(password);
        item.notes = notes;
        if !url.is_empty() {
            item.urls.push(url);
        }
        let totp_raw = cell(record, c_otp);
        apply_totp(&mut item, &totp_raw);
        item.kind = kind_for(&item.username, &item.password, &item.urls, &item.totp);
        // category 为扁平文件夹名。
        let category = cell(record, c_cat);
        item.folder_id = if category.is_empty() { None } else { tree.ensure_path(&[category]) };
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}

// ============================ Keeper ============================

/// 导入 Keeper（自动识别 CSV / JSON；BOM 剥离后分派）。
pub fn import_keeper(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let text = strip_bom(text);
    if text.trim_start().starts_with('{') {
        super::extra_sources_json::import_keeper_json(text, account_id)
    } else {
        import_keeper_csv(text, account_id)
    }
}

/// 导入 Keeper CSV（**无表头**位置列布局，见模块文档）。
pub fn import_keeper_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .has_headers(false)
        .from_reader(text.as_bytes());
    let mut records = Vec::new();
    // P1-11：`filter_map` 而非 `map_while`——CSV 中部坏行不再截断后续
    // 全部数据（丢一行好过丢半库）。
    records.extend(reader.records().filter_map(Result::ok));
    if records.is_empty() {
        return Err(CoreError::Format("Keeper CSV 为空或不可解析".into()));
    }

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for record in &records {
        let get = |i: usize| record.get(i).unwrap_or_default().to_owned();
        // 电子表格回存产物的小写伪表头行（keyguard 同款判定）跳过。
        if record
            .get(1)
            .is_some_and(|v| v.eq_ignore_ascii_case("title"))
            && record
                .get(2)
                .is_some_and(|v| v.eq_ignore_ascii_case("login"))
        {
            continue;
        }
        let folder = get(0);
        let title = get(1);
        let login = get(2);
        let password = get(3);
        let url = get(4);
        let notes = get(5);
        let shared = get(6);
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

        // 第 7 列起：自定义字段成对 (名称, 值)；TOTP 字段名两种变体。
        let mut index = 7;
        while let (Some(key), Some(value)) = (record.get(index), record.get(index + 1)) {
            let key = key.trim();
            let value = value.trim();
            let is_totp_key =
                key.eq_ignore_ascii_case("TFC:Keeper") || key.eq_ignore_ascii_case("$oneTimeCode");
            if is_totp_key {
                if item.totp.is_none() {
                    // P1-11：无法解析的 TOTP 原值保留为隐藏自定义字段。
                    apply_totp(&mut item, value);
                } else {
                    item.fields.push(CustomField {
                        label: "TOTP".into(),
                        value: SecretString::new(value),
                        hidden: true,
                        kind: Default::default(),
                    });
                }
            } else if !key.is_empty()
                && !value.is_empty()
                && key != "$record_uid"
                && key != "$type"
            {
                item.fields.push(CustomField {
                    label: key.to_owned(),
                    value: SecretString::new(value),
                    hidden: false,
                    kind: Default::default(),
                });
            }
            index += 2;
        }
        item.kind = kind_for(&item.username, &item.password, &item.urls, &item.totp);
        // 完整路径 = `<shared_folder>\<folder>`（官方语义：共享夹在前；
        // Keeper 文件夹路径分隔符为 `\`，`\\` 为字面反斜杠）。
        let path = if folder.is_empty() {
            shared
        } else if shared.is_empty() {
            folder
        } else {
            format!("{shared}\\{folder}")
        };
        item.folder_id = tree.ensure_path(&split_folder_path(&path, FolderSep::Backslash));
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}

// ============================ NordPass CSV ============================

/// 导入 NordPass CSV（22 列布局，见模块文档）。
pub fn import_nordpass_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    let c_name = column(&headers, "name");
    let c_url = column(&headers, "url");
    let c_extra_urls = column(&headers, "additional_urls");
    let c_user = column(&headers, "username");
    let c_pass = column(&headers, "password");
    let c_note = column(&headers, "note");
    let c_folder = column(&headers, "folder");
    let c_type = column(&headers, "type");
    let c_fields = column(&headers, "custom_fields");

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for record in &rows {
        let name = cell(record, c_name);
        let username = cell(record, c_user);
        let password = cell(record, c_pass);
        let url = cell(record, c_url);
        let notes = cell(record, c_note);
        if name.is_empty()
            && username.is_empty()
            && password.is_empty()
            && url.is_empty()
            && notes.is_empty()
        {
            continue;
        }
        let mut item = base_item(account_id);
        item.name = name;
        item.username = username;
        item.password = SecretString::new(password);
        item.notes = notes;
        if !url.is_empty() {
            item.urls.push(url);
        }
        // additional_urls：JSON 字符串数组（坏 JSON 静默忽略）。
        if let Ok(Value::Array(extra)) = serde_json::from_str::<Value>(&cell(record, c_extra_urls))
        {
            item.urls.extend(
                extra
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
        }
        // custom_fields：JSON 数组 [{"label","type","value"}]。
        if let Ok(Value::Array(fields)) = serde_json::from_str::<Value>(&cell(record, c_fields)) {
            for field in fields {
                let label = jstr(&field, "label");
                let value = jstr(&field, "value");
                if label.is_empty() || value.is_empty() {
                    continue;
                }
                item.fields.push(CustomField {
                    label,
                    value: SecretString::new(value),
                    hidden: jstr(&field, "type") == "hidden",
                    kind: Default::default(),
                });
            }
        }
        // type：password / 空 → 按凭证启发；note / credit_card / identity → Note。
        item.kind = match cell(record, c_type).as_str() {
            "note" | "credit_card" | "identity" => ItemKind::Note,
            _ => kind_for(&item.username, &item.password, &item.urls, &item.totp),
        };
        let folder = cell(record, c_folder);
        item.folder_id = if folder.is_empty() { None } else { tree.ensure_path(&[folder]) };
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}

// ============================ Proton Pass ============================

/// 导入 Proton Pass（自动识别 CSV / JSON；BOM 剥离后分派）。
pub fn import_protonpass(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let text = strip_bom(text);
    if text.trim_start().starts_with('{') {
        super::extra_sources_json::import_protonpass_json(text, account_id)
    } else {
        import_protonpass_csv(text, account_id)
    }
}

/// 导入 Proton Pass CSV（官方导出布局，见模块文档）。
pub fn import_protonpass_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    let c_type = column(&headers, "type");
    let c_name = column(&headers, "name");
    let c_url = column(&headers, "url");
    let c_auto_urls = column(&headers, "autofillurls");
    let c_email = column(&headers, "email");
    let c_user = column(&headers, "username");
    let c_pass = column(&headers, "password");
    let c_note = column(&headers, "note");
    let c_totp = column(&headers, "totp");
    let c_vault = column(&headers, "vault");
    let c_created = column(&headers, "createtime");
    let c_modified = column(&headers, "modifytime");

    let mut tree = FolderTree::default();
    let mut items = Vec::new();
    for record in &rows {
        let item_type = cell(record, c_type);
        // alias 类型跳过（Proton 自家导入同策略）。
        if item_type == "alias" {
            continue;
        }
        let name = cell(record, c_name);
        let username = cell(record, c_user);
        let password = cell(record, c_pass);
        let url = cell(record, c_url);
        let note = cell(record, c_note);
        if name.is_empty()
            && username.is_empty()
            && password.is_empty()
            && url.is_empty()
            && note.is_empty()
        {
            continue;
        }
        let mut item = base_item(account_id);
        item.name = name;
        item.username = if username.is_empty() { cell(record, c_email) } else { username };
        item.password = SecretString::new(password);
        apply_totp(&mut item, &cell(record, c_totp));
        // urls：autofillUrls JSON 数组优先（**非空**才采用——P1-11：空 `[]`
        // 视同缺失回退 `url` 列，官方 ", " 连接拆分）；否则 url 列。
        let autofill: Vec<String> =
            serde_json::from_str::<Value>(&cell(record, c_auto_urls))
                .ok()
                .and_then(|value| match value {
                    Value::Array(urls) => Some(
                        urls.iter()
                            .filter_map(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect(),
                    ),
                    _ => None,
                })
                .unwrap_or_default();
        if !autofill.is_empty() {
            item.urls.extend(autofill);
        } else {
            item.urls.extend(
                url.split(", ")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            );
        }
        // note：creditCard / identity 类型为内容对象 JSON（官方编码），
        // 拆成自定义字段；其余类型为纯文本。
        if (item_type == "creditCard" || item_type == "identity")
            && let Ok(Value::Object(content)) = serde_json::from_str::<Value>(&note)
        {
            for (key, value) in content {
                if let Some(text) = value.as_str().filter(|s| !s.is_empty()) {
                    item.fields.push(CustomField {
                        label: key.clone(),
                        value: SecretString::new(text),
                        hidden: key == "pin" || key == "verificationNumber",
                        kind: Default::default(),
                    });
                }
            }
            item.kind = ItemKind::Note;
        } else {
            item.notes = note;
            item.kind = if item_type == "note" {
                ItemKind::Note
            } else {
                kind_for(&item.username, &item.password, &item.urls, &item.totp)
            };
        }
        if let Some(time) = cell(record, c_created)
            .parse::<i64>()
            .ok()
            .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        {
            item.created_at = time;
        }
        if let Some(time) = cell(record, c_modified)
            .parse::<i64>()
            .ok()
            .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0))
        {
            item.updated_at = time;
        }
        let vault = cell(record, c_vault);
        item.folder_id = if vault.is_empty() { None } else { tree.ensure_path(&[vault]) };
        items.push(item);
    }
    Ok(ImportResult {
        items,
        folders: tree.folders,
    })
}

// ============================ Safari CSV ============================

/// 导入 Safari / macOS 密码 CSV（`Title,URL,Username,Password,Notes,OTPAuth`；
/// 旧版无 Notes/OTPAuth 列，`Url`/`URL` 大小写宽松匹配）。
pub fn import_safari_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    let c_title = column(&headers, "title");
    let c_url = column(&headers, "url");
    let c_user = column(&headers, "username");
    let c_pass = column(&headers, "password");
    let c_notes = column(&headers, "notes");
    let c_otp = column(&headers, "otpauth");

    let items = rows
        .iter()
        .filter_map(|record| {
            let title = cell(record, c_title);
            let username = cell(record, c_user);
            let password = cell(record, c_pass);
            let url = cell(record, c_url);
            if title.is_empty() && username.is_empty() && password.is_empty() && url.is_empty() {
                return None;
            }
            let mut item = base_item(account_id);
            // Safari 无标题时用 URL 兜底（夹具即此形态）。
            item.name = if title.is_empty() { url.clone() } else { title };
            item.username = username;
            item.password = SecretString::new(password);
            item.notes = cell(record, c_notes);
            if !url.is_empty() {
                item.urls.push(url);
            }
            apply_totp(&mut item, &cell(record, c_otp));
            item.kind = kind_for(&item.username, &item.password, &item.urls, &item.totp);
            Some(item)
        })
        .collect();
    Ok(ImportResult {
        items,
        folders: Vec::new(),
    })
}

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `extra_sources::tests`，`use super::*` 语义不变——同 kdbx/export 先例）。
#[cfg(test)]
#[path = "extra_sources_tests.rs"]
mod tests;

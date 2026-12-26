//! Bitwarden 明文 JSON 导出导入。
//!
//! 输入形态：`{"encrypted": false, "folders": [{"id","name"}], "items": [...]}`
//! （官方客户端「导出 → JSON（未加密）」产物）。条目按 `type` 分派：
//! 1=Login / 2=SecureNote / 3=Card / 4=Identity，其余类型跳过；
//! 单条字段类型不符就跳过该条（行级容错），不让一条脏数据毁掉整次导入。

use std::collections::HashMap;

use serde_json::Value;

use crate::error::CoreError;
use crate::model::{
    CardData, CustomField, Folder, IdentityData, ItemKind, LoginData, SecretString, Vault,
    VaultItem,
};

use super::{base_item, parse_totp_field, ImportResult};

/// 导入 Bitwarden 明文 JSON 导出（契约见 `lib.rs`「importers」节）。
pub fn import_bitwarden_json(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let root: Value = serde_json::from_str(text)
        .map_err(|e| CoreError::Format(format!("Bitwarden JSON 解析失败: {e}")))?;
    let Some(obj) = root.as_object() else {
        return Err(CoreError::Format(
            "Bitwarden 导出顶层必须是 JSON 对象".into(),
        ));
    };
    if obj.get("encrypted") == Some(&Value::Bool(true)) {
        return Err(CoreError::Unsupported(
            "请先在 Bitwarden 导出未加密 JSON".into(),
        ));
    }

    // folders：每条换新 UUID 并记录 旧 id → 新 id 映射。
    let mut folders = Vec::new();
    let mut folder_map: HashMap<String, String> = HashMap::new();
    if let Some(Value::Array(list)) = obj.get("folders") {
        for entry in list {
            let Some(map) = entry.as_object() else { continue };
            let (Some(old_id), Some(name)) = (
                map.get("id").and_then(Value::as_str),
                map.get("name").and_then(Value::as_str),
            ) else {
                continue;
            };
            let new_id = Vault::new_uuid();
            folder_map.insert(old_id.to_owned(), new_id.clone());
            folders.push(Folder {
                id: new_id,
                name: name.to_owned(),
                parent_id: None,
            });
        }
    }

    // items：逐条尽力映射，坏条跳过。
    let mut items = Vec::new();
    if let Some(Value::Array(list)) = obj.get("items") {
        for entry in list {
            if let Some(item) = map_item(entry, account_id, &folder_map) {
                items.push(item);
            }
        }
    }
    Ok(ImportResult { items, folders })
}

/// 把一条 Bitwarden cipher 映射为 [`VaultItem`]；类型未知或关键字段类型
/// 不符 → `None`（跳过该条）。
fn map_item(
    entry: &Value,
    account_id: &str,
    folder_map: &HashMap<String, String>,
) -> Option<VaultItem> {
    let obj = entry.as_object()?;
    let kind = match obj.get("type").and_then(Value::as_u64) {
        Some(1) => ItemKind::Login(LoginData::default()),
        Some(2) => ItemKind::Note,
        Some(3) => ItemKind::Card(map_card(obj.get("card"))),
        Some(4) => ItemKind::Identity(map_identity(obj.get("identity"))),
        _ => return None,
    };

    let mut item = base_item(account_id);
    // 关键 string 字段类型不符（如 name 是数字）→ 跳过整条；缺失按空串。
    item.name = strict_str(obj, "name").ok()?.unwrap_or_default();
    item.notes = strict_str(obj, "notes").ok()?.unwrap_or_default();
    item.favorite = obj.get("favorite").and_then(Value::as_bool).unwrap_or(false);
    item.kind = kind;

    if let Some(login) = obj.get("login").and_then(Value::as_object) {
        item.username = strict_str(login, "username").ok()?.unwrap_or_default();
        item.password = SecretString::new(strict_str(login, "password").ok()?.unwrap_or_default());
        item.totp = strict_str(login, "totp")
            .ok()?
            .and_then(|raw| parse_totp_field(&raw));
        if let Some(Value::Array(uris)) = login.get("uris") {
            for uri_entry in uris {
                if let Some(uri) = uri_entry.get("uri").and_then(Value::as_str)
                    && !uri.is_empty()
                {
                    item.urls.push(uri.to_owned());
                }
            }
        }
    }

    if let Some(Value::Array(fields)) = obj.get("fields") {
        for field in fields {
            let Some(map) = field.as_object() else { continue };
            item.fields.push(CustomField {
                label: soft_str(map, "name"),
                value: SecretString::new(soft_str(map, "value")),
                hidden: map.get("hidden").and_then(Value::as_bool).unwrap_or(false),
                kind: Default::default(),
            });
        }
    }

    if let Some(old_id) = strict_str(obj, "folderId").ok()?.filter(|s| !s.is_empty()) {
        item.folder_id = folder_map.get(&old_id).cloned();
    }

    // deletedDate 非空串 → 进回收站；RFC 3339 解析失败也置 deleted（时间留空）。
    if let Some(date) = strict_str(obj, "deletedDate").ok()?.filter(|s| !s.is_empty()) {
        item.deleted = true;
        item.deleted_at = chrono::DateTime::parse_from_rfc3339(&date)
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc));
    }
    Some(item)
}

/// 尽力映射 Bitwarden card 载荷（字段缺失 / 类型不符按空处理）。
fn map_card(card: Option<&Value>) -> CardData {
    let Some(obj) = card.and_then(Value::as_object) else {
        return CardData::default();
    };
    CardData {
        cardholder: soft_str(obj, "cardholderName"),
        number: SecretString::new(soft_str(obj, "number")),
        brand: soft_str(obj, "brand"),
        expiry_month: soft_str(obj, "expMonth"),
        expiry_year: soft_str(obj, "expYear"),
        cvv: SecretString::new(soft_str(obj, "code")),
        from_month: String::new(),
        from_year: String::new(),
    }
}

/// 尽力映射 Bitwarden identity 载荷：firstName+lastName → full_name，
/// address1/2/3 取非空项拼接。
fn map_identity(identity: Option<&Value>) -> IdentityData {
    let Some(obj) = identity.and_then(Value::as_object) else {
        return IdentityData::default();
    };
    let first = soft_str(obj, "firstName");
    let last = soft_str(obj, "lastName");
    let full_name = match (first.is_empty(), last.is_empty()) {
        (true, true) => String::new(),
        (true, false) => last,
        (false, true) => first,
        (false, false) => format!("{first} {last}"),
    };
    let address = ["address1", "address2", "address3"]
        .into_iter()
        .map(|key| soft_str(obj, key))
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    IdentityData {
        full_name,
        email: soft_str(obj, "email"),
        phone: soft_str(obj, "phone"),
        address,
        document: String::new(),
    title: String::new(),
    middle_name: String::new(),
    last_name: String::new(),
    company: String::new(),
    ssn: Default::default(),
    username: String::new(),
    passport_number: Default::default(),
    license_number: Default::default(),
    address1: String::new(),
    address2: String::new(),
    address3: String::new(),
    city: String::new(),
    state: String::new(),
    postal_code: String::new(),
    country: String::new(),
    }
}

/// 严格取 JSON string 字段：缺失 / Null → `Ok(None)`；类型不符 → `Err`
/// （调用方据此跳过整条条目）。
fn strict_str(obj: &serde_json::Map<String, Value>, key: &str) -> Result<Option<String>, ()> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(()),
    }
}

/// 宽松取 JSON string 字段（类型不符按空串处理，不跳过条目）。
fn soft_str(obj: &serde_json::Map<String, Value>, key: &str) -> String {
    match obj.get(key) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ItemKindTag;

    /// 20 字节 RFC 密钥的 Base32（32 字符，全部在 A-Z2-7 内）。
    const B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn sample_json() -> String {
        format!(
            r#"{{
              "encrypted": false,
              "folders": [
                {{"id": "old-folder-1", "name": "工作"}},
                {{"id": "old-folder-2", "name": "个人"}}
              ],
              "items": [
                {{
                  "id": "cipher-a", "type": 1, "favorite": true,
                  "name": "示例站点", "notes": "重要备注",
                  "folderId": "old-folder-1",
                  "login": {{
                    "username": "用户@example.com",
                    "password": "中文密码P@ss!",
                    "totp": "{B32}",
                    "uris": [{{"uri": "https://例证.中国/login"}}, {{"uri": "https://backup.example.com"}}]
                  }},
                  "fields": [
                    {{"name": "恢复码", "value": "secret-value", "hidden": true}},
                    {{"name": "分区", "value": "prod"}}
                  ]
                }},
                {{
                  "id": "cipher-b", "type": 1,
                  "name": "TOTP 条目",
                  "login": {{
                    "username": "otp-user",
                    "password": "pw",
                    "totp": "otpauth://totp/GitHub:octocat%40example.com?secret={B32}&digits=8&period=60&issuer=GitHub",
                    "uris": []
                  }}
                }},
                {{
                  "id": "cipher-c", "type": 2, "name": "一条笔记", "notes": "笔记内容"
                }},
                {{
                  "id": "cipher-d", "type": 3, "name": "银行卡",
                  "card": {{
                    "cardholderName": "张三", "brand": "Visa",
                    "number": "4111111111111111",
                    "expMonth": "12", "expYear": "2030", "code": "123"
                  }}
                }},
                {{
                  "id": "cipher-e", "type": 4, "name": "我的身份",
                  "identity": {{
                    "firstName": "三", "lastName": "张",
                    "email": "zhang@example.com", "phone": "13800138000",
                    "address1": "北京市海淀区", "address3": "知春路 1 号"
                  }}
                }},
                {{
                  "id": "cipher-f", "type": 1, "name": "已删除条目",
                  "login": {{"username": "u", "password": "p"}},
                  "deletedDate": "2026-01-02T03:04:05.000Z"
                }},
                {{"id": "cipher-g", "type": 9, "name": "未知类型"}},
                {{"id": "cipher-h", "type": 1, "name": 12345,
                  "login": {{"username": "bad", "password": "bad"}}}},
                {{
                  "id": "cipher-i", "type": 1, "name": "未知文件夹",
                  "folderId": "no-such-folder",
                  "login": {{"username": "u2", "password": "p2"}}
                }}
              ]
            }}"#
        )
    }

    #[test]
    fn maps_all_kinds_folders_and_flags() {
        let result = import_bitwarden_json(&sample_json(), "acct").expect("合法导出应成功");

        // folders：2 个，全部新 UUID，名字保留。
        assert_eq!(result.folders.len(), 2);
        let work = &result.folders[0];
        assert_eq!(work.name, "工作");
        assert!(work.parent_id.is_none());
        assert_ne!(work.id, "old-folder-1");

        // items：9 条输入中，未知 type 与 name 类型不符的 2 条被跳过。
        assert_eq!(result.items.len(), 7);
        let by_name = |name: &str| {
            result
                .items
                .iter()
                .find(|i| i.name == name)
                .unwrap_or_else(|| panic!("缺少条目 {name}"))
        };

        // Login 全字段映射。
        let login = by_name("示例站点");
        assert_eq!(login.account_id, "acct");
        assert_eq!(login.username, "用户@example.com");
        assert_eq!(login.password.as_str(), "中文密码P@ss!");
        assert_eq!(
            login.urls,
            vec!["https://例证.中国/login", "https://backup.example.com"]
        );
        assert_eq!(login.notes, "重要备注");
        assert!(login.favorite);
        assert_eq!(login.kind.tag(), ItemKindTag::Login);
        // 裸 Base32 totp → 默认参数配置。
        let totp = login.totp.as_ref().expect("应有 TOTP");
        assert_eq!(totp.secret.as_str(), B32);
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.period, 30);
        // 自定义字段（含 hidden 标记）。
        assert_eq!(login.fields.len(), 2);
        assert_eq!(login.fields[0].label, "恢复码");
        assert_eq!(login.fields[0].value.as_str(), "secret-value");
        assert!(login.fields[0].hidden);
        assert!(!login.fields[1].hidden);
        // folderId 经映射指向新文件夹。
        assert_eq!(login.folder_id.as_deref(), Some(work.id.as_str()));

        // otpauth URI totp → 完整解析。
        let otp = by_name("TOTP 条目");
        let totp = otp.totp.as_ref().expect("应有 TOTP");
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);
        assert_eq!(totp.issuer.as_deref(), Some("GitHub"));
        assert_eq!(totp.account_name.as_deref(), Some("octocat@example.com"));

        // SecureNote。
        let note = by_name("一条笔记");
        assert_eq!(note.kind, ItemKind::Note);
        assert_eq!(note.notes, "笔记内容");
        assert!(!note.favorite);

        // Card 尽力映射。
        let card = by_name("银行卡");
        let ItemKind::Card(data) = &card.kind else {
            panic!("应为 Card 类型");
        };
        assert_eq!(data.cardholder, "张三");
        assert_eq!(data.brand, "Visa");
        assert_eq!(data.number.as_str(), "4111111111111111");
        assert_eq!(data.expiry_month, "12");
        assert_eq!(data.expiry_year, "2030");
        assert_eq!(data.cvv.as_str(), "123");

        // Identity 尽力映射。
        let identity = by_name("我的身份");
        let ItemKind::Identity(data) = &identity.kind else {
            panic!("应为 Identity 类型");
        };
        assert_eq!(data.full_name, "三 张");
        assert_eq!(data.email, "zhang@example.com");
        assert_eq!(data.phone, "13800138000");
        assert_eq!(data.address, "北京市海淀区 知春路 1 号");

        // deletedDate → 回收站 + 时间解析。
        let deleted = by_name("已删除条目");
        assert!(deleted.deleted);
        let at = deleted.deleted_at.expect("应解析出删除时间");
        assert_eq!(at.to_rfc3339(), "2026-01-02T03:04:05+00:00");

        // 未知 folderId → None。
        assert_eq!(by_name("未知文件夹").folder_id, None);
    }

    #[test]
    fn every_item_gets_fresh_uuid_and_now_timestamps() {
        let result = import_bitwarden_json(&sample_json(), "acct").expect("合法导出应成功");
        let before = chrono::Utc::now();
        for item in &result.items {
            assert_eq!(item.id.len(), 36, "应全部换新 UUID");
            assert!(item.attachments.is_empty());
            assert!(item.expires_at.is_none());
            assert!(item.password_changed_at.is_none());
            // 时间戳取当前（不早于调用前 5 分钟、不晚于现在）。
            assert!(item.created_at <= chrono::Utc::now());
            assert!(item.created_at >= before - chrono::Duration::minutes(5));
            assert_eq!(item.created_at, item.updated_at);
            assert_eq!(item.account_id, "acct");
        }
        // 两次导入的 UUID 互不相同。
        let again = import_bitwarden_json(&sample_json(), "acct").expect("合法导出应成功");
        assert_ne!(result.items[0].id, again.items[0].id);
    }

    #[test]
    fn bad_deleted_date_still_marks_deleted() {
        let json = r#"{"encrypted":false,"folders":[],"items":[
            {"id":"x","type":1,"name":"坏时间","login":{"username":"u","password":"p"},
             "deletedDate": "not-a-date"}]}"#;
        let result = import_bitwarden_json(json, "a").expect("应成功");
        assert_eq!(result.items.len(), 1);
        assert!(result.items[0].deleted);
        assert!(result.items[0].deleted_at.is_none());
    }

    #[test]
    fn encrypted_export_is_unsupported() {
        let json = r#"{"encrypted":true,"folders":[],"items":[]}"#;
        let err = import_bitwarden_json(json, "a").unwrap_err();
        assert!(matches!(err, CoreError::Unsupported(msg) if msg.contains("未加密")));
    }

    #[test]
    fn invalid_json_or_non_object_is_format_error() {
        assert!(matches!(
            import_bitwarden_json("这不是 JSON", "a").unwrap_err(),
            CoreError::Format(_)
        ));
        assert!(matches!(
            import_bitwarden_json("[1,2,3]", "a").unwrap_err(),
            CoreError::Format(_)
        ));
        // encrypted 缺失视为未加密；空对象 → 空结果。
        let empty = import_bitwarden_json("{}", "a").expect("空对象应成功");
        assert!(empty.items.is_empty());
        assert!(empty.folders.is_empty());
    }

    #[test]
    fn missing_optional_sections_are_tolerated() {
        let json = r#"{"items":[{"type":1,"name":"裸条目","login":{"username":"u","password":"p"}}]}"#;
        let result = import_bitwarden_json(json, "a").expect("应成功");
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].name, "裸条目");
        assert!(result.items[0].totp.is_none());
        assert!(result.items[0].urls.is_empty());
        assert!(!result.items[0].favorite);
    }
}

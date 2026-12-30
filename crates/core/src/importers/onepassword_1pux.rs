//! 1Password `.1pux`（未加密 ZIP 导出）导入器：支持账户 / 保险库（→ 文件夹） /
//! 多类型条目 / TOTP / 密码历史 / 隐藏字段 / 附件（`files/`）。
//!
//! 安全边界：
//! - 拒绝含 `..` 或绝对路径的 ZIP 条目名（防 Zip Slip）；
//! - `export.data` 单文件读取封顶 64 MiB；
//! - 单附件上限取 `min(max_attachment_bytes, 256 MiB)`，总附件封顶 512 MiB，超限跳过并计数。

use std::collections::HashMap;
use std::io::{Cursor, Read as _, Seek};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::Value;
use zip::ZipArchive;

use crate::error::CoreError;
use crate::importers::{ImportResult, apply_totp, base_item};
use crate::model::{
    BankAccountData, CardData, CustomField, DriversLicenseData, FieldKind, Folder, IdentityData,
    ItemKind, LoginData, PASSWORD_HISTORY_CAP, PassportData, PasswordHistoryEntry, SecretString,
    SshKeyData, Vault, VaultItem,
};

/// `export.data` 读取字节上限（64 MiB）。
const MAX_EXPORT_DATA_BYTES: usize = 64 * 1024 * 1024;
/// 单附件绝对硬上限（256 MiB）。
const HARD_MAX_ATTACHMENT_BYTES: usize = 256 * 1024 * 1024;
/// 单次导入全部附件累计字节上限（512 MiB）。
const MAX_TOTAL_ATTACHMENT_BYTES: usize = 512 * 1024 * 1024;

/// 待上传的导入附件（关联导入后条目的新 UUID）。
#[derive(Debug, Clone)]
pub struct PendingImportAttachment {
    /// 目标条目新 UUID（与 `result.items[i].id` 对应）。
    pub item_id: String,
    /// 原始文件名。
    pub filename: String,
    /// 推断或默认 MIME 类型。
    pub mime: String,
    /// 文件明文字节。
    pub bytes: Vec<u8>,
}

/// `.1pux` 导入结果（条目 + 文件夹 + 待入库附件 + 跳过计数）。
#[derive(Debug, Clone, Default)]
pub struct Import1puxResult {
    /// 标准导入结果（条目与文件夹）。
    pub result: ImportResult,
    /// 从 ZIP `files/` 提取的待写入附件。
    pub attachments: Vec<PendingImportAttachment>,
    /// 因体积超限、缺失或路径非法被跳过的附件数量。
    pub skipped_attachments: usize,
}

/// 从内存 `.1pux` 字节解析并导入。
pub fn import_1pux_bytes(
    data: &[u8],
    account_id: &str,
    max_attachment_bytes: usize,
) -> Result<Import1puxResult, CoreError> {
    let cursor = Cursor::new(data);
    import_from_reader(cursor, account_id, max_attachment_bytes)
}

/// 从本地 `.1pux` 文件解析并导入。
pub fn import_1pux_file(
    path: &Path,
    account_id: &str,
    max_attachment_bytes: usize,
) -> Result<Import1puxResult, CoreError> {
    let file = std::fs::File::open(path)
        .map_err(|e| CoreError::Format(format!("打开 .1pux 文件失败：{e}")))?;
    import_from_reader(file, account_id, max_attachment_bytes)
}

fn is_safe_zip_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains('\0') {
        return false;
    }
    if name.len() >= 2 && name.as_bytes()[1] == b':' {
        return false;
    }
    !name
        .split(['/', '\\'])
        .any(|seg| seg == "..")
}

fn read_capped<R: std::io::Read>(reader: R, limit: usize) -> Result<Vec<u8>, CoreError> {
    let mut buf = Vec::new();
    let mut limited = reader.take((limit as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| CoreError::Format(format!("读取 ZIP 条目失败：{e}")))?;
    if buf.len() > limit {
        return Err(CoreError::Format(format!("ZIP 条目超出大小上限（{limit} 字节）")));
    }
    Ok(buf)
}

fn import_from_reader<R: std::io::Read + Seek>(
    reader: R,
    account_id: &str,
    max_attachment_bytes: usize,
) -> Result<Import1puxResult, CoreError> {
    let mut archive = ZipArchive::new(reader)
        .map_err(|e| CoreError::Format(format!("无效的 .1pux ZIP 归档：{e}")))?;
    let mut file_index: HashMap<String, String> = HashMap::new();
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| CoreError::Format(format!("读取 ZIP 目录项失败：{e}")))?;
        let name = entry
            .name()
            .map_err(|e| CoreError::Format(format!("ZIP 路径编码无效：{e}")))?
            .into_owned();
        if !is_safe_zip_name(&name) {
            return Err(CoreError::Format(format!("拒绝不安全的 ZIP 路径：{name}")));
        }
        if let Some(rest) = name.strip_prefix("files/")
            && !rest.is_empty()
        {
            file_index.insert(rest.to_owned(), name.clone());
            // 1Password 常命名为 `<documentId>__<fileName>`，同时按 documentId 前缀建索引。
            if let Some((doc_id, _)) = rest.split_once("__")
                && !doc_id.is_empty()
            {
                file_index.entry(doc_id.to_owned()).or_insert_with(|| name.clone());
            }
        }
    }

    let raw_data = {
        let entry = archive
            .by_name("export.data")
            .map_err(|_| CoreError::Format("缺少 export.data（不是有效的 1Password .1pux 导出）".into()))?;
        read_capped(entry, MAX_EXPORT_DATA_BYTES)?
    };
    let text = std::str::from_utf8(&raw_data)
        .map_err(|e| CoreError::Format(format!("export.data 非有效 UTF-8：{e}")))?;
    let root: Value = serde_json::from_str(crate::importers::strip_bom(text))
        .map_err(|e| CoreError::Format(format!("export.data JSON 解析失败：{e}")))?;
    let accounts = root
        .get("accounts")
        .and_then(Value::as_array)
        .ok_or_else(|| CoreError::Format("export.data 缺少 accounts 数组".into()))?;

    let per_file_cap = max_attachment_bytes.min(HARD_MAX_ATTACHMENT_BYTES);
    let mut out = Import1puxResult::default();
    let mut folder_ids: HashMap<String, String> = HashMap::new();
    let mut total_att_bytes = 0_usize;

    for account in accounts {
        let Some(vaults) = account.get("vaults").and_then(Value::as_array) else {
            continue;
        };
        for vault in vaults {
            let vault_name = vault
                .pointer("/attrs/name")
                .or_else(|| vault.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let folder_id = if !vault_name.is_empty() {
                let fid = folder_ids
                    .entry(vault_name.to_owned())
                    .or_insert_with(|| {
                        let id = Vault::new_uuid();
                        out.result.folders.push(Folder {
                            id: id.clone(),
                            name: vault_name.to_owned(),
                            parent_id: None,
                        });
                        id
                    })
                    .clone();
                Some(fid)
            } else {
                None
            };

            let Some(items) = vault.get("items").and_then(Value::as_array) else {
                continue;
            };
            for raw_item in items {
                let (item, file_refs) = parse_item(raw_item, account_id, folder_id.clone());
                let item_id = item.id.clone();
                out.result.items.push(item);

                for (doc_id, fname) in file_refs {
                    if per_file_cap == 0 {
                        out.skipped_attachments += 1;
                        continue;
                    }
                    let zip_key = format!("{doc_id}__{fname}");
                    let Some(zip_name) = file_index
                        .get(&zip_key)
                        .or_else(|| file_index.get(&doc_id))
                        .or_else(|| file_index.get(&fname))
                        .cloned()
                    else {
                        out.skipped_attachments += 1;
                        continue;
                    };
                    let remaining_budget = MAX_TOTAL_ATTACHMENT_BYTES.saturating_sub(total_att_bytes);
                    let cap = per_file_cap.min(remaining_budget);
                    let Ok(entry) = archive.by_name(&zip_name) else {
                        out.skipped_attachments += 1;
                        continue;
                    };
                    let Ok(bytes) = read_capped(entry, cap) else {
                        out.skipped_attachments += 1;
                        continue;
                    };
                    total_att_bytes = total_att_bytes.saturating_add(bytes.len());
                    let safe_name = sanitize_filename(&fname);
                    out.attachments.push(PendingImportAttachment {
                        item_id: item_id.clone(),
                        mime: guess_mime(&safe_name).to_owned(),
                        filename: safe_name,
                        bytes,
                    });
                }
            }
        }
    }
    Ok(out)
}

fn str_at<'a>(v: &'a Value, ptr: &str) -> &'a str {
    v.pointer(ptr).and_then(Value::as_str).unwrap_or("")
}

fn parse_ts(v: Option<&Value>) -> Option<DateTime<Utc>> {
    let secs = v?.as_i64()?;
    DateTime::from_timestamp(secs, 0)
}

fn parse_item(raw: &Value, account_id: &str, folder_id: Option<String>) -> (VaultItem, Vec<(String, String)>) {
    let mut item = base_item(account_id);
    item.folder_id = folder_id;
    let overview = raw.get("overview").unwrap_or(&Value::Null);
    let details = raw.get("details").unwrap_or(&Value::Null);
    let category = raw.get("categoryUuid").and_then(Value::as_str).unwrap_or("");

    item.name = overview.get("title").and_then(Value::as_str).unwrap_or("").trim().to_owned();
    if let Some(u) = overview.get("url").and_then(Value::as_str)
        && !u.trim().is_empty()
    {
        item.urls.push(u.trim().to_owned());
    }
    if let Some(urls) = overview.get("urls").and_then(Value::as_array) {
        for entry in urls {
            if let Some(u) = entry.get("url").and_then(Value::as_str) {
                let u = u.trim();
                if !u.is_empty() && !item.urls.iter().any(|x| x == u) {
                    item.urls.push(u.to_owned());
                }
            }
        }
    }
    if let Some(tags) = overview.get("tags").and_then(Value::as_array) {
        for t in tags.iter().filter_map(Value::as_str) {
            let t = t.trim();
            if !t.is_empty() && !item.tags.iter().any(|x| x == t) {
                item.tags.push(t.to_owned());
            }
        }
    }
    item.favorite = raw.get("favIndex").and_then(Value::as_i64).unwrap_or(0) > 0;
    if let Some(ts) = parse_ts(raw.get("createdAt")) {
        item.created_at = ts;
    }
    if let Some(ts) = parse_ts(raw.get("updatedAt")) {
        item.updated_at = ts;
    }
    match raw.get("state").and_then(Value::as_str).unwrap_or("") {
        "archived" => item.archived_at = Some(item.updated_at),
        "trashed" => {
            item.deleted = true;
            item.deleted_at = Some(item.updated_at);
        }
        _ => {}
    }

    item.notes = details.get("notesPlain").and_then(Value::as_str).unwrap_or("").to_owned();
    if let Some(fields) = details.get("loginFields").and_then(Value::as_array) {
        for lf in fields {
            let desig = lf.get("designation").and_then(Value::as_str).unwrap_or("");
            let val = lf.get("value").and_then(Value::as_str).unwrap_or("");
            match desig {
                "username" if item.username.is_empty() => item.username = val.to_owned(),
                "password" if item.password.is_empty() => item.password = SecretString::new(val),
                _ => {}
            }
        }
    }
    if let Some(hist) = details.get("passwordHistory").and_then(Value::as_array) {
        for h in hist.iter().take(PASSWORD_HISTORY_CAP) {
            let pw = h.get("value").and_then(Value::as_str).unwrap_or("");
            if !pw.is_empty() {
                let changed_at = parse_ts(h.get("time")).unwrap_or(item.updated_at);
                item.password_history.push(PasswordHistoryEntry {
                    password: SecretString::new(pw),
                    changed_at,
                });
            }
        }
    }

    let mut file_refs: Vec<(String, String)> = Vec::new();
    if let Some(doc) = details.get("documentAttributes") {
        let doc_id = doc.get("documentId").and_then(Value::as_str).unwrap_or("");
        let fname = doc.get("fileName").and_then(Value::as_str).unwrap_or("");
        if !doc_id.is_empty() && !fname.is_empty() {
            file_refs.push((doc_id.to_owned(), fname.to_owned()));
        }
    }

    let mut field_map: HashMap<String, String> = HashMap::new();
    if let Some(sections) = details.get("sections").and_then(Value::as_array) {
        for sec in sections {
            let Some(fields) = sec.get("fields").and_then(Value::as_array) else {
                continue;
            };
            for f in fields {
                let title = f.get("title").and_then(Value::as_str).unwrap_or("").trim();
                let fid = f.get("id").and_then(Value::as_str).unwrap_or("").trim();
                let val_obj = f.get("value").unwrap_or(&Value::Null);
                if let Some(totp) = val_obj.get("totp").and_then(Value::as_str) {
                    apply_totp(&mut item, totp);
                    continue;
                }
                if let Some(file_obj) = val_obj.get("file") {
                    let doc_id = file_obj.get("documentId").and_then(Value::as_str).unwrap_or("");
                    let fname = file_obj.get("fileName").and_then(Value::as_str).unwrap_or("");
                    if !doc_id.is_empty() && !fname.is_empty() {
                        file_refs.push((doc_id.to_owned(), fname.to_owned()));
                    }
                    continue;
                }
                let (val_str, hidden) = extract_field_value(val_obj);
                if val_str.is_empty() {
                    continue;
                }
                if !fid.is_empty() {
                    field_map.insert(fid.to_owned(), val_str.clone());
                }
                if !title.is_empty() {
                    field_map.insert(title.to_ascii_lowercase(), val_str.clone());
                    item.fields.push(CustomField {
                        label: title.to_owned(),
                        value: SecretString::new(val_str),
                        hidden,
                        kind: if hidden { FieldKind::Hidden } else { FieldKind::Text },
                    });
                }
            }
        }
    }

    item.kind = map_item_kind(category, &field_map, details);
    if item.name.is_empty() {
        item.name = if !item.username.is_empty() {
            item.username.clone()
        } else {
            item.urls.first().cloned().unwrap_or_else(|| "未命名条目".to_owned())
        };
    }
    (item, file_refs)
}

fn extract_field_value(val_obj: &Value) -> (String, bool) {
    for (key, hidden) in [
        ("concealed", true),
        ("string", false),
        ("email", false),
        ("url", false),
        ("phone", false),
        ("creditCardNumber", true),
        ("sshKey", false),
    ] {
        if let Some(s) = val_obj.get(key).and_then(Value::as_str)
            && !s.is_empty()
        {
            return (s.to_owned(), hidden);
        }
        if key == "sshKey"
            && let Some(priv_key) = val_obj.pointer("/sshKey/metadata/privateKey").and_then(Value::as_str)
            && !priv_key.is_empty()
        {
            return (priv_key.to_owned(), true);
        }
    }
    if let Some(n) = val_obj.get("date").and_then(Value::as_i64) {
        return (
            DateTime::from_timestamp(n, 0)
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_default(),
            false,
        );
    }
    (String::new(), false)
}

fn map_item_kind(category: &str, m: &HashMap<String, String>, details: &Value) -> ItemKind {
    let pick = |keys: &[&str]| -> String {
        keys.iter()
            .find_map(|k| m.get(*k))
            .cloned()
            .unwrap_or_default()
    };
    match category {
        "001" => ItemKind::Login(LoginData::default()),
        "002" => {
            let expiry = pick(&["expiry", "validThru", "expiry date"]);
            let (exp_y, exp_m) = if expiry.len() >= 6 && expiry.bytes().all(|b| b.is_ascii_digit()) {
                (expiry[..4].to_owned(), expiry[4..6].to_owned())
            } else {
                (String::new(), String::new())
            };
            ItemKind::Card(CardData {
                cardholder: pick(&["cardholder", "cardholder name"]),
                number: SecretString::new(pick(&["ccnum", "number", "card number"])),
                brand: pick(&["type", "brand"]),
                expiry_month: exp_m,
                expiry_year: exp_y,
                cvv: SecretString::new(pick(&["cvv", "verification number", "security code"])),
                from_month: String::new(),
                from_year: String::new(),
            })
        }
        "004" => ItemKind::Identity(IdentityData {
            full_name: format!("{} {}", pick(&["firstname", "first name"]), pick(&["lastname", "last name"]))
                .trim()
                .to_owned(),
            email: pick(&["email"]),
            phone: pick(&["defphone", "phone"]),
            company: pick(&["company"]),
            username: pick(&["username"]),
            ..IdentityData::default()
        }),
        "101" => ItemKind::BankAccount(BankAccountData {
            bank_name: pick(&["bankName", "bank name"]),
            account_type: pick(&["accountType", "account type"]),
            account_number: SecretString::new(pick(&["accountNo", "account number"])),
            routing_number: pick(&["routingNo", "routing number"]),
            expiry: String::new(),
        }),
        "103" => ItemKind::DriversLicense(DriversLicenseData {
            full_name: pick(&["fullname", "full name"]),
            number: SecretString::new(pick(&["number"])),
            issuing_country: pick(&["country"]),
            expiry_date: pick(&["expiry_date", "expiry date"]),
        }),
        "106" => ItemKind::Passport(PassportData {
            full_name: pick(&["fullname", "full name"]),
            number: SecretString::new(pick(&["number"])),
            issuing_country: pick(&["issuing_country", "issuing country"]),
            nationality: pick(&["nationality"]),
            expiry_date: pick(&["expiry_date", "expiry date"]),
        }),
        "114" => ItemKind::SshKey(SshKeyData {
            public_key: pick(&["public_key", "public key"]),
            private_key: SecretString::new(pick(&["private_key", "private key"])),
            key_type: pick(&["key_type", "key type"]),
            fingerprint: pick(&["fingerprint"]),
            comment: str_at(details, "/notesPlain").to_owned(),
            certificate: String::new(),
        }),
        _ => ItemKind::Note,
    }
}

fn sanitize_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment.bin")
        .trim();
    if base.is_empty() || base == "." || base == ".." {
        "attachment.bin".to_owned()
    } else {
        base.to_owned()
    }
}

fn guess_mime(filename: &str) -> &'static str {
    let ext = filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" => "text/plain",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use zip::write::SimpleFileOptions;

    fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            for (name, bytes) in files {
                zw.start_file(*name, SimpleFileOptions::default()).unwrap();
                zw.write_all(bytes).unwrap();
            }
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn imports_login_totp_history_card_and_attachment() {
        let data = serde_json::json!({
            "accounts": [{
                "vaults": [{
                    "attrs": { "name": "Personal" },
                    "items": [
                        {
                            "categoryUuid": "001",
                            "favIndex": 1,
                            "createdAt": 1700000000,
                            "updatedAt": 1700000100,
                            "overview": {
                                "title": "GitHub",
                                "url": "https://github.com",
                                "tags": ["dev"]
                            },
                            "details": {
                                "loginFields": [
                                    { "designation": "username", "value": "alice" },
                                    { "designation": "password", "value": "s3cr3t!" }
                                ],
                                "notesPlain": "hi",
                                "passwordHistory": [{ "value": "oldpw", "time": 1699999000 }],
                                "sections": [{
                                    "fields": [
                                        { "title": "OTP", "value": { "totp": "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" } },
                                        { "title": "Recovery", "value": { "file": { "documentId": "doc1", "fileName": "codes.txt" } } }
                                    ]
                                }]
                            }
                        },
                        {
                            "categoryUuid": "002",
                            "overview": { "title": "Visa" },
                            "details": {
                                "sections": [{
                                    "fields": [
                                        { "id": "ccnum", "title": "number", "value": { "creditCardNumber": "4111111111111111" } },
                                        { "id": "cvv", "title": "cvv", "value": { "concealed": "123" } }
                                    ]
                                }]
                            }
                        }
                    ]
                }]
            }]
        });
        let zip_bytes = build_zip(&[
            ("export.data", data.to_string().as_bytes()),
            ("files/doc1__codes.txt", b"backup-code-123"),
        ]);
        let res = import_1pux_bytes(&zip_bytes, "acct", 1024 * 1024).unwrap();
        assert_eq!(res.result.folders.len(), 1);
        assert_eq!(res.result.items.len(), 2);
        let gh = &res.result.items[0];
        assert_eq!(gh.name, "GitHub");
        assert!(gh.favorite);
        assert_eq!(gh.username, "alice");
        assert_eq!(gh.password.as_str(), "s3cr3t!");
        assert!(gh.totp.is_some());
        assert_eq!(gh.password_history.len(), 1);
        assert_eq!(res.attachments.len(), 1);
        assert_eq!(res.attachments[0].item_id, gh.id);
        assert_eq!(res.attachments[0].bytes, b"backup-code-123");
        assert!(matches!(res.result.items[1].kind, ItemKind::Card(_)));
    }

    #[test]
    fn skips_oversized_attachment_and_rejects_traversal() {
        let data = serde_json::json!({
            "accounts": [{
                "vaults": [{
                    "attrs": { "name": "V" },
                    "items": [{
                        "categoryUuid": "003",
                        "overview": { "title": "Doc" },
                        "details": { "documentAttributes": { "documentId": "d1", "fileName": "big.bin" } }
                    }]
                }]
            }]
        });
        let zip_bytes = build_zip(&[
            ("export.data", data.to_string().as_bytes()),
            ("files/d1__big.bin", &[0_u8; 64]),
        ]);
        let res = import_1pux_bytes(&zip_bytes, "acct", 16).unwrap();
        assert_eq!(res.attachments.len(), 0);
        assert_eq!(res.skipped_attachments, 1);

        let evil = build_zip(&[("../evil.txt", b"x"), ("export.data", b"{}")]);
        assert!(import_1pux_bytes(&evil, "acct", 1024).is_err());
    }

    #[test]
    fn imports_bank_account_category_101_and_honors_zero_limit() {
        let data = serde_json::json!({
            "accounts": [{
                "vaults": [{
                    "attrs": { "name": "Finance" },
                    "items": [
                        {
                            "categoryUuid": "101",
                            "overview": { "title": "Checking" },
                            "details": {
                                "sections": [{
                                    "fields": [
                                        { "id": "bankName", "title": "bank name", "value": { "string": "CMB" } },
                                        { "id": "accountNo", "title": "account number", "value": { "concealed": "622588" } }
                                    ]
                                }]
                            }
                        },
                        {
                            "categoryUuid": "003",
                            "overview": { "title": "TinyDoc" },
                            "details": { "documentAttributes": { "documentId": "d2", "fileName": "a.txt" } }
                        }
                    ]
                }]
            }]
        });
        let zip_bytes = build_zip(&[
            ("export.data", data.to_string().as_bytes()),
            ("files/d2__a.txt", b"hi"),
        ]);
        let res = import_1pux_bytes(&zip_bytes, "acct", 0).unwrap();
        assert!(matches!(res.result.items[0].kind, ItemKind::BankAccount(_)));
        assert_eq!(res.attachments.len(), 0);
        assert_eq!(res.skipped_attachments, 1);
    }
}

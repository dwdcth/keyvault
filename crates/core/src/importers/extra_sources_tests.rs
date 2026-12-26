//! `importers::extra_sources` 内联测试（Wave 10 Track D；夹具按各家公开
//! 导出格式的真实列名 / JSON 结构编写——取证链见 `extra_sources.rs` 模块
//! 文档；`#[path]` 挂载为 `extra_sources::tests`，`use super::*` 语义不变）。
//!
//! CSV 夹具统一经 [`csv_text`]（`csv::Writer` 构造）：列数与引号转义由
//! 库保证，杜绝手写字面量错位导致的假绿 / 假红。
use crate::model::{ItemKind, VaultItem};
use super::super::csv_sources::import_chrome_csv;
use super::super::extra_sources_json::{
    import_dashlane_json, import_enpass_json, import_keeper_json, import_protonpass_json,
};
use super::*;

/// RFC 6238 测试密钥（20 字节 Base32，大写规范形态）。
const SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// 用 `csv::Writer` 构造 CSV 文本（表头 + 行；引号按需转义；空表头跳过
/// 表头行——Keeper 无表头布局用）。
fn csv_text(header: &[&str], rows: &[&[&str]]) -> String {
    // 无表头（Keeper 位置式）：各行列数可不等，必须关掉 csv 的柔性长度
    // 校验（否则首行被当作事实表头，后续长度不一致即 UnequalLengths）。
    let mut writer = csv::WriterBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_writer(Vec::new());
    if !header.is_empty() {
        writer.write_record(header).expect("写表头失败");
    }
    for row in rows {
        writer.write_record(row.iter().copied()).expect("写行失败");
    }
    String::from_utf8(writer.into_inner().expect("收尾失败")).expect("非 UTF-8")
}

fn find<'a>(items: &'a [VaultItem], name: &str) -> &'a VaultItem {
    items
        .iter()
        .find(|item| item.name == name)
        .unwrap_or_else(|| panic!("缺条目「{name}」"))
}

// ============================ LastPass ============================

#[test]
fn lastpass_logins_notes_folders_and_totp() {
    let csv = csv_text(
        &["url", "username", "password", "totp", "extra", "name", "grouping", "fav"],
        &[
            &[
                "https://example.com",
                "alice@example.com",
                "p@ss",
                SECRET_B32,
                "note here",
                "Example",
                "Social\\Twitter",
                "1",
            ],
            &[
                "http://sn",
                "",
                "",
                "",
                "NoteType:Address\nTitle:Ms",
                "My Address",
                "Personal",
                "0",
            ],
            &["", "", "", "", "", "", "", ""],
        ],
    );
    let result = import_lastpass_csv(&csv, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 2, "空行应跳过");

    // 登录行：全字段 + favorite + 分层文件夹。
    let login = find(&result.items, "Example");
    assert_eq!(login.username, "alice@example.com");
    assert_eq!(login.password.as_str(), "p@ss");
    assert_eq!(login.urls, ["https://example.com".to_owned()]);
    assert_eq!(login.notes, "note here");
    assert!(login.favorite);
    assert!(login.totp.is_some(), "裸 Base32 totp 列应解析");
    assert_eq!(login.totp.as_ref().unwrap().secret.as_str(), SECRET_B32);

    // http://sn 行 → Note（多行 extra 全文为 notes，url 不导入）。
    let note = find(&result.items, "My Address");
    assert!(matches!(note.kind, ItemKind::Note));
    assert!(note.urls.is_empty());
    assert!(note.notes.contains("NoteType:Address"));
    assert!(note.notes.contains("Title:Ms"));
    assert!(!note.favorite);

    // grouping 反斜杠 → 层级文件夹（Personal / Social → Twitter）。
    assert_eq!(result.folders.len(), 3, "文件夹数不符: {:?}", result.folders);
    let social = result.folders.iter().find(|f| f.name == "Social").unwrap();
    let twitter = result.folders.iter().find(|f| f.name == "Twitter").unwrap();
    assert_eq!(social.parent_id, None);
    assert_eq!(twitter.parent_id.as_deref(), Some(social.id.as_str()));
    assert_eq!(login.folder_id.as_deref(), Some(twitter.id.as_str()));
    let personal = result.folders.iter().find(|f| f.name == "Personal").unwrap();
    assert_eq!(note.folder_id.as_deref(), Some(personal.id.as_str()));
}

#[test]
fn lastpass_old_export_without_totp_column() {
    let csv = csv_text(
        &["url", "username", "password", "extra", "name", "grouping", "fav"],
        &[&["https://old.example.com", "u", "p", "e", "OldName", "Group", "0"]],
    );
    let result = import_lastpass_csv(&csv, "a").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    assert!(result.items[0].totp.is_none(), "无 totp 列应为 None");
    assert!(!result.items[0].favorite);
}

#[test]
fn lastpass_garbage_is_format_error() {
    assert!(import_lastpass_csv("", "a").is_err());
    assert!(import_lastpass_csv(",,,,\n,,,", "a").is_err());
}

// ============================ Dashlane ============================

#[test]
fn dashlane_csv_official_layout() {
    let csv = csv_text(
        &[
            "username", "username2", "username3", "title", "password", "note", "url", "category",
            "otpUrl",
        ],
        &[&[
            "jdoe",
            "",
            "",
            "example.com",
            "somePassword",
            "some note",
            "https://www.example.com",
            "Entertainment",
            &format!("otpauth://totp/?secret={SECRET_B32}&algorithm=SHA1&digits=6&period=30&lock=false"),
        ]],
    );
    let result = import_dashlane_csv(&csv, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    let item = &result.items[0];
    assert_eq!(item.name, "example.com");
    assert_eq!(item.username, "jdoe");
    assert_eq!(item.password.as_str(), "somePassword");
    assert_eq!(item.notes, "some note");
    assert_eq!(item.urls, ["https://www.example.com".to_owned()]);
    assert!(item.totp.is_some(), "otpUrl 列应解析");
    // category → 扁平文件夹。
    assert_eq!(result.folders.len(), 1);
    assert_eq!(result.folders[0].name, "Entertainment");
    assert_eq!(item.folder_id.as_deref(), Some(result.folders[0].id.as_str()));
}

#[test]
fn dashlane_csv_otpsecret_variant() {
    // 旧变体：otpSecret（裸种子）替代 otpUrl；Android user_name 列名。
    let csv = csv_text(
        &["user_name", "title", "password", "note", "url", "category", "otpSecret"],
        &[&["u1", "站点", "密码", "注", "https://cn.example.com", "分类", SECRET_B32]],
    );
    let result = import_dashlane_csv(&csv, "a").expect("导入失败");
    let item = &result.items[0];
    assert_eq!(item.username, "u1");
    assert_eq!(item.name, "站点");
    assert_eq!(item.password.as_str(), "密码");
    assert!(item.totp.is_some(), "裸种子 otpSecret 应按 Base32 解析");
}

#[test]
fn dashlane_json_type_map() {
    let json = r#"{
  "AUTHENTIFIANT": [
    {"domain": "bank.example.com", "email": "a@x.com", "login": "",
     "password": "Correct-Horse-1", "note": "Branch: High St", "title": "Example Bank"}
  ],
  "SECURENOTE": [
    {"category": "Wifi", "content": "wifi-secret", "title": "Wifi"}
  ]
}"#;
    let result = import_dashlane_json(json, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 2);

    let login = find(&result.items, "Example Bank");
    // login 为空 → secondaryLogin（空）→ email 兜底。
    assert_eq!(login.username, "a@x.com");
    assert_eq!(login.password.as_str(), "Correct-Horse-1");
    assert_eq!(login.urls, ["bank.example.com".to_owned()]);
    assert_eq!(login.notes, "Branch: High St");

    let note = find(&result.items, "Wifi");
    assert!(matches!(note.kind, ItemKind::Note));
    assert_eq!(note.notes, "wifi-secret");
    assert_eq!(result.folders.len(), 1, "category=Wifi");
    assert_eq!(note.folder_id.as_deref(), Some(result.folders[0].id.as_str()));
}

#[test]
fn dashlane_sniff_and_errors() {
    // JSON 嗅探：首字符 { → JSON 路径（空数组 → Format）。
    assert!(import_dashlane("{\"AUTHENTIFIANT\": []}", "a").is_err());
    assert!(import_dashlane_json("[1,2]", "a").is_err());
    assert!(import_dashlane_json("{\"exportVersion\": 2}", "a").is_err());
    assert!(import_dashlane("", "a").is_err());
}

// ============================ Enpass ============================

#[test]
fn enpass_json_folders_fields_and_flags() {
    let json = r#"{
  "folders": [
    {"uuid": "f1", "parent_uuid": "", "title": "Social", "icon": "1008", "updated_at": 1},
    {"uuid": "f2", "parent_uuid": "f1", "title": "Twitter", "icon": "1009", "updated_at": 2}
  ],
  "items": [
    {"title": "Amazon", "subtitle": "emily@enpass.io", "category": "login", "favorite": 1,
     "archived": 0, "trashed": 0, "template_type": "login.default", "folders": ["f2"],
     "note": "my note", "createdAt": 1666449000, "updated_at": 1666449561,
     "fields": [
       {"label": "Username", "type": "username", "value": "emily@enpass.io", "sensitive": 0, "deleted": 0, "order": 1, "uid": 1},
       {"label": "Password", "type": "password", "value": "x-pass", "sensitive": 1, "deleted": 0, "order": 3, "uid": 11},
       {"label": "TOTP", "type": "totp", "value": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "sensitive": 1, "deleted": 0, "order": 4, "uid": 12},
       {"label": "S", "type": "section", "value": "section title", "sensitive": 0, "deleted": 0, "order": 5, "uid": 13},
       {"label": "PIN", "type": "pin", "value": "1234", "sensitive": 1, "deleted": 0, "order": 6, "uid": 14},
       {"label": "Gone", "type": "text", "value": "deleted field", "sensitive": 0, "deleted": 1, "order": 7, "uid": 15}
     ]},
    {"title": "Trashed note", "subtitle": "", "category": "note", "trashed": 1, "favorite": 0, "note": "in bin", "fields": []},
    {"title": "Subtitle user", "subtitle": "fallback@user", "category": "login", "trashed": 0, "favorite": 0, "fields": []}
  ]
}"#;
    let result = import_enpass_json(json, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 3);

    let amazon = find(&result.items, "Amazon");
    assert_eq!(amazon.username, "emily@enpass.io");
    assert_eq!(amazon.password.as_str(), "x-pass");
    assert_eq!(amazon.notes, "my note");
    assert!(amazon.favorite);
    assert!(!amazon.deleted);
    assert!(amazon.totp.is_some(), "totp 字段应解析");
    // section / deleted 字段跳过；PIN → 隐藏自定义字段。
    assert_eq!(amazon.fields.len(), 1, "自定义字段数不符: {:?}", amazon.fields);
    assert_eq!(amazon.fields[0].label, "PIN");
    assert!(amazon.fields[0].hidden);
    assert_eq!(amazon.fields[0].value.as_str(), "1234");
    assert_eq!(amazon.created_at.timestamp(), 1666449000);
    assert_eq!(amazon.updated_at.timestamp(), 1666449561);
    // folders 数组 → f2 → 链 Social/Twitter。
    assert_eq!(result.folders.len(), 2);
    let twitter = result.folders.iter().find(|f| f.name == "Twitter").unwrap();
    let social = result.folders.iter().find(|f| f.name == "Social").unwrap();
    assert_eq!(twitter.parent_id.as_deref(), Some(social.id.as_str()));
    assert_eq!(amazon.folder_id.as_deref(), Some(twitter.id.as_str()));

    let trashed = find(&result.items, "Trashed note");
    assert!(trashed.deleted);

    // 无 username 字段 → subtitle 兜底。
    assert_eq!(find(&result.items, "Subtitle user").username, "fallback@user");
}

#[test]
fn enpass_missing_items_is_format_error() {
    assert!(import_enpass_json("{}", "a").is_err());
    assert!(import_enpass_json("[1]", "a").is_err());
}

// ============================ Keeper ============================

#[test]
fn keeper_csv_positional_no_header() {
    // 官方 sample_data 首行（+TFC:Keeper TOTP 对）+ 伪表头行 + 共享夹行。
    let csv = csv_text(
        &[],
        &[
            &["folder", "title", "login", "password", "url", "notes"],
            &[
                "Business",
                "Twitter",
                "marketing@company.com",
                "a bad password",
                "https://twitter.com",
                "Some interesting notes!",
                "",
                "API Key",
                "131939-AAAEKJLE-491231$##%!",
                "TFC:Keeper",
                &format!("otpauth://totp/x?secret={SECRET_B32}"),
            ],
            &[
                "Personal",
                "Bank",
                "user",
                "pw",
                "https://bank.com",
                "notes",
                "Team",
            ],
        ],
    );
    let result = import_keeper_csv(&csv, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 2, "伪表头行应跳过");

    let twitter = find(&result.items, "Twitter");
    assert_eq!(twitter.username, "marketing@company.com");
    assert_eq!(twitter.password.as_str(), "a bad password");
    assert_eq!(twitter.urls, ["https://twitter.com".to_owned()]);
    assert_eq!(twitter.notes, "Some interesting notes!");
    // 自定义字段成对：API Key；TFC:Keeper → TOTP。
    assert_eq!(twitter.fields.len(), 1, "字段数不符: {:?}", twitter.fields);
    assert_eq!(twitter.fields[0].label, "API Key");
    assert_eq!(twitter.fields[0].value.as_str(), "131939-AAAEKJLE-491231$##%!");
    assert!(twitter.totp.is_some(), "TFC:Keeper 应解析 TOTP");

    // 第二行：shared_folder=Team 在前 + folder=Personal → Team\\Personal
    //（另有首行 Business 夹，共 3 个）。
    let bank = find(&result.items, "Bank");
    assert_eq!(result.folders.len(), 3);
    let personal = result.folders.iter().find(|f| f.name == "Personal").unwrap();
    let team = result.folders.iter().find(|f| f.name == "Team").unwrap();
    assert_eq!(personal.parent_id.as_deref(), Some(team.id.as_str()));
    assert_eq!(bank.folder_id.as_deref(), Some(personal.id.as_str()));
}

#[test]
fn keeper_csv_empty_is_format_error() {
    assert!(import_keeper_csv("", "a").is_err());
    assert!(import_keeper_csv("\n\n", "a").is_err());
}

#[test]
fn keeper_json_records_and_totp() {
    let json = format!(
        r#"{{
  "records": [
    {{"title": "Wells Fargo", "uid": "x", "login": "m@e.com", "password": "p",
      "login_url": "https://wf.com", "notes": "n", "last_modified": 1700000000000,
      "custom_fields": {{
        "$oneTimeCode": "otpauth://totp/a?secret={SECRET_B32}&issuer=T",
        "$text:API Key": "v-1"
      }},
      "folders": [{{"folder": "Clients\\Enterprise"}}]}},
    {{"title": "Multi TOTP", "login": "u2", "password": "p2",
      "custom_fields": {{
        "$oneTimeCode": ["otpauth://totp/b?secret={SECRET_B32}", "otpauth://totp/c?secret={SECRET_B32}"]
      }}}}
  ]
}}"#,
    );
    let result = import_keeper_json(&json, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 2);

    let bank = find(&result.items, "Wells Fargo");
    assert_eq!(bank.username, "m@e.com");
    assert_eq!(bank.urls, ["https://wf.com".to_owned()]);
    assert!(bank.totp.is_some(), "$oneTimeCode 应解析 TOTP");
    assert_eq!(bank.updated_at.timestamp_millis(), 1700000000000);
    // $text:API Key → 标签取冒号后。
    assert_eq!(bank.fields.len(), 1, "字段数不符: {:?}", bank.fields);
    assert_eq!(bank.fields[0].label, "API Key");
    assert_eq!(bank.fields[0].value.as_str(), "v-1");
    // 文件夹 Clients → Enterprise。
    assert_eq!(result.folders.len(), 2);
    let enterprise = result.folders.iter().find(|f| f.name == "Enterprise").unwrap();
    let clients = result.folders.iter().find(|f| f.name == "Clients").unwrap();
    assert_eq!(enterprise.parent_id.as_deref(), Some(clients.id.as_str()));
    assert_eq!(bank.folder_id.as_deref(), Some(enterprise.id.as_str()));

    // $oneTimeCode 数组：首个 → totp，其余 → 隐藏 TOTP 字段。
    let multi = find(&result.items, "Multi TOTP");
    assert!(multi.totp.is_some());
    assert_eq!(multi.fields.len(), 1);
    assert_eq!(multi.fields[0].label, "TOTP");
    assert!(multi.fields[0].hidden);
}

#[test]
fn keeper_json_missing_records_is_format_error() {
    assert!(import_keeper_json("{\"shared_folders\": []}", "a").is_err());
}

// ============================ NordPass ============================

/// NordPass 22 列表头。
const NORDPASS_HEADER: [&str; 22] = [
    "name", "url", "additional_urls", "username", "password", "note", "cardholdername",
    "cardnumber", "cvc", "expirydate", "zipcode", "folder", "full_name", "phone_number",
    "email", "address1", "address2", "city", "country", "state", "type", "custom_fields",
];

#[test]
fn nordpass_csv_full_layout() {
    let custom_fields =
        r#"[{"label":"textLabel","type":"text","value":"text value"},{"label":"hiddenLabel","type":"hidden","value":"secret"}]"#;
    let additional = r#"["https://example.net/"]"#;
    let row = [
        "SomeVaultItemName",
        "https://example.com",
        additional,
        "hello@bitwarden.com",
        "someStrongPassword",
        "Some note",
        "",
        "",
        "",
        "",
        "",
        "My Folder",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "password",
        custom_fields,
    ];
    let csv = csv_text(&NORDPASS_HEADER, &[&row]);
    let result = import_nordpass_csv(&csv, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    let item = &result.items[0];
    assert_eq!(item.name, "SomeVaultItemName");
    assert_eq!(item.username, "hello@bitwarden.com");
    assert_eq!(item.password.as_str(), "someStrongPassword");
    assert_eq!(item.notes, "Some note");
    assert_eq!(
        item.urls,
        ["https://example.com".to_owned(), "https://example.net/".to_owned()],
        "additional_urls JSON 应并入 urls"
    );
    assert_eq!(item.fields.len(), 2, "字段数不符: {:?}", item.fields);
    assert_eq!(item.fields[0].label, "textLabel");
    assert!(!item.fields[0].hidden);
    assert_eq!(item.fields[1].label, "hiddenLabel");
    assert!(item.fields[1].hidden);
    assert_eq!(result.folders.len(), 1);
    assert_eq!(result.folders[0].name, "My Folder");
    assert_eq!(item.folder_id.as_deref(), Some(result.folders[0].id.as_str()));
}

#[test]
fn nordpass_note_type_maps_to_note_kind() {
    let row = ["Plain note item", "", "", "", "", "just a note", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "note", ""];
    let csv = csv_text(&NORDPASS_HEADER, &[&row]);
    let result = import_nordpass_csv(&csv, "a").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    let item = &result.items[0];
    assert!(matches!(item.kind, ItemKind::Note));
    assert_eq!(item.notes, "just a note");
}

// ============================ Proton Pass ============================

#[test]
fn protonpass_csv_official_layout() {
    let auto_urls = r#"["https://example2.com/"]"#;
    let card_note =
        r#"{"cardholderName":"A","number":"4111","verificationNumber":"123","note":"n"}"#;
    let csv = csv_text(
        &[
            "type", "name", "url", "autofillUrls", "email", "username", "password", "note",
            "totp", "createTime", "modifyTime", "vault",
        ],
        &[
            &[
                "login",
                "Example",
                "https://example.com/",
                auto_urls,
                "a@x.com",
                "alice",
                "pw",
                "my note",
                &format!("otpauth://totp/x?secret={SECRET_B32}"),
                "1689182868",
                "1689183868",
                "Personal",
            ],
            &[
                "alias",
                "Alias",
                "",
                "",
                "",
                "",
                "alias@hide.com",
                "",
                "",
                "1689182868",
                "1689182868",
                "Personal",
            ],
            &[
                "creditCard",
                "My Card",
                "",
                "",
                "",
                "",
                "",
                card_note,
                "",
                "1689182868",
                "1689182868",
                "Personal",
            ],
        ],
    );
    let result = import_protonpass_csv(&csv, "acct").expect("导入失败");
    // alias 行跳过。
    assert_eq!(result.items.len(), 2, "alias 应跳过");

    let login = find(&result.items, "Example");
    assert_eq!(login.username, "alice");
    assert_eq!(login.password.as_str(), "pw");
    assert_eq!(login.notes, "my note");
    assert!(login.totp.is_some());
    // autofillUrls JSON 数组优先于 url 列。
    assert_eq!(login.urls, ["https://example2.com/".to_owned()]);
    assert_eq!(login.created_at.timestamp(), 1689182868);
    assert_eq!(login.updated_at.timestamp(), 1689183868);
    assert_eq!(result.folders.len(), 1);
    assert_eq!(result.folders[0].name, "Personal");
    assert_eq!(login.folder_id.as_deref(), Some(result.folders[0].id.as_str()));

    // creditCard：note 列为内容对象 JSON → 自定义字段 + Note 类型。
    let card = find(&result.items, "My Card");
    assert!(matches!(card.kind, ItemKind::Note));
    assert_eq!(card.fields.len(), 4, "字段数不符: {:?}", card.fields);
    let field = |label: &str| {
        card.fields
            .iter()
            .find(|f| f.label == label)
            .unwrap_or_else(|| panic!("缺字段 {label}"))
    };
    assert_eq!(field("cardholderName").value.as_str(), "A");
    assert_eq!(field("number").value.as_str(), "4111");
    assert!(field("verificationNumber").hidden, "CVC 应为隐藏字段");
    assert_eq!(field("note").value.as_str(), "n");
}

#[test]
fn protonpass_csv_url_column_split_by_comma() {
    let csv = csv_text(
        &["type", "name", "url", "autofillUrls", "username", "password", "note", "totp"],
        &[&[
            "login",
            "Multi",
            "https://a.com/, https://b.com/",
            "",
            "u",
            "p",
            "n",
            "",
        ]],
    );
    let result = import_protonpass_csv(&csv, "a").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    assert_eq!(
        result.items[0].urls,
        ["https://a.com/".to_owned(), "https://b.com/".to_owned()],
        "url 列按官方 \", \" 连接应拆分"
    );
}

#[test]
fn protonpass_json_full() {
    let json = format!(
        r#"{{
  "version": "1.21.2", "userId": "u", "encrypted": false,
  "vaults": {{"vid": {{"name": "Personal", "description": "",
    "items": [
      {{"itemId": "i1", "state": 1, "pinned": true, "createTime": 1689182868, "modifyTime": 1689182868,
        "data": {{"type": "login",
          "metadata": {{"name": "Test Login", "note": "my note"}},
          "content": {{"itemUsername": "Username", "itemEmail": "Email", "password": "Password",
            "urls": ["https://example.com/"], "totpUri": "otpauth://totp/x?secret={SECRET_B32}", "passkeys": []}},
          "extraFields": [
            {{"fieldName": "hidden field", "type": "hidden", "data": {{"content": "v1"}}}},
            {{"fieldName": "extra totp", "type": "totp", "data": {{"totpUri": "otpauth://totp/y?secret={SECRET_B32}"}}}},
            {{"fieldName": "plain", "type": "text", "data": {{"content": "v2"}}}}
          ]}}}},
      {{"itemId": "i2", "state": 2, "createTime": 1, "modifyTime": 1,
        "data": {{"type": "note", "metadata": {{"name": "Trashed"}}, "content": {{}}}}}},
      {{"itemId": "i3", "state": 1, "pinned": false, "createTime": 1, "modifyTime": 1,
        "data": {{"type": "note", "metadata": {{"name": "Plain Note", "note": "n1"}},
          "content": {{"multiline": "line"}}}}}}
    ]}}}}
}}"#,
    );
    let result = import_protonpass_json(&json, "acct").expect("导入失败");
    // state==2（回收站）跳过。
    assert_eq!(result.items.len(), 2, "trashed 应跳过");

    let login = find(&result.items, "Test Login");
    assert_eq!(login.username, "Username", "itemUsername 优先");
    assert_eq!(login.password.as_str(), "Password");
    assert_eq!(login.notes, "my note");
    assert!(login.favorite, "pinned → favorite");
    assert_eq!(login.urls, ["https://example.com/".to_owned()]);
    assert!(login.totp.is_some(), "totpUri 应解析");
    assert_eq!(login.created_at.timestamp(), 1689182868);
    // extraFields：hidden（隐藏）、text（明文）；totp 已有主 TOTP → 隐藏字段。
    assert_eq!(login.fields.len(), 3, "字段数不符: {:?}", login.fields);
    let field = |label: &str| login.fields.iter().find(|f| f.label == label).unwrap();
    assert!(field("hidden field").hidden);
    assert_eq!(field("hidden field").value.as_str(), "v1");
    assert!(field("extra totp").hidden);
    assert!(!field("plain").hidden);
    assert_eq!(field("plain").value.as_str(), "v2");
    // vault 名 → 文件夹。
    assert_eq!(result.folders.len(), 1);
    assert_eq!(result.folders[0].name, "Personal");
    assert_eq!(login.folder_id.as_deref(), Some(result.folders[0].id.as_str()));

    // 非 login 类型：Note + content 字符串叶子进自定义字段。
    let note = find(&result.items, "Plain Note");
    assert!(matches!(note.kind, ItemKind::Note));
    assert_eq!(note.fields.len(), 1);
    assert_eq!(note.fields[0].label, "multiline");
}

#[test]
fn protonpass_encrypted_json_is_unsupported() {
    let err = import_protonpass_json("{\"encrypted\": true, \"vaults\": {}}", "a").unwrap_err();
    assert!(matches!(err, CoreError::Unsupported(_)), "实际: {err:?}");
}

#[test]
fn protonpass_json_missing_vaults_is_format_error() {
    assert!(import_protonpass_json("{\"version\": \"1\"}", "a").is_err());
}

// ============================ Safari ============================

#[test]
fn safari_csv_new_and_old_headers() {
    let new_csv = csv_text(
        &["Title", "URL", "Username", "Password", "Notes", "OTPAuth"],
        &[&[
            "example.com (example_user)",
            "https://example.com",
            "example_user",
            "example_p@ssword",
            "Example note",
            &format!("otpauth://totp/test?secret={SECRET_B32}"),
        ]],
    );
    let result = import_safari_csv(&new_csv, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    let item = &result.items[0];
    assert_eq!(item.name, "example.com (example_user)");
    assert_eq!(item.username, "example_user");
    assert_eq!(item.password.as_str(), "example_p@ssword");
    assert_eq!(item.urls, ["https://example.com".to_owned()]);
    assert_eq!(item.notes, "Example note");
    assert!(item.totp.is_some(), "OTPAuth 列应解析");

    // 旧版 4 列（Url 小写、无 Notes/OTPAuth）。
    let old_csv = csv_text(
        &["Title", "Url", "Username", "Password"],
        &[&["旧站点", "https://old.example.com", "u", "p"]],
    );
    let result = import_safari_csv(&old_csv, "a").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    let old = &result.items[0];
    assert_eq!(old.name, "旧站点");
    assert_eq!(old.urls, ["https://old.example.com".to_owned()]);
    assert_eq!(old.notes, "");
    assert!(old.totp.is_none());
}

#[test]
fn safari_title_falls_back_to_url_and_skips_empty() {
    let csv = csv_text(
        &["Title", "URL", "Username", "Password", "Notes", "OTPAuth"],
        &[&["", "https://only-url.com", "", "pw", "", ""], &["", "", "", "", "", ""]],
    );
    let result = import_safari_csv(&csv, "a").expect("导入失败");
    assert_eq!(result.items.len(), 1, "空行跳过");
    assert_eq!(result.items[0].name, "https://only-url.com");
    assert_eq!(result.items[0].password.as_str(), "pw");
}

// ============================ 嗅探与通用 ============================

#[test]
fn sniffers_route_by_leading_brace() {
    // JSON 文本走 JSON 导入器，CSV 文本走 CSV。
    assert!(import_keeper("{\"records\": []}", "a").is_ok());
    assert!(import_keeper("a,b\nc,d", "a").is_ok());
    assert!(import_protonpass("{\"encrypted\": false, \"vaults\": {}}", "a").is_ok());
    assert!(import_dashlane("{\"AUTHENTIFIANT\": [{\"title\": \"t\"}], \"SECURENOTE\": []}", "a").is_ok());
    // Dashlane 双空数组（无任何条目数据）→ Format。
    assert!(import_dashlane("{\"AUTHENTIFIANT\": [], \"SECURENOTE\": []}", "a").is_err());
}


// Wave 10.1 追加测试整体拆分至子模块文件（行数红线；`use super::*`
// 经父 tests 模块可达全部 helper——子模块可见祖先私有项）。
#[path = "extra_sources_wave10_tests.rs"]
mod wave10;

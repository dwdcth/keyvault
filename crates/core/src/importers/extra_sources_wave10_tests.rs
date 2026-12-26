//! `importers::extra_sources` Wave 10.1 追加测试（自 `extra_sources_tests`
//! 拆出，行数红线；父 tests 模块 helper 经 `use super::*` 可达）。
use super::*;

// ============================ Wave 10.1 P1-11 回归 ============================

/// P1-11：Dashlane JSON 的 `content` 键出现在 AUTHENTIFIANT 条目上时**不再**
/// 误判为笔记（按来源数组判定）——登录字段完整保留。
#[test]
fn dashlane_json_login_with_content_key_stays_login() {
    let json = r#"{
  "AUTHENTIFIANT": [
    {"domain": "shop.example.com", "login": "shopper", "password": "pw1",
     "note": "", "title": "商店登录", "content": "登录条目上的多余键"}
  ],
  "SECURENOTE": []
}"#;
    let result = import_dashlane_json(json, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 1);
    let login = find(&result.items, "商店登录");
    assert!(matches!(login.kind, ItemKind::Login(_)), "AUTHENTIFIANT 条目必须是登录");
    assert_eq!(login.username, "shopper");
    assert_eq!(login.password.as_str(), "pw1");
    assert_eq!(login.urls, ["shop.example.com".to_owned()]);
}

/// P1-11：Proton Pass CSV 的 `autofillUrls` 为空数组 `[]` 时回退 `url` 列
///（官方 ", " 连接拆分），不再产出零 URL 条目。
#[test]
fn protonpass_csv_empty_autofill_falls_back_to_url_column() {
    let csv = csv_text(
        &["type", "name", "url", "autofillUrls", "email", "username", "password", "note", "totp"],
        &[&[
            "login",
            "双地址条目",
            "https://a.example.com, https://b.example.com",
            "[]",
            "",
            "u1",
            "pw",
            "",
            "",
        ]],
    );
    let result = import_protonpass_csv(&csv, "acct").expect("导入失败");
    let login = find(&result.items, "双地址条目");
    assert_eq!(
        login.urls,
        [
            "https://a.example.com".to_owned(),
            "https://b.example.com".to_owned()
        ],
        "空 autofillUrls 应回退 url 列按 ', ' 拆分"
    );
}

/// P1-11：Proton Pass JSON 的 login 条目回退读 `content.username`；
/// `type == "alias"` 跳过。
#[test]
fn protonpass_json_username_fallback_and_alias_skipped() {
    let json = r#"{
  "version": 1, "encrypted": false,
  "vaults": { "v1": { "name": "主库", "items": [
    { "state": 1, "pinned": false,
      "createTime": 1689182868, "modifyTime": 1689182868,
      "data": { "type": "login",
        "metadata": { "name": "回退用户名", "note": "" },
        "content": { "username": "fallback-user", "password": "pw9" } } },
    { "state": 1, "pinned": false,
      "createTime": 1689182868, "modifyTime": 1689182868,
      "data": { "type": "alias",
        "metadata": { "name": "别名条目", "note": "" },
        "content": {} } }
  ] } }
}"#;
    let result = import_protonpass_json(json, "acct").expect("导入失败");
    assert_eq!(result.items.len(), 1, "alias 应跳过");
    let login = find(&result.items, "回退用户名");
    assert_eq!(login.username, "fallback-user", "content.username 应回退生效");
    assert_eq!(login.password.as_str(), "pw9");
}

/// P1-11：Keeper CSV 中部未闭合引号行——csv crate 语义为「引号读到 EOF
/// 并入一条」，此处钉住容错边界：不 panic、坏行前的记录完整保留；实现
/// 内部仍用 filter_map 防御真正的 Err（如非法 UTF-8 流）不截断。
#[test]
fn keeper_csv_unterminated_quote_keeps_prior_rows() {
    let csv = "folder1,title1,login1,pw1,https://one.example.com,note1\n\
               folder2,\"broken,title2,login2,pw2,https://two.example.com,note2\n\
               folder3,title3,login3,pw3,https://three.example.com,note3\n";
    let result = import_keeper_csv(csv, "acct").expect("导入失败（不得 panic/Err）");
    assert!(
        result.items.iter().any(|item| item.name == "title1"),
        "坏行之前的数据必须保留: {:?}",
        result.items
    );
    // 未闭合引号吞并后续行属 csv 规范语义（无法逐行恢复）——钉住条目数
    // 上限而非误以为能跳过坏行。
    assert!(result.items.len() <= 2, "不得产生大量杂条目: {}", result.items.len());
}

/// P1-11：UTF-8 BOM 统一剥离（CSV 与 JSON 入口都容忍）。
#[test]
fn bom_is_stripped_for_csv_and_json() {
    let csv = "\u{feff}url,username,password,name\nhttps://a.com,u,p,带 BOM 行";
    let result = import_chrome_csv(csv, "acct").expect("BOM CSV 应可导入");
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].name, "带 BOM 行");

    let json = "\u{feff}{\"AUTHENTIFIANT\": [{\"title\": \"BOM 笔记\", \"login\": \"u\"}], \"SECURENOTE\": []}";
    let result = import_dashlane(json, "acct").expect("BOM JSON 应嗅探为 JSON 并导入");
    assert_eq!(result.items.len(), 1);
    assert_eq!(result.items[0].name, "BOM 笔记");
}

/// P1-11：无法解析的 TOTP 原值保留为隐藏自定义字段 `TOTP`（不臆造解析、
/// 不丢数据）；合法 otpauth URI 仍进 `item.totp`。
#[test]
fn unparseable_totp_kept_as_hidden_field() {
    let weird = "steam://不是标准形态";
    let csv = csv_text(
        &["type", "name", "url", "autofillUrls", "email", "username", "password", "note", "totp"],
        &[
            &["login", "怪 TOTP", "https://a.com", "[]", "", "u", "p", "", weird],
            &["login", "正常 TOTP", "https://b.com", "[]", "", "u2", "p2", "",
               "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"],
        ],
    );
    let result = import_protonpass_csv(&csv, "acct").expect("导入失败");
    let weird_item = find(&result.items, "怪 TOTP");
    assert!(weird_item.totp.is_none(), "非标形态不得臆造解析");
    let totp_field = weird_item
        .fields
        .iter()
        .find(|f| f.label == "TOTP")
        .expect("原值应保留为 TOTP 隐藏字段");
    assert_eq!(totp_field.value.as_str(), weird);
    assert!(totp_field.hidden, "TOTP 原值字段必须隐藏");

    let ok_item = find(&result.items, "正常 TOTP");
    assert!(ok_item.totp.is_some(), "合法 otpauth 应正常解析");
}

/// P1-11：文件夹路径按来源分隔符拆分——LastPass/Keeper 的 `\` 不再把
/// `/` 当分隔（URL 样式文件夹名保持原样）。
#[test]
fn folder_path_backslash_only_for_backslash_sources() {
    let parts = split_folder_path(r"Social\Twitter", FolderSep::Backslash);
    assert_eq!(parts, ["Social".to_owned(), "Twitter".to_owned()]);
    // `\\` 字面反斜杠（Keeper 转义）。
    let literal = split_folder_path(r"a\\b\c", FolderSep::Backslash);
    assert_eq!(literal, ["a\\b".to_owned(), "c".to_owned()]);
    // `/` 不再拆分：URL 样式文件夹名完整保留。
    let url_like = split_folder_path("docs/github.com/x", FolderSep::Backslash);
    assert_eq!(url_like, ["docs/github.com/x".to_owned()]);
}

/// P1-11：Dashlane CSV 主用户名槽为空时行级回退 username2 / username3。
#[test]
fn dashlane_csv_falls_back_to_username2_and_3() {
    let csv = csv_text(
        &["username", "username2", "username3", "title", "password", "note", "url", "category"],
        &[
            &["", "backup-login", "", "主槽空", "pw", "", "https://a.com", ""],
            &["", "", "third-login", "前两槽空", "pw", "", "https://b.com", ""],
            &["primary", "backup", "third", "主槽有值", "pw", "", "https://c.com", ""],
        ],
    );
    let result = import_dashlane_csv(&csv, "acct").expect("导入失败");
    assert_eq!(find(&result.items, "主槽空").username, "backup-login");
    assert_eq!(find(&result.items, "前两槽空").username, "third-login");
    assert_eq!(find(&result.items, "主槽有值").username, "primary");
}

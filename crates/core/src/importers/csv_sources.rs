//! 1Password / Chrome / Firefox 密码 CSV 导入。
//!
//! 三家 CSV 统一处理：`csv::ReaderBuilder` + `flexible(true)` + `trim(All)`，
//! 列名**宽松匹配**（按 header 名找列、大小写不敏感、位置无关）；列数与
//! 表头不符的坏行跳过；Firefox 导出带 UTF-8 BOM，先剥再解析。

use crate::error::CoreError;
use crate::model::{ItemKind, LoginData, SecretString, VaultItem};

use super::{base_item, ImportResult};

/// 按 header 名找列索引（大小写不敏感；`trim(All)` 已去首尾空白）。
pub(crate) fn column(headers: &csv::StringRecord, name: &str) -> Option<usize> {
    headers.iter().position(|h| h.eq_ignore_ascii_case(name))
}

/// 读取 CSV：返回表头与**列数合法**的数据行。
///
/// 整体连 header 都读不出（解析错误或空输入）→ `Err(Format)`；
/// 行级错误（如无效 UTF-8）与字段数不符的行直接跳过。
/// UTF-8 BOM 统一剥离（P1-11，不再只限 Firefox）。
pub(crate) fn read_csv(
    text: &str,
) -> Result<(csv::StringRecord, Vec<csv::StringRecord>), CoreError> {
    let text = super::strip_bom(text);
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .trim(csv::Trim::All)
        .from_reader(text.as_bytes());
    let headers = reader
        .headers()
        .map_err(|e| CoreError::Format(format!("CSV 表头读取失败: {e}")))?
        .clone();
    // 空输入读出 0 列；纯空白文本经 trim 后是「全空字段」的单列——都算没有表头。
    if headers.is_empty() || headers.iter().all(|h| h.is_empty()) {
        return Err(CoreError::Format("CSV 缺少表头".into()));
    }
    let mut rows = Vec::new();
    for record in reader.records() {
        let Ok(record) = record else { continue };
        // flexible 下字段数不齐的行不报错，但按坏行跳过。
        if record.len() == headers.len() {
            rows.push(record);
        }
    }
    Ok((headers, rows))
}

/// 取记录中指定列的值（列缺失或越界 → 空串）。
pub(crate) fn cell(record: &csv::StringRecord, index: Option<usize>) -> String {
    index
        .and_then(|i| record.get(i))
        .unwrap_or_default()
        .to_owned()
}

/// 组装一个 Login 条目（url 非空才进 urls）。
pub(crate) fn login_item(
    account_id: &str,
    name: &str,
    username: &str,
    password: &str,
    url: &str,
    notes: &str,
) -> VaultItem {
    let mut item = base_item(account_id);
    item.name = name.to_owned();
    item.username = username.to_owned();
    item.password = SecretString::new(password);
    if !url.is_empty() {
        item.urls.push(url.to_owned());
    }
    item.notes = notes.to_owned();
    item.kind = ItemKind::Login(LoginData::default());
    item
}

/// 导入 1Password CSV（列 Title,Url,Username,Password,Notes；宽松列名匹配）。
pub fn import_1password_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    let c_title = column(&headers, "Title");
    let c_url = column(&headers, "Url");
    let c_user = column(&headers, "Username");
    let c_pass = column(&headers, "Password");
    let c_notes = column(&headers, "Notes");
    let items = rows
        .iter()
        .map(|record| {
            login_item(
                account_id,
                &cell(record, c_title),
                &cell(record, c_user),
                &cell(record, c_pass),
                &cell(record, c_url),
                &cell(record, c_notes),
            )
        })
        .collect();
    Ok(ImportResult {
        items,
        folders: Vec::new(),
    })
}

/// 导入 Chrome 密码 CSV（列 name,url,username,password[,note]）。
pub fn import_chrome_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    let c_name = column(&headers, "name");
    let c_url = column(&headers, "url");
    let c_user = column(&headers, "username");
    let c_pass = column(&headers, "password");
    let c_note = column(&headers, "note");
    let items = rows
        .iter()
        .map(|record| {
            login_item(
                account_id,
                &cell(record, c_name),
                &cell(record, c_user),
                &cell(record, c_pass),
                &cell(record, c_url),
                &cell(record, c_note),
            )
        })
        .collect();
    Ok(ImportResult {
        items,
        folders: Vec::new(),
    })
}

/// 导入 Firefox 密码 CSV（BOM 由 [`read_csv`] 统一剥离；只取
/// url/username/password；url 与 username 皆空的行跳过，密码为空仍导入）。
pub fn import_firefox_csv(text: &str, account_id: &str) -> Result<ImportResult, CoreError> {
    let (headers, rows) = read_csv(text)?;
    let c_url = column(&headers, "url");
    let c_user = column(&headers, "username");
    let c_pass = column(&headers, "password");
    let items = rows
        .iter()
        .filter_map(|record| {
            let url = cell(record, c_url);
            let username = cell(record, c_user);
            if url.is_empty() && username.is_empty() {
                return None;
            }
            // Firefox 无名称列：url 优先，其次 username。
            let name = if url.is_empty() { &username } else { &url };
            Some(login_item(
                account_id,
                name,
                &username,
                &cell(record, c_pass),
                &url,
                "",
            ))
        })
        .collect();
    Ok(ImportResult {
        items,
        folders: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ItemKindTag;

    #[test]
    fn one_password_flexible_columns_and_bad_rows() {
        // 列序打乱 + 大小写混合 + 坏行（字段数不符）+ 中文数据。
        let csv = "\
username,TITLE,Password,url,NOTES
user@example.com,银行站点,中文密码!@#,https://bank.example.cn,网银主账户
坏行只有三列
小明,购物车,p@ss,https://shop.example.com,\"备注带,逗号\"";
        let result = import_1password_csv(csv, "acct").expect("合法 CSV 应成功");
        assert_eq!(result.items.len(), 2, "坏行应被跳过");

        let first = &result.items[0];
        assert_eq!(first.name, "银行站点");
        assert_eq!(first.username, "user@example.com");
        assert_eq!(first.password.as_str(), "中文密码!@#");
        assert_eq!(first.urls, vec!["https://bank.example.cn"]);
        assert_eq!(first.notes, "网银主账户");
        assert_eq!(first.kind.tag(), ItemKindTag::Login);
        assert_eq!(first.account_id, "acct");

        // 引号包裹的含逗号备注正常解析（该行 username=小明、Title=购物车）。
        assert_eq!(result.items[1].name, "购物车");
        assert_eq!(result.items[1].username, "小明");
        assert_eq!(result.items[1].notes, "备注带,逗号");
    }

    #[test]
    fn chrome_maps_optional_note_column() {
        let csv = "\
name,url,username,password,note
淘宝,https://www.taobao.com,买家一号,购物密码99,常用账户
无备注行,https://example.com,u,p,";
        let result = import_chrome_csv(csv, "acct").expect("合法 CSV 应成功");
        assert_eq!(result.items.len(), 2);
        assert_eq!(result.items[0].name, "淘宝");
        assert_eq!(result.items[0].username, "买家一号");
        assert_eq!(result.items[0].password.as_str(), "购物密码99");
        assert_eq!(result.items[0].notes, "常用账户");
        assert_eq!(result.items[1].notes, "");
        // 无 note 列的 4 列版本同样可导。
        let four_cols = "name,url,username,password\n站点,https://a.com,u,p";
        let result = import_chrome_csv(four_cols, "acct").expect("应成功");
        assert_eq!(result.items.len(), 1);
        assert_eq!(result.items[0].notes, "");
    }

    #[test]
    fn firefox_strips_bom_and_skips_empty_identity_rows() {
        // 8 列：url,username,password,httpRealm,formActionOrigin,guid,
        // timeCreated,timePasswordChanged（只取前三列）。
        let csv = "\u{feff}url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timePasswordChanged\n\
https://mozilla.org,mozilla_user,sekret,,https://mozilla.org,guid-1,1400000000000,1500000000000\n\
,,,,,,,\n\
https://empty-pass.example.com,nopass-user,,,,,,\n\
,only-username-pass,,,,,,";
        let result = import_firefox_csv(csv, "acct").expect("合法 CSV 应成功");
        // url 与 username 皆空的第 2 行跳过；其余 3 行导入。
        assert_eq!(result.items.len(), 3);

        let first = &result.items[0];
        assert_eq!(first.username, "mozilla_user");
        assert_eq!(first.password.as_str(), "sekret");
        assert_eq!(first.urls, vec!["https://mozilla.org"]);
        // Firefox 无名称列：name 取 url。
        assert_eq!(first.name, "https://mozilla.org");

        // 密码为空仍导入。
        let nopass = &result.items[1];
        assert_eq!(nopass.urls, vec!["https://empty-pass.example.com"]);
        assert_eq!(nopass.password.as_str(), "");

        // 只有 username、无 url：name 回退 username；密码为空仍导入。
        let only_user = &result.items[2];
        assert_eq!(only_user.name, "only-username-pass");
        assert!(only_user.urls.is_empty());
        assert_eq!(only_user.password.as_str(), "");
    }

    #[test]
    fn non_csv_or_empty_input_is_format_error() {
        for input in ["", "   \n  \n"] {
            let err = import_chrome_csv(input, "a").unwrap_err();
            assert!(matches!(err, CoreError::Format(_)), "空输入应为 Format");
        }
    }

    #[test]
    fn header_only_csv_yields_no_items() {
        let result = import_1password_csv("Title,Url,Username,Password,Notes\n", "a")
            .expect("仅表头应成功");
        assert!(result.items.is_empty());
        assert!(result.folders.is_empty());
    }
}

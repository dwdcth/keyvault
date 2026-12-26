//! 高级搜索字段限定语法（Wave 4）：`user:` / `site:` / `tag:` / `type:` /
//! `has:totp` / `is:fav` 等限定词 + 双引号值 + 普通关键词（AND 语义）。
//!
//! 契约见 `lib.rs`「search_query」节：未知前缀整 token 按普通关键词处理，
//! 绝不 panic；`search::filter_items` 内部经 [`parse`] + [`matches_item`]
//! 接线（带 [`QueryContext`] 的名字级 folder/account 匹配由
//! `search::filter_items_named` 提供）。

use std::collections::BTreeMap;

use crate::model::{ItemKindTag, VaultItem};

/// 解析后的结构化查询（全部维度 AND 组合）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedQuery {
    /// 无前缀普通关键词（AND；沿用 `search.rs` 的字段档位语义）。
    pub keywords: Vec<String>,
    /// `user:` / `username:` 限定（用户名子串）。
    pub user: Vec<String>,
    /// `url:` / `site:` / `domain:` 限定（任一 URL 子串）。
    pub url: Vec<String>,
    /// `name:` / `title:` 限定（名称子串）。
    pub name: Vec<String>,
    /// `note:` 限定（备注子串）。
    pub note: Vec<String>,
    /// `tag:` 限定（任一标签子串）。
    pub tag: Vec<String>,
    /// `folder:` 限定（文件夹 ID 或 ctx 名字子串）。
    pub folder: Vec<String>,
    /// `account:` 限定（账户 ID 或 ctx 标签子串）。
    pub account: Vec<String>,
    /// `type:` / `kind:` 限定（英文 tag 名或中文标签，可多个）。
    pub kind: Vec<String>,
    /// `has:totp` 出现 → `Some(true)`。
    pub has_totp: Option<bool>,
    /// `has:attachment` 出现 → `Some(true)`。
    pub has_attachment: Option<bool>,
    /// `has:passkey` 出现 → `Some(true)`。
    pub has_passkey: Option<bool>,
    /// `is:fav` 出现 → `Some(true)`。
    pub is_fav: Option<bool>,
    /// `is:trash` 出现 → `Some(true)`。
    pub is_trash: Option<bool>,
}

/// 名字级匹配上下文（ID → 显示名；缺省空表时 folder:/account: 退化为 ID 子串）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryContext {
    /// folder_id → 文件夹名。
    pub folder_names: BTreeMap<String, String>,
    /// account_id → 账户显示名。
    pub account_labels: BTreeMap<String, String>,
    /// 保险库持有的 Passkey RP ID 列表（供 `has:passkey` 按 URL 匹配）。
    pub passkey_rp_ids: Vec<String>,
}

/// 解析查询串（空串 / 纯空白 → 全空 `ParsedQuery`；绝不 panic）。
pub fn parse(query: &str) -> ParsedQuery {
    let mut parsed = ParsedQuery::default();
    for token in tokenize(query) {
        classify(&token, &mut parsed);
    }
    parsed
}

/// 切词：按空白分段，但 `prefix:"quoted value"` 中引号内空白不断开。
///
/// 引号只在紧跟 `:` 后开启（契约的限定词带引号值形态）；引号值去引号后
/// 参与匹配，值内不再解析前缀。未配对引号取到串尾（不 panic）。
fn tokenize(query: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = query.char_indices().peekable();
    skip_whitespace(&mut chars);
    while let Some(&(start, _)) = chars.peek() {
        let mut end = start;
        let mut in_quote = false;
        while let Some(&(pos, ch)) = chars.peek() {
            if in_quote {
                if ch == '\\' {
                    chars.next();
                    if let Some(&(esc_pos, esc_ch)) = chars.peek() {
                        end = esc_pos + esc_ch.len_utf8();
                        chars.next();
                        continue;
                    }
                    end = pos + ch.len_utf8();
                    continue;
                }
                if ch == '"' {
                    in_quote = false;
                }
            } else if ch.is_whitespace() {
                break;
            } else if ch == '"' && pos > start && query.as_bytes()[pos - 1] == b':' {
                in_quote = true;
            }
            end = pos + ch.len_utf8();
            chars.next();
        }
        tokens.push(query[start..end].to_owned());
        skip_whitespace(&mut chars);
    }
    tokens
}

/// 跳过前导空白。
fn skip_whitespace(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>) {
    while let Some(&(_, ch)) = chars.peek() {
        if ch.is_whitespace() {
            chars.next();
        } else {
            break;
        }
    }
}

/// 单 token 归类：合法前缀 → 对应维度；未知前缀 / 空值 / 未知 has-is 值 →
/// 整 token（含冒号）原样进 keywords（保持原大小写）。
fn classify(token: &str, q: &mut ParsedQuery) {
    let Some(colon) = token.find(':') else {
        q.keywords.push(token.to_owned());
        return;
    };
    let prefix = token[..colon].to_ascii_lowercase();
    let value = unquote(&token[colon + 1..]);
    if value.is_empty() {
        // `user:` / `user:""` → 按普通关键词处理。
        q.keywords.push(token.to_owned());
        return;
    }
    match prefix.as_str() {
        "user" | "username" => q.user.push(value),
        "url" | "site" | "domain" => q.url.push(value),
        "name" | "title" => q.name.push(value),
        "note" => q.note.push(value),
        "tag" => q.tag.push(value),
        "folder" => q.folder.push(value),
        "account" => q.account.push(value),
        "type" | "kind" => q.kind.push(value),
        "has" => match value.to_ascii_lowercase().as_str() {
            "totp" => q.has_totp = Some(true),
            "attachment" => q.has_attachment = Some(true),
            "passkey" => q.has_passkey = Some(true),
            _ => q.keywords.push(token.to_owned()),
        },
        "is" => match value.to_ascii_lowercase().as_str() {
            "fav" | "favorite" => q.is_fav = Some(true),
            "trash" | "deleted" => q.is_trash = Some(true),
            _ => q.keywords.push(token.to_owned()),
        },
        _ => q.keywords.push(token.to_owned()),
    }
}

/// 去掉整段首尾配对的双引号并反转义引号内的 `\"` / `\\`（不足两端则原样返回）。
fn unquote(value: &str) -> String {
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\'
                && let Some(next) = chars.next()
            {
                if matches!(next, '"' | '\\') {
                    out.push(next);
                } else {
                    out.push('\\');
                    out.push(next);
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        value.to_owned()
    }
}

/// 条目是否满足整组限定条件（AND；`keywords` 亦参与 AND）。
///
/// 无任何条件 → `true`。全部维度语义见 `lib.rs` 契约（子串不敏感）。
pub fn matches_item(q: &ParsedQuery, item: &VaultItem, ctx: &QueryContext) -> bool {
    // 普通关键词：每个词命中 name / username / 任一 url / notes / 任一 tag。
    for keyword in &q.keywords {
        let needle = keyword.to_lowercase();
        let hit = item.name.to_lowercase().contains(&needle)
            || item.username.to_lowercase().contains(&needle)
            || item
                .urls
                .iter()
                .any(|u| u.to_lowercase().contains(&needle))
            || item.notes.to_lowercase().contains(&needle)
            || item
                .tags
                .iter()
                .any(|t| t.to_lowercase().contains(&needle));
        if !hit {
            return false;
        }
    }
    // 字段子串限定（多值 AND）。
    for v in &q.user {
        if !contains_ci(&item.username, v) {
            return false;
        }
    }
    for v in &q.url {
        if !item.urls.iter().any(|u| contains_ci(u, v)) {
            return false;
        }
    }
    for v in &q.name {
        if !contains_ci(&item.name, v) {
            return false;
        }
    }
    for v in &q.note {
        if !contains_ci(&item.notes, v) {
            return false;
        }
    }
    for v in &q.tag {
        if !item.tags.iter().any(|t| contains_ci(t, v)) {
            return false;
        }
    }
    // folder：folder_id 子串，或 ctx 中该文件夹名的子串；无 folder_id 不命中。
    for v in &q.folder {
        let hit = item.folder_id.as_deref().is_some_and(|fid| {
            contains_ci(fid, v)
                || ctx
                    .folder_names
                    .get(fid)
                    .is_some_and(|name| contains_ci(name, v))
        });
        if !hit {
            return false;
        }
    }
    // account：account_id 子串或 ctx 账户名子串。
    for v in &q.account {
        let hit = contains_ci(&item.account_id, v)
            || ctx
                .account_labels
                .get(&item.account_id)
                .is_some_and(|label| contains_ci(label, v));
        if !hit {
            return false;
        }
    }
    // kind：多个 type:/kind: 以 OR 语义匹配；英文 tag 名或中文 label 相等，
    // "all" 命中任意类型。
    if !q.kind.is_empty() {
        let english = kind_english(item.kind_tag());
        let chinese = item.kind_tag().label().to_lowercase();
        let any_hit = q.kind.iter().any(|v| {
            let needle = v.to_lowercase();
            needle == "all" || needle == english || needle == chinese
        });
        if !any_hit {
            return false;
        }
    }
    // has: / is: 布尔限定。
    if q.has_totp == Some(true) && item.totp.is_none() {
        return false;
    }
    if q.has_attachment == Some(true) && item.attachments.is_empty() {
        return false;
    }
    if q.has_passkey == Some(true) && !has_passkey(item, ctx) {
        return false;
    }
    if q.is_fav == Some(true) && !item.favorite {
        return false;
    }
    if q.is_trash == Some(true) && !item.deleted {
        return false;
    }
    true
}

/// 是否含任一限定词（纯关键词查询 → `false`，走 `search.rs` 原排序路径）。
pub fn has_limiters(q: &ParsedQuery) -> bool {
    !(q.user.is_empty()
        && q.url.is_empty()
        && q.name.is_empty()
        && q.note.is_empty()
        && q.tag.is_empty()
        && q.folder.is_empty()
        && q.account.is_empty()
        && q.kind.is_empty()
        && q.has_totp.is_none()
        && q.has_attachment.is_none()
        && q.has_passkey.is_none()
        && q.is_fav.is_none()
        && q.is_trash.is_none())
}

/// 子串不敏感包含。
fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// ItemKindTag 英文 tag 名（`format!("{:?}")` 形态不稳定，手写映射）。
fn kind_english(tag: ItemKindTag) -> &'static str {
    match tag {
        ItemKindTag::All => "all",
        ItemKindTag::Login => "login",
        ItemKindTag::Card => "card",
        ItemKindTag::Identity => "identity",
        ItemKindTag::Note => "note",
        ItemKindTag::SshKey => "ssh",
        ItemKindTag::Env => "env",
    }
}

/// has:passkey 判定：保险库中任一 Passkey RP ID 与条目 URL 匹配，
/// 或兼容旧约定 `passkey://` URL 前缀 / 自定义字段 `label == "passkey"`。
fn has_passkey(item: &VaultItem, ctx: &QueryContext) -> bool {
    item.urls.iter().any(|u| {
        u.to_lowercase().starts_with("passkey://")
            || ctx
                .passkey_rp_ids
                .iter()
                .any(|rp| crate::passkeys::rp_id_matches(rp, u))
    }) || item.fields.iter().any(|f| f.label == "passkey")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        AttachmentMeta, CustomField, ItemKind, LoginData, SecretString, TotpAlgorithm, TotpConfig,
    };
    use chrono::Utc;

    /// 最小登录条目。
    fn entry(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.into(),
            account_id: "acc-1".into(),
            name: name.into(),
            username: format!("user-{id}"),
            password: SecretString::new("irrelevant"),
            urls: vec![],
            totp: None,
            notes: String::new(),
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
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn totp() -> TotpConfig {
        TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            issuer: None,
            account_name: None,
        }
    }

    #[test]
    fn empty_query_has_no_limiters() {
        let q = parse("   ");
        assert!(!has_limiters(&q));
        assert!(q.keywords.is_empty());
    }

    #[test]
    fn has_limiters_detects_each_dimension() {
        for q in [
            ParsedQuery {
                user: vec!["a".into()],
                ..Default::default()
            },
            ParsedQuery {
                is_trash: Some(true),
                ..Default::default()
            },
        ] {
            assert!(has_limiters(&q));
        }
    }

    #[test]
    fn parse_prefixes_and_aliases() {
        let q = parse(
            "user:alice username:bob url:u1 site:u2 domain:u3 name:n1 title:n2 \
             note:备忘 tag:dev folder:f1 account:a1 type:login kind:card",
        );
        assert_eq!(q.user, ["alice", "bob"]);
        assert_eq!(q.url, ["u1", "u2", "u3"]);
        assert_eq!(q.name, ["n1", "n2"]);
        assert_eq!(q.note, ["备忘"]);
        assert_eq!(q.tag, ["dev"]);
        assert_eq!(q.folder, ["f1"]);
        assert_eq!(q.account, ["a1"]);
        assert_eq!(q.kind, ["login", "card"]);
        assert!(q.keywords.is_empty());
        // 前缀大小写不敏感。
        let q = parse("USER:x NAME:y Is:fav");
        assert_eq!(q.user, ["x"]);
        assert_eq!(q.name, ["y"]);
        assert_eq!(q.is_fav, Some(true));
    }

    #[test]
    fn parse_has_and_is_flags() {
        let q = parse("has:totp has:attachment has:passkey is:fav is:favorite is:trash is:deleted");
        assert_eq!(q.has_totp, Some(true));
        assert_eq!(q.has_attachment, Some(true));
        assert_eq!(q.has_passkey, Some(true));
        assert_eq!(q.is_fav, Some(true));
        assert_eq!(q.is_trash, Some(true));
        // 同一 flag 重复出现仍为 Some(true)。
        assert_eq!(parse("is:fav is:fav").is_fav, Some(true));
    }

    #[test]
    fn parse_quoted_value_keeps_spaces() {
        let q = parse("name:\"My Bank\" git");
        assert_eq!(q.name, ["My Bank"]);
        assert_eq!(q.keywords, ["git"]);
        // 引号内含冒号与前缀样文本：值内不再解析前缀。
        let q = parse("note:\"see user:x and tag:y\"");
        assert_eq!(q.note, ["see user:x and tag:y"]);
        // 值内空白不断开（多词引号值）。
        let q = parse("url:\"https://example.com/a b\"");
        assert_eq!(q.url, ["https://example.com/a b"]);
        // 未配对引号取到串尾（保留开引号），不 panic。
        let q = parse("name:\"unclosed");
        assert_eq!(q.name, ["\"unclosed"]);
    }

    #[test]
    fn parse_unknown_prefix_and_empty_value_fall_back() {
        // 未知前缀 → 整 token（含冒号、原大小写）进 keywords。
        let q = parse("foo:Bar git");
        assert_eq!(q.keywords, ["foo:Bar", "git"]);
        // 未知 has:/is: 值 → 同样兜底。
        let q = parse("has:rocket is:maybe");
        assert_eq!(q.keywords, ["has:rocket", "is:maybe"]);
        assert_eq!(q.has_totp, None);
        assert!(!has_limiters(&q));
        // 前缀有冒号但值为空 → 普通关键词。
        let q = parse("user: tag:");
        assert_eq!(q.keywords, ["user:", "tag:"]);
        // 关键词保持原大小写（调用方统一小写）。
        let q = parse("GitHub");
        assert_eq!(q.keywords, ["GitHub"]);
        // url: 值本身含冒号（首个冒号定前缀）。
        let q = parse("url:https://example.com");
        assert_eq!(q.url, ["https://example.com"]);
    }

    #[test]
    fn matches_keywords_and_field_limiters() {
        let mut item = entry("i-1", "GitHub Login");
        item.username = "alice@example.com".into();
        item.urls = vec!["https://github.com/work".into()];
        item.notes = "工作账号".into();
        item.tags = vec!["dev".into(), "ops".into()];
        let ctx = QueryContext::default();

        // keywords：子串不敏感，命中任一字段。
        assert!(matches_item(&parse("git"), &item, &ctx));
        assert!(matches_item(&parse("Alice 工作"), &item, &ctx));
        assert!(!matches_item(&parse("git zoom"), &item, &ctx));
        // user: 子串。
        assert!(matches_item(&parse("user:alice"), &item, &ctx));
        assert!(!matches_item(&parse("user:bob"), &item, &ctx));
        // url: 任一 URL 子串。
        assert!(matches_item(&parse("site:github"), &item, &ctx));
        assert!(!matches_item(&parse("site:gitlab"), &item, &ctx));
        // name: / note: / tag:。
        assert!(matches_item(&parse("title:hub"), &item, &ctx));
        assert!(!matches_item(&parse("title:hubz"), &item, &ctx));
        assert!(matches_item(&parse("note:账号"), &item, &ctx));
        assert!(matches_item(&parse("tag:op"), &item, &ctx));
        assert!(!matches_item(&parse("tag:prod"), &item, &ctx));
        // 多值 AND。
        assert!(matches_item(&parse("tag:dev tag:ops"), &item, &ctx));
        assert!(!matches_item(&parse("tag:dev tag:prod"), &item, &ctx));
    }

    #[test]
    fn matches_folder_and_account_via_context_names() {
        let mut item = entry("i-1", "X");
        item.folder_id = Some("f-1".into());
        item.account_id = "acc-9".into();
        let mut ctx = QueryContext::default();
        ctx.folder_names.insert("f-1".into(), "Banking".into());
        ctx.account_labels.insert("acc-9".into(), "公司账户".into());

        // ID 子串或名字子串。
        assert!(matches_item(&parse("folder:f-1"), &item, &ctx));
        assert!(matches_item(&parse("folder:bank"), &item, &ctx));
        assert!(matches_item(&parse("folder:BANKING"), &item, &ctx));
        assert!(!matches_item(&parse("folder:mail"), &item, &ctx));
        // 空 ctx 时退化为 ID 子串（名字不再命中）。
        let empty = QueryContext::default();
        assert!(matches_item(&parse("folder:f-1"), &item, &empty));
        assert!(!matches_item(&parse("folder:bank"), &item, &empty));
        // account 同理。
        assert!(matches_item(&parse("account:acc-9"), &item, &ctx));
        assert!(matches_item(&parse("account:公司"), &item, &ctx));
        assert!(!matches_item(&parse("account:私人"), &item, &ctx));
        // 无 folder_id 的条目不命中任何 folder 限定。
        let no_folder = entry("i-2", "Y");
        assert!(!matches_item(&parse("folder:bank"), &no_folder, &ctx));
    }

    #[test]
    fn matches_kind_by_english_or_chinese() {
        let login = entry("i-1", "GitHub");
        let mut note = entry("i-2", "笔记");
        note.kind = ItemKind::Note;
        let ctx = QueryContext::default();

        assert!(matches_item(&parse("type:login"), &login, &ctx));
        assert!(matches_item(&parse("kind:登录"), &login, &ctx));
        assert!(!matches_item(&parse("type:card"), &login, &ctx));
        assert!(matches_item(&parse("type:note"), &note, &ctx));
        assert!(matches_item(&parse("kind:笔记"), &note, &ctx));
        // 大小写不敏感；"all" 命中任意类型。
        assert!(matches_item(&parse("TYPE:LOGIN"), &login, &ctx));
        assert!(matches_item(&parse("type:all"), &login, &ctx));
        assert!(matches_item(&parse("type:all"), &note, &ctx));
        // 未知类型名不命中。
        assert!(!matches_item(&parse("type:widget"), &login, &ctx));
        // 多个 type: 以 OR 语义匹配。
        let mut card = entry("i-3", "Visa");
        card.kind = ItemKind::Card(crate::model::CardData::default());
        assert!(matches_item(&parse("type:login type:card"), &login, &ctx));
        assert!(matches_item(&parse("type:login type:card"), &card, &ctx));
        assert!(!matches_item(&parse("type:login type:card"), &note, &ctx));
    }

    #[test]
    fn matches_has_and_is_flags() {
        let mut item = entry("i-1", "X");
        item.totp = Some(totp());
        item.attachments = vec![AttachmentMeta {
            id: "att-1".into(),
            name: "a.png".into(),
            mime: "image/png".into(),
            size_bytes: 10,
        }];
        item.urls = vec!["PASSKEY://cred-1".into()];
        item.favorite = true;
        item.deleted = false;
        let ctx = QueryContext::default();

        assert!(matches_item(&parse("has:totp"), &item, &ctx));
        assert!(matches_item(&parse("has:attachment"), &item, &ctx));
        // passkey:// 前缀不敏感。
        assert!(matches_item(&parse("has:passkey"), &item, &ctx));
        assert!(matches_item(&parse("is:fav"), &item, &ctx));
        assert!(!matches_item(&parse("is:trash"), &item, &ctx));

        // 反例：无 totp / 无附件 / 非收藏。
        let bare = entry("i-2", "Y");
        assert!(!matches_item(&parse("has:totp"), &bare, &ctx));
        assert!(!matches_item(&parse("has:attachment"), &bare, &ctx));
        assert!(!matches_item(&parse("has:passkey"), &bare, &ctx));
        assert!(!matches_item(&parse("is:fav"), &bare, &ctx));

        // passkey 的自定义字段锚点（label == "passkey"）。
        let mut anchored = entry("i-3", "Z");
        anchored.fields = vec![CustomField {
            label: "passkey".into(),
            value: SecretString::new("cred-id"),
            hidden: true,
        }];
        assert!(matches_item(&parse("has:passkey"), &anchored, &ctx));

        // 真实 Passkey RP ID 列表（经 QueryContext 传入，按条目 URL 匹配）。
        let mut real_pk = entry("i-pk", "PK");
        real_pk.urls = vec!["https://github.com/login".into()];
        let pk_ctx = QueryContext {
            passkey_rp_ids: vec!["github.com".into()],
            ..QueryContext::default()
        };
        assert!(matches_item(&parse("has:passkey"), &real_pk, &pk_ctx));
        assert!(!matches_item(&parse("has:passkey"), &bare, &pk_ctx));

        // is:trash 命中回收站条目。
        let mut trash = entry("i-4", "W");
        trash.deleted = true;
        assert!(matches_item(&parse("is:trash is:deleted"), &trash, &ctx));
    }

    #[test]
    fn matches_mixed_query_and_empty() {
        let mut item = entry("i-1", "My Bank Account");
        item.favorite = true;
        item.urls = vec!["https://mybank.example.com".into()];
        item.username = "alice".into();
        item.notes = "git 仓库相关".into();
        let ctx = QueryContext::default();

        // 混合：引号 name 值 + is:fav + 普通关键词（AND）。
        assert!(matches_item(&parse("name:\"My Bank\" is:fav git"), &item, &ctx));
        // 任一条件不满足 → false。
        assert!(!matches_item(&parse("name:\"My Bank\" is:fav zoom"), &item, &ctx));
        let mut unfav = item.clone();
        unfav.favorite = false;
        assert!(!matches_item(&parse("name:\"My Bank\" is:fav"), &unfav, &ctx));
        // 空查询 → true。
        assert!(matches_item(&parse(""), &item, &ctx));
        assert!(matches_item(&parse("   "), &item, &ctx));
    }
}

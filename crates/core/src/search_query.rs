//! 高级搜索字段限定语法（Wave 4）：`user:` / `site:` / `tag:` / `type:` /
//! `has:totp` / `is:fav` 等限定词 + 双引号值 + 普通关键词（AND 语义）。
//!
//! Wave 10 扩展（Track B P1-8 / P1-3 / P1-4）：
//! - `-` 否定前缀：`-关键词`、`-user:x`、`-has:totp`（布尔限定取反）；
//! - `email:` 限定（用户名或 Identity 邮箱子串）；
//! - `field:` 限定（自定义字段名或值子串）；
//! - `attachment:` 限定（附件名子串）；
//! - `is:archived`（归档视图）/ `is:reprompt`（主密码重验条目）。
//!
//! Wave 10 Track 3（P1-11）：
//! - `-type:` / `-kind:` 否定（命中任一否定类型即排除）；
//! - 矛盾布尔限定（如 `is:archived -is:archived`）→ 恒空集（非后写覆盖）。
//!
//! 契约见 `lib.rs`「search_query」节：未知前缀整 token 按普通关键词处理，
//! 绝不 panic；`search::filter_items` 内部经 [`parse`] + [`matches_item`]
//! 接线（带 [`QueryContext`] 的名字级 folder/account 匹配由
//! `search::filter_items_named` 提供）。

use std::collections::BTreeMap;

use crate::model::{ItemKindTag, VaultItem};

/// 否定限定的匹配维度（`-user:x` 等）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegField {
    /// `-user:` / `-username:`。
    User,
    /// `-url:` / `-site:` / `-domain:`。
    Url,
    /// `-name:` / `-title:`。
    Name,
    /// `-note:`。
    Note,
    /// `-tag:`。
    Tag,
    /// `-folder:`。
    Folder,
    /// `-account:`。
    Account,
    /// `-field:`。
    Field,
    /// `-email:`。
    Email,
    /// `-attachment:`。
    Attachment,
    /// `-password:`。
    Password,
    /// `-card-number:` / `-card:`。
    CardNumber,
}

/// 解析后的结构化查询（全部维度 AND 组合）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedQuery {
    /// 无前缀普通关键词（AND；沿用 `search.rs` 的字段档位语义）。
    pub keywords: Vec<String>,
    /// 否定关键词（`-git`；任一命中即排除）。
    pub neg_keywords: Vec<String>,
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
    /// `-type:` / `-kind:` 否定限定（P1-11：命中任一否定值即排除，与正向
    /// 多值 OR 的语义对偶）。
    pub neg_kind: Vec<String>,
    /// `email:` 限定（用户名或 Identity 邮箱子串，Wave 10）。
    pub email: Vec<String>,
    /// `field:` 限定（自定义字段名或值子串，Wave 10）。
    pub field: Vec<String>,
    /// `attachment:` 限定（附件名子串，Wave 10）。
    pub attachment: Vec<String>,
    /// `password:` 限定（明文密码子串，大小写不敏感，Wave B3）。
    pub password: Vec<String>,
    /// `card-number:` / `card:` 限定（忽略 ASCII 空格与连字符匹配卡号，Wave B3）。
    pub card_number: Vec<String>,
    /// 否定子串限定（`-user:x` 等；命中即排除）。
    pub neg: Vec<(NegField, String)>,
    /// `has:totp` / `-has:totp` → `Some(true)` / `Some(false)`。
    pub has_totp: Option<bool>,
    /// `has:attachment` / `-has:attachment`。
    pub has_attachment: Option<bool>,
    /// `has:passkey` / `-has:passkey`。
    pub has_passkey: Option<bool>,
    /// `is:fav` / `-is:fav`。
    pub is_fav: Option<bool>,
    /// `is:trash` / `-is:trash`。
    pub is_trash: Option<bool>,
    /// `is:archived` / `-is:archived`（Wave 10；默认列表已排除归档，
    /// `Some(true)` 显式只看归档，`Some(false)` 与缺省等价）。
    pub is_archived: Option<bool>,
    /// `is:reprompt`（Wave 10：主密码重验条目）。
    pub is_reprompt: Option<bool>,
    /// 矛盾布尔限定标记（P1-11）：同一布尔维度先正后负（如
    /// `is:archived -is:archived`）——解析时置位，匹配恒为空集
    ///（此前「后写覆盖」会静默丢掉前一个限定，语义误导）。
    pub contradiction: bool,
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

/// 单 token 归类：`-` 前缀 + 含 `:` → 否定限定；合法前缀 → 对应维度；
/// 未知前缀 / 空值 / 未知 has-is 值 → 整 token（含冒号）原样进 keywords。
fn classify(token: &str, q: &mut ParsedQuery) {
    // 否定前缀：`-user:x` / `-git`（裸 `-` 落回普通关键词路径）。
    if let Some(rest) = token.strip_prefix('-') {
        if rest.is_empty() {
            q.keywords.push(token.to_owned());
        } else if rest.contains(':') {
            // 未消化（空值 / 未知前缀）→ 保留**原 token**（含 `-`）进 keywords。
            if !classify_limiter(rest, q, true) {
                q.keywords.push(token.to_owned());
            }
        } else {
            q.neg_keywords.push(rest.to_owned());
        }
        return;
    }
    if token.contains(':') {
        if !classify_limiter(token, q, false) {
            q.keywords.push(token.to_owned());
        }
    } else {
        q.keywords.push(token.to_owned());
    }
}

/// 带 `:` 的 token 归类（`negated = true` 表示经 `-` 前缀进入）。
/// 返回是否已消化；`false` = 空值 / 未知前缀 / 未知 has-is 值（调用方把
/// 原 token 兜底进 keywords）。
fn classify_limiter(token: &str, q: &mut ParsedQuery, negated: bool) -> bool {
    let Some(colon) = token.find(':') else {
        return false;
    };
    let prefix = token[..colon].to_ascii_lowercase();
    let value = unquote(&token[colon + 1..]);
    if value.is_empty() {
        // `user:` / `user:""` → 按普通关键词处理（由调用方保留原 token）。
        return false;
    }
    // 子串限定维度：正向入各自 Vec，负向入 `neg`。
    let dim = match prefix.as_str() {
        "user" | "username" => Some(NegField::User),
        "url" | "site" | "domain" => Some(NegField::Url),
        "name" | "title" => Some(NegField::Name),
        "note" => Some(NegField::Note),
        "tag" => Some(NegField::Tag),
        "folder" => Some(NegField::Folder),
        "account" => Some(NegField::Account),
        "field" => Some(NegField::Field),
        "email" => Some(NegField::Email),
        "attachment" | "file" => Some(NegField::Attachment),
        "password" => Some(NegField::Password),
        "card-number" | "card" => Some(NegField::CardNumber),
        _ => None,
    };
    if let Some(dim) = dim {
        if negated {
            q.neg.push((dim, value));
        } else {
            match dim {
                NegField::User => q.user.push(value),
                NegField::Url => q.url.push(value),
                NegField::Name => q.name.push(value),
                NegField::Note => q.note.push(value),
                NegField::Tag => q.tag.push(value),
                NegField::Folder => q.folder.push(value),
                NegField::Account => q.account.push(value),
                NegField::Field => q.field.push(value),
                NegField::Email => q.email.push(value),
                NegField::Attachment => q.attachment.push(value),
                NegField::Password => q.password.push(value),
                NegField::CardNumber => q.card_number.push(value),
            }
        }
        return true;
    }
    let flag = match prefix.as_str() {
        "type" | "kind" => {
            // P1-11：`-type:` / `-kind:` 否定——命中任一否定值即排除。
            if negated {
                q.neg_kind.push(value);
            } else {
                q.kind.push(value);
            }
            return true;
        }
        "has" => match value.to_ascii_lowercase().as_str() {
            "totp" => Some(&mut q.has_totp),
            "attachment" => Some(&mut q.has_attachment),
            "passkey" => Some(&mut q.has_passkey),
            _ => None,
        },
        "is" => match value.to_ascii_lowercase().as_str() {
            "fav" | "favorite" => Some(&mut q.is_fav),
            "trash" | "deleted" => Some(&mut q.is_trash),
            "archived" | "archive" => Some(&mut q.is_archived),
            "reprompt" => Some(&mut q.is_reprompt),
            _ => None,
        },
        _ => None,
    };
    match flag {
        Some(slot) => {
            // P1-11：同维度先正后负 = 矛盾限定 → 空集（标记后仍写槽位，
            // matches_item 开头短路 false）。
            let desired = !negated;
            if slot.is_some_and(|prev| prev != desired) {
                q.contradiction = true;
            }
            *slot = Some(desired);
            true
        }
        None => false,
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
/// Wave 10：普通关键词与 `field:` 覆盖自定义字段名 / 值，`attachment:`
/// 覆盖附件名，`email:` 覆盖用户名与 Identity 邮箱；`-` 前缀取反。
pub fn matches_item(q: &ParsedQuery, item: &VaultItem, ctx: &QueryContext) -> bool {
    // P1-11：矛盾布尔限定（`is:archived -is:archived` 等）→ 恒空集。
    if q.contradiction {
        return false;
    }
    // 普通关键词：每个词命中 name / username / 任一 url / notes / 任一 tag /
    // 自定义字段名或值 / 附件名 / Identity 邮箱（Wave 10 覆盖面）。
    for keyword in &q.keywords {
        if !keyword_hit(item, keyword) {
            return false;
        }
    }
    // 否定关键词：任一命中即排除。
    for keyword in &q.neg_keywords {
        if keyword_hit(item, keyword) {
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
    for v in &q.field {
        if !field_hit(item, v) {
            return false;
        }
    }
    for v in &q.email {
        if !email_hit(item, v) {
            return false;
        }
    }
    for v in &q.attachment {
        if !item.attachments.iter().any(|a| contains_ci(&a.name, v)) {
            return false;
        }
    }
    for v in &q.password {
        if !contains_ci(item.password.as_str(), v) {
            return false;
        }
    }
    for v in &q.card_number {
        if !card_number_hit(item, v) {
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
    // P1-11：-type: / -kind: 否定——条目类型命中任一否定值即排除
    //（`-type:login -type:note` = 两类都排除）。
    if !q.neg_kind.is_empty() {
        let english = kind_english(item.kind_tag());
        let chinese = item.kind_tag().label().to_lowercase();
        let excluded = q.neg_kind.iter().any(|v| {
            let needle = v.to_lowercase();
            needle == "all" || needle == english || needle == chinese
        });
        if excluded {
            return false;
        }
    }
    // 否定子串限定（-user:x 等）：正向谓词命中即排除。
    for (dim, v) in &q.neg {
        let hit = match dim {
            NegField::User => contains_ci(&item.username, v),
            NegField::Url => item.urls.iter().any(|u| contains_ci(u, v)),
            NegField::Name => contains_ci(&item.name, v),
            NegField::Note => contains_ci(&item.notes, v),
            NegField::Tag => item.tags.iter().any(|t| contains_ci(t, v)),
            NegField::Folder => item.folder_id.as_deref().is_some_and(|fid| {
                contains_ci(fid, v)
                    || ctx
                        .folder_names
                        .get(fid)
                        .is_some_and(|name| contains_ci(name, v))
            }),
            NegField::Account => {
                contains_ci(&item.account_id, v)
                    || ctx
                        .account_labels
                        .get(&item.account_id)
                        .is_some_and(|label| contains_ci(label, v))
            }
            NegField::Field => field_hit(item, v),
            NegField::Email => email_hit(item, v),
            NegField::Attachment => {
                item.attachments.iter().any(|a| contains_ci(&a.name, v))
            }
            NegField::Password => contains_ci(item.password.as_str(), v),
            NegField::CardNumber => card_number_hit(item, v),
        };
        if hit {
            return false;
        }
    }
    // has: / is: 布尔限定（Some(false) 为取反形态，Wave 10）。
    if q.has_totp == Some(true) && item.totp.is_none() {
        return false;
    }
    if q.has_totp == Some(false) && item.totp.is_some() {
        return false;
    }
    if q.has_attachment == Some(true) && item.attachments.is_empty() {
        return false;
    }
    if q.has_attachment == Some(false) && !item.attachments.is_empty() {
        return false;
    }
    if q.has_passkey == Some(true) && !has_passkey(item, ctx) {
        return false;
    }
    if q.has_passkey == Some(false) && has_passkey(item, ctx) {
        return false;
    }
    if q.is_fav == Some(true) && !item.favorite {
        return false;
    }
    if q.is_fav == Some(false) && item.favorite {
        return false;
    }
    if q.is_trash == Some(true) && !item.deleted {
        return false;
    }
    if q.is_trash == Some(false) && item.deleted {
        return false;
    }
    if q.is_archived == Some(true) && !item.is_archived() {
        return false;
    }
    if q.is_archived == Some(false) && item.is_archived() {
        return false;
    }
    if q.is_reprompt == Some(true) && !item.reprompt {
        return false;
    }
    if q.is_reprompt == Some(false) && item.reprompt {
        return false;
    }
    true
}

/// 普通关键词命中（子串不敏感；Wave 10 覆盖自定义字段 / 附件名 / 邮箱）。
fn keyword_hit(item: &VaultItem, keyword: &str) -> bool {
    let needle = keyword.to_lowercase();
    item.name.to_lowercase().contains(&needle)
        || item.username.to_lowercase().contains(&needle)
        || item.urls.iter().any(|u| u.to_lowercase().contains(&needle))
        || item.notes.to_lowercase().contains(&needle)
        || item.tags.iter().any(|t| t.to_lowercase().contains(&needle))
        || field_hit(item, &needle)
        || item
            .attachments
            .iter()
            .any(|a| a.name.to_lowercase().contains(&needle))
        || identity_email(item).is_some_and(|e| e.to_lowercase().contains(&needle))
}

/// `field:` / `-field:` 谓词：字段名或值子串命中。
fn field_hit(item: &VaultItem, v: &str) -> bool {
    item.fields
        .iter()
        .any(|f| contains_ci(&f.label, v) || contains_ci(f.value.as_str(), v))
}

/// `email:` / `-email:` 谓词：用户名或 Identity 邮箱子串命中。
fn email_hit(item: &VaultItem, v: &str) -> bool {
    contains_ci(&item.username, v)
        || identity_email(item).is_some_and(|e| contains_ci(e, v))
}

/// Identity 条目的邮箱字段（其他类型无）。
fn identity_email(item: &VaultItem) -> Option<&str> {
    match &item.kind {
        crate::model::ItemKind::Identity(data) => Some(data.email.as_str()),
        _ => None,
    }
}

/// `card-number:` / `card:` 谓词：剥离 ASCII 空格与连字符后大小写不敏感匹配卡号。
fn card_number_hit(item: &VaultItem, v: &str) -> bool {
    let needle = strip_card_sep(v).to_lowercase();
    if needle.is_empty() {
        return false;
    }
    match &item.kind {
        crate::model::ItemKind::Card(data) => strip_card_sep(data.number.as_str())
            .to_lowercase()
            .contains(&needle),
        _ => false,
    }
}

/// 剥离卡号中的 ASCII 空格与连字符。
fn strip_card_sep(s: &str) -> String {
    s.chars().filter(|c| !matches!(c, ' ' | '-')).collect()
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
        && q.neg_kind.is_empty()
        && q.email.is_empty()
        && q.field.is_empty()
        && q.attachment.is_empty()
        && q.password.is_empty()
        && q.card_number.is_empty()
        && q.neg.is_empty()
        && q.neg_keywords.is_empty()
        && q.has_totp.is_none()
        && q.has_attachment.is_none()
        && q.has_passkey.is_none()
        && q.is_fav.is_none()
        && q.is_trash.is_none()
        && q.is_archived.is_none()
        && q.is_reprompt.is_none()
        && !q.contradiction)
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
        ItemKindTag::BankAccount => "bank",
        ItemKindTag::DriversLicense => "license",
        ItemKindTag::Passport => "passport",
        ItemKindTag::GpgKey => "gpg",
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

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `search_query::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "search_query_tests.rs"]
mod tests;

// Wave 10 Track 3（P1-11）回归测试：-type: 否定与矛盾布尔空集。
#[cfg(test)]
#[path = "search_query_track3_tests.rs"]
mod track3_tests;

#[cfg(test)]
mod password_card_tests {
    use super::*;
    use crate::model::{CardData, ItemKind, LoginData, SecretString};
    use chrono::Utc;

    fn mk_item(id: &str, password: &str, kind: ItemKind) -> VaultItem {
        let now = Utc::now();
        VaultItem {
            id: id.into(),
            account_id: "acc".into(),
            name: id.into(),
            username: "u".into(),
            password: SecretString::new(password),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: now,
            updated_at: now,
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    #[test]
    fn password_qualifier_positive_and_negated() {
        let ctx = QueryContext::default();
        let a = mk_item("a", "Tr0ub4dor&3", ItemKind::Login(LoginData::default()));
        let b = mk_item("b", "CorrectHorse", ItemKind::Login(LoginData::default()));

        let pos = parse("password:ub4dor");
        assert!(has_limiters(&pos));
        assert!(matches_item(&pos, &a, &ctx));
        assert!(!matches_item(&pos, &b, &ctx));
        assert!(matches_item(&parse("password:UB4DOR"), &a, &ctx));

        let neg = parse("-password:ub4dor");
        assert!(has_limiters(&neg));
        assert!(!matches_item(&neg, &a, &ctx));
        assert!(matches_item(&neg, &b, &ctx));
    }

    #[test]
    fn card_number_qualifier_strips_separators_and_negates() {
        let ctx = QueryContext::default();
        let visa = mk_item(
            "visa",
            "",
            ItemKind::Card(CardData {
                number: SecretString::new("4111-1111 2222-3333"),
                ..Default::default()
            }),
        );
        let mc = mk_item(
            "mc",
            "",
            ItemKind::Card(CardData {
                number: SecretString::new("5500 0000 0000 0004"),
                ..Default::default()
            }),
        );
        let login = mk_item("login", "4111111122223333", ItemKind::Login(LoginData::default()));

        for q in ["card-number:11112222", "card:\"1111 - 2222\"", "card-number:\"4111 1111\""] {
            let parsed = parse(q);
            assert!(has_limiters(&parsed), "{q}");
            assert!(matches_item(&parsed, &visa, &ctx), "{q} should match visa");
            assert!(!matches_item(&parsed, &mc, &ctx), "{q} should skip mc");
            assert!(!matches_item(&parsed, &login, &ctx), "{q} only matches Card");
        }
        // 纯空白/连字符查询不得误命中所有卡。
        assert!(!matches_item(&parse("card:\" - \""), &visa, &ctx));

        // 否定形态 `-card-number:` / `-card:`。
        assert!(!matches_item(&parse("-card-number:1111-2222"), &visa, &ctx));
        assert!(matches_item(&parse("-card-number:1111-2222"), &mc, &ctx));
        assert!(!matches_item(&parse("-card:11112222"), &visa, &ctx));
        assert!(matches_item(&parse("-card:11112222"), &mc, &ctx));
    }
}

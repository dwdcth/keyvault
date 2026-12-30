//! 搜索与过滤：多维度条目过滤 + 关键词相关性排序。
//!
//! 过滤维度（AND 组合）：回收站可见性 / 类型 / 收藏 / 文件夹 / 标签 / 账户。
//! 关键词 `query` 按空白拆词（AND 语义），经 BM25 加权多字段打分排序
//! （`name`/`username` 精确与前缀加权；未直接命中时仅对 ≥3 字符词回退
//! `name`/`username` 紧凑子序列模糊匹配），同分保持原相对顺序；另提供
//! UTF-8 字符边界安全的 [`match_spans`] 供界面高亮。
//!
//! Wave 4 高级语法：`query` 先经 [`crate::search_query::parse`] 解析——
//! `user:` / `site:` / `tag:` / `type:` / `has:totp` / `is:trash` 等限定词
//! 作为额外 AND 条件过滤（见 `search_query` 契约），剩余普通关键词仍走上述
//! 相关性排序。名字级 folder/account 匹配用 [`filter_items_named`]。

use crate::model::{ItemKindTag, Vault, VaultItem};
use crate::search_query::{self, QueryContext};

/// 搜索过滤条件（全维度 AND 组合；`query` 为空 = 不按关键词过滤）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchFilter {
    /// 关键词（按空白拆词、AND 语义、大小写不敏感）。
    pub query: String,
    /// 条目类型（`None` / `Some(All)` = 全部）。
    pub kind: Option<ItemKindTag>,
    /// 只看收藏。
    pub favorites_only: bool,
    /// 结果中包含回收站条目（false = 非回收站视图排除已删条目）。
    pub show_trash: bool,
    /// 文件夹 ID。
    pub folder: Option<String>,
    /// 标签（条目 tags 包含该标签）。
    pub tag: Option<String>,
    /// 账户 ID。
    pub account: Option<String>,
}

/// 非关键词维度的匹配（回收站 / 类型 / 收藏 / 文件夹 / 标签 / 账户）。
pub fn matches(item: &VaultItem, filter: &SearchFilter) -> bool {
    if item.deleted && !filter.show_trash {
        return false;
    }
    if let Some(kind) = filter.kind
        && kind != ItemKindTag::All && item.kind_tag() != kind {
            return false;
        }
    if filter.favorites_only && !item.favorite {
        return false;
    }
    if let Some(folder) = &filter.folder
        && item.folder_id.as_deref() != Some(folder.as_str()) {
            return false;
        }
    if let Some(tag) = &filter.tag
        && !item.tags.contains(tag) {
            return false;
        }
    if let Some(account) = &filter.account
        && item.account_id != *account {
            return false;
        }
    true
}

/// 按过滤条件筛出条目并按关键词相关性排序。
///
/// - `query` 为空（或全空白）：保持原顺序，返回全部通过过滤的条目引用；
/// - `query` 非空：先解析高级限定词（`user:` / `tag:` / `has:totp` 等，AND
///   过滤，folder/account 退化为 ID 子串——名字级匹配用 [`filter_items_named`]），
///   剩余普通关键词按空白拆词（每个词都要命中才算匹配），条目档位取
///   各词中最差（最大）的一个，档位小者靠前，同分保持原相对顺序（稳定排序）。
pub fn filter_items<'a>(items: &'a [VaultItem], filter: &SearchFilter) -> Vec<&'a VaultItem> {
    filter_items_ctx(items, filter, &QueryContext::default())
}

/// [`filter_items`] 的名字级版本（Wave 4）：`folder:` / `account:` 限定词
/// 除 ID 外还匹配文件夹名 / 账户显示名。主视图与 Quick Search 用本入口。
pub fn filter_items_named<'a>(vault: &'a Vault, filter: &SearchFilter) -> Vec<&'a VaultItem> {
    let ctx = QueryContext {
        folder_names: vault
            .folders
            .iter()
            .map(|f| (f.id.clone(), f.name.clone()))
            .collect(),
        account_labels: vault
            .accounts
            .iter()
            .map(|a| (a.id.clone(), a.label.clone()))
            .collect(),
        passkey_rp_ids: vault
            .passkeys
            .iter()
            .map(|pk| pk.rp_id.clone())
            .collect(),
    };
    filter_items_ctx(&vault.items, filter, &ctx)
}

/// 过滤主体（限定词 AND 过滤 + 关键词相关性排序）。
fn filter_items_ctx<'a>(
    items: &'a [VaultItem],
    filter: &SearchFilter,
    ctx: &QueryContext,
) -> Vec<&'a VaultItem> {
    let query = filter.query.trim();
    let parsed = if query.is_empty() {
        None
    } else {
        Some(search_query::parse(query))
    };
    let include_trash = filter.show_trash
        || parsed.as_ref().is_some_and(|q| q.is_trash == Some(true));
    let effective_filter = if include_trash != filter.show_trash {
        let mut f = filter.clone();
        f.show_trash = true;
        std::borrow::Cow::Owned(f)
    } else {
        std::borrow::Cow::Borrowed(filter)
    };
    let matched: Vec<&VaultItem> = items
        .iter()
        .filter(|item| matches(item, &effective_filter))
        .collect();
    // 归档策略（Wave 10 Track B P1-4；空查询同样生效）：默认视图排除归档
    // 条目；`is:archived` 显式只看归档（归档视图）。回收站可见性不受影响。
    let archived_only = parsed.as_ref().is_some_and(|q| q.is_archived == Some(true));
    let matched: Vec<&VaultItem> = if archived_only {
        matched.into_iter().filter(|i| i.is_archived()).collect()
    } else {
        matched.into_iter().filter(|i| !i.is_archived()).collect()
    };

    let Some(parsed) = parsed else {
        return matched;
    };
    // 高级语法：限定词先过滤（无限定词时零开销直通）。
    let limited: Vec<&VaultItem> = if search_query::has_limiters(&parsed) {
        matched
            .into_iter()
            .filter(|item| search_query::matches_item(&parsed, item, ctx))
            .collect()
    } else {
        matched
    };
    if parsed.keywords.is_empty() {
        return limited;
    }
    let words: Vec<String> = parsed
        .keywords
        .iter()
        .map(|k| k.to_lowercase())
        .collect();

    let mut ranked: Vec<(&VaultItem, usize, f64)> = score_items(&limited, &words);
    // 直接命中（fuzzy_words == 0）恒排在模糊命中之前；同档位按 BM25 分降序，稳定保留原序。
    ranked.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.total_cmp(&a.2)));
    ranked.into_iter().map(|(item, _, _)| item).collect()
}

/// BM25 常量与字段权重（`name` 5.0 / `username` 3.5 / `urls`/`tags`/`email` 2.5 /
/// `fields` 2.0 / `attachments` 1.5 / `notes` 1.0）。
const BM25_K1: f64 = 1.2;
const BM25_B: f64 = 0.75;
const FIELD_COUNT: usize = 8;
const FIELD_WEIGHTS: [f64; FIELD_COUNT] = [5.0, 3.5, 2.5, 2.5, 2.5, 2.0, 1.5, 1.0];

/// 单个条目的小写字段文本快照（顺序与 [`FIELD_WEIGHTS`] 一一对应）。
struct ItemFields {
    texts: [String; FIELD_COUNT],
    lens: [usize; FIELD_COUNT],
}

impl ItemFields {
    fn from_item(item: &VaultItem) -> Self {
        let email = match &item.kind {
            crate::model::ItemKind::Identity(d) => d.email.as_str(),
            _ => "",
        };
        let fields = item
            .fields
            .iter()
            .flat_map(|f| [f.label.as_str(), f.value.as_str()])
            .collect::<Vec<_>>()
            .join(" ");
        let attachments = item.attachments.iter().map(|a| a.name.as_str()).collect::<Vec<_>>().join(" ");
        let texts = [
            item.name.to_lowercase(),
            item.username.to_lowercase(),
            item.urls.join(" ").to_lowercase(),
            item.tags.join(" ").to_lowercase(),
            email.to_lowercase(),
            fields.to_lowercase(),
            attachments.to_lowercase(),
            item.notes.to_lowercase(),
        ];
        let lens = std::array::from_fn(|i| token_count(&texts[i]));
        Self { texts, lens }
    }
}

/// 按非字母数字分隔统计词数（CJK 连续段计 1 词，避免字节差干扰同长度条目）。
fn token_count(lower: &str) -> usize {
    lower.split(|c: char| !c.is_alphanumeric()).filter(|s| !s.is_empty()).count()
}

/// 统计 `word` 在小写字段中的词频：完整 token 计 1.0，其余子串命中计 0.7。
fn field_tf(lower: &str, word: &str) -> f64 {
    if word.is_empty() || !lower.contains(word) {
        return 0.0;
    }
    let occ = lower.match_indices(word).count();
    let exact = lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|tok| *tok == word)
        .count();
    exact as f64 + occ.saturating_sub(exact) as f64 * 0.7
}

/// BM25 加权多字段打分 + `name`/`username` 精确/前缀加权 + 紧凑子序列模糊回退。
fn score_items<'a>(items: &[&'a VaultItem], words: &[String]) -> Vec<(&'a VaultItem, usize, f64)> {
    let n = items.len() as f64;
    let docs: Vec<ItemFields> = items.iter().map(|it| ItemFields::from_item(it)).collect();
    let avgdl: [f64; FIELD_COUNT] = std::array::from_fn(|f| {
        let (sum, cnt) = docs.iter().fold((0usize, 0usize), |(s, c), d| {
            if d.lens[f] > 0 { (s + d.lens[f], c + 1) } else { (s, c) }
        });
        if cnt == 0 { 1.0 } else { (sum as f64 / cnt as f64).max(1.0) }
    });
    let idfs: Vec<f64> = words
        .iter()
        .map(|w| {
            let df = docs.iter().filter(|d| d.texts.iter().any(|t| t.contains(w.as_str()))).count() as f64;
            ((n - df + 0.5) / (df + 0.5) + 1.0).ln()
        })
        .collect();

    let mut out = Vec::new();
    for (&item, doc) in items.iter().zip(&docs) {
        let (mut fuzzy_words, mut total, mut matched_all) = (0usize, 0.0_f64, true);
        for (word, &idf) in words.iter().zip(&idfs) {
            let mut bm25 = 0.0_f64;
            for f in 0..FIELD_COUNT {
                let tf = field_tf(&doc.texts[f], word);
                if tf > 0.0 {
                    let dl = doc.lens[f].max(1) as f64;
                    let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * dl / avgdl[f]);
                    bm25 += FIELD_WEIGHTS[f] * idf * (tf * (BM25_K1 + 1.0) / denom);
                }
            }
            if bm25 > 0.0 {
                let bonus = if doc.texts[0] == *word {
                    100.0
                } else if doc.texts[0].starts_with(word.as_str()) {
                    60.0
                } else if doc.texts[0].contains(word.as_str()) {
                    30.0
                } else if doc.texts[1].starts_with(word.as_str()) {
                    20.0
                } else if doc.texts[1].contains(word.as_str()) {
                    10.0
                } else {
                    1.0
                };
                total += bonus + bm25;
            } else {
                let py = [
                    crate::pinyin::pinyin_match_score(&doc.texts[0], word),
                    crate::pinyin::pinyin_match_score(&doc.texts[1], word).map(|s| s * 0.8),
                    crate::pinyin::pinyin_match_score(&doc.texts[3], word).map(|s| s * 0.7),
                ]
                .into_iter()
                .flatten()
                .fold(0.0_f64, f64::max);
                if py > 0.0 {
                    total += py;
                } else if word.chars().count() >= 3 {
                    let fz = fuzzy_subsequence_score(&doc.texts[0], word)
                        .into_iter()
                        .chain(fuzzy_subsequence_score(&doc.texts[1], word).map(|s| s * 0.9))
                        .fold(0.0_f64, f64::max);
                    if fz > 0.0 {
                        fuzzy_words += 1;
                        total += fz;
                    } else {
                        matched_all = false;
                        break;
                    }
                } else {
                    matched_all = false;
                    break;
                }
            }
        }
        if matched_all {
            out.push((item, fuzzy_words, total));
        }
    }
    out
}

/// 紧凑大小写不敏感子序列模糊匹配（返回 `[0.05, 0.95]`，跨度过大视为误报返回 `None`）。
fn fuzzy_subsequence_score(haystack_lower: &str, needle_lower: &str) -> Option<f64> {
    let mut need = needle_lower.chars();
    let mut target = need.next()?;
    let (mut first, mut n, mut boundary, mut prev_alnum) = (None, 0usize, 0usize, false);
    for (idx, ch) in haystack_lower.chars().enumerate() {
        let alnum = ch.is_alphanumeric();
        if ch == target {
            first.get_or_insert(idx);
            n += 1;
            if idx == 0 || !prev_alnum { boundary += 1; }
            match need.next() {
                Some(next) => target = next,
                None => {
                    let hay_len = idx + 1;
                    let span = idx - first.unwrap_or(idx) + 1;
                    if span > n * 2 + 2 { return None; }
                    let density = n as f64 / span as f64;
                    let bound = boundary as f64 / n as f64;
                    let prefix = if first == Some(0) { 0.2 } else { 0.0 };
                    let rest = haystack_lower.chars().skip(hay_len).count();
                    let len_ratio = n as f64 / (hay_len + rest) as f64;
                    return Some((0.45 * density + 0.25 * bound + prefix + 0.05 * len_ratio).clamp(0.05, 0.95));
                }
            }
        }
        prev_alnum = alnum;
    }
    None
}

/// 计算 `terms` 在 `text` 中所有大小写不敏感命中的**原始 UTF-8 字节区间**
/// （按字符映射，兼容 CJK 与 `İ`/`ß`/`ẞ` 等多字符大小写折叠，排序并合并重叠/相邻区间）。
pub fn match_spans(text: &str, terms: &[String]) -> Vec<std::ops::Range<usize>> {
    if text.is_empty() || terms.iter().all(String::is_empty) {
        return Vec::new();
    }
    let mut folded = Vec::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len());
    for (byte_start, ch) in text.char_indices() {
        let byte_end = byte_start + ch.len_utf8();
        for lc in ch.to_lowercase() {
            folded.push(lc);
            map.push((byte_start, byte_end));
        }
    }
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for term in terms {
        let needle: Vec<char> = term.chars().flat_map(char::to_lowercase).collect();
        if needle.is_empty() || needle.len() > folded.len() {
            continue;
        }
        for i in 0..=folded.len() - needle.len() {
            if folded[i..i + needle.len()] == needle[..] {
                ranges.push(map[i].0..map[i + needle.len() - 1].1);
            }
        }
    }
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<std::ops::Range<usize>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut()
            && r.start <= last.end
        {
            last.end = last.end.max(r.end);
        } else {
            merged.push(r);
        }
    }
    merged
}

/// 单个关键词在条目各字段的命中档位（0 最相关；`None` = 未命中）：
/// name 前缀(0) > name 包含(1) > username 前缀/包含(2/3) >
/// URL/标签/备注/自定义字段/附件名/Identity 邮箱(4)。
#[cfg(test)]
fn word_rank(item: &VaultItem, word: &str) -> Option<u8> {
    let name = item.name.to_lowercase();
    if name.starts_with(word) {
        return Some(0);
    }
    if name.contains(word) {
        return Some(1);
    }
    let username = item.username.to_lowercase();
    if username.starts_with(word) {
        return Some(2);
    }
    if username.contains(word) {
        return Some(3);
    }
    if item.urls.iter().any(|u| u.to_lowercase().contains(word))
        || item.tags.iter().any(|t| t.to_lowercase().contains(word))
        || item.notes.to_lowercase().contains(word)
        // Wave 10 Track B：关键词覆盖自定义字段名 / 值与附件名。
        || item.fields.iter().any(|f| {
            f.label.to_lowercase().contains(word)
                || f.value.as_str().to_lowercase().contains(word)
        })
        || item
            .attachments
            .iter()
            .any(|a| a.name.to_lowercase().contains(word))
        // Wave 10 Track 3 P1-11：补 Identity 邮箱（文档早已声明档位 4 覆盖
        // 「Identity 邮箱」，实现此前遗漏——`email:` 限定能搜到、普通关键词
        // 却搜不到的割裂即源于此）。
        || matches!(
            &item.kind,
            crate::model::ItemKind::Identity(data) if data.email.to_lowercase().contains(word)
        )
    {
        Some(4)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ItemKind, LoginData, SecretString, VaultItem};
    use chrono::Utc;

    /// 测试底稿：登录条目，用户名 `user-{id}`。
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
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    /// 结果条目 ID 视图（方便断言）。
    fn result_ids<'a>(results: &[&'a VaultItem]) -> Vec<&'a str> {
        results.iter().map(|i| i.id.as_str()).collect()
    }

    #[test]
    fn matches_filters_by_each_dimension() {
        let mut item = entry("a-1", "GitHub");
        item.favorite = true;
        item.folder_id = Some("folder-1".into());
        item.tags = vec!["dev".into()];
        item.urls = vec!["https://github.com".into()];
        item.notes = "工作代码".into();

        // 全空过滤条件：直通
        assert!(matches(&item, &SearchFilter::default()));

        // 类型
        assert!(matches(&item, &SearchFilter { kind: Some(ItemKindTag::Login), ..Default::default() }));
        assert!(matches(&item, &SearchFilter { kind: Some(ItemKindTag::All), ..Default::default() }));
        assert!(!matches(&item, &SearchFilter { kind: Some(ItemKindTag::Note), ..Default::default() }));

        // 收藏 / 文件夹 / 标签 / 账户
        assert!(matches(&item, &SearchFilter { favorites_only: true, ..Default::default() }));
        assert!(!matches(&entry("a-2", "X"), &SearchFilter { favorites_only: true, ..Default::default() }));
        assert!(matches(&item, &SearchFilter { folder: Some("folder-1".into()), ..Default::default() }));
        assert!(!matches(&item, &SearchFilter { folder: Some("other".into()), ..Default::default() }));
        // 无文件夹的条目不匹配任何文件夹过滤
        assert!(!matches(&entry("a-3", "X"), &SearchFilter { folder: Some("folder-1".into()), ..Default::default() }));
        assert!(matches(&item, &SearchFilter { tag: Some("dev".into()), ..Default::default() }));
        assert!(!matches(&item, &SearchFilter { tag: Some("ops".into()), ..Default::default() }));
        assert!(matches(&item, &SearchFilter { account: Some("acc-1".into()), ..Default::default() }));
        assert!(!matches(&item, &SearchFilter { account: Some("acc-2".into()), ..Default::default() }));
    }

    #[test]
    fn matches_trash_visibility_toggles() {
        let mut trash = entry("t-1", "被删条目");
        trash.deleted = true;
        let alive = entry("t-2", "存活条目");

        let normal = SearchFilter::default();
        assert!(!matches(&trash, &normal), "非回收站视图应排除已删条目");
        assert!(matches(&alive, &normal), "存活条目不受影响");
        let with_trash = SearchFilter { show_trash: true, ..Default::default() };
        assert!(matches(&trash, &with_trash), "show_trash 时回收站条目参与匹配");
        assert!(matches(&alive, &with_trash), "存活条目仍参与匹配");
    }

    #[test]
    fn filter_items_empty_query_keeps_original_order() {
        let mut items = vec![entry("e-1", "甲条目"), entry("e-2", "乙条目"), entry("e-3", "丙条目")];
        items[2].favorite = true;

        // 无过滤：全部按原顺序
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter::default())), ["e-1", "e-2", "e-3"]);
        // 纯空白关键词等同无关键词
        let blank = SearchFilter { query: "   ".into(), ..Default::default() };
        assert_eq!(result_ids(&filter_items(&items, &blank)), ["e-1", "e-2", "e-3"]);
        // 过滤条件生效时同样保持原顺序
        let fav_only = SearchFilter { favorites_only: true, ..Default::default() };
        assert_eq!(result_ids(&filter_items(&items, &fav_only)), ["e-3"]);
    }

    #[test]
    fn filter_items_ranks_by_relevance() {
        let mut p0 = entry("r0", "GitHub"); // name 前缀 → 0
        p0.notes = "无关".into();

        let p1 = entry("r1", "MyGitHubRepo"); // name 包含 → 1

        let mut p2 = entry("r2", "Zebra");
        p2.username = "github-user".into(); // username 前缀 → 2

        let mut p3 = entry("r3", "Alpha");
        p3.username = "xnotgithubx".into(); // username 包含 → 3

        let mut p4_url = entry("r4", "Beta");
        p4_url.urls = vec!["https://github.com".into()]; // 其他字段 → 4

        let mut p5_tag = entry("r5", "Gamma");
        p5_tag.tags = vec!["github".into()]; // 其他字段 → 4

        let mut p6_note = entry("r6", "Delta");
        p6_note.notes = "提到 github 的笔记".into(); // 其他字段 → 4

        let miss = entry("r7", "Zoo"); // 不含关键词

        // 故意乱序放入：验证档位排序 + 同分（r4/r5/r6）稳定保持输入相对顺序
        let items = vec![
            p5_tag, p1, p3, p0, p6_note, miss, p2, p4_url,
        ];
        let filter = SearchFilter {
            query: "GitHub".into(),
            ..Default::default()
        };
        let results = filter_items(&items, &filter);
        // BM25 加权：name 精确 > name 包含 > username 前缀 > username 包含 > tag/url(2.5) > note(1.0)。
        assert_eq!(result_ids(&results), ["r0", "r1", "r2", "r3", "r5", "r4", "r6"]);
    }

    #[test]
    fn filter_items_multi_word_query_is_and() {
        let both = entry("m-1", "GitHub"); // "git" 命中 name 前缀，"hub" 命中 name 包含
        let git_only = entry("m-2", "GitLab"); // 只含 "git"
        let hub_only = entry("m-3", "Hub 键盘"); // 只含 "hub"
        let filter = SearchFilter { query: "git hub".into(), ..Default::default() };
        assert_eq!(result_ids(&filter_items(&[git_only, both, hub_only], &filter)), ["m-1"], "每个词都必须命中（AND 语义）");
    }

    #[test]
    fn filter_items_query_is_case_insensitive() {
        let item = entry("q-1", "github mirror");
        let filter = SearchFilter { query: "GITHUB".into(), ..Default::default() };
        assert_eq!(result_ids(&filter_items(&[item], &filter)), ["q-1"]);
    }

    #[test]
    fn filter_items_kind_and_query_combine() {
        let login = entry("k-1", "GitHub");
        let mut note = entry("k-2", "GitHub 笔记");
        note.kind = ItemKind::Note;
        let filter = SearchFilter { query: "git".into(), kind: Some(ItemKindTag::Note), ..Default::default() };
        assert_eq!(result_ids(&filter_items(&[login, note], &filter)), ["k-2"], "类型过滤与关键词同时生效");
    }

    #[test]
    fn filter_items_trash_toggle_with_query() {
        let mut trash = entry("d-1", "GitHub 回收站");
        trash.deleted = true;
        let alive = entry("d-2", "GitHub 生产");

        let items = vec![trash.clone(), alive.clone()];
        let filter = SearchFilter { query: "GitHub".into(), ..Default::default() };
        // 非回收站视图：只搜存活条目
        assert_eq!(result_ids(&filter_items(&items, &filter)), ["d-2"]);
        // 回收站视图：已删条目也参与（同档位保持原顺序）
        let with_trash = SearchFilter { query: "GitHub".into(), show_trash: true, ..Default::default() };
        assert_eq!(result_ids(&filter_items(&items, &with_trash)), ["d-1", "d-2"]);
        // 即使 show_trash == false，显式 is:trash 也应匹配已删条目（不含存活条目）。
        let query_trash = SearchFilter { query: "is:trash GitHub".into(), show_trash: false, ..Default::default() };
        assert_eq!(result_ids(&filter_items(&items, &query_trash)), ["d-1"]);
    }

    #[test]
    fn word_rank_covers_urls_tags_notes_at_lowest_tier() {
        let mut item = entry("w-1", "Zoo");
        item.username = "nothing".into();
        item.urls = vec!["https://example.com/git".into()];
        assert_eq!(word_rank(&item, "git"), Some(4));

        let mut tag_only = entry("w-2", "Zoo");
        tag_only.username = "nothing".into();
        tag_only.tags = vec!["git".into()];
        assert_eq!(word_rank(&tag_only, "git"), Some(4));

        let mut note_only = entry("w-3", "Zoo");
        note_only.username = "nothing".into();
        note_only.notes = "git 备忘".into();
        assert_eq!(word_rank(&note_only, "git"), Some(4));

        let none = entry("w-4", "Zoo");
        assert_eq!(word_rank(&none, "git"), None);
    }

    /// Wave 10：关键词命中自定义字段名 / 值与附件名（档位 4）。
    #[test]
    fn word_rank_covers_fields_and_attachments() {
        let mut item = entry("wf-1", "Zoo");
        item.username = "nothing".into();
        item.fields = vec![crate::model::CustomField {
            label: "工号".into(),
            value: crate::model::SecretString::new("E-1001"),
            hidden: false,
            kind: Default::default(),
        }];
        item.attachments = vec![crate::model::AttachmentMeta {
            id: "a1".into(),
            name: "体检报告.pdf".into(),
            mime: "application/pdf".into(),
            size_bytes: 1,
        }];
        assert_eq!(word_rank(&item, "工号"), Some(4));
        assert_eq!(word_rank(&item, "e-1001"), Some(4));
        assert_eq!(word_rank(&item, "体检报告"), Some(4));
        assert_eq!(word_rank(&item, "不存在"), None);
        // filter_items 端到端：字段值命中参与结果。
        let filter = SearchFilter {
            query: "E-1001".into(),
            ..Default::default()
        };
        assert_eq!(result_ids(&filter_items(&[item], &filter)), ["wf-1"]);
    }

    /// P1-11：普通关键词命中 Identity 邮箱（档位 4），与 `email:` 限定一致。
    #[test]
    fn word_rank_covers_identity_email() {
        let mut item = entry("wi-1", "Zoo");
        item.username = "nothing".into();
        item.kind = ItemKind::Identity(crate::model::IdentityData {
            email: "zhang.san@example.com".into(),
            ..Default::default()
        });
        assert_eq!(word_rank(&item, "zhang.san@example.com"), Some(4));
        assert_eq!(word_rank(&item, "example.com"), Some(4));
        assert_eq!(word_rank(&item, "miss"), None);
        // 端到端：关键词搜索命中 Identity 条目。
        let filter = SearchFilter {
            query: "zhang.san".into(),
            ..Default::default()
        };
        assert_eq!(result_ids(&filter_items(&[item], &filter)), ["wi-1"]);
        // 非 Identity 条目不受影响（无邮箱可命中）。
        let plain = entry("wi-2", "Zoo");
        assert_eq!(word_rank(&plain, "example.com"), None);
    }

    /// Wave 10 P1-4：归档条目默认排除；`is:archived` 只看归档。
    #[test]
    fn archived_items_excluded_by_default() {
        let mut alive = entry("ar-1", "存活条目");
        alive.updated_at = chrono::DateTime::from_timestamp(1_000, 0).unwrap();
        let mut archived = entry("ar-2", "归档条目");
        archived.archived_at = Some(chrono::Utc::now());
        archived.updated_at = chrono::DateTime::from_timestamp(2_000, 0).unwrap();
        let items = vec![alive.clone(), archived.clone()];

        // 空查询：默认排除归档。
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter::default())), ["ar-1"]);
        // 关键词查询：同样排除。
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter { query: "条目".into(), ..Default::default() })), ["ar-1"]);
        // is:archived：只看归档（含关键词排序路径）。
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter { query: "is:archived".into(), ..Default::default() })), ["ar-2"]);
        // -is:archived：显式排除（与缺省一致）。
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter { query: "-is:archived 条目".into(), ..Default::default() })), ["ar-1"]);
    }

    #[test]
    fn bm25_fuzzy_fallback_and_direct_priority() {
        let exact = entry("f-exact", "GitHub");
        let fuzzy = entry("f-fuzzy", "GitHub Portal");
        let mut user_fz = entry("f-user", "Portal");
        user_fz.username = "mygithub".into();
        let miss = entry("f-miss", "Example");
        let items = [miss, user_fz, fuzzy, exact];

        // "gthb" 无直接子串命中，回退紧凑子序列模糊匹配；Example 不含对应子序列。
        let fz_q = SearchFilter { query: "gthb".into(), ..Default::default() };
        assert_eq!(result_ids(&filter_items(&items, &fz_q)), ["f-exact", "f-fuzzy", "f-user"]);
        // "xyz" 不误报 Example；<3 字符词不启用模糊回退。
        assert!(filter_items(&items, &SearchFilter { query: "xyz".into(), ..Default::default() }).is_empty());
        assert!(filter_items(&items, &SearchFilter { query: "gh".into(), ..Default::default() }).is_empty());
        // 多词场景：直接命中恒排在含模糊词条目之前。
        let mut direct_note = entry("f-note", "Other");
        direct_note.notes = "alpha gthb".into();
        let combo = [entry("f-fz2", "Alpha GitHub"), direct_note];
        let q = SearchFilter { query: "alpha gthb".into(), ..Default::default() };
        assert_eq!(result_ids(&filter_items(&combo, &q)), ["f-note", "f-fz2"]);
    }

    #[test]
    fn match_spans_handles_ascii_cjk_overlap_and_unicode() {
        let terms = |xs: &[&str]| xs.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(match_spans("", &terms(&["a"])).is_empty());
        assert!(match_spans("GitHub", &[]).is_empty());
        assert!(match_spans("GitHub", &terms(&[""])).is_empty());

        let s = match_spans("GitHub", &terms(&["git", "HUB"]));
        assert_eq!(s.as_slice(), std::slice::from_ref(&(0..6))); // 相邻合并
        assert_eq!(match_spans("abcdef", &terms(&["abc", "bcd"])).as_slice(), std::slice::from_ref(&(0..4))); // 重叠合并

        let cjk = "我的体检报告.pdf";
        let spans = match_spans(cjk, &terms(&["报告", "PDF"]));
        assert_eq!(spans.iter().map(|r| &cjk[r.clone()]).collect::<Vec<_>>(), ["报告", "pdf"]);

        // 多字符大小写折叠：土耳其 İ（2 字节 → i + U+0307）与德语 ẞ/ß 不 panic 且落于字符边界。
        let tr = "İstanbul İ";
        for r in match_spans(tr, &terms(&["i"])) {
            assert!(tr.is_char_boundary(r.start) && tr.is_char_boundary(r.end));
            assert_eq!(&tr[r], "İ");
        }
        let de = "Straße ẞ";
        let de_spans = match_spans(de, &terms(&["ß"]));
        assert_eq!(de_spans.iter().map(|r| &de[r.clone()]).collect::<Vec<_>>(), ["ß", "ẞ"]);
    }

    #[test]
    fn pinyin_search_finds_chinese_entries_by_initials_and_full_pinyin() {
        let items = [entry("cmb", "招商银行"), entry("gh", "GitHub"), entry("wx", "微信")];
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter { query: "zsyh".into(), ..Default::default() })), ["cmb"]);
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter { query: "zhaoshang".into(), ..Default::default() })), ["cmb"]);
        assert_eq!(result_ids(&filter_items(&items, &SearchFilter { query: "wx".into(), ..Default::default() })), ["wx"]);
    }
}
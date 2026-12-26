//! 搜索与过滤：多维度条目过滤 + 关键词相关性排序。
//!
//! 过滤维度（AND 组合）：回收站可见性 / 类型 / 收藏 / 文件夹 / 标签 / 账户。
//! 关键词 `query` 按空白拆词（AND 语义），按 name 前缀 > name 包含 >
//! username 前缀 / 包含 > 其他字段（URL/标签/备注）做相关性排序，同分保持原顺序。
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

    let mut ranked: Vec<(&VaultItem, u8)> = limited
        .into_iter()
        .filter_map(|item| rank_item(item, &words).map(|rank| (item, rank)))
        .collect();
    // 档位（u8）升序 = 相关性降序；sort_by_key 是稳定排序
    ranked.sort_by_key(|&(_, rank)| rank);
    ranked.into_iter().map(|(item, _)| item).collect()
}

/// 单个关键词在条目各字段的命中档位（0 最相关；`None` = 未命中）：
/// name 前缀(0) > name 包含(1) > username 前缀/包含(2/3) >
/// URL/标签/备注/自定义字段/附件名/Identity 邮箱(4)。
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

/// 条目对整组关键词的综合档位：所有词都命中才返回（AND），
/// 档位取各词中最差（最大）的一个。
fn rank_item(item: &VaultItem, words: &[String]) -> Option<u8> {
    let mut worst = 0;
    for word in words {
        worst = worst.max(word_rank(item, word)?);
    }
    Some(worst)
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
        assert!(matches(
            &item,
            &SearchFilter {
                kind: Some(ItemKindTag::Login),
                ..Default::default()
            }
        ));
        assert!(matches(
            &item,
            &SearchFilter {
                kind: Some(ItemKindTag::All),
                ..Default::default()
            }
        ));
        assert!(!matches(
            &item,
            &SearchFilter {
                kind: Some(ItemKindTag::Note),
                ..Default::default()
            }
        ));

        // 收藏 / 文件夹 / 标签 / 账户
        assert!(matches(
            &item,
            &SearchFilter {
                favorites_only: true,
                ..Default::default()
            }
        ));
        assert!(!matches(
            &entry("a-2", "X"),
            &SearchFilter {
                favorites_only: true,
                ..Default::default()
            }
        ));
        assert!(matches(
            &item,
            &SearchFilter {
                folder: Some("folder-1".into()),
                ..Default::default()
            }
        ));
        assert!(!matches(
            &item,
            &SearchFilter {
                folder: Some("other".into()),
                ..Default::default()
            }
        ));
        // 无文件夹的条目不匹配任何文件夹过滤
        assert!(!matches(
            &entry("a-3", "X"),
            &SearchFilter {
                folder: Some("folder-1".into()),
                ..Default::default()
            }
        ));
        assert!(matches(
            &item,
            &SearchFilter {
                tag: Some("dev".into()),
                ..Default::default()
            }
        ));
        assert!(!matches(
            &item,
            &SearchFilter {
                tag: Some("ops".into()),
                ..Default::default()
            }
        ));
        assert!(matches(
            &item,
            &SearchFilter {
                account: Some("acc-1".into()),
                ..Default::default()
            }
        ));
        assert!(!matches(
            &item,
            &SearchFilter {
                account: Some("acc-2".into()),
                ..Default::default()
            }
        ));
    }

    #[test]
    fn matches_trash_visibility_toggles() {
        let mut trash = entry("t-1", "被删条目");
        trash.deleted = true;
        let alive = entry("t-2", "存活条目");

        let normal = SearchFilter::default();
        assert!(!matches(&trash, &normal), "非回收站视图应排除已删条目");
        assert!(matches(&alive, &normal), "存活条目不受影响");
        let with_trash = SearchFilter {
            show_trash: true,
            ..Default::default()
        };
        assert!(matches(&trash, &with_trash), "show_trash 时回收站条目参与匹配");
        assert!(matches(&alive, &with_trash), "存活条目仍参与匹配");
    }

    #[test]
    fn filter_items_empty_query_keeps_original_order() {
        let mut items = vec![
            entry("e-1", "甲条目"),
            entry("e-2", "乙条目"),
            entry("e-3", "丙条目"),
        ];
        items[2].favorite = true;

        // 无过滤：全部按原顺序
        assert_eq!(
            result_ids(&filter_items(&items, &SearchFilter::default())),
            ["e-1", "e-2", "e-3"]
        );
        // 纯空白关键词等同无关键词
        let blank = SearchFilter {
            query: "   ".into(),
            ..Default::default()
        };
        assert_eq!(
            result_ids(&filter_items(&items, &blank)),
            ["e-1", "e-2", "e-3"]
        );
        // 过滤条件生效时同样保持原顺序
        let fav_only = SearchFilter {
            favorites_only: true,
            ..Default::default()
        };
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
        assert_eq!(result_ids(&results), ["r0", "r1", "r2", "r3", "r5", "r6", "r4"]);
    }

    #[test]
    fn filter_items_multi_word_query_is_and() {
        let both = entry("m-1", "GitHub"); // "git" 命中 name 前缀，"hub" 命中 name 包含
        let git_only = entry("m-2", "GitLab"); // 只含 "git"
        let hub_only = entry("m-3", "Hub 键盘"); // 只含 "hub"

        let filter = SearchFilter {
            query: "git hub".into(),
            ..Default::default()
        };
        let items = [git_only, both, hub_only];
        let results = filter_items(&items, &filter);
        assert_eq!(result_ids(&results), ["m-1"], "每个词都必须命中（AND 语义）");
    }

    #[test]
    fn filter_items_query_is_case_insensitive() {
        let item = entry("q-1", "github mirror");
        let filter = SearchFilter {
            query: "GITHUB".into(),
            ..Default::default()
        };
        assert_eq!(result_ids(&filter_items(&[item], &filter)), ["q-1"]);
    }

    #[test]
    fn filter_items_kind_and_query_combine() {
        let login = entry("k-1", "GitHub");
        let mut note = entry("k-2", "GitHub 笔记");
        note.kind = ItemKind::Note;
        let filter = SearchFilter {
            query: "git".into(),
            kind: Some(ItemKindTag::Note),
            ..Default::default()
        };
        let items = [login, note];
        let results = filter_items(&items, &filter);
        assert_eq!(result_ids(&results), ["k-2"], "类型过滤与关键词同时生效");
    }

    #[test]
    fn filter_items_trash_toggle_with_query() {
        let mut trash = entry("d-1", "GitHub 回收站");
        trash.deleted = true;
        let alive = entry("d-2", "GitHub 生产");

        let items = vec![trash.clone(), alive.clone()];
        let filter = SearchFilter {
            query: "GitHub".into(),
            ..Default::default()
        };
        // 非回收站视图：只搜存活条目
        assert_eq!(result_ids(&filter_items(&items, &filter)), ["d-2"]);
        // 回收站视图：已删条目也参与（同档位保持原顺序）
        let with_trash = SearchFilter {
            query: "GitHub".into(),
            show_trash: true,
            ..Default::default()
        };
        assert_eq!(result_ids(&filter_items(&items, &with_trash)), ["d-1", "d-2"]);
        // 即使 show_trash == false，显式 is:trash 也应匹配已删条目（不含存活条目）。
        let query_trash = SearchFilter {
            query: "is:trash GitHub".into(),
            show_trash: false,
            ..Default::default()
        };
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
        let q = SearchFilter {
            query: "条目".into(),
            ..Default::default()
        };
        assert_eq!(result_ids(&filter_items(&items, &q)), ["ar-1"]);
        // is:archived：只看归档（含关键词排序路径）。
        let qa = SearchFilter {
            query: "is:archived".into(),
            ..Default::default()
        };
        assert_eq!(result_ids(&filter_items(&items, &qa)), ["ar-2"]);
        // -is:archived：显式排除（与缺省一致）。
        let qn = SearchFilter {
            query: "-is:archived 条目".into(),
            ..Default::default()
        };
        assert_eq!(result_ids(&filter_items(&items, &qn)), ["ar-1"]);
    }
}
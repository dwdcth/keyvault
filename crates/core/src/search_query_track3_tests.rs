//! Wave 10 Track 3（P1-11）回归测试：`-type:` / `-kind:` 否定过滤与矛盾
//! 布尔限定空集。经 `#[path]` 挂载为 `search_query::track3_tests`。

use super::*;
use crate::model::{ItemKind, LoginData, SecretString};
use chrono::Utc;

/// 最小登录条目（可换类型）。
fn entry(id: &str, kind: ItemKind) -> VaultItem {
    let at = Utc::now();
    VaultItem {
        id: id.into(),
        account_id: "acc".into(),
        name: format!("条目 {id}"),
        username: "user".into(),
        password: SecretString::new("irrelevant"),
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
        created_at: at,
        updated_at: at,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
    }
}

/// P1-11：`-type:` / `-kind:` 否定——命中任一否定值即排除；与正向多值
/// 可组合（`type:login -type:note` 语义 = 只要 login）。
#[test]
fn negated_kind_filters_excluded_types() {
    let login = entry("n-1", ItemKind::Login(LoginData::default()));
    let note = entry("n-2", ItemKind::Note);
    let ctx = QueryContext::default();

    let q = parse("-type:login");
    assert_eq!(q.neg_kind, ["login".to_owned()], "否定类型入 neg_kind");
    assert!(!matches_item(&q, &login, &ctx), "登录条目被 -type:login 排除");
    assert!(matches_item(&q, &note, &ctx), "非登录条目保留");

    // 多值否定 = 多类都排除。
    let q = parse("-type:login -kind:note");
    assert!(!matches_item(&q, &login, &ctx));
    assert!(!matches_item(&q, &note, &ctx));
    let card = entry("n-3", ItemKind::Card(Default::default()));
    assert!(matches_item(&q, &card, &ctx), "未列出的类型保留");

    // 中文标签同样参与否定。
    let q = parse("-type:笔记");
    assert!(!matches_item(&q, &note, &ctx), "中文标签否定生效");

    // 正向 + 否定组合：正向 OR 中再抠掉否定项。
    let q = parse("type:login type:note -type:note");
    assert!(!matches_item(&q, &note, &ctx), "正向集合中被否定项抠掉");
    assert!(matches_item(&q, &login, &ctx));

    // 同一查询先 type 后 -type：正向单值 + 否定同值 → 空集语义（对任何条目 false）。
    let q = parse("type:login -type:login");
    assert!(!matches_item(&q, &login, &ctx));
    assert!(!matches_item(&q, &note, &ctx), "类型不匹配正向也排除");
}

/// P1-11：矛盾布尔限定（`is:x -is:x`）→ 解析标记 + 匹配恒空。
#[test]
fn contradictory_boolean_qualifiers_yield_empty_set() {
    let ctx = QueryContext::default();
    let login = entry("c-1", ItemKind::Login(LoginData::default()));

    for query in [
        "is:archived -is:archived",
        "-is:fav is:fav",
        "has:totp -has:totp",
        "-has:attachment has:attachment",
        "is:trash -is:trash",
        "is:reprompt -is:reprompt",
    ] {
        let q = parse(query);
        assert!(q.contradiction, "{query} 必须解析出矛盾标记");
        assert!(has_limiters(&q), "{query} 必须仍走限定词过滤路径");
        assert!(!matches_item(&q, &login, &ctx), "{query} 矛盾查询恒空集");
    }

    // 非矛盾（重复同向 / 不同维度）不受影响。
    let q = parse("is:archived is:archived");
    assert!(!q.contradiction);
    let q = parse("is:fav -is:trash");
    assert!(!q.contradiction);
    // 一致的重复限定仍可命中（归档条目 + is:archived is:archived）。
    let mut archived = entry("c-2", ItemKind::Note);
    archived.archived_at = Some(Utc::now());
    let q = parse("is:archived is:archived");
    assert!(matches_item(&q, &archived, &ctx));
}

//! 密码库列表排序（Wave 10 Track B P1-9）：`SortKey`（名称 / 更新 / 创建 /
//! 用户名 / 网址 / 密码强度）+ 升降序切换；默认 `Updated + 降序` 与
//! `app.rs::filtered_item_ids` 的既有排序完全一致（视图层在过滤结果之上
//! 重排，不触碰 app 缓存语义）。
//!
//! 密码强度复用 `generator::zxcvbn_score`（0-4）；按条目 ID 惰性计算并经
//! 调用方传入的缓存复用，纯重绘帧零 zxcvbn 开销。

use std::collections::HashMap;

use keyvault_core::model::{Vault, VaultItem};

/// 排序键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum SortKey {
    /// 名称（大小写不敏感）。
    Name,
    /// 更新时间（默认）。
    #[default]
    Updated,
    /// 创建时间。
    Created,
    /// 用户名。
    Username,
    /// 主网址。
    Url,
    /// 密码强度（zxcvbn 0-4；升序 = 弱在前）。
    Strength,
}

impl SortKey {
    /// 下拉选项。
    pub(super) const OPTS: [(Self, &'static str); 6] = [
        (Self::Name, "名称"),
        (Self::Updated, "更新时间"),
        (Self::Created, "创建时间"),
        (Self::Username, "用户名"),
        (Self::Url, "网址"),
        (Self::Strength, "密码强度"),
    ];

    /// 持久化键（过滤方案 JSON 用；未知回退 Updated）。
    pub(super) fn parse(key: &str) -> Self {
        Self::OPTS
            .iter()
            .find(|(k, _)| key == sort_key_str(*k))
            .map(|(k, _)| *k)
            .unwrap_or_default()
    }

    /// 持久化键文本。
    pub(super) fn key(self) -> &'static str {
        sort_key_str(self)
    }
}

fn sort_key_str(key: SortKey) -> &'static str {
    match key {
        SortKey::Name => "name",
        SortKey::Updated => "updated",
        SortKey::Created => "created",
        SortKey::Username => "username",
        SortKey::Url => "url",
        SortKey::Strength => "strength",
    }
}

/// 单条目的排序取值（同键同变体，派生 Ord 直接可用）。
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum SortVal {
    /// 文本（已小写归一）。
    Text(String),
    /// 时间戳（微秒）。
    Time(i64),
    /// 数值（强度 0-4）。
    Num(u8),
}

/// 排序取值 + 同值并列的名称 / ID 决胜。
fn sort_tuple(
    item: &VaultItem,
    key: SortKey,
    strength: u8,
) -> (SortVal, String, String) {
    let val = match key {
        SortKey::Name => SortVal::Text(item.name.trim().to_lowercase()),
        SortKey::Updated => SortVal::Time(item.updated_at.timestamp_micros()),
        SortKey::Created => SortVal::Time(item.created_at.timestamp_micros()),
        SortKey::Username => SortVal::Text(item.username.trim().to_lowercase()),
        SortKey::Url => SortVal::Text(
            item.primary_url().unwrap_or_default().trim().to_lowercase().to_owned(),
        ),
        SortKey::Strength => SortVal::Num(strength),
    };
    (val, item.name.trim().to_lowercase(), item.id.clone())
}

/// 就地排序条目 ID 序列（`by_id` 为渲染层索引；强度按需计算入 `strength`）。
pub(super) fn sort_ids(
    _vault: &Vault,
    by_id: &HashMap<&str, &VaultItem>,
    ids: &mut Vec<String>,
    key: SortKey,
    desc: bool,
    strength: &mut HashMap<String, u8>,
) {
    let mut keyed: Vec<((SortVal, String, String), String)> = ids
        .iter()
        .map(|id| {
            let item = by_id.get(id.as_str()).copied();
            let score = match (key, item) {
                (SortKey::Strength, Some(it)) => *strength
                    .entry(it.id.clone())
                    .or_insert_with(|| keyvault_core::generator::zxcvbn_score(it.password.as_str())),
                _ => 0,
            };
            let tuple = match item {
                Some(it) => sort_tuple(it, key, score),
                // 索引缺项（同帧删除）沉底。
                None => (
                    SortVal::Num(u8::MAX),
                    String::new(),
                    id.clone(),
                ),
            };
            (tuple, id.clone())
        })
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0));
    if desc {
        keyed.reverse();
    }
    ids.clear();
    ids.extend(keyed.into_iter().map(|(_, id)| id));
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{ItemKind, LoginData, SecretString};
    use chrono::Utc;

    fn item(id: &str, name: &str, updated: i64, username: &str, url: &str, pw: &str) -> VaultItem {
        let mut it = VaultItem {
            id: id.to_owned(),
            account_id: "a".to_owned(),
            name: name.to_owned(),
            username: username.to_owned(),
            password: SecretString::new(pw),
            urls: if url.is_empty() { vec![] } else { vec![url.to_owned()] },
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
        };
        it.updated_at = chrono::DateTime::from_timestamp(updated, 0).unwrap();
        it.created_at = chrono::DateTime::from_timestamp(updated - 1000, 0).unwrap();
        it
    }

    fn idx(items: &[VaultItem]) -> HashMap<&str, &VaultItem> {
        items.iter().map(|i| (i.id.as_str(), i)).collect()
    }

    #[test]
    fn default_matches_app_order() {
        let items = vec![
            item("b", "Beta", 1000, "u2", "https://b.com", "x"),
            item("a", "Alpha", 2000, "u1", "https://a.com", "x"),
            item("c", "Gamma", 3000, "u3", "", "x"),
        ];
        let by_id = idx(&items);
        let mut ids: Vec<String> = items.iter().map(|i| i.id.clone()).collect();
        let mut strength = HashMap::new();
        sort_ids(&Vault::default(), &by_id, &mut ids, SortKey::Updated, true, &mut strength);
        assert_eq!(ids, ["c", "a", "b"], "更新时间降序 = app.rs 默认");
    }

    #[test]
    fn name_and_direction() {
        let items = vec![
            item("1", "banana", 1, "", "", "x"),
            item("2", "Apple", 2, "", "", "x"),
            item("3", "cherry", 3, "", "", "x"),
        ];
        let by_id = idx(&items);
        let mut ids: Vec<String> = vec!["1".into(), "2".into(), "3".into()];
        let mut strength = HashMap::new();
        sort_ids(&Vault::default(), &by_id, &mut ids, SortKey::Name, false, &mut strength);
        assert_eq!(ids, ["2", "1", "3"], "名称升序且大小写不敏感");
        sort_ids(&Vault::default(), &by_id, &mut ids, SortKey::Name, true, &mut strength);
        assert_eq!(ids, ["3", "1", "2"], "降序整体反转");
    }

    #[test]
    fn strength_ascending_weak_first_and_cached() {
        let items = vec![
            item("weak", "W", 1, "", "", "123"),
            item("strong", "S", 2, "", "", "correct horse battery staple 42!"),
        ];
        let by_id = idx(&items);
        let mut ids: Vec<String> = vec!["weak".into(), "strong".into()];
        let mut strength = HashMap::new();
        sort_ids(&Vault::default(), &by_id, &mut ids, SortKey::Strength, false, &mut strength);
        assert_eq!(ids.first().map(String::as_str), Some("weak"), "弱密码在前");
        assert_eq!(strength.len(), 2, "两条强度均已入缓存");
        // 二次排序命中缓存（值不变）。
        sort_ids(&Vault::default(), &by_id, &mut ids, SortKey::Strength, false, &mut strength);
        assert_eq!(ids.first().map(String::as_str), Some("weak"));
    }

    #[test]
    fn key_parse_roundtrip() {
        for (k, _) in SortKey::OPTS {
            assert_eq!(SortKey::parse(k.key()), k);
        }
        assert_eq!(SortKey::parse("nonsense"), SortKey::Updated);
        assert_eq!(SortKey::parse("name"), SortKey::Name);
    }
}

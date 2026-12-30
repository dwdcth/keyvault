//! Auto-Type 条目级元数据与窗口通配符关联规则（无模型 schema 破坏）。
//!
//! 沿用 `url_match::MODE_FIELD` 与 `autotype_ui::SEQUENCE_FIELD` 先例，将 Auto-Type
//! 条目级元数据存放在自定义字段中，并在 KDBX4 导入导出时双向映射 `<AutoType>`：
//! - `auto-type-sequence`：默认自动输入序列；
//! - `auto-type-disabled`：`"true"` 表示禁用该条目的自动输入；
//! - `auto-type-associations`：JSON 数组 `[{ "window": "*GitHub*", "sequence": "..." }]`。

use serde::{Deserialize, Serialize};

use crate::model::{CustomField, FieldKind, SecretString, VaultItem};

/// 条目级默认自动输入序列字段名。
pub const SEQUENCE_FIELD: &str = "auto-type-sequence";
/// 条目级禁用标志字段名（值为 `"true"` 时禁用）。
pub const DISABLED_FIELD: &str = "auto-type-disabled";
/// 条目级窗口通配符关联规则字段名（JSON 数组）。
pub const ASSOCIATIONS_FIELD: &str = "auto-type-associations";

/// 单条窗口通配符关联规则（兼容 KDBX4 `AutoTypeAssociation`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoTypeAssociation {
    /// 窗口标题 / app_id / app_name 通配符（支持 `*` 与 `?`，大小写不敏感）。
    pub window: String,
    /// 命中该规则时使用的序列；空串表示回退条目默认序列。
    #[serde(default)]
    pub sequence: String,
}

/// 是否为内部 Auto-Type 元数据字段（普通自定义字段编辑区与 KDBX `<String>` 应跳过）。
pub fn is_metadata_field(label: &str) -> bool {
    matches!(label, SEQUENCE_FIELD | DISABLED_FIELD | ASSOCIATIONS_FIELD)
}

/// 该条目是否启用自动输入（缺省启用）。
pub fn is_enabled(item: &VaultItem) -> bool {
    is_enabled_in_fields(&item.fields)
}

/// 从字段列表中读取自动输入启用状态。
pub fn is_enabled_in_fields(fields: &[CustomField]) -> bool {
    !fields
        .iter()
        .find(|f| f.label == DISABLED_FIELD)
        .is_some_and(|f| {
            let v = f.value.as_str().trim();
            v.eq_ignore_ascii_case("true") || v == "1"
        })
}

/// 写入条目级启用/禁用状态（启用时移除字段，保持字段表干净）。
pub fn set_enabled(item: &mut VaultItem, enabled: bool) {
    if enabled {
        item.fields.retain(|f| f.label != DISABLED_FIELD);
    } else {
        upsert_meta_field(&mut item.fields, DISABLED_FIELD, "true");
    }
}

/// 读取条目级自定义默认序列（空串视同未设置）。
pub fn item_sequence(item: &VaultItem) -> Option<String> {
    item.fields
        .iter()
        .find(|f| f.label == SEQUENCE_FIELD)
        .map(|f| f.value.as_str().trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// 写入或移除条目级自定义默认序列。
pub fn set_sequence(item: &mut VaultItem, seq: Option<&str>) {
    match seq.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => upsert_meta_field(&mut item.fields, SEQUENCE_FIELD, s),
        None => item.fields.retain(|f| f.label != SEQUENCE_FIELD),
    }
}

/// 读取条目级窗口通配符关联规则（解析失败或空数组返回空 Vec）。
pub fn associations(item: &VaultItem) -> Vec<AutoTypeAssociation> {
    associations_from_str(
        item.fields
            .iter()
            .find(|f| f.label == ASSOCIATIONS_FIELD)
            .map(|f| f.value.as_str())
            .unwrap_or(""),
    )
}

/// 解析关联规则 JSON 字符串（过滤空 window）。
pub fn associations_from_str(raw: &str) -> Vec<AutoTypeAssociation> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    serde_json::from_str::<Vec<AutoTypeAssociation>>(trimmed)
        .unwrap_or_default()
        .into_iter()
        .filter(|a| !a.window.trim().is_empty())
        .map(|a| AutoTypeAssociation {
            window: a.window.trim().to_owned(),
            sequence: a.sequence.trim().to_owned(),
        })
        .collect()
}

/// 写入或清空条目级窗口通配符关联规则。
pub fn set_associations(item: &mut VaultItem, list: &[AutoTypeAssociation]) {
    let clean: Vec<AutoTypeAssociation> = list
        .iter()
        .filter(|a| !a.window.trim().is_empty())
        .map(|a| AutoTypeAssociation {
            window: a.window.trim().to_owned(),
            sequence: a.sequence.trim().to_owned(),
        })
        .collect();
    if clean.is_empty() {
        item.fields.retain(|f| f.label != ASSOCIATIONS_FIELD);
    } else if let Ok(json) = serde_json::to_string(&clean) {
        upsert_meta_field(&mut item.fields, ASSOCIATIONS_FIELD, &json);
    }
}

/// 写入或更新明文元字段。
pub fn upsert_meta_field(fields: &mut Vec<CustomField>, label: &str, value: &str) {
    if let Some(f) = fields.iter_mut().find(|f| f.label == label) {
        f.value = SecretString::new(value);
        f.kind = FieldKind::Text;
        f.hidden = false;
    } else {
        fields.push(CustomField {
            label: label.to_owned(),
            value: SecretString::new(value),
            hidden: false,
            kind: FieldKind::Text,
        });
    }
}

/// 大小写不敏感的迭代式通配符匹配（支持 `*` 任意子串与 `?` 单字符，零递归防爆栈）。
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().flat_map(char::to_lowercase).collect();
    let txt: Vec<char> = text.chars().flat_map(char::to_lowercase).collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

/// 判断单条通配符规则是否命中目标窗口（标题 / app_id / app_name 任一匹配即可）。
pub fn pattern_matches_target(
    pattern: &str,
    window_title: &str,
    app_id: &str,
    app_name: &str,
) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    (!window_title.trim().is_empty() && wildcard_match(pat, window_title))
        || (!app_id.trim().is_empty() && wildcard_match(pat, app_id))
        || (!app_name.trim().is_empty() && wildcard_match(pat, app_name))
}

/// 在条目的关联规则中查找首个命中目标窗口的规则（优先返回最具体规则：无通配符字符越多越好）。
pub fn matching_association(
    item: &VaultItem,
    window_title: &str,
    app_id: &str,
    app_name: &str,
) -> Option<AutoTypeAssociation> {
    if !is_enabled(item) {
        return None;
    }
    associations(item)
        .into_iter()
        .filter(|a| pattern_matches_target(&a.window, window_title, app_id, app_name))
        .max_by_key(|a| {
            a.window
                .chars()
                .filter(|c| *c != '*' && *c != '?')
                .count()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_item() -> VaultItem {
        crate::model::VaultItem {
            id: "1".into(),
            account_id: "a".into(),
            name: "Demo".into(),
            username: "u".into(),
            password: SecretString::new("p"),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: crate::model::ItemKind::Note,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: vec![],
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    #[test]
    fn wildcard_match_handles_stars_questions_and_unicode() {
        assert!(wildcard_match("*GitHub*", "Sign in to github.com — Firefox"));
        assert!(wildcard_match("org.mozilla.fire??x", "org.mozilla.firefox"));
        assert!(wildcard_match("*招商银行*", "个人网银 - 招商银行"));
        assert!(!wildcard_match("*GitLab*", "GitHub Login"));
        assert!(!wildcard_match("abc", "ab"));
    }

    #[test]
    fn enabled_and_associations_roundtrip() {
        let mut item = empty_item();
        assert!(is_enabled(&item));
        set_enabled(&mut item, false);
        assert!(!is_enabled(&item));
        assert!(matching_association(&item, "GitHub", "", "").is_none());

        set_enabled(&mut item, true);
        set_sequence(&mut item, Some("{USERNAME}{TAB}{PASSWORD}"));
        set_associations(
            &mut item,
            &[
                AutoTypeAssociation {
                    window: "*GitHub*".into(),
                    sequence: "{USERNAME}{TAB}{PASSWORD}{TAB}{TOTP}{ENTER}".into(),
                },
                AutoTypeAssociation {
                    window: "Sign in to GitHub*".into(),
                    sequence: "{PASSWORD}{ENTER}".into(),
                },
            ],
        );
        let hit = matching_association(&item, "Sign in to GitHub — Chrome", "", "").unwrap();
        assert_eq!(hit.sequence, "{PASSWORD}{ENTER}");
        assert_eq!(item_sequence(&item).as_deref(), Some("{USERNAME}{TAB}{PASSWORD}"));
        assert!(is_metadata_field(SEQUENCE_FIELD));
        assert!(is_metadata_field(DISABLED_FIELD));
        assert!(is_metadata_field(ASSOCIATIONS_FIELD));
    }
}

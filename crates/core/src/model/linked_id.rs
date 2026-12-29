//! Bitwarden 官方 27 个 `LinkedIdType` 枚举表、旧本地兼容别名与字段值解析。
//!
//! - Login：`100` Username / `101` Password
//! - Card：`300..=305`
//! - Identity：`400..=418`
//! - 兼容旧本地别名：`1` → `100`、`2` → `101`、`3` → 主 URL（`"URI"`）。
//!
//! 下游经 `model::linked_id::*` 或 `model::*` 访问。

use super::{IdentityData, ItemKind, ItemKindTag, VaultItem};

/// Login 类型可选关联目标（2 个）。
pub const LOGIN_LINKED_TARGETS: [(u32, &str); 2] = [(100, "用户名"), (101, "密码")];

/// Card 类型可选关联目标（6 个）。
pub const CARD_LINKED_TARGETS: [(u32, &str); 6] = [
    (300, "持卡人"),
    (301, "过期月"),
    (302, "过期年"),
    (303, "安全码"),
    (304, "卡品牌"),
    (305, "卡号"),
];

/// Identity 类型可选关联目标（19 个）。
pub const IDENTITY_LINKED_TARGETS: [(u32, &str); 19] = [
    (400, "称谓"),
    (401, "中间名"),
    (402, "地址1"),
    (403, "地址2"),
    (404, "地址3"),
    (405, "城市"),
    (406, "省/州"),
    (407, "邮编"),
    (408, "国家/地区"),
    (409, "公司"),
    (410, "邮箱"),
    (411, "电话"),
    (412, "社保/证件号"),
    (413, "用户名"),
    (414, "护照号"),
    (415, "驾照号"),
    (416, "名"),
    (417, "姓"),
    (418, "全名"),
];

/// 其余条目类型的兜底关联目标（Login 用户名/密码 + 旧本地 URI 别名）。
const OTHER_LINKED_TARGETS: [(u32, &str); 3] = [(100, "用户名"), (101, "密码"), (3, "URI")];

/// 全部 27 个官方 Bitwarden `LinkedIdType`。
const ALL_LINKED_TARGETS: [(u32, &str); 27] = [
    (100, "用户名"),
    (101, "密码"),
    (300, "持卡人"),
    (301, "过期月"),
    (302, "过期年"),
    (303, "安全码"),
    (304, "卡品牌"),
    (305, "卡号"),
    (400, "称谓"),
    (401, "中间名"),
    (402, "地址1"),
    (403, "地址2"),
    (404, "地址3"),
    (405, "城市"),
    (406, "省/州"),
    (407, "邮编"),
    (408, "国家/地区"),
    (409, "公司"),
    (410, "邮箱"),
    (411, "电话"),
    (412, "社保/证件号"),
    (413, "用户名"),
    (414, "护照号"),
    (415, "驾照号"),
    (416, "名"),
    (417, "姓"),
    (418, "全名"),
];

/// 归一旧本地 `LinkedId` 别名：`1` → `100`、`2` → `101`，其余原样返回。
pub const fn normalize_linked_id(id: u32) -> u32 {
    match id {
        1 => 100,
        2 => 101,
        other => other,
    }
}

/// `LinkedId` 中文显示名（兼容旧别名 `1`/`2`/`3`）。
pub const fn linked_id_label(id: u32) -> &'static str {
    match normalize_linked_id(id) {
        100 => "用户名",
        101 => "密码",
        3 => "URI",
        300 => "持卡人",
        301 => "过期月",
        302 => "过期年",
        303 => "安全码",
        304 => "卡品牌",
        305 => "卡号",
        400 => "称谓",
        401 => "中间名",
        402 => "地址1",
        403 => "地址2",
        404 => "地址3",
        405 => "城市",
        406 => "省/州",
        407 => "邮编",
        408 => "国家/地区",
        409 => "公司",
        410 => "邮箱",
        411 => "电话",
        412 => "社保/证件号",
        413 => "用户名",
        414 => "护照号",
        415 => "驾照号",
        416 => "名",
        417 => "姓",
        418 => "全名",
        _ => "未知目标",
    }
}

/// 按 [`ItemKindTag`] 返回适用的关联目标列表。
pub const fn linked_targets_for_tag(tag: ItemKindTag) -> &'static [(u32, &'static str)] {
    match tag {
        ItemKindTag::Login => &LOGIN_LINKED_TARGETS,
        ItemKindTag::Card => &CARD_LINKED_TARGETS,
        ItemKindTag::Identity => &IDENTITY_LINKED_TARGETS,
        _ => &OTHER_LINKED_TARGETS,
    }
}

/// 按 [`ItemKind`] 返回适用的关联目标列表。
pub fn linked_targets_for_kind(kind: &ItemKind) -> &'static [(u32, &'static str)] {
    linked_targets_for_tag(kind.tag())
}

/// 返回全部 27 个官方 Bitwarden `LinkedIdType`。
pub const fn all_linked_targets() -> &'static [(u32, &'static str)] {
    &ALL_LINKED_TARGETS
}

/// 解析关联字段的目标标签、当前值与是否属于机密字段。
///
/// 机密目标：`101` 密码（含旧别名 `2`）、`303` 安全码、`305` 卡号、
/// `412` 社保/证件号、`414` 护照号、`415` 驾照号。
pub fn resolve_linked_field(item: &VaultItem, id: u32) -> (&'static str, String, bool) {
    let norm = normalize_linked_id(id);
    let label = linked_id_label(norm);
    let is_secret = matches!(norm, 101 | 303 | 305 | 412 | 414 | 415);
    let value = match norm {
        100 => item.username.clone(),
        101 => item.password.as_str().to_owned(),
        3 => item.primary_url().unwrap_or_default().to_owned(),
        300..=305 => match &item.kind {
            ItemKind::Card(d) => match norm {
                300 => d.cardholder.clone(),
                301 => d.expiry_month.clone(),
                302 => d.expiry_year.clone(),
                303 => d.cvv.as_str().to_owned(),
                304 => d.brand.clone(),
                305 => d.number.as_str().to_owned(),
                _ => String::new(),
            },
            _ => String::new(),
        },
        400..=418 => match &item.kind {
            ItemKind::Identity(d) => resolve_identity(d, norm),
            _ => String::new(),
        },
        _ => String::new(),
    };
    (label, value, is_secret)
}

/// 从 [`IdentityData`] 提取指定 `LinkedId` 的值。
fn resolve_identity(d: &IdentityData, norm: u32) -> String {
    match norm {
        400 => d.title.clone(),
        401 => d.middle_name.clone(),
        402 => {
            if !d.address1.is_empty() {
                d.address1.clone()
            } else {
                d.address.clone()
            }
        }
        403 => d.address2.clone(),
        404 => d.address3.clone(),
        405 => d.city.clone(),
        406 => d.state.clone(),
        407 => d.postal_code.clone(),
        408 => d.country.clone(),
        409 => d.company.clone(),
        410 => d.email.clone(),
        411 => d.phone.clone(),
        412 => {
            if !d.ssn.is_empty() {
                d.ssn.as_str().to_owned()
            } else {
                d.document.clone()
            }
        }
        413 => d.username.clone(),
        414 => d.passport_number.as_str().to_owned(),
        415 => d.license_number.as_str().to_owned(),
        416 => derive_first_name(&d.full_name, &d.last_name),
        417 => d.last_name.clone(),
        418 => d.full_name.clone(),
        _ => String::new(),
    }
}

/// 由 `full_name` 与 `last_name` 推回名（FirstName，ID `416`）。
fn derive_first_name(full_name: &str, last_name: &str) -> String {
    if last_name.is_empty() {
        return full_name.to_owned();
    }
    full_name
        .strip_suffix(last_name)
        .map_or_else(|| full_name.to_owned(), |prefix| prefix.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::Utc;

    use super::*;
    use crate::model::{CardData, LoginData, SecretString};

    fn make_item(kind: ItemKind) -> VaultItem {
        let now = Utc::now();
        VaultItem {
            id: "id-1".to_owned(),
            account_id: "acct-1".to_owned(),
            name: "测试条目".to_owned(),
            username: "alice".to_owned(),
            password: SecretString::new("s3cr3t"),
            urls: vec!["https://example.com".to_owned()],
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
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
            uri_match_modes: BTreeMap::new(),
            custom_icon: None,
        }
    }

    #[test]
    fn all_27_official_targets_unique_and_labeled() {
        let all = all_linked_targets();
        assert_eq!(all.len(), 27);
        assert_eq!(linked_targets_for_kind(&ItemKind::Login(LoginData::default())).len(), 2);
        assert_eq!(linked_targets_for_kind(&ItemKind::Card(CardData::default())).len(), 6);
        assert_eq!(
            linked_targets_for_kind(&ItemKind::Identity(IdentityData::default())).len(),
            19
        );
        assert_eq!(linked_targets_for_kind(&ItemKind::Note), OTHER_LINKED_TARGETS.as_slice());

        let mut seen = std::collections::BTreeSet::new();
        for &(id, label) in all {
            assert!(seen.insert(id), "重复 ID: {id}");
            assert_eq!(linked_id_label(id), label);
            assert_ne!(label, "未知目标");
        }
        assert_eq!(linked_id_label(999), "未知目标");
    }

    #[test]
    fn normalize_and_legacy_aliases() {
        assert_eq!(normalize_linked_id(1), 100);
        assert_eq!(normalize_linked_id(2), 101);
        assert_eq!(normalize_linked_id(3), 3);
        assert_eq!(normalize_linked_id(305), 305);

        let item = make_item(ItemKind::Login(LoginData::default()));
        assert_eq!(resolve_linked_field(&item, 1), ("用户名", "alice".to_owned(), false));
        assert_eq!(resolve_linked_field(&item, 2), ("密码", "s3cr3t".to_owned(), true));
        assert_eq!(
            resolve_linked_field(&item, 3),
            ("URI", "https://example.com".to_owned(), false)
        );
        assert_eq!(resolve_linked_field(&item, 100), ("用户名", "alice".to_owned(), false));
        assert_eq!(resolve_linked_field(&item, 101), ("密码", "s3cr3t".to_owned(), true));
    }

    #[test]
    fn resolve_card_all_fields_and_secret_flags() {
        let item = make_item(ItemKind::Card(CardData {
            cardholder: "Alice".to_owned(),
            number: SecretString::new("4111-1111"),
            brand: "Visa".to_owned(),
            expiry_month: "12".to_owned(),
            expiry_year: "2030".to_owned(),
            cvv: SecretString::new("123"),
            from_month: String::new(),
            from_year: String::new(),
        }));
        let cases = [
            (300, "持卡人", "Alice", false),
            (301, "过期月", "12", false),
            (302, "过期年", "2030", false),
            (303, "安全码", "123", true),
            (304, "卡品牌", "Visa", false),
            (305, "卡号", "4111-1111", true),
        ];
        for (id, label, val, secret) in cases {
            assert_eq!(resolve_linked_field(&item, id), (label, val.to_owned(), secret));
        }
        // 跨类型字段返回空值但保留机密标志。
        let login = make_item(ItemKind::Login(LoginData::default()));
        assert_eq!(resolve_linked_field(&login, 305), ("卡号", String::new(), true));
    }

    #[test]
    fn resolve_identity_all_19_fields_and_secret_flags() {
        let item = make_item(ItemKind::Identity(IdentityData {
            full_name: "Jane Doe".to_owned(),
            email: "jane@example.com".to_owned(),
            phone: "555-0100".to_owned(),
            address: "fallback-addr".to_owned(),
            document: "DOC-001".to_owned(),
            title: "Ms.".to_owned(),
            middle_name: "M.".to_owned(),
            last_name: "Doe".to_owned(),
            company: "Acme".to_owned(),
            ssn: SecretString::new("123-45-6789"),
            username: "janedoe".to_owned(),
            passport_number: SecretString::new("P123456"),
            license_number: SecretString::new("L987654"),
            address1: "Line 1".to_owned(),
            address2: "Line 2".to_owned(),
            address3: "Line 3".to_owned(),
            city: "Shanghai".to_owned(),
            state: "SH".to_owned(),
            postal_code: "200000".to_owned(),
            country: "CN".to_owned(),
        }));
        let cases = [
            (400, "称谓", "Ms.", false),
            (401, "中间名", "M.", false),
            (402, "地址1", "Line 1", false),
            (403, "地址2", "Line 2", false),
            (404, "地址3", "Line 3", false),
            (405, "城市", "Shanghai", false),
            (406, "省/州", "SH", false),
            (407, "邮编", "200000", false),
            (408, "国家/地区", "CN", false),
            (409, "公司", "Acme", false),
            (410, "邮箱", "jane@example.com", false),
            (411, "电话", "555-0100", false),
            (412, "社保/证件号", "123-45-6789", true),
            (413, "用户名", "janedoe", false),
            (414, "护照号", "P123456", true),
            (415, "驾照号", "L987654", true),
            (416, "名", "Jane", false),
            (417, "姓", "Doe", false),
            (418, "全名", "Jane Doe", false),
        ];
        for (id, label, val, secret) in cases {
            assert_eq!(resolve_linked_field(&item, id), (label, val.to_owned(), secret));
        }

        // 兜底：address1 为空时回落 address；ssn 为空时回落 document；无 last_name 时 416 返回 full_name。
        let fallback = make_item(ItemKind::Identity(IdentityData {
            full_name: "Alice".to_owned(),
            address: "旧地址".to_owned(),
            document: "ID-999".to_owned(),
            ..IdentityData::default()
        }));
        assert_eq!(resolve_linked_field(&fallback, 402), ("地址1", "旧地址".to_owned(), false));
        assert_eq!(
            resolve_linked_field(&fallback, 412),
            ("社保/证件号", "ID-999".to_owned(), true)
        );
        assert_eq!(resolve_linked_field(&fallback, 416), ("名", "Alice".to_owned(), false));
    }
}

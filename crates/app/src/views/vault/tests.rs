//! 密码库主页过滤 / narrowing / 签名单元测试（自 `mod.rs` 拆出，守 800 行红线）。

use std::collections::HashMap;

use super::*;
use crate::app::Tab;

/// 标签 narrowing 与 core `filter_items_named` 全量参考结果逐 ID 相等
/// （顺序继承 app.rs tie-break：更新时间倒序 → 名称倒序）。
#[test]
fn pickers_narrowing_matches_core_filter_and_order() {
    let app = crate::visual_tests::make_demo_app(Tab::Vault, false);
    let vault = app.vault.as_ref().expect("演示保险库");
    let tag = vault
        .items
        .iter()
        .flat_map(|i| i.tags.iter())
        .next()
        .map(|t| t.to_owned())
        .expect("演示库含标签");
    let by_id: HashMap<&str, &VaultItem> =
        vault.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let pickers = VaultFilters {
        tag: tag.clone(),
        ..Default::default()
    };
    let narrowed = filtered_with_pickers(&app, vault, &pickers, &by_id);

    // 全量参考：core 语义 + 回收站收窄 + app.rs 同款排序。
    let filter = keyvault_core::search::SearchFilter {
        tag: Some(tag.clone()),
        ..app.search_filter()
    };
    let mut hits: Vec<&VaultItem> = keyvault_core::search::filter_items_named(vault, &filter);
    hits.retain(|item| !item.deleted);
    hits.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| b.name.cmp(&a.name))
    });
    let expected: Vec<String> = hits.iter().map(|i| i.id.clone()).collect();
    assert_eq!(narrowed, expected, "narrowing 结果须与全量参考一致");
}

/// 保险库签名：回收站切换 / 条目更新 / 删条目任一都推进签名。
#[test]
fn vault_stamp_advances_on_mutations() {
    let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
    let base = app.vault.as_ref().map(vault_stamp).unwrap();
    // 回收站切换（条目数不变）。
    let id = app.vault.as_ref().unwrap().items[0].id.clone();
    app.item_mut(&id).unwrap().deleted = true;
    let trashed = app.vault.as_ref().map(vault_stamp).unwrap();
    assert_ne!(base, trashed, "回收站切换必须推进签名");
    // 条目更新（updated_at 推进）。
    app.item_mut(&id).unwrap().updated_at = chrono::Utc::now();
    let updated = app.vault.as_ref().map(vault_stamp).unwrap();
    assert_ne!(trashed, updated, "条目更新必须推进签名");
}

#[test]
fn pickers_filter_totp_and_passkey_only() {
    let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
    let pk = keyvault_core::passkeys::generate(
        keyvault_core::passkeys::PasskeyAlg::Es256,
        "github.com",
        "alice",
        "Alice",
        vec![1, 2],
    )
    .expect("generate passkey");
    app.vault.as_mut().expect("vault").passkeys.push(pk);

    let vault = app.vault.as_ref().expect("演示保险库");
    let by_id: HashMap<&str, &VaultItem> =
        vault.items.iter().map(|i| (i.id.as_str(), i)).collect();
    let totp_ids = filtered_with_pickers(
        &app,
        vault,
        &VaultFilters {
            totp_only: true,
            ..Default::default()
        },
        &by_id,
    );
    assert!(!totp_ids.is_empty());
    assert!(totp_ids.iter().all(|id| by_id[id.as_str()].has_totp()));

    let pk_ids = filtered_with_pickers(
        &app,
        vault,
        &VaultFilters {
            passkey_only: true,
            ..Default::default()
        },
        &by_id,
    );
    assert!(!pk_ids.is_empty(), "应命中 URL 匹配 github.com 的条目");
    assert!(
        pk_ids
            .iter()
            .all(|id| item_has_passkey(vault, by_id[id.as_str()]))
    );
}

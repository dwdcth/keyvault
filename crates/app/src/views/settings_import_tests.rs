//! `settings_import` 的内联测试（经 `#[path]` 挂载；`use super::*` 语义不变）。

use super::*;

/// P1-6 回归：`vault_from_arc` 独占时零拷贝取回、共享时克隆；
/// `RestoreDraft` 缺省全空且纪元为 0。
#[test]
fn restore_draft_arc_and_defaults() {
    let draft = RestoreDraft::default();
    assert_eq!(draft.epoch, 0);
    assert!(draft.password.is_empty() && draft.new_password.is_empty());
    assert!(matches!(draft.stage, RestoreStage::Idle));

    let vault = Vault::default();
    let arc = Arc::new(vault.clone());
    let shared = arc.clone();
    let unwrapped = vault_from_arc(arc);
    assert_eq!(unwrapped, vault);
    // 仍有共享引用时克隆取回（原 Arc 存活）。
    let cloned = vault_from_arc(shared.clone());
    assert_eq!(cloned, vault);
    assert_eq!(shared.items.len(), 0, "原 Arc 仍可用");
}

/// P1-6 回归：Unix 上导出的 CSV 权限必须收紧到 0o600。
#[test]
#[cfg(unix)]
fn exported_csv_permissions_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Settings, false);
    let dir = tempfile::tempdir().expect("tempdir");
    let target = dir.path().join("logins.csv");
    // make_demo_app 的演示库含登录条目；直接调用导出并检查权限位。
    csv::export_csv_to(&mut app, &target);
    assert!(target.is_file(), "CSV 必须已写出");
    let mode = std::fs::metadata(&target).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "明文 CSV 权限必须 0o600（当前 {mode:o}）");
}

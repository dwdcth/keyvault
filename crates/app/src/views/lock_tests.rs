//! 锁定页纯逻辑单元测试（自 `lock.rs` 拆出，守 800 行红线）。

use super::*;
use crate::app::Tab;
use crate::visual_tests::make_demo_app;

#[test]
fn ensure_kvlt_ext_appends_only_when_missing() {
    assert_eq!(
        ensure_kvlt_ext(PathBuf::from("/tmp/work")),
        PathBuf::from("/tmp/work.kvlt")
    );
    assert_eq!(
        ensure_kvlt_ext(PathBuf::from("/tmp/work.kvlt")),
        PathBuf::from("/tmp/work.kvlt")
    );
    assert_eq!(
        ensure_kvlt_ext(PathBuf::from("/tmp/custom.db")),
        PathBuf::from("/tmp/custom.db")
    );
}

#[test]
fn enter_create_and_return_to_unlock_roundtrip() {
    let mut app = make_demo_app(Tab::Vault, false);
    let original = PathBuf::from("/tmp/original.kvlt");
    app.vault_path = original.clone();
    app.first_run = false;
    app.locked = true;
    app.lock_password = "stale".to_owned();
    app.lock_error = Some("旧错误".to_owned());

    let mut prev = None;
    enter_create_mode(&mut app, &mut prev, PathBuf::from("/tmp/work"));
    assert!(app.first_run);
    assert_eq!(app.vault_path, PathBuf::from("/tmp/work.kvlt"));
    assert_eq!(prev, Some(original.clone()));
    assert!(app.lock_password.is_empty());
    assert!(app.lock_error.is_none());

    // 二次更换位置不应覆盖原解锁路径。
    enter_create_mode(&mut app, &mut prev, PathBuf::from("/tmp/personal.kvlt"));
    assert_eq!(app.vault_path, PathBuf::from("/tmp/personal.kvlt"));
    assert_eq!(prev, Some(original.clone()));

    // 返回解锁恢复原路径并清密码。
    app.lock_password = "new-draft".to_owned();
    app.lock_confirm = "new-draft".to_owned();
    return_to_unlock(&mut app, &mut prev);
    assert!(!app.first_run);
    assert_eq!(app.vault_path, original);
    assert!(prev.is_none());
    assert!(app.lock_password.is_empty());
    assert!(app.lock_confirm.is_empty());
}

#[test]
fn switch_to_existing_clears_prev_and_stale_inputs() {
    let mut app = make_demo_app(Tab::Vault, false);
    app.first_run = true;
    app.lock_password = "draft".to_owned();
    app.lock_confirm = "draft".to_owned();
    app.lock_error = Some("err".to_owned());
    let mut prev = Some(PathBuf::from("/tmp/old.kvlt"));

    switch_to_existing(&mut app, &mut prev, PathBuf::from("/tmp/picked.kvlt"));
    assert!(!app.first_run);
    assert_eq!(app.vault_path, PathBuf::from("/tmp/picked.kvlt"));
    assert!(prev.is_none());
    assert!(app.lock_password.is_empty());
    assert!(app.lock_confirm.is_empty());
    assert!(app.lock_error.is_none());
}

#[test]
fn vault_history_options_dedups_filters_dead_recent_and_keeps_current() {
    let dir = tempfile::tempdir().expect("tempdir");
    let work = dir.path().join("work.kvlt");
    let personal = dir.path().join("personal.kvlt");
    let backup = dir.path().join("backup.kvlt");
    let dead = dir.path().join("deleted.kvlt");
    std::fs::write(&work, b"1").expect("write work");
    std::fs::write(&personal, b"2").expect("write personal");
    std::fs::write(&backup, b"3").expect("write backup");

    let work_s = work.to_string_lossy().into_owned();
    let personal_s = personal.to_string_lossy().into_owned();
    let backup_s = backup.to_string_lossy().into_owned();
    let dead_s = dead.to_string_lossy().into_owned();

    let opts = vault_history_options(
        &[work_s.clone(), personal_s.clone(), dead_s, work_s.clone()],
        &personal,
        &[backup_s.clone(), work_s.clone()],
    );
    assert_eq!(opts.len(), 3);
    assert_eq!(opts[0].0, personal_s);
    assert!(opts[0].1.starts_with("personal.kvlt — "));
    assert_eq!(opts[1].0, work_s);
    assert_eq!(opts[2].0, backup_s);

    // 当前路径即使暂不存在也应保留在首项。
    let missing = dir.path().join("new.kvlt");
    let opts_missing = vault_history_options(std::slice::from_ref(&work_s), &missing, &[]);
    assert_eq!(opts_missing.len(), 2);
    assert_eq!(opts_missing[0].0, missing.to_string_lossy().as_ref());
    assert_eq!(opts_missing[1].0, work_s);
}

#[test]
fn parent_dir_or_dot_maps_bare_filename() {
    assert_eq!(parent_dir_or_dot(Path::new("vault.kvlt")), Some(Path::new(".")));
    assert_eq!(
        parent_dir_or_dot(Path::new("/tmp/a/vault.kvlt")),
        Some(Path::new("/tmp/a"))
    );
}

#[test]
fn discover_sibling_vaults_finds_only_kvlt_files() {
    let dir = tempfile::tempdir().expect("tempdir");
    let a = dir.path().join("a.kvlt");
    let b = dir.path().join("b.KVLT");
    let other = dir.path().join("notes.txt");
    std::fs::write(&a, b"1").expect("write a");
    std::fs::write(&b, b"2").expect("write b");
    std::fs::write(&other, b"3").expect("write other");
    let found = discover_sibling_vaults(&a);
    assert_eq!(found.len(), 2);
    assert!(found.iter().all(|p| p.to_ascii_lowercase().ends_with(".kvlt")));
}

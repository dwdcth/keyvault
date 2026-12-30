//! `core::config` 内联测试（拆分自 `config.rs` 以满足行数上限；
//! `#[path]` 挂载为 `config::tests`，`use super::*` 语义不变）。
use super::*;
use std::sync::Mutex;

/// 串行化断言 `last_load_corrupt()` 的测试，避免并发 `load()` 竞态。
static LOAD_TEST_LOCK: Mutex<()> = Mutex::new(());

/// 与默认值不同的全字段自定义配置（往返测试用）。
fn example_config() -> AppConfig {
    AppConfig {
        theme: ThemeMode::Dark,
        accent: 0x1F3A8F,
        compact: true,
        auto_lock_minutes: 45,
        clipboard_clear_secs: 10,
        close_to_tray: false,
        lock_on_close: true,
        biometric_unlock: true,
        last_vault_path: "/tmp/work.kvlt".to_owned(),
        recent_vaults: vec!["/tmp/work.kvlt".to_owned(), "/tmp/personal.kvlt".to_owned()],
        hotkeys: Hotkeys {
            show_app: "super-p".to_owned(),
            quick_search: "ctrl-shift-f".to_owned(),
        },
        tools: ExternalTools {
            git_ssh_path: "/usr/bin/ssh".to_owned(),
            browser_path: "/usr/bin/firefox".to_owned(),
        },
        browser: BrowserConfig {
            enabled: true,
            socket_path: "/tmp/bridge.sock".to_owned(),
            auto_launch: false,
        },
        ssh_agent: SshAgentConfig {
            enabled: true,
            socket_path: "/tmp/kv-agent.sock".to_owned(),
            require_confirm: true,
            mode: SshAgentMode::Push,
            push_socket: "/run/user/1000/agent.sock".to_owned(),
        },
        url_rules: UrlRulesConfig {
            blocked_uris: vec!["https://evil.example.com".to_owned()],
            url_overrides: vec![UrlOverride {
                pattern: "https://internal.example.com".to_owned(),
                template: "https://internal.example.com:8443{path}".to_owned(),
            }],
        },
        backup: BackupConfig {
            auto_enabled: true,
            keep: 9,
            interval_hours: 12,
            dir: "/tmp/kv-backups".to_owned(),
        },
        email_relay: EmailRelayConfig {
            provider: "addy".to_owned(),
            base_url: String::new(),
        },
        daemon: DaemonSettings {
            enabled: true,
            browser_bridge: true,
            ssh_agent: false,
            secret_service: true,
        },
        lan: LanSettings {
            enabled: true,
            bind: "192.168.1.5:8443".to_owned(),
            read_only: false,
            hide_export: true,
            mdns: true,
            pqc_tls: true,
        },
    watchtower_opts: Default::default(),
    generator_opts: Default::default(),
    allow_screenshots: false,
    lock_after_reboot: false,
    launch_at_login: false,
    launch_minimized: false,
    desktop_shortcut: false,
    attachment_max_mb: 16,
    language: "zh-CN".to_owned(),
    auto_type_hotkey: "ctrl-alt-t".to_owned(),
    display: Default::default(),
    lock_on_sleep: false,
    clipboard_keep_alive: true,
    auto_type_direct_match: true,
    auto_type_always_confirm: true,
    auto_remask_secs: 45,
    unlock_landing: "totp".to_owned(),
    wayland_portal_token: "tok-demo".to_owned(),
    }
}

#[test]
fn save_load_roundtrip_all_fields() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    let cfg = example_config();
    save(&cfg, &path).expect("保存失败");
    assert!(path.is_file());
    assert!(!dir.path().join(format!("config.toml.tmp.{}", std::process::id())).exists());
    assert_eq!(load(&path), cfg);
    assert!(!last_load_corrupt());
}

#[test]
fn save_creates_missing_parent_dirs() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("nested/deeper/config.toml");
    save(&example_config(), &path).expect("保存失败");
    assert!(path.is_file());
    assert_eq!(load(&path), example_config());
    assert!(!last_load_corrupt());
}

#[cfg(unix)]
#[test]
fn save_sets_0600_and_load_tightens_loose_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    save(&example_config(), &path).expect("保存失败");
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "config.toml 应为 0600，实际 {mode:o}");

    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let _ = load(&path);
    let tightened = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(tightened, 0o600, "load 应自动收紧老配置权限，实际 {tightened:o}");
    assert!(!AppConfig::default().launch_minimized);
}

#[test]
fn missing_path_loads_default() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    assert_eq!(load(&dir.path().join("nope.toml")), AppConfig::default());
    assert!(!last_load_corrupt());
}

#[test]
fn partial_toml_fills_defaults_per_field() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    // 只有 theme 一个字段的旧配置。
    fs::write(&path, "theme = \"dark\"\n").expect("写入失败");
    let cfg = load(&path);
    assert!(!last_load_corrupt());
    assert_eq!(cfg.theme, ThemeMode::Dark);
    assert_eq!(cfg.accent, AppConfig::DEFAULT_ACCENT);
    assert!(!cfg.compact);
    assert_eq!(cfg.auto_lock_minutes, AppConfig::DEFAULT_AUTO_LOCK_MINUTES);
    assert_eq!(cfg.clipboard_clear_secs, AppConfig::DEFAULT_CLIPBOARD_CLEAR_SECS);
    assert!(cfg.close_to_tray);
    assert!(!cfg.lock_on_close);
    assert!(!cfg.biometric_unlock);
    assert_eq!(cfg.hotkeys, Hotkeys::default());
    assert_eq!(cfg.tools, ExternalTools::default());
}

#[test]
fn ssh_agent_old_toml_falls_back_to_listen_defaults() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    // Wave 7.5 之前的旧配置：无 mode / push_socket 字段。
    fs::write(
        &path,
        "[ssh_agent]\nenabled = true\nsocket_path = \"/tmp/kv.sock\"\nrequire_confirm = true\n",
    )
    .expect("写入失败");
    let cfg = load(&path);
    assert!(cfg.ssh_agent.enabled);
    assert_eq!(cfg.ssh_agent.socket_path, "/tmp/kv.sock");
    assert!(cfg.ssh_agent.require_confirm);
    // 缺省回退：Listen 模式 + 空 push_socket。
    assert_eq!(cfg.ssh_agent.mode, SshAgentMode::Listen);
    assert_eq!(cfg.ssh_agent.push_socket, "");
}

#[test]
fn ssh_agent_mode_serde_lowercase_roundtrip() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // TOML 里 mode = "push"（小写）往返。
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    fs::write(
        &path,
        "[ssh_agent]\nmode = \"push\"\npush_socket = \"\\\\\\\\.\\\\pipe\\\\openssh-ssh-agent\"\n",
    )
    .expect("写入失败");
    let cfg = load(&path);
    assert_eq!(cfg.ssh_agent.mode, SshAgentMode::Push);
    assert_eq!(cfg.ssh_agent.push_socket, "\\\\.\\pipe\\openssh-ssh-agent");
    save(&cfg, &path).expect("保存失败");
    assert_eq!(load(&path), cfg);
}

#[test]
fn partial_hotkeys_table_merges_with_defaults() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    // 只改了 show_app 的热键表。
    fs::write(&path, "[hotkeys]\nshow_app = \"super-p\"\n").expect("写入失败");
    let cfg = load(&path);
    assert_eq!(cfg.hotkeys.show_app, "super-p");
    assert_eq!(cfg.hotkeys.quick_search, Hotkeys::QUICK_SEARCH);
    // 其余顶层字段同时补默认。
    assert_eq!(cfg.accent, AppConfig::DEFAULT_ACCENT);
    assert!(cfg.close_to_tray);
}

#[test]
fn recent_vaults_dedup_mru_cap_and_startup_fallback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let v1 = dir.path().join("a.kvlt");
    let v2 = dir.path().join("b.kvlt");
    std::fs::write(&v1, b"stub").expect("write");
    let mut cfg = AppConfig::default();
    assert_eq!(cfg.startup_vault_path(v2.clone()), v2);
    cfg.record_recent_vault(&v1);
    cfg.record_recent_vault(&v2);
    cfg.record_recent_vault(&v1);
    assert_eq!(cfg.last_vault_path, v1.to_string_lossy());
    assert_eq!(
        cfg.recent_vaults,
        vec![v1.to_string_lossy().into_owned(), v2.to_string_lossy().into_owned()]
    );
    // v1 实际存在 → 启动优先选用 v1；不存在路径回退 fallback。
    assert_eq!(cfg.startup_vault_path(dir.path().join("default.kvlt")), v1);
    cfg.last_vault_path = dir.path().join("missing.kvlt").to_string_lossy().into_owned();
    let fb = dir.path().join("default.kvlt");
    assert_eq!(cfg.startup_vault_path(fb.clone()), fb);
    // last_vault_path 为空时回退 recent_vaults 中首个存在的文件。
    cfg.last_vault_path.clear();
    cfg.recent_vaults = vec![
        dir.path().join("gone.kvlt").to_string_lossy().into_owned(),
        v1.to_string_lossy().into_owned(),
    ];
    assert_eq!(cfg.startup_vault_path(fb), v1);
    // 上限 10 条。
    for i in 0..15 {
        cfg.record_recent_vault(&dir.path().join(format!("v{i}.kvlt")));
    }
    assert_eq!(cfg.recent_vaults.len(), AppConfig::MAX_RECENT_VAULTS);
}

#[test]
fn recent_vaults_preserves_spaces_and_dedups_canonical_spellings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let spaced = dir.path().join(" leading.kvlt ");
    std::fs::write(&spaced, b"stub").expect("write");
    let mut cfg = AppConfig::default();
    cfg.record_recent_vault(&spaced);
    assert_eq!(cfg.last_vault_path, spaced.to_string_lossy());

    let rel = dir.path().join(".").join(" leading.kvlt ");
    cfg.record_recent_vault(&rel);
    assert_eq!(cfg.recent_vaults.len(), 1, "同规范路径应去重");
}

#[test]
fn malformed_toml_falls_back_to_default_and_backs_up() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    let bak = dir.path().join("config.toml.bak");
    fs::write(&path, "not = = toml {{{\n").expect("写入失败");
    assert_eq!(load(&path), AppConfig::default());
    assert!(last_load_corrupt());
    assert_eq!(fs::read_to_string(&bak).expect("应生成 .bak 备份"), "not = = toml {{{\n");
    // 大小写不符的枚举值同样解析失败 → 整体回退默认并备份。
    fs::write(&path, "theme = \"DARK\"\n").expect("写入失败");
    assert_eq!(load(&path), AppConfig::default());
    assert!(last_load_corrupt());
    assert_eq!(fs::read_to_string(&bak).expect("应更新 .bak 备份"), "theme = \"DARK\"\n");
    // 读取错误（如目标是目录）同样置位 last_load_corrupt。
    let _ = load(dir.path());
    assert!(last_load_corrupt());
}

#[test]
fn theme_roundtrips_lowercase() {
    // 序列化 → 反序列化全等；小写键值可用。
    let text = toml::to_string_pretty(&AppConfig::default()).expect("序列化失败");
    assert_eq!(
        toml::from_str::<AppConfig>(&text).expect("回读失败"),
        AppConfig::default()
    );
    assert_eq!(
        toml::from_str::<AppConfig>("theme = \"light\"")
            .expect("解析失败")
            .theme,
        ThemeMode::Light
    );
    assert_eq!(
        toml::from_str::<AppConfig>("theme = \"dark\"")
            .expect("解析失败")
            .theme,
        ThemeMode::Dark
    );
}

#[test]
fn default_path_structure() {
    let path = config_default_path();
    assert!(
        path.ends_with(Path::new("keyvault/config.toml")),
        "实际路径: {path:?}"
    );
}

#[test]
fn hotkey_normalization_variants() {
    // 大小写 / 分隔符 / 空白混合。
    assert_eq!(normalize_hotkey("Ctrl+Alt+K").as_deref(), Some("ctrl-alt-k"));
    assert_eq!(normalize_hotkey("ctrl-alt-k").as_deref(), Some("ctrl-alt-k"));
    assert_eq!(normalize_hotkey("Ctrl Alt").as_deref(), Some("ctrl-alt"));
    assert_eq!(normalize_hotkey(" ctrl + ALT + k ").as_deref(), Some("ctrl-alt-k"));
    assert_eq!(normalize_hotkey("Ctrl\tAlt\tK").as_deref(), Some("ctrl-alt-k"));
    // 修饰词映射。
    assert_eq!(normalize_hotkey("Command+Q").as_deref(), Some("super-q"));
    assert_eq!(normalize_hotkey("Meta+x").as_deref(), Some("super-x"));
    assert_eq!(normalize_hotkey("Win+Space").as_deref(), Some("super-space"));
    assert_eq!(normalize_hotkey("Option+F").as_deref(), Some("alt-f"));
    assert_eq!(normalize_hotkey("AltGr+Tab").as_deref(), Some("alt-tab"));
    assert_eq!(normalize_hotkey("Control+Shift+Esc").as_deref(), Some("ctrl-shift-esc"));
    assert_eq!(normalize_hotkey("mod+p").as_deref(), Some("mod-p"));
    assert_eq!(normalize_hotkey("F1").as_deref(), Some("f1"));
    // 非法输入。
    assert_eq!(normalize_hotkey("").as_deref(), None);
    assert_eq!(normalize_hotkey("   ").as_deref(), None);
    assert_eq!(normalize_hotkey("++").as_deref(), None);
    assert_eq!(normalize_hotkey("ctrl+").as_deref(), None);
    assert_eq!(normalize_hotkey("+k").as_deref(), None);
    // 非法修饰词（非末段）：整体失败。
    assert_eq!(normalize_hotkey("ctrl+nonsense+k").as_deref(), None);
    assert_eq!(normalize_hotkey("Ctrl+Meta+!").as_deref(), None);
    assert_eq!(normalize_hotkey("中").as_deref(), None);
}

#[test]
fn config_path_for_is_pure() {
    assert_eq!(
        config_path_for(Path::new("/cfg")),
        Path::new("/cfg").join("keyvault").join("config.toml")
    );
    assert_eq!(
        config_path_for(Path::new(r"C:\Users\a\AppData\Roaming")),
        Path::new(r"C:\Users\a\AppData\Roaming").join("keyvault").join("config.toml")
    );
}

#[test]
fn default_dir_from_env_priority_and_fallback() {
    use std::ffi::OsString;
    // 跳过缺失与空串，取第一个非空候选。
    assert_eq!(
        default_dir_from_env(
            [
                None,
                Some(OsString::from("")),
                Some(OsString::from(r"C:\Roaming")),
                Some(OsString::from(r"C:\Local")),
            ],
            Path::new("."),
        ),
        PathBuf::from(r"C:\Roaming")
    );
    // 全缺失 → 回退 fallback。
    assert_eq!(
        default_dir_from_env([None, Some(OsString::from(""))], Path::new(".")),
        PathBuf::from(".")
    );
}

#[test]
fn daemon_and_lan_old_toml_default_new_flags_false() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    fs::write(
        &path,
        "[daemon]\nenabled = true\nbrowser_bridge = false\nssh_agent = true\n\
         [lan]\nenabled = true\nbind = \"127.0.0.1:8443\"\nread_only = true\nhide_export = false\nmdns = false\n",
    )
    .expect("写入失败");
    let cfg = load(&path);
    assert!(!last_load_corrupt());
    assert!(cfg.daemon.enabled);
    assert!(!cfg.daemon.browser_bridge);
    assert!(cfg.daemon.ssh_agent);
    assert!(!cfg.daemon.secret_service);
    assert!(cfg.lan.enabled);
    assert_eq!(cfg.lan.bind, "127.0.0.1:8443");
    assert!(!cfg.lan.pqc_tls);
}

#[test]
fn browser_auto_launch_defaults_true_and_roundtrips_false() {
    let _guard = LOAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    assert!(BrowserConfig::default().auto_launch);

    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let path = dir.path().join("config.toml");
    fs::write(&path, "[browser]\nenabled = true\n").expect("写入失败");
    let legacy = load(&path);
    assert!(!last_load_corrupt());
    assert!(legacy.browser.enabled);
    assert!(legacy.browser.auto_launch, "旧配置缺 auto_launch 应缺省为 true");

    let mut custom = legacy;
    custom.browser.auto_launch = false;
    save(&custom, &path).expect("保存失败");
    let reloaded = load(&path);
    assert!(!reloaded.browser.auto_launch);
}

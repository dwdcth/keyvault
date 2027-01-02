//! 离屏 PNG 视觉验收：`cpui::Offscreen` 1280×800 双帧渲染 → `target/visual-review/`。
//!
//! `main.rs` 已声明 `#[cfg(test)] mod visual_tests;`，本文件不再包一层 `cfg(test)`。
//!
//! 断言：PNG 落盘成功，且去重颜色数 > 15（防空白帧/字体缺失导致的整片底色）。

use std::collections::HashSet;
use std::path::Path;

use cpui::{Context, Offscreen};
use keyvault_core::config::{AppConfig, ExternalTools, Hotkeys, ThemeMode};
use keyvault_core::model::SecretString;

use crate::app::{KeyVaultApp, Tab};

/// 演示配置（与生产默认值同构）。
fn demo_cfg() -> AppConfig {
    AppConfig {
        theme: ThemeMode::System,
        accent: 0x3B63D6,
        compact: false,
        auto_lock_minutes: 15,
        clipboard_clear_secs: 30,
        close_to_tray: true,
        lock_on_close: false,
        biometric_unlock: false,
        last_vault_path: String::new(),
        recent_vaults: Vec::new(),
        hotkeys: Hotkeys {
            show_app: "ctrl-alt-k".to_owned(),
            quick_search: "ctrl-alt-f".to_owned(),
        },
        tools: ExternalTools {
            git_ssh_path: String::new(),
            browser_path: String::new(),
        },
        browser: Default::default(),
        ssh_agent: Default::default(),
        url_rules: Default::default(),
        backup: Default::default(),
        email_relay: Default::default(),
        daemon: Default::default(),
        lan: Default::default(),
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
    lock_on_sleep: true,
    clipboard_keep_alive: false,
    auto_type_direct_match: false,
    auto_type_always_confirm: false,
    auto_remask_secs: 30,
    unlock_landing: String::new(),
    wayland_portal_token: String::new(),
    }
}

/// 构建演示应用：演示保险库（**内存态，不落盘**）+ 体检报告 + 指定页签与明暗。
pub fn make_demo_app(tab: Tab, dark: bool) -> KeyVaultApp {
    // tempdir 仅供路径隔离持有；测试期间不写盘，Drop 时随目录一并清理。
    let dir = tempfile::tempdir().expect("创建临时目录失败");
    let cfg_path = dir.path().join("config.toml");
    let vault_path = dir.path().join("vault.kvlt");
    let mut app = KeyVaultApp::new(None, demo_cfg(), cfg_path, vault_path);

    // 直接构造内存态演示保险库（不走会真实写盘的 seed_demo / try_create）。
    let vault = crate::demo::demo_vault();
    let selected = vault.items[0].id.clone();
    app.vault = Some(vault);
    app.master_password = Some(SecretString::new(crate::demo::DEMO_PASSWORD));
    app.locked = false;
    app.first_run = false;
    app.refresh_watchtower();
    app.tab = tab;
    // 详情面板指向首个条目（GitHub 登录，带 TOTP 倒计时）。
    app.vault_selected = Some(selected);
    if tab == Tab::Generator {
        crate::views::generator::regenerate(&mut app);
    }
    app.set_theme = if dark { ThemeMode::Dark } else { ThemeMode::Light };
    app
}

/// 把快照写为 PNG：像素 0xAARRGGBB → RGBA8（A 恒取 255，窗口本为不透明）。
/// 写盘前断言去重颜色数 > 15，防止空白帧（0xRRGGBB 低位字节）。
/// （`pub(crate)`：`visual_wave5_tests` 补拍用例复用，不重写本文件逻辑。）
pub(crate) fn save_png(snapshot: &cpui::Snapshot, path: &Path) {
    let distinct = snapshot
        .pixels
        .iter()
        .copied()
        .collect::<HashSet<u32>>()
        .len();
    assert!(
        distinct > 15,
        "{} 疑似空白帧：仅 {} 种颜色（请检查字体是否可用）",
        path.display(),
        distinct
    );
    let file =
        std::fs::File::create(path).unwrap_or_else(|e| panic!("创建 {}: {e}", path.display()));
    let mut encoder = png::Encoder::new(file, snapshot.width, snapshot.height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .unwrap_or_else(|e| panic!("PNG 头写入失败 {}: {e}", path.display()));
    let mut rgba = Vec::with_capacity(snapshot.pixels.len() * 4);
    for px in &snapshot.pixels {
        rgba.extend_from_slice(&[
            ((*px >> 16) & 0xFF) as u8,
            ((*px >> 8) & 0xFF) as u8,
            (*px & 0xFF) as u8,
            255,
        ]);
    }
    writer
        .write_image_data(&rgba)
        .unwrap_or_else(|e| panic!("PNG 像素写入失败 {}: {e}", path.display()));
}

/// 通用导出：1280×800、scale 1.0，两帧渲染（首帧布局稳定，次帧状态稳定）后存盘。
/// （`pub(crate)`：`visual_wave5_tests` 补拍用例复用，不重写本文件逻辑。）
pub(crate) fn render_case_png(app: &mut KeyVaultApp, file: &Path, dark: bool) {
    let mut target = Offscreen::new(1280.0, 800.0, 1.0).expect(
        "离屏目标创建失败：本机需有可用系统字体（含 CJK，如 Noto Sans CJK）",
    );
    let mut ctx = Context::new(crate::theme::build_theme(
        dark,
        app.set_accent,
        app.set_compact,
    ));
    // App::ui 会按 app.set_theme 注入明暗主题，此处主题仅作初值。
    let _ = ctx.frame(&mut target, app);
    let _ = ctx.frame(&mut target, app);
    save_png(target.snapshot(), file);
    assert!(file.is_file());
}

/// 六页 × 明暗 + 锁定页 ×2 + 条目编辑弹窗 ×2 → target/visual-review/。
#[test]
fn export_offscreen_screenshots() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/visual-review");
    std::fs::create_dir_all(&out).expect("创建 visual-review 目录失败");

    // ===== 六个页面 × 明暗 =====
    let cases: &[(Tab, &str)] = &[
        (Tab::Vault, "vault"),
        (Tab::Generator, "generator"),
        (Tab::Watchtower, "watchtower"),
        (Tab::Sends, "sends"),
        (Tab::Accounts, "accounts"),
        (Tab::Settings, "settings"),
    ];
    for (tab, name) in cases {
        for dark in [false, true] {
            let mut app = make_demo_app(*tab, dark);
            let file = out.join(format!("{name}_{}.png", if dark { "dark" } else { "light" }));
            render_case_png(&mut app, &file, dark);
        }
    }

    // ===== 锁定页 × 明暗 =====
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        app.locked = true;
        let file = out.join(format!("lock_{}.png", if dark { "dark" } else { "light" }));
        render_case_png(&mut app, &file, dark);
    }

    // ===== 附加：设置页全页（加长视口 1280×1800，消除滚动遮挡，
    // 确认「浏览器集成」第六节卡片完整渲染无截断）=====
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Settings, dark);
        let file = out.join(format!("settings_browser_{}.png", if dark { "dark" } else { "light" }));
        let mut target = Offscreen::new(1280.0, 1800.0, 1.0)
            .expect("离屏目标创建失败：本机需有可用系统字体（含 CJK）");
        let mut ctx = Context::new(crate::theme::build_theme(
            dark,
            app.set_accent,
            app.set_compact,
        ));
        let _ = ctx.frame(&mut target, &mut app);
        let _ = ctx.frame(&mut target, &mut app);
        save_png(target.snapshot(), &file);
        assert!(file.is_file());
    }

    // ===== 条目编辑弹窗（edit_item）× 明暗 =====
    // 打开流程：app.open_edit 置 modal_edit_open → render_all 首帧转 open_dialog
    // → sleep 350ms 跳过淡入透明帧 → 两帧稳定渲染。
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        let id = app
            .vault
            .as_ref()
            .map(|v| v.items[0].id.clone())
            .unwrap_or_default();
        app.open_edit(Some(&id));
        let file = out.join(format!("modal_edit_{}.png", if dark { "dark" } else { "light" }));
        let mut target =
            Offscreen::new(1280.0, 800.0, 1.0).expect("离屏目标创建失败（需含 CJK 字体）");
        let mut ctx = Context::new(crate::theme::build_theme(
            dark,
            app.set_accent,
            app.set_compact,
        ));
        // 推进足够帧使 sheet 滑入动画完全到位（shown = 1.0）。
        let _ = ctx.frame(&mut target, &mut app);
        for _ in 0..25 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let _ = ctx.frame(&mut target, &mut app);
        }
        save_png(target.snapshot(), &file);
        assert!(file.is_file());
    }

    // ===== 条目编辑弹窗（英文 locale，验证 2×5 类型芯片无裁切）=====
    {
        crate::i18n::set_lang("en-US");
        let mut app = make_demo_app(Tab::Vault, false);
        let id = app.vault.as_ref().map(|v| v.items[0].id.clone()).unwrap_or_default();
        app.open_edit(Some(&id));
        let file = out.join("modal_edit_en_light.png");
        let mut target = Offscreen::new(1280.0, 800.0, 1.0).expect("离屏目标创建失败");
        let mut ctx = Context::new(crate::theme::build_theme(false, app.set_accent, app.set_compact));
        let _ = ctx.frame(&mut target, &mut app);
        for _ in 0..25 {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let _ = ctx.frame(&mut target, &mut app);
        }
        save_png(target.snapshot(), &file);
        crate::i18n::set_lang("zh-CN");
        assert!(file.is_file());
    }

    // ===== 锁定页（多历史密码库下拉框）=====
    {
        let mut app = make_demo_app(Tab::Vault, false);
        app.locked = true;
        app.first_run = false;
        let tmp = tempfile::tempdir().expect("tempdir");
        let cur = tmp.path().join("vault.kvlt");
        let work = tmp.path().join("work.kvlt");
        let personal = tmp.path().join("personal.kvlt");
        std::fs::write(&cur, b"stub").expect("write vault stub");
        std::fs::write(&work, b"stub").expect("write work stub");
        std::fs::write(&personal, b"stub").expect("write personal stub");
        app.vault_path = cur.clone();
        app.cfg.recent_vaults = vec![
            cur.to_string_lossy().into_owned(),
            work.to_string_lossy().into_owned(),
            personal.to_string_lossy().into_owned(),
        ];
        let file = out.join("lock_history_light.png");
        render_case_png(&mut app, &file, false);
    }

    // ===== Bitwarden 同步弹窗（记住密码 + 自动同步开启）=====
    {
        let mut app = make_demo_app(Tab::Accounts, false);
        let bw_id = app
            .vault
            .as_ref()
            .and_then(|v| {
                v.accounts.iter().find(|a| {
                    matches!(
                        a.kind,
                        keyvault_core::model::AccountKind::Bitwarden { .. }
                    )
                })
            })
            .map(|a| a.id.clone());
        if let Some(id) = bw_id {
            if let Some(vault) = app.vault.as_mut() {
                vault.sync_state.account_prefs.insert(
                    id.clone(),
                    keyvault_core::model::SyncAccountPrefs {
                        remember_password: true,
                        auto_sync: true,
                        auto_sync_interval_mins: 15,
                        bidirectional: true,
                        saved_password: Some(keyvault_core::model::SecretString::new(
                            "demo-bw-password",
                        )),
                        bw_refresh_token: None,
                    },
                );
            }
            app.bw_sync_target = Some(id);
            let file = out.join("modal_bw_sync_light.png");
            let mut target =
                Offscreen::new(1280.0, 800.0, 1.0).expect("离屏目标创建失败（需含 CJK 字体）");
            let mut ctx = Context::new(crate::theme::build_theme(
                false,
                app.set_accent,
                app.set_compact,
            ));
            let _ = ctx.frame(&mut target, &mut app);
            std::thread::sleep(std::time::Duration::from_millis(500));
            let _ = ctx.frame(&mut target, &mut app);
            let _ = ctx.frame(&mut target, &mut app);
            save_png(target.snapshot(), &file);
            assert!(file.is_file());
        }
    }

    // ===== 锁定页（PIN 码 + 系统指纹按钮同时启用；thread-local 重定向零污染真实目录）=====
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pin_store = tmp.path().join("pin-unlock.json");
        let vault_stub = tmp.path().join("vault.kvlt");
        std::fs::write(&vault_stub, b"stub").expect("write vault stub");
        crate::pin_unlock::set_test_store_path(Some(pin_store));
        crate::pin_unlock::enable(&vault_stub, "258013", "demo-master-pw")
            .expect("enable demo pin");

        let mut app = make_demo_app(Tab::Vault, false);
        app.locked = true;
        app.first_run = false;
        app.vault_path = vault_stub;
        app.cfg.biometric_unlock = true;
        render_case_png(&mut app, &out.join("lock_pin_bio_light.png"), false);
        crate::pin_unlock::set_test_store_path(None);
    }

    // ===== 设置页「安全增强」独立全览（PIN + 指纹 + 密钥环）=====
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pin_store = tmp.path().join("pin-unlock.json");
        let vault_stub = tmp.path().join("vault.kvlt");
        std::fs::write(&vault_stub, b"stub").expect("write vault stub");
        crate::pin_unlock::set_test_store_path(Some(pin_store));
        crate::pin_unlock::enable(&vault_stub, "258013", "demo-master-pw")
            .expect("enable demo pin");

        let mut app = make_demo_app(Tab::Settings, false);
        app.vault_path = vault_stub;
        app.cfg.biometric_unlock = true;
        let file = out.join("settings_security_light.png");
        let mut target =
            Offscreen::new(1040.0, 960.0, 1.0).expect("离屏目标创建失败（需含 CJK 字体）");
        let mut ctx = Context::new(crate::theme::build_theme(
            false,
            app.set_accent,
            app.set_compact,
        ));
        struct SecurityOnly(KeyVaultApp);
        impl cpui::App for SecurityOnly {
            fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
                let bg = ui.theme().background;
                ui.container(
                    cpui::Style::column()
                        .w_fill()
                        .h_fill()
                        .bg(bg)
                        .p(20)
                        .gap(16),
                )
                .children(|ui| {
                    crate::views::settings_security::render(&mut self.0, ui);
                });
            }
        }
        let mut view = SecurityOnly(app);
        let _ = ctx.frame(&mut target, &mut view);
        let _ = ctx.frame(&mut target, &mut view);
        save_png(target.snapshot(), &file);
        crate::pin_unlock::set_test_store_path(None);
        assert!(file.is_file());
    }

    // ===== Vault AMOLED 纯黑深色主题（Wave 10.5）=====
    {
        let mut app = make_demo_app(Tab::Vault, true);
        app.cfg.display.amoled = true;
        let file = out.join("vault_amoled_dark.png");
        let mut target = Offscreen::new(1280.0, 800.0, 1.0)
            .expect("离屏目标创建失败：本机需有可用系统字体（含 CJK，如 Noto Sans CJK）");
        let mut ctx = Context::new(crate::theme::build_theme_ext(
            true,
            app.set_accent,
            app.set_compact,
            true,
        ));
        let _ = ctx.frame(&mut target, &mut app);
        let _ = ctx.frame(&mut target, &mut app);
        save_png(target.snapshot(), &file);
        assert!(file.is_file());
    }

    // ===== 分页全宽视图（45 条演示条目：验证 8 列与第 1/3 页分页栏）=====
    {
        let mut app = make_demo_app(Tab::Vault, false);
        app.vault_selected = None;
        if let Some(vault) = app.vault.as_mut() {
            let base = vault.items.clone();
            if !base.is_empty() {
                let mut idx = 0usize;
                while vault.items.len() < 45 {
                    let mut clone = base[idx % base.len()].clone();
                    clone.id = format!("page-demo-{idx:02}");
                    clone.name = format!("{} #{:02}", clone.name, idx + 1);
                    clone.deleted = false;
                    vault.items.push(clone);
                    idx += 1;
                }
            }
        }
        render_case_png(&mut app, &out.join("vault_paginated_light.png"), false);
    }

    // ===== 快捷键速查弹窗（四组键帽布局）=====
    {
        let mut app = make_demo_app(Tab::Vault, false);
        app.modal_hotkeys_open = true;
        let file = out.join("modal_hotkeys_light.png");
        let mut target =
            Offscreen::new(1280.0, 800.0, 1.0).expect("离屏目标创建失败（需含 CJK 字体）");
        let mut ctx = Context::new(crate::theme::build_theme(
            false,
            app.set_accent,
            app.set_compact,
        ));
        let _ = ctx.frame(&mut target, &mut app);
        std::thread::sleep(std::time::Duration::from_millis(500));
        let _ = ctx.frame(&mut target, &mut app);
        let _ = ctx.frame(&mut target, &mut app);
        save_png(target.snapshot(), &file);
        assert!(file.is_file());
    }

    // ===== 英文界面验收（Vault + Settings，Drop 守卫确保复位 zh-CN）=====
    {
        struct LangGuard;
        impl Drop for LangGuard {
            fn drop(&mut self) {
                crate::i18n::set_lang("zh-CN");
            }
        }
        let _guard = LangGuard;
        crate::i18n::set_lang("en-US");
        let mut vault_app = make_demo_app(Tab::Vault, false);
        vault_app.vault_search = "github".to_owned();
        render_case_png(&mut vault_app, &out.join("vault_en_light.png"), false);
        let mut settings_app = make_demo_app(Tab::Settings, false);
        render_case_png(&mut settings_app, &out.join("settings_en_light.png"), false);
    }
}

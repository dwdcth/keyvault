//! 应用入口：`SingleInstance` 单实例锁、配置与数据目录准备、`cpui::run` 启动。
//!
//! `.desktop` 安装提示：Wayland 全局热键（Portal）要求
//! `~/.local/share/applications/keyvault.desktop` 存在且文件名与 `APP_ID` 一致。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod app_run;
mod app_run_poll;
mod app_vault;
mod autostart;
mod autotype_confirm;
#[cfg(not(target_os = "macos"))]
mod desktop_shortcut;
mod autotype_ui;
mod i18n;
mod log_buf;
mod undo;
mod update_check;
mod app_security;
mod autotype;
mod biometric;
mod brand_icons;
mod browser;
mod bus;
mod bw_auto_sync;
mod daemon_client;
mod daemon_ops;
mod demo;
mod edit;
mod favicons;
mod generator_state;
mod pass_import;
pub mod platform;
mod remote_sync_ui;
mod respack_store;
mod sleep_monitor;
mod keyring_unlock;
mod pin_unlock;
mod shell;
mod ssh_agent_ui;
mod theme;
mod toast_state;
mod totp_qr;
mod views;
mod webauthn_2fa;
mod window_privacy;
#[cfg(test)]
mod visual_tests;
#[cfg(test)]
mod visual_wave5_tests;
#[cfg(test)]
mod visual_wave8_track_b;
#[cfg(test)]
mod visual_wave8_track_c;

use cpui_desktop::{Acquired, SingleInstance};
use keyvault_core::config;

use crate::app::KeyVaultApp;
use crate::platform::{APP_ID, APP_NAME};

fn main() -> Result<(), cpui::Error> {
    // Wave 5：`keyvault-app --prompt <id>` 轻量审批窗（keyvaultd 在 UI 不在场时
    // 拉起）；独立于主实例流，先于单实例锁处理。
    if let Some(id) = prompt_arg() {
        if let Err(e) = daemon_client::run_prompt_dialog(&id) {
            eprintln!("[keyvault-app] 审批窗失败：{e}");
        }
        return Ok(());
    }

    // 单实例：二次启动直接唤窗后退出。
    let instance = match SingleInstance::acquire(APP_ID) {
        Ok(Acquired::Held(inst)) => Some(inst),
        Ok(Acquired::Forwarded) => return Ok(()),
        Err(_) => None,
    };

    // 配置与数据目录。
    let cfg_path = config::config_default_path();
    if let Some(dir) = cfg_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let cfg = config::load(&cfg_path);
    // Wave 10 i18n：按配置语言初始化词条（未命中回退中文原文）。
    i18n::set_lang(&cfg.language);
    // Wave 7：路径解析统一走 core；若配置记录了上次打开且仍存在的库则优先恢复。
    let default_vault = keyvault_core::store::vault_default_path();
    let vault_path = cfg.startup_vault_path(default_vault);
    if let Some(dir) = vault_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }

    let mut app = KeyVaultApp::new(instance, cfg, cfg_path, vault_path);
    #[cfg(not(target_os = "macos"))]
    if app.cfg.desktop_shortcut {
        desktop_shortcut::ensure_installed_async();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = app.main_window_options().fonts(theme::build_font_set());
    if should_start_silent(&args, app.cfg.launch_minimized, app.first_run) {
        app.background_hold = true;
        cpui::run_in_background(opts, app)
    } else {
        cpui::run(opts, app)
    }
}

/// 是否以静默托盘模式启动（`--background` / `--minimized`）。
fn has_background_flag<S: AsRef<str>>(args: &[S]) -> bool {
    args.iter()
        .any(|a| matches!(a.as_ref(), "--background" | "--minimized"))
}

/// 是否显式要求前台展示主窗（覆盖静默启动设置）。
fn has_show_flag<S: AsRef<str>>(args: &[S]) -> bool {
    args.iter()
        .any(|a| matches!(a.as_ref(), "--show" | "--foreground"))
}

/// 综合命令行参数与设置决定是否静默启动（首次运行无库时绝不隐身）。
fn should_start_silent<S: AsRef<str>>(args: &[S], launch_minimized: bool, first_run: bool) -> bool {
    has_background_flag(args) || (launch_minimized && !first_run && !has_show_flag(args))
}

/// 解析 `--prompt <id>` 参数（存在即返回审批 ID；无则 `None` 走正常启动）。
fn prompt_arg() -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    let mut index = 1;
    while index + 1 < args.len() {
        if args[index] == "--prompt" {
            return Some(args[index + 1].clone());
        }
        index += 1;
    }
    None
}

/// `.desktop` 文件内容模板（热键 Portal 依赖；供安装脚本/文档使用）。
#[allow(dead_code)]
pub fn desktop_file_content() -> String {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "keyvault-app".to_owned());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name={APP_NAME}\n\
         Exec={exe}\n\
         Icon={APP_ID}\n\
         Terminal=false\n\
         Categories=Utility;Security;\n\
         StartupWMClass={APP_ID}\n"
    )
}

#[cfg(test)]
mod tests {
    use super::{has_background_flag, should_start_silent};

    #[test]
    fn background_flag_matches_expected_args() {
        assert!(!has_background_flag::<&str>(&[]));
        assert!(!has_background_flag(&["--prompt", "id-1"]));
        assert!(has_background_flag(&["--background"]));
        assert!(has_background_flag(&["--minimized"]));
    }

    #[test]
    fn silent_launch_applies_to_manual_start_except_first_run_or_show() {
        assert!(!should_start_silent::<&str>(&[], false, false));
        assert!(should_start_silent::<&str>(&[], true, false));
        assert!(!should_start_silent::<&str>(&[], true, true));
        assert!(!should_start_silent(&["--show"], true, false));
        assert!(!should_start_silent(&["--foreground"], true, false));
        assert!(should_start_silent(&["--background"], false, true));
    }
}
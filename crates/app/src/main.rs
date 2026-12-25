//! 应用入口：`SingleInstance` 单实例锁、配置与数据目录准备、`cpui::run` 启动。
//!
//! `.desktop` 安装提示：Wayland 全局热键（Portal）要求
//! `~/.local/share/applications/keyvault.desktop` 存在且文件名与 `APP_ID` 一致。

mod app;
mod app_run;
mod browser;
mod bus;
mod daemon_client;
mod demo;
mod edit;
mod generator_state;
pub mod platform;
mod keyring_unlock;
mod shell;
mod ssh_agent_ui;
mod theme;
mod toast_state;
mod views;
#[cfg(test)]
mod visual_tests;
#[cfg(test)]
mod visual_wave5_tests;

use std::path::PathBuf;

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
    let vault_path = store_default_path();
    if let Some(dir) = vault_path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }

    let app = KeyVaultApp::new(instance, cfg, cfg_path, vault_path);
    cpui::run(app.main_window_options(), app)
}

/// 保险库默认路径：`$XDG_DATA_HOME/keyvault/vault.kvlt`（缺省 `~/.local/share`）。
fn store_default_path() -> PathBuf {
    let data = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var("HOME").ok().map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."));
    data.join("keyvault").join("vault.kvlt")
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
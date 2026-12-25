//! `keyvaultd` 二进制入口。
//!
//! 参数（手写 `std::env::args` 解析，daemon 不引 clap）：
//! - `--vault <path>`：保险库路径（缺省 `store::vault_default_path()`）；
//! - `--config <path>`：配置路径（缺省 `config::config_default_path()`）；
//! - `--socket <path>`：控制 IPC 路径（缺省 `$XDG_RUNTIME_DIR/keyvaultd.sock`）；
//! - `--version`：打印版本退出。
//!
//! 运行 = `keyvault_daemon::run(cfg)`（current_thread 运行时；细节见 lib.rs）。

use std::path::PathBuf;

use keyvault_daemon::DaemonConfig;

const USAGE: &str = "用法：keyvaultd [--vault <path>] [--config <path>] [--socket <path>] [--version]";

fn main() {
    let mut vault_path: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut socket_path: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => vault_path = Some(take_value(&mut args, &arg)),
            "--config" => config_path = Some(take_value(&mut args, &arg)),
            "--socket" => socket_path = Some(take_value(&mut args, &arg)),
            "--version" => {
                println!("keyvaultd {}", keyvault_daemon::DAEMON_VERSION);
                std::process::exit(0);
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            other => {
                eprintln!("未知参数：{other}\n{USAGE}");
                std::process::exit(2);
            }
        }
    }

    let cfg = DaemonConfig {
        vault_path: vault_path.unwrap_or_else(keyvault_core::store::vault_default_path),
        config_path: config_path.unwrap_or_else(keyvault_core::config::config_default_path),
        socket_path,
        // 薄客户端审批拉起默认开启（`--prompt` 找不到 keyvault-app 时静默降级）。
        spawn_prompt_app: true,
        prompt_app_path: None,
    };
    eprintln!(
        "[keyvaultd] 启动：socket={} vault={}",
        cfg.socket_path
            .clone()
            .unwrap_or_else(keyvault_daemon::default_socket_path)
            .display(),
        cfg.vault_path.display()
    );
    if let Err(e) = keyvault_daemon::run(cfg) {
        eprintln!("[keyvaultd] 退出：{e}");
        std::process::exit(1);
    }
}

/// 取 `--flag <value>` 的值（缺失即报错退出）。
fn take_value(args: &mut impl Iterator<Item = String>, flag: &str) -> PathBuf {
    match args.next() {
        Some(value) => PathBuf::from(value),
        None => {
            eprintln!("参数 {flag} 缺少值\n{USAGE}");
            std::process::exit(2);
        }
    }
}

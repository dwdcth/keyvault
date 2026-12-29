//! `run(cfg)` 编排：加载配置 → 组装 state / hub → 按需启动浏览器桥接、
//! SSH Agent、LAN 服务 → 绑定控制 IPC → **current_thread** tokio 运行时内跑
//! accept 循环 + 心跳 + 停机信号（Unix SIGTERM/SIGINT；Windows
//! Ctrl+C），直至 `Op::Quit` 或信号 → 优雅停机。
//!
//! 线程 / 运行时结构：
//! - 主（调用）线程：同步编排 + `Runtime::block_on`；
//! - browser-bridge / ssh-agent / lan-server：各自的自管 std 服务线程（不动）；
//! - IPC 连接任务：current_thread 运行时上的 tokio task（dispatch 走
//!   `spawn_blocking` 阻塞线程池，Argon2id 不卡心跳）。
//!
//! 平台差异吸收：控制 IPC 的监听建立（Unix UDS bind / Windows 命名管道
//! 首实例）与停机信号（`shutdown_signal`）在本模块 cfg 分支内处理，
//! 其余编排流程两平台共用。

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use keyvault_core::config::{self, LanSettings};
use tokio::sync::watch;

use crate::browser_host::DaemonBridgeHandler;
use crate::ipc::{self, IpcContext};
use crate::prompt::{PromptHub, SpawnConfig};
use crate::ssh_host::HubSignApproval;
use crate::state::DaemonState;
use crate::tasks::{auto_lock_task, backup_task};
use crate::DaemonConfig;

/// 浏览器桥接每连接并发上限（与桌面侧一致）。
const MAX_BRIDGE_CONNECTIONS: usize = 16;

/// daemon 阻塞运行直至 `Op::Quit`（同 UID 控制连接）或 SIGTERM/SIGINT
/// （Windows：Ctrl+C）。
pub fn run(cfg: DaemonConfig) -> Result<(), String> {
    let app_cfg = config::load(&cfg.config_path);
    let state = Arc::new(DaemonState::new(
        &cfg.vault_path,
        app_cfg.auto_lock_minutes,
        app_cfg.backup.clone(),
    )?);
    let hub = Arc::new(PromptHub::new());
    let spawn = SpawnConfig::from_daemon(&cfg);

    // ---- 浏览器桥接（KeePassXC-Browser UDS；启动失败不阻断 daemon 其余职能）。
    let mut bridge_handle = None;
    if app_cfg.browser.enabled && app_cfg.daemon.browser_bridge {
        let socket = resolve_browser_socket(&app_cfg.browser.socket_path);
        let gen_opts = keyvault_core::generator::PasswordOptions {
            length: app_cfg.generator_opts.password_length,
            upper: app_cfg.generator_opts.password_upper,
            lower: app_cfg.generator_opts.password_lower,
            digits: app_cfg.generator_opts.password_digits,
            symbols: app_cfg.generator_opts.password_symbols,
            exclude_ambiguous: app_cfg.generator_opts.password_exclude_ambiguous,
        };
        let handler = DaemonBridgeHandler::new(
            Arc::clone(&state),
            Arc::clone(&hub),
            spawn.clone(),
            app_cfg.url_rules.blocked_uris.clone(),
        )
        .with_generator_opts(gen_opts);
        match keyvault_browser_bridge::server::start_server(
            Some(&socket),
            handler,
            MAX_BRIDGE_CONNECTIONS,
        ) {
            Ok(handle) => {
                eprintln!("[keyvaultd] 浏览器桥接监听：{}", socket.display());
                bridge_handle = Some(handle);
            }
            Err(e) => eprintln!("[keyvaultd] 浏览器桥接启动失败：{e}"),
        }
    }

    // ---- SSH Agent（UDS；快照由 state 在解锁 / 锁定时刷新）。
    let mut ssh_handle = None;
    if app_cfg.ssh_agent.enabled && app_cfg.daemon.ssh_agent {
        let socket = keyvault_ssh_agent::resolve_socket_path(&app_cfg.ssh_agent.socket_path);
        let require_confirm = Arc::new(AtomicBool::new(app_cfg.ssh_agent.require_confirm));
        let approval = Arc::new(HubSignApproval { hub: Arc::clone(&hub), spawn: spawn.clone() });
        let handle = keyvault_ssh_agent::serve(
            &socket,
            Arc::clone(&state.ssh_snapshot),
            require_confirm,
            approval,
            |text| eprintln!("[keyvaultd] ssh-agent：{text}"),
        );
        eprintln!("[keyvaultd] SSH Agent 监听：{}", socket.display());
        ssh_handle = Some(handle);
    }

    // ---- LAN 服务（HTTPS 共享；默认关，显式启用且配置了地址才启动）。
    if app_cfg.lan.enabled
        && !app_cfg.lan.bind.trim().is_empty()
        && let Err(e) = start_lan(&state, &app_cfg.lan)
    {
        eprintln!("[keyvaultd] LAN 服务启动失败：{e}");
    }

    // ---- Linux Secret Service Provider（org.freedesktop.secrets，纯 Rust zbus；
    // 无会话 D-Bus 时仅告警降级，绝不阻断 keyvaultd）。
    let secret_service_handle = if app_cfg.daemon.secret_service {
        Some(crate::secret_service::spawn(Arc::clone(&state)))
    } else {
        None
    };

    // ---- 控制 IPC（绑定失败 = daemon 无法被管理，直接报错退出）。
    let socket_path = cfg
        .socket_path
        .clone()
        .unwrap_or_else(crate::default_socket_path);
    #[cfg(unix)]
    let std_listener = ipc::bind_socket(&socket_path)
        .map_err(|e| format!("控制 IPC 绑定失败（{}）：{e}", socket_path.display()))?;
    // Windows：管道名即路径文本（`\\.\pipe\keyvaultd_<USERNAME>`；命名
    // 管道不走文件系统，无 bind / remove_file 步骤——首实例创建在
    // 运行时上下文内的 `ipc_win::bind_pipe`）。
    #[cfg(windows)]
    let pipe_name = socket_path.to_string_lossy().into_owned();
    let (quit_tx, quit_rx) = watch::channel(false);
    let ctx = Arc::new(IpcContext { state: Arc::clone(&state), hub: Arc::clone(&hub), quit: quit_tx });

    eprintln!(
        "[keyvaultd] 就绪：socket={} vault={}",
        socket_path.display(),
        cfg.vault_path.display()
    );

    // ---- current_thread 运行时（严禁多线程工作栈）。
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio 运行时创建失败：{e}"))?;
    let outcome: Result<(), String> = rt.block_on(async {
        // ---- 控制 IPC 监听建立（失败短路 Err：无法被管理的 daemon 不
        // 该带病运行；Unix `from_std` 与 Windows 首个管道实例的
        // `CreateNamedPipeW` 都需要运行时 reactor 上下文，必须在此创建）。
        #[cfg(unix)]
        let control = match ipc::from_std_listener(std_listener) {
            Ok(listener) => ipc::serve_ipc(listener, ctx),
            Err(e) => return Err(format!("控制 IPC 初始化失败：{e}")),
        };
        #[cfg(windows)]
        let control = match crate::ipc_win::bind_pipe(&pipe_name) {
            Ok(server) => crate::ipc_win::serve_ipc_win(server, pipe_name, ctx),
            Err(e) => {
                return Err(format!("控制 IPC 绑定失败（{}）：{e}", socket_path.display()))
            }
        };
        tokio::spawn(auto_lock_task(Arc::clone(&state)));
        tokio::spawn(backup_task(Arc::clone(&state)));
        let mut quit = quit_rx.clone();
        tokio::select! {
            _ = control => {}
            _ = shutdown_signal() => {}
            _ = ipc::wait_quit(&mut quit) => {}
        }
        Ok(())
    });

    // ---- 优雅停机：停服务线程 → 删 socket 文件（Unix；Windows 命名管道
    // 无文件实体，严禁对 `\\.\pipe\...` remove_file）→ 锁定（擦除明文）。
    drop(rt);
    if let Some(handle) = bridge_handle {
        handle.stop();
    }
    if let Some(handle) = ssh_handle {
        let _ = handle.stop();
    }
    if let Some(handle) = secret_service_handle {
        handle.stop();
    }
    state.shutdown_lan();
    #[cfg(unix)]
    let _ = std::fs::remove_file(&socket_path);
    state.lock_now();
    outcome
}

/// 启动 LAN 服务（B 轨实现；serve 失败即返回错误文案）。
fn start_lan(state: &Arc<DaemonState>, lan: &LanSettings) -> Result<(), String> {
    let addr: std::net::SocketAddr = lan
        .bind
        .trim()
        .parse()
        .map_err(|_| format!("监听地址无效：{}", lan.bind))?;
    let backend: Arc<dyn keyvault_lan_server::VaultBackend> = state.clone();
    match keyvault_lan_server::serve(
        addr,
        backend,
        keyvault_lan_server::LanConfig {
            read_only: lan.read_only,
            hide_export: lan.hide_export,
            pqc_tls: lan.pqc_tls,
        },
        Some(keyvault_lan_server::devices_default_path()),
    ) {
        Ok(startup) => {
            eprintln!(
                "[keyvaultd] LAN 服务监听：https://{}（指纹 {}）",
                startup.bind_addr, startup.tls_sha256_fingerprint
            );
            state.set_lan(startup);
            Ok(())
        }
        Err(e) => Err(e.to_string()),
    }
}

/// 浏览器桥接 socket 路径（空串 → 官方缺省路径）。
fn resolve_browser_socket(configured: &str) -> PathBuf {
    if configured.trim().is_empty() {
        keyvault_browser_bridge::server::default_socket_path()
    } else {
        PathBuf::from(configured.trim())
    }
}

/// 停机信号（Unix）：SIGTERM / SIGINT 任一到达即完成（信号源不可用
/// 时永久挂起，靠 Quit 退出）。
#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
        (Ok(mut term), Ok(mut int)) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        }
        _ => std::future::pending::<()>().await,
    }
}

/// 停机信号（Windows）：Ctrl+C（`tokio::signal::ctrl_c`，覆盖
/// CTRL_C_EVENT 控制台事件；服务场景下的标准停机信号源）。信号源不可
/// 用（无控制台）时永久挂起，靠 `Op::Quit` 退出，与 Unix 侧语义一致。
#[cfg(windows)]
async fn shutdown_signal() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

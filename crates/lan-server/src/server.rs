//! `serve()` 承载模型：调用线程 `std::net::TcpListener::bind`（失败即 Err）→
//! 生成自签证书 → **专用 std 线程**内 `tokio current_thread` runtime 跑
//! TLS + HTTP 服务循环（调用方无需自带异步运行时）。
//!
//! 退出协议：`stop` 标志 + `tokio::time::timeout(200ms)` 心跳检查；
//! 连接数上限 64（信号量 try_acquire，超限直接关流）。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;

use crate::http::{base_router, ConnState};
use crate::pairing::{DeviceRegistry, PairingState};
use crate::ratelimit::RateLimiter;
use crate::tls;
use crate::{LanConfig, LanShared, LanStartup, LanServerHandle, VaultBackend};

/// 同时服务的 TLS 连接上限（防资源耗尽）。
const MAX_CONNECTIONS: usize = 64;

/// 停止标志 + JoinHandle 容器（stop() 取出并 join，幂等）。
pub(crate) struct StopJoin {
    pub join: Mutex<Option<std::thread::JoinHandle<()>>>,
}

pub(crate) fn serve_impl(
    bind: SocketAddr,
    backend: Arc<dyn VaultBackend>,
    cfg: LanConfig,
    devices_path: Option<PathBuf>,
) -> std::io::Result<LanStartup> {
    // 1. 调用线程绑定（失败立即报错；端口 0 → 系统分配）
    let std_listener = std::net::TcpListener::bind(bind)?;
    let bind_addr = std_listener.local_addr()?;
    std_listener.set_nonblocking(true)?;

    // 2. 自签证书 + 指纹 + rustls 配置（ring 或 rustls-pq-rustcrypto X25519MLKEM768）
    let pqc_tls = cfg.pqc_tls;
    let material = tls::generate(bind.ip())?;
    let fingerprint = material.fingerprint.clone();
    let tls_config = Arc::new(tls::server_config(&material, pqc_tls)?);
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_config);

    // 3. 共享状态（设备表从盘加载；失败 → 空表）
    let shared = Arc::new(Mutex::new(LanShared {
        stop: false,
        pairing: PairingState::new(),
        devices: DeviceRegistry::load(devices_path),
        ratelimit: RateLimiter::new(),
        cfg: Some(cfg),
    }));

    // 4. 在调用线程构建 current_thread runtime（构建失败同步报错），随后移入
    //    专用线程驱动（Runtime 是 Send；仅该线程 block_on）
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let base = base_router();
    let thread_shared = shared.clone();
    let handle_join = Arc::new(StopJoin {
        join: Mutex::new(None),
    });
    let thread = std::thread::Builder::new()
        .name("keyvault-lan-server".to_owned())
        .spawn(move || {
            rt.block_on(run_loop(std_listener, acceptor, backend, base, thread_shared));
        })?;
    *handle_join.join.lock().unwrap_or_else(|e| e.into_inner()) = Some(thread);

    Ok(LanStartup {
        bind_addr,
        tls_sha256_fingerprint: fingerprint,
        pqc_tls,
        handle: LanServerHandle {
            inner: shared,
            thread: Some(handle_join),
        },
    })
}

/// accept 循环：200ms 心跳检查 stop；每连接 tokio::spawn（信号量限 64）。
async fn run_loop(
    std_listener: std::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    backend: Arc<dyn VaultBackend>,
    base: axum::Router<ConnState>,
    shared: Arc<Mutex<LanShared>>,
) {
    let listener = match tokio::net::TcpListener::from_std(std_listener) {
        Ok(l) => l,
        Err(_) => return,
    };
    let conn_slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        if shared.lock().unwrap_or_else(|e| e.into_inner()).stop {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((stream, peer))) => {
                // 连接数上限：超限直接关流（不握手）
                let Ok(permit) = conn_slots.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_state = ConnState {
                    shared: shared.clone(),
                    backend: backend.clone(),
                    peer,
                };
                let router = base.clone().with_state(conn_state);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    // TLS 握手失败：直接断开
                    if let Ok(tls_stream) = acceptor.accept(stream).await {
                        let _ = auto::Builder::new(TokioExecutor::new())
                            .serve_connection_with_upgrades(
                                TokioIo::new(tls_stream),
                                TowerToHyperService::new(router),
                            )
                            .await;
                    }
                });
            }
            Ok(Err(_)) => {
                // accept 系统错误（如瞬时 EMFILE）：短暂退避避免忙转
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_elapsed) => {
                // 200ms 心跳：回到循环顶检查 stop 标志
            }
        }
    }
}

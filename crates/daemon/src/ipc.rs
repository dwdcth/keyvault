//! 控制 IPC 服务器：控制通道上的行分帧 JSON 协议（见 `proto`）。
//!
//! - **Unix**：std `UnixListener::bind` → chmod 0600 → `from_std`（先删除
//!   遗留 socket 文件）；每连接先 `peer_cred()` 校验同 UID（`quit` 因此
//!   只对同 UID 可达）；
//! - **Windows**：`ipc_win` 命名管道轮转实例（`\\.\pipe\keyvaultd_<用户>`），
//!   同用户校验由 SDDL DACL 在内核 `CreateFile` 阶段等价保证（见
//!   [`handle_conn`] 的安全等价论证）；
//! - 协议循环 [`handle_stream`] 平台无关（`AsyncRead` + `AsyncWrite`
//!   泛型，两平台连接任务共用）；
//! - 单行上限 1 MiB（超限断开连接）；
//! - dispatch 在 `spawn_blocking` 中执行（Argon2id 解锁不卡心跳任务）；
//! - 任何请求都刷新 `ui_present` 与自动锁定计时（`attach` 语义即在于此）。

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixListener as StdListener;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;

use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::proto::{self, GenerateInfo, LanAction, ListResult, Op, PromptAction, Request, Response};
use crate::prompt::PromptHub;
use crate::state::DaemonState;

/// 单行请求上限（超出即断开，防内存放大）。
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// dispatch 上下文（各连接任务共享）。
pub struct IpcContext {
    /// daemon 全局状态。
    pub state: Arc<DaemonState>,
    /// 审批提示中枢。
    pub hub: Arc<PromptHub>,
    /// 优雅停机信号（`Op::Quit` 置位）。
    pub quit: watch::Sender<bool>,
}

/// 绑定控制 socket（0600；遗留文件先删）。返回 std listener——
/// tokio 化（`from_std`）必须在运行时上下文内做（见 `from_std_listener`）。
#[cfg(unix)]
pub fn bind_socket(path: &Path) -> std::io::Result<StdListener> {
    crate::ensure_parent(path);
    let _ = std::fs::remove_file(path);
    let std_listener = StdListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    std_listener.set_nonblocking(true)?;
    Ok(std_listener)
}

/// std listener → tokio listener（须在运行时上下文内调用）。
#[cfg(unix)]
pub fn from_std_listener(listener: StdListener) -> std::io::Result<UnixListener> {
    UnixListener::from_std(listener)
}

/// accept 循环（`quit` 置位或 bind 失效时退出）。
#[cfg(unix)]
pub async fn serve_ipc(listener: UnixListener, ctx: Arc<IpcContext>) {
    let mut quit_rx = ctx.quit.subscribe();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let ctx = ctx.clone();
                    tokio::spawn(handle_conn(stream, ctx));
                }
                Err(e) => {
                    eprintln!("[keyvaultd] 控制 IPC accept 失败：{e}");
                    break;
                }
            },
            _ = wait_quit(&mut quit_rx) => break,
        }
    }
}

/// `quit` 置位时完成（watch 通道保值，无丢失唤醒窗口）。
pub async fn wait_quit(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// 单连接处理（Unix）：`SO_PEERCRED` 同 UID 校验 → 协议循环
/// [`handle_stream`]。
///
/// 安全等价性（Windows 侧论证）：Unix 在此用 `SO_PEERCRED` 拒绝异
/// UID 连接；Windows 命名管道（`ipc_win`）由创建实例的 SDDL DACL
/// `D:(A;;GA;;;<当前用户 SID>)` 在内核 `CreateFile`（客户端建立连接）
/// 阶段拒绝异 SID 连接——校验时机更早（连接建立而非协议首读）且无法
/// 在用户态绕过，安全等级不低于 `SO_PEERCRED`；故 `handle_stream`
/// 不做平台二次校验，两个平台等价地只服务当前用户。
#[cfg(unix)]
async fn handle_conn(stream: UnixStream, ctx: Arc<IpcContext>) {
    // SO_PEERCRED 同 UID 校验：不匹配立即关闭（协议红线）。
    match stream.peer_cred() {
        Ok(cred) if cred.uid() == unsafe { libc::getuid() } => {}
        _ => return,
    }
    handle_stream(stream, ctx).await
}

/// 协议循环（平台无关，Unix / Windows 连接任务共用）：逐行
/// 「请求 → 响应」。连接身份校验由调用方在进入前完成（Unix：
/// `SO_PEERCRED` 见 `handle_conn`；Windows：SDDL DACL 见 `ipc_win`）。
pub(crate) async fn handle_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    ctx: Arc<IpcContext>,
) {
    let mut reader = BufReader::new(stream);
    loop {
        let line = match read_line_limited(&mut reader).await {
            Ok(Some(line)) => line,
            Ok(None) => return, // 对端关闭
            Err(_) => return,  // 超限 / IO 失败 → 断开
        };
        let resp = match String::from_utf8(line).ok().and_then(|text| {
            let text = text.trim();
            if text.is_empty() {
                None
            } else {
                Some(text.to_owned())
            }
        }) {
            None => continue, // 空行跳过（含无效 UTF-8 行）
            Some(text) => {
                // 先取 id 再解析 op：坏请求也能带回显序号应答。
                let id = serde_json::from_str::<serde_json::Value>(&text)
                    .ok()
                    .and_then(|v| v.get("id").and_then(|i| i.as_u64()))
                    .unwrap_or(0);
                match serde_json::from_str::<Request>(&text) {
                    Ok(req) => {
                        // quit 必须等响应写出后才触发停机（否则客户端读不到最终应答）。
                        let is_quit = matches!(req.op, Op::Quit);
                        let ctx = ctx.clone();
                        let resp = tokio::task::spawn_blocking(move || dispatch(&ctx, req))
                            .await
                            .unwrap_or_else(|_| Response::err(id, "内部处理失败"));
                        (resp, is_quit)
                    }
                    Err(e) => (Response::err(id, format!("请求解析失败：{e}")), false),
                }
            }
        };
        let (resp, is_quit) = resp;
        if write_line(&mut reader, &resp).await.is_err() {
            return;
        }
        if is_quit {
            let _ = ctx.quit.send(true);
            return;
        }
    }
}

/// 读一行（不含换行）；`Ok(None)` = 干净 EOF；超上限 / IO 失败 → `Err`。
async fn read_line_limited<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::with_capacity(8192);
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            // EOF：无残留 → 干净关闭；有残留 → 半行请求，按已读内容交付。
            return Ok(if line.is_empty() { None } else { Some(line) });
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                line.extend_from_slice(&available[..pos]);
                reader.consume(pos + 1);
                return Ok(Some(line));
            }
            None => {
                line.extend_from_slice(available);
                let len = available.len();
                reader.consume(len);
                if line.len() > MAX_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "请求行超过 1 MiB 上限",
                    ));
                }
            }
        }
    }
}

/// 写一行响应（JSON + `\n`；`get_mut` 需要 `S: AsyncRead`——`BufReader`
/// 的读写两端同界）。
async fn write_line<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    resp: &Response,
) -> std::io::Result<()> {
    let mut out = resp.encode();
    out.push('\n');
    reader.get_mut().write_all(out.as_bytes()).await
}

/// 序列化辅助（编码失败降级空对象，绝不因载荷问题卡协议）。
fn to_value<T: Serialize>(value: T) -> serde_json::Value {
    serde_json::to_value(value).unwrap_or_else(|_| serde_json::json!({}))
}

/// `Result<T, String>` → 成功载荷 / 失败应答。
fn ok_or_err<T: Serialize>(id: u64, value: Result<T, String>) -> Response {
    match value {
        Ok(v) => Response::ok(id, to_value(v)),
        Err(e) => Response::err(id, e),
    }
}

/// 全 op 分发（阻塞线程执行；任何请求刷新 UI 在场与自动锁定计时）。
fn dispatch(ctx: &IpcContext, req: Request) -> Response {
    ctx.hub.touch();
    ctx.state.refresh_activity();
    let id = req.id;
    match req.op {
        Op::Status => Response::ok(id, status_result(ctx)),
        Op::Unlock { password } => {
            ok_or_err(id, ctx.state.unlock(&password).map(|_| serde_json::json!({})))
        }
        Op::Lock => {
            ctx.state.lock_now();
            Response::ok(id, serde_json::json!({}))
        }
        Op::List { query, limit } => {
            let items = ctx.state.list(&query, limit);
            Response::ok(id, to_value(ListResult { items }))
        }
        Op::Get { item } => ok_or_err(id, ctx.state.get(&item).ok_or_else(|| "未解锁或条目不存在".to_owned())),
        Op::Totp { item } => ok_or_err(
            id,
            ctx.state
                .totp_info(&item)
                .ok_or_else(|| "未解锁、条目不存在或未配置 TOTP".to_owned()),
        ),
        Op::Generate { length, upper, lower, digits, symbols, exclude_ambiguous } => ok_or_err(
            id,
            ctx.state
                .generate(&keyvault_lan_server::GenerateParams {
                    length,
                    upper,
                    lower,
                    digits,
                    symbols,
                    exclude_ambiguous,
                })
                .map(|value| GenerateInfo { value }),
        ),
        Op::BackupNow => ok_or_err(
            id,
            ctx.state
                .backup_now()
                .map(|path| proto::BackupInfo { path: path.display().to_string() }),
        ),
        Op::Attach => {
            ctx.hub.touch();
            Response::ok(id, serde_json::json!({}))
        }
        Op::Quit => Response::ok(id, serde_json::json!({})),
        Op::Lan { action } => lan_op(ctx, id, action),
        Op::Prompt { action } => prompt_op(ctx, id, action),
    }
}

/// `status` 载荷。
fn status_result(ctx: &IpcContext) -> serde_json::Value {
    let state = &ctx.state;
    to_value(proto::StatusInfo {
        locked: state.locked(),
        vault_path: state.vault_path().display().to_string(),
        item_count: state.item_count(),
        auto_lock_minutes: state.auto_lock_minutes(),
        lan: state.lan_info(),
        version: crate::DAEMON_VERSION.to_owned(),
    })
}

/// LAN 系列操作。
fn lan_op(ctx: &IpcContext, id: u64, action: LanAction) -> Response {
    let state = &ctx.state;
    match action {
        LanAction::Enable { bind, read_only, hide_export } => {
            if state.lan_running() {
                return Response::err(id, "LAN 服务已在运行");
            }
            let addr: std::net::SocketAddr = match bind.trim().parse() {
                Ok(addr) => addr,
                Err(_) => return Response::err(id, format!("监听地址无效：{bind}")),
            };
            let backend: Arc<dyn keyvault_lan_server::VaultBackend> = state.clone();
            match keyvault_lan_server::serve(
                addr,
                backend,
                keyvault_lan_server::LanConfig { read_only, hide_export },
                Some(keyvault_lan_server::devices_default_path()),
            ) {
                Ok(startup) => {
                    state.set_lan(startup);
                    eprintln!("[keyvaultd] LAN 服务已启用：https://{}", bind.trim());
                    Response::ok(id, to_value(state.lan_info()))
                }
                Err(e) => Response::err(id, format!("LAN 启动失败：{e}")),
            }
        }
        LanAction::Disable => {
            state.shutdown_lan();
            Response::ok(id, serde_json::json!({}))
        }
        LanAction::Status => Response::ok(id, to_value(state.lan_info())),
        LanAction::NewCode => match state.lan_new_code() {
            Some(code) => Response::ok(
                id,
                to_value(proto::PairingInfo {
                    code: code.code,
                    expires_at: code.expires_at.to_rfc3339(),
                }),
            ),
            None => Response::err(id, "LAN 服务未启用"),
        },
        LanAction::Revoke { device } => match state.lan_revoke(&device) {
            Some(true) => Response::ok(id, serde_json::json!({})),
            Some(false) => Response::err(id, format!("设备不存在：{device}")),
            None => Response::err(id, "LAN 服务未启用"),
        },
    }
}

/// 审批提示系列操作。
fn prompt_op(ctx: &IpcContext, id: u64, action: PromptAction) -> Response {
    let hub = &ctx.hub;
    match action {
        PromptAction::List => Response::ok(id, to_value(hub.snapshot())),
        PromptAction::Get { prompt } => match hub.get(&prompt) {
            Some(summary) => Response::ok(id, to_value(summary)),
            None => Response::err(id, format!("提示不存在或已过期：{prompt}")),
        },
        PromptAction::Respond { prompt, approved } => {
            if hub.respond(&prompt, approved) {
                Response::ok(id, serde_json::json!({}))
            } else {
                Response::err(id, format!("提示不存在或已超时：{prompt}"))
            }
        }
    }
}

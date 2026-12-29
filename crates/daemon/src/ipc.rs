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
//! - 活动语义（Wave 8 P0-6）：`hub.touch()` 仅 `Op::Attach`；
//!   `refresh_activity()` 仅用户库操作（Unlock / List / Get / Totp /
//!   BackupNow），`Status` / `Attach` / `Prompt::List` 等轮询类不刷新。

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

/// 全 op 分发（阻塞线程执行）。
///
/// Wave 8 P0-6 活动语义：
/// - `ctx.hub.touch()` **仅** `Op::Attach`（UI 在场心跳；普通请求不再
///   续命 120 秒 spawn 抑制窗口）；
/// - `refresh_activity()` 仅用户库操作（`Unlock` / `List` / `Get` / `Totp`
///   / `BackupNow`）；`Status` / `Attach` / `Quit` / `Prompt::List` /
///   `Generate` / `Lan` 不刷新自动锁定计时（轮询类请求不得把保险库
///   永远保持在解锁态）。
fn dispatch(ctx: &IpcContext, req: Request) -> Response {
    let id = req.id;
    let user_vault_op = matches!(
        req.op,
        Op::Unlock { .. } | Op::List { .. } | Op::Get { .. } | Op::Totp { .. } | Op::BackupNow
    );
    if user_vault_op {
        ctx.state.refresh_activity();
    }
    match req.op {
        Op::Status => Response::ok(id, status_result(ctx)),
        Op::Unlock { password } => {
            ok_or_err(id, ctx.state.unlock(password.as_str()).map(|_| serde_json::json!({})))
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
                .generate_with_options(&keyvault_core::generator::PasswordOptions {
                    length,
                    upper,
                    lower,
                    digits,
                    symbols,
                    exclude_ambiguous,
                })
                .map(|value| GenerateInfo { value: keyvault_core::model::SecretString::new(value) }),
        ),
        Op::BackupNow => ok_or_err(
            id,
            ctx.state
                .backup_now()
                .map(|path| proto::BackupInfo { path: path.display().to_string() }),
        ),
        Op::Attach => {
            // UI 在场心跳：唯一 touch 点。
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
        LanAction::Enable { bind, read_only, hide_export, pqc_tls } => {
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
                keyvault_lan_server::LanConfig { read_only, hide_export, pqc_tls },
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
                    code: keyvault_core::model::SecretString::new(code.code),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::auto_lock_deadline_of;
    use chrono::Utc;
    use keyvault_core::config::BackupConfig;
    use keyvault_core::model::{Account, AccountKind, Vault};

    /// 最小可解锁保险库（一个本地账户，零条目）。
    fn minimal_vault() -> Vault {
        let now = Utc::now();
        Vault {
            accounts: vec![Account {
                id: "acct-local".to_owned(),
                label: "本地保险库".to_owned(),
                kind: AccountKind::Local,
                color_seed: 7,
                locked: false,
                created_at: now,
                updated_at: now,
                last_sync_at: None,
            }],
            ..Vault::default()
        }
    }

    /// 测试上下文（临时保险库 + 已解锁 + 自动锁定 5 分钟）。
    fn test_ctx(minutes: u32) -> (Arc<IpcContext>, Arc<DaemonState>) {
        let dir = tempfile::tempdir().expect("tempdir 失败");
        let path = dir.path().join("ipc-test.kvlt");
        keyvault_core::store::create(&path, "pw", &minimal_vault()).expect("建库失败");
        let state = Arc::new(
            DaemonState::new(&path, minutes, BackupConfig::default()).expect("状态构建失败"),
        );
        state.unlock("pw").expect("解锁失败");
        let (quit_tx, _quit_rx) = watch::channel(false);
        let ctx = Arc::new(IpcContext {
            state: Arc::clone(&state),
            hub: Arc::new(PromptHub::new()),
            quit: quit_tx,
        });
        // tempdir 生命周期交给泄漏式保留（测试进程内可接受）。
        std::mem::forget(dir);
        (ctx, state)
    }

    fn request(op: Op) -> Request {
        Request { id: 1, op }
    }

    /// P0-6：Status / Attach / Prompt::List 不刷新自动锁定计时；
    /// List（用户库操作）刷新。
    #[test]
    fn dispatch_refreshes_activity_only_on_user_vault_ops() {
        let (ctx, state) = test_ctx(5);
        let baseline = auto_lock_deadline_of(&state).expect("解锁后应有截止时刻");
        // 等 10ms 保证 Instant 前进可分辨。
        std::thread::sleep(std::time::Duration::from_millis(10));

        // Status：不刷新。
        let _ = dispatch(&ctx, request(Op::Status));
        assert_eq!(auto_lock_deadline_of(&state), Some(baseline), "Status 不应刷新计时");

        // Prompt::List：不刷新。
        let _ = dispatch(&ctx, request(Op::Prompt { action: PromptAction::List }));
        assert_eq!(auto_lock_deadline_of(&state), Some(baseline), "Prompt::List 不应刷新计时");

        // Attach：不刷新活动计时（只 touch UI 在场）。
        let _ = dispatch(&ctx, request(Op::Attach));
        assert_eq!(auto_lock_deadline_of(&state), Some(baseline), "Attach 不应刷新计时");

        // List：用户库操作 → 刷新（截止时刻后移）。
        let _ = dispatch(&ctx, request(Op::List { query: String::new(), limit: 10 }));
        let refreshed = auto_lock_deadline_of(&state).expect("List 后应有截止时刻");
        assert!(refreshed > baseline, "List 应刷新自动锁定计时: {refreshed:?} <= {baseline:?}");
    }

    /// P0-6：`hub.touch()` 仅 `Op::Attach`——Status / List 不改变 UI 在场态。
    #[test]
    fn dispatch_touches_hub_only_on_attach() {
        let (ctx, _state) = test_ctx(0);
        assert!(!ctx.hub.ui_present(), "从未 attach 应不在场");
        let _ = dispatch(&ctx, request(Op::Status));
        let _ = dispatch(&ctx, request(Op::List { query: String::new(), limit: 5 }));
        assert!(!ctx.hub.ui_present(), "普通请求不应制造 UI 在场");
        let _ = dispatch(&ctx, request(Op::Attach));
        assert!(ctx.hub.ui_present(), "Attach 应 touch UI 在场");
    }
}

//! Windows 命名管道控制 IPC：`\\.\pipe\keyvaultd_<USERNAME>` 上的
//! [`crate::ipc`] 协议服务端（行分帧 JSON；连接处理复用平台无关
//! `ipc::handle_stream`）。
//!
//! # 监听模式（tokio 轮转实例）
//! tokio 的管道实例 = 「已创建、待客户端连入」的 `CreateNamedPipeW`
//! 句柄；accept 循环 = `server.connect().await` 成功后**立刻**创建下一
//! 实例、再派发本连接——始终有一个待连实例在挂，多客户端并发连接不丢。
//!
//! # 安全三件套（每个实例齐全；底层见 `win_pipe` 模块头）
//! - `PIPE_REJECT_REMOTE_CLIENTS`：拒 SMB 远端连入；
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE`：**仅首个实例**（`bind_pipe`）——
//!   防同名管道劫持；后续轮转实例不带此旗标（名称已被本进程持有，带
//!   上必因「非首实例」而 `PermissionDenied`，见 tokio 文档；劫持面
//!   已由首实例挡住，不受影响）；
//! - 当前用户 SID 独占 SDDL DACL：`SecurityDescriptorGuard` 经
//!   `create_with_security_attributes_raw` 逐实例设置——内核
//!   `CreateFile` 阶段拒绝异 SID 连接，与 Unix `SO_PEERCRED` 同 UID
//!   校验等价（见 `ipc::handle_conn` 的安全等价论证）。
//!
//! # 优雅退出与清理
//! `Op::Quit` → `ipc::wait_quit` 退出循环（与 Unix `serve_ipc` 一致；
//! 在途连接任务由 supervisor 侧 `drop(rt)` 收尾，两平台同级语义）。
//! **严禁**对 `\\.\pipe\...` 调 `std::fs::remove_file`（管道名由内核随
//! 末实例句柄关闭自动回收，Unix 的遗留 socket 清理不适用）。

use std::io;
use std::sync::Arc;

use keyvault_browser_bridge::win_pipe::SecurityDescriptorGuard;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

use crate::ipc::{handle_stream, wait_quit, IpcContext};

/// 创建一个管道实例（安全三件套齐全）。
///
/// `first=false` 为轮转后续实例：`FILE_FLAG_FIRST_PIPE_INSTANCE` 仅对
/// 首个实例有意义（名称已被本进程创建后，再带此旗标会因「非首实例」
/// 而失败）；拒远端与用户 DACL 则对**每个**实例都必须在创建时设置。
fn create_instance(pipe_name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let guard = SecurityDescriptorGuard::new()?;
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first).reject_remote_clients(true);
    // SAFETY: `attrs` 指向 guard 内存的 SECURITY_ATTRIBUTES——guard 在
    // 本函数存活期内（覆盖整次调用）不被释放或移动语义修改；tokio 在
    // `CreateNamedPipeW` 中同步复制安全描述符后即不再引用该裸指针
    // （不跨 await、不保存），满足「调用期间有效且未被并发修改」契约。
    // guard 于函数返回时正常 Drop（RAII `LocalFree`）。
    unsafe {
        options.create_with_security_attributes_raw(pipe_name, guard.as_security_attributes())
    }
}

/// 首个管道实例（= Unix `bind_socket` 的 Windows 等价物）：安全三件套
/// 齐全；`FILE_FLAG_FIRST_PIPE_INSTANCE` 失败 = 管道名已被其他进程占用
/// （劫持防护）。
///
/// 须在 tokio 运行时上下文内调用（`CreateNamedPipeW` 句柄要注册
/// reactor，同 `UnixListener::from_std` 的运行时要求）。
pub fn bind_pipe(pipe_name: &str) -> io::Result<NamedPipeServer> {
    create_instance(pipe_name, true)
}

/// accept 循环（`serve_ipc` 的 Windows 版；轮转实例模式）：
/// `connect()` 成功 → 立刻创建下一待连实例 → `tokio::spawn` 派发本连接
/// （协议循环复用平台无关 `ipc::handle_stream`）；`quit` 置位或实例
/// 创建失败时退出循环。
pub async fn serve_ipc_win(mut server: NamedPipeServer, pipe_name: String, ctx: Arc<IpcContext>) {
    let mut quit_rx = ctx.quit.subscribe();
    loop {
        // `connect` 取消安全（tokio 文档）：`wait_quit` 先到时不丢连接。
        tokio::select! {
            connected = server.connect() => {
                if let Err(e) = connected {
                    eprintln!("[keyvaultd] 控制 IPC accept 失败：{e}");
                    return;
                }
            }
            _ = wait_quit(&mut quit_rx) => return,
        }
        // 已连入客户端：先轮转下一待连实例（保持随时可连），再派发本连接。
        let next = match create_instance(&pipe_name, false) {
            Ok(next) => next,
            Err(e) => {
                eprintln!("[keyvaultd] 控制 IPC 轮转实例创建失败：{e}");
                return;
            }
        };
        let connected = std::mem::replace(&mut server, next);
        let ctx = ctx.clone();
        tokio::spawn(handle_stream(connected, ctx));
    }
}
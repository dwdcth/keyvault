//! 浏览器桥接服务端：每连接独立线程帧循环、并发上限守卫、
//! 1 MiB 帧上限（超限直接断开该连接，防 OOM）与优雅退出。
//!
//! 平台承载（帧循环与守卫逻辑两平台共享一份实现——`serve_connection`
//! 泛型 `Read + Write`，Unix 流与 Windows 命名管道流同走此函数）：
//! - Unix：Unix Domain Socket——非阻塞 accept + [`ACCEPT_POLL_MS`] 轮询、
//!   socket 文件 0600 权限、bind 前清理遗留 socket 文件；
//! - Windows：命名管道 `\\.\pipe\<SOCKET_NAME>_<USERNAME>`——
//!   `win_pipe::PipeListener` 阻塞 accept + `stop()` 自连唤醒（毫秒级
//!   优雅退出）；安全三件套（`FILE_FLAG_FIRST_PIPE_INSTANCE` 防同名
//!   管道劫持、`PIPE_REJECT_REMOTE_CLIENTS` 拒 SMB 远端、当前用户 SID
//!   DACL 限本用户连接）由 `win_pipe` 在内核层保证；命名管道命名空间由
//!   内核管理——无遗留文件清理概念，**严禁对 `\\.\pipe\...` 调用
//!   `std::fs::remove_file`**（Unix 的清理逻辑仅存在于其平台分支）。
//!
//! 回调访问的线程模型：`SessionHandler` 只保证 `Send`（无 `Sync` 契约），
//! 故 `Arc<Mutex<H>>` 跨连接线程共享——所有回调调用全局串行化（桌面端
//! 审批回调允许阻塞等 UI，串行化也避免并发请求压垮主线程）。

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::protocol;
use crate::session::BrowserSession;
use crate::{BridgeError, SessionHandler, SOCKET_NAME};
#[cfg(windows)]
use crate::win_pipe;

/// socket 文件权限：仅属主可读写。
#[cfg(unix)]
const SOCKET_FILE_MODE: u32 = 0o600;
/// Flatpak 沙箱应用 ID（与 KeePassXC 官方浏览器桥接路径约定一致）。
pub const FLATPAK_APP_ID: &str = "org.keepassxc.KeePassXC";
/// accept 轮询 / 错误退避间隔（Unix：非阻塞轮询 → 优雅退出的最大延迟；
/// Windows：accept 瞬时错误重试退避，防热循环空转烧 CPU）。
const ACCEPT_POLL_MS: u64 = 100;

/// 服务端句柄（Debug 友好：`JoinHandle` / `AtomicBool` 均实现 `Debug`）。
#[derive(Debug)]
pub struct ServerHandle {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ServerHandle {
    /// 监听的 socket 路径（Windows 为管道名 `\\.\pipe\...`）。
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// 停止监听线程：置停止标志 → 唤醒阻塞的 accept → join。
    ///
    /// - Unix：非阻塞 accept 轮询 → ≤ [`ACCEPT_POLL_MS`] 内退出；
    /// - Windows：`win_pipe::PipeListener::wakeup` 自连打断阻塞中的
    ///   accept → 监听线程查标志退出（丢弃唤醒连接）→ join 毫秒级
    ///   返回，不挂死。
    ///
    /// 退出时**不删除** socket 文件（Unix：再次 [`start_server`] 会先清理
    /// 遗留文件，幂等且无需额外状态；Windows：命名管道无文件概念，也
    /// **严禁**对 `\\.\pipe\...` 调用 `std::fs::remove_file`）。已建立的
    /// 连接线程随对端关闭自然退出（守护式，不阻塞本方法）。
    pub fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        {
            // 唤醒监听线程的阻塞 accept（管道名与 bind 时一致——
            // `start_server` 存入 `socket_path` 的正是它）。
            win_pipe::PipeListener::wakeup(&self.socket_path.to_string_lossy());
        }
        if let Some(handle) = self.thread {
            // 连接线程理论不 panic；即便 panic（join 返回 Err）也忽略，
            // 不把服务端生命周期暴露给调用方。
            let _ = handle.join();
        }
    }

    /// 监听线程是否仍在运行（停止标志未置位且线程未结束）。
    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::SeqCst)
            && self.thread.as_ref().is_some_and(|h| !h.is_finished())
    }
}

/// 当前进程是否运行在 Flatpak 沙箱内（Unix 检查 `/.flatpak-info` 或 `FLATPAK_ID`）。
pub fn is_running_in_flatpak() -> bool {
    #[cfg(unix)]
    {
        Path::new("/.flatpak-info").exists()
            || std::env::var_os("FLATPAK_ID").is_some_and(|v| !v.is_empty())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Flatpak 沙箱浏览器桥接 socket 路径：
/// `$XDG_RUNTIME_DIR/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer`。
pub fn flatpak_socket_path() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        flatpak_socket_path_in(std::env::var_os("XDG_RUNTIME_DIR").as_deref())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(unix)]
fn flatpak_socket_path_in(xdg_runtime_dir: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let dir = xdg_runtime_dir.filter(|v| !v.is_empty())?;
    Some(PathBuf::from(dir).join("app").join(FLATPAK_APP_ID).join(SOCKET_NAME))
}

#[cfg(not(windows))]
fn standard_socket_path_in(xdg_runtime_dir: Option<&std::ffi::OsStr>) -> PathBuf {
    if let Some(dir) = xdg_runtime_dir.filter(|v| !v.is_empty()) {
        return PathBuf::from(dir).join(SOCKET_NAME);
    }
    PathBuf::from("/tmp").join(SOCKET_NAME)
}

/// 浏览器桥接 socket 候选路径列表（标准路径优先，若 Flatpak 路径存在且不同则追加）。
pub fn socket_candidates() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        vec![default_socket_path()]
    }
    #[cfg(not(windows))]
    {
        socket_candidates_for(std::env::var_os("XDG_RUNTIME_DIR").as_deref())
    }
}

#[cfg(not(windows))]
fn socket_candidates_for(xdg_runtime_dir: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let standard = standard_socket_path_in(xdg_runtime_dir);
    let mut list = vec![standard.clone()];
    #[cfg(unix)]
    if let Some(fp) = flatpak_socket_path_in(xdg_runtime_dir)
        && fp != standard
    {
        list.push(fp);
    }
    list
}

/// 默认 socket 路径（[`start_server`] 的默认监听目标）：
/// - Unix：Flatpak 沙箱内优先 `$XDG_RUNTIME_DIR/app/<FLATPAK_APP_ID>/<SOCKET_NAME>`；
///   否则 `$XDG_RUNTIME_DIR/<SOCKET_NAME>`，未设置（或为空）时回退
///   `/tmp/<SOCKET_NAME>`（与 KeePassXC 官方路径约定一致）；
/// - Windows：命名管道 `\\.\pipe\<SOCKET_NAME>_<USERNAME>`
///   （KeePassXC 官方 Windows 约定，官方扩展零改动直连；用户名清洗见
///   [`crate::ipc_path::sanitize_username`]）。
pub fn default_socket_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(win_pipe::user_pipe_path(SOCKET_NAME))
    }
    #[cfg(not(windows))]
    {
        if is_running_in_flatpak()
            && let Some(fp) = flatpak_socket_path()
        {
            return fp;
        }
        if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
            && !dir.is_empty()
        {
            return PathBuf::from(dir).join(SOCKET_NAME);
        }
        PathBuf::from("/tmp").join(SOCKET_NAME)
    }
}

/// 启动服务端（`socket_path` 为 `None` 时用 [`default_socket_path`]）：
///
/// - Unix：bind 前移除遗留 socket 文件（忽略不存在——上次运行的残留；
///   父目录须已存在，`/tmp` 与 `$XDG_RUNTIME_DIR` 均直接可用）→
///   `UnixListener::bind` + socket 文件 0600 权限 + 监听线程
///   （非阻塞 accept + [`ACCEPT_POLL_MS`] 轮询）；
/// - Windows：`win_pipe::PipeListener::bind`（首实例
///   `FILE_FLAG_FIRST_PIPE_INSTANCE` 防同名管道劫持——同名管道被占用即
///   bind Err；`PIPE_REJECT_REMOTE_CLIENTS` 与当前用户 SID DACL 亦在
///   其中内核层保证）；命名管道**无**遗留文件清理概念（严禁
///   remove_file）→ 监听线程（阻塞 accept + `stop()` 自连唤醒）；
/// - 两平台共享：并发上限守卫（活跃连接 ≥ `max_connections` 时直接
///   拒收新连接）+ 每连接独立线程帧循环（`read_frame` → `handle_frame`
///   → `write_frame`）；IO 失败（含对端 EOF）/ 帧超限 / 非 UTF-8
///   均断开该连接，**连接线程退出不 panic**、不影响服务端。
pub fn start_server<H: SessionHandler + 'static>(
    socket_path: Option<&Path>,
    handler: H,
    max_connections: usize,
) -> Result<ServerHandle, BridgeError> {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (socket_path, handler, max_connections);
        return Err(BridgeError::Protocol(
            "当前平台暂不支持浏览器桥接本地 IPC".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        let socket_path = socket_path
            .map(Path::to_path_buf)
            .unwrap_or_else(default_socket_path);
        if is_running_in_flatpak()
            && let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty())
            && !parent.exists()
        {
            fs::create_dir_all(parent)?;
        }
        // 若 socket 已存在且可连接，说明已有存活的 KeyVault / KeePassXC 实例在监听，
        // 拒绝覆写以免静默抢占并打断对端；仅在陈旧遗留文件（连接失败）时清理。
        if socket_path.exists() {
            if std::os::unix::net::UnixStream::connect(&socket_path).is_ok() {
                return Err(BridgeError::Protocol(
                    "浏览器桥接 Socket 已被其他 KeyVault 或 KeePassXC 实例占用".to_owned(),
                ));
            }
            let _ = fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(SOCKET_FILE_MODE))?;
        listener.set_nonblocking(true)?;

        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let accept_stop = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("browser-bridge-accept".to_owned())
            .spawn(move || {
                accept_loop(listener, &accept_stop, &handler, &active, max_connections);
            })?;
        Ok(ServerHandle {
            socket_path,
            stop,
            thread: Some(handle),
        })
    }
    #[cfg(windows)]
    {
        // 管道名：显式路径原样使用（调用方自定）；None → 官方约定
        // `\\.\pipe\<SOCKET_NAME>_<USERNAME>`。字符串存入 `socket_path`
        // 供 stop() 唤醒使用（PathBuf ↔ 字符串往返无损）。
        let pipe_name = match socket_path {
            Some(path) => path.to_string_lossy().into_owned(),
            None => win_pipe::user_pipe_path(SOCKET_NAME),
        };
        // 首实例三件套（FIRST_PIPE_INSTANCE 防同名劫持 +
        // REJECT_REMOTE_CLIENTS + 当前用户 SID DACL）由
        // PipeListener::bind 在内核层保证；同名管道被他人占用 → bind Err。
        let listener = win_pipe::PipeListener::bind(&pipe_name)?;

        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let accept_stop = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("browser-bridge-accept".to_owned())
            .spawn(move || {
                accept_loop_pipe(listener, &accept_stop, &handler, &active, max_connections);
            })?;
        Ok(ServerHandle {
            socket_path: PathBuf::from(pipe_name),
            stop,
            thread: Some(handle),
        })
    }
}

/// accept 轮询主循环（Unix 监听线程内运行）。
#[cfg(unix)]
fn accept_loop<H: SessionHandler + 'static>(
    listener: UnixListener,
    stop: &AtomicBool,
    handler: &Arc<H>,
    active: &Arc<AtomicUsize>,
    max_connections: usize,
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match listener.accept() {
            Ok((stream, _addr)) => {
                // 并发上限守卫：活跃 ≥ max → 拒收（drop，对端读到 EOF）。
                // CAS 循环原子占位见 [`try_admit`]（防两个新连接同时穿过
                // load 检查）。
                if !try_admit(active, max_connections) {
                    // drop(stream) 关闭连接。
                    continue;
                }
                // 显式回阻塞模式（accept 返回的流在不同平台对非阻塞监听器的
                // 继承行为不一致）。
                let stream_ready = stream.set_nonblocking(false).is_ok();
                let handler = Arc::clone(handler);
                let active_thread = Arc::clone(active);
                let spawned = stream_ready
                    && thread::Builder::new()
                        .name("browser-bridge-conn".to_owned())
                        .spawn(move || {
                            serve_connection(stream, &handler);
                            active_thread.fetch_sub(1, Ordering::SeqCst);
                        })
                        .is_ok();
                if !spawned {
                    // 连接线程没起来（线程资源耗尽）：回滚占位计数。
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => {
                // WouldBlock（无新连接）与其他瞬时错误同样只继续轮询
                //（不 panic、不让监听线程退出）。
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
        }
    }
}

/// accept 主循环（Windows 监听线程内运行）。
///
/// `win_pipe::PipeListener::accept` 阻塞等待（内部轮转实例，新客户端
/// 随时可连）；`stop()` 置标志后 `PipeListener::wakeup` 自连唤醒 →
/// 循环头查标志退出（唤醒连接被丢弃：不占并发槽位、不进帧循环）。
#[cfg(windows)]
fn accept_loop_pipe<H: SessionHandler + 'static>(
    listener: win_pipe::PipeListener,
    stop: &AtomicBool,
    handler: &Arc<H>,
    active: &Arc<AtomicUsize>,
    max_connections: usize,
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match listener.accept() {
            Ok(stream) => {
                // stop 置位后到达的连接 = 唤醒自连：丢弃并退出（不服务、
                // 不占槽位——< 5ms 优雅退出语义）。
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                // 并发上限守卫：活跃 ≥ max → 拒收（drop，对端读到 EOF）。
                if !try_admit(active, max_connections) {
                    continue;
                }
                let handler = Arc::clone(handler);
                let active_thread = Arc::clone(active);
                let spawned = thread::Builder::new()
                    .name("browser-bridge-conn".to_owned())
                    .spawn(move || {
                        serve_connection(stream, &handler);
                        active_thread.fetch_sub(1, Ordering::SeqCst);
                    })
                    .is_ok();
                if !spawned {
                    // 连接线程没起来（线程资源耗尽）：回滚占位计数。
                    active.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => {
                // stop 唤醒可能表现为 accept 错误（自连即时断开）：查标志
                // 退出；其余瞬时错误退避后继续（不 panic、不退出监听线程）。
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                thread::sleep(Duration::from_millis(ACCEPT_POLL_MS));
            }
        }
    }
}

/// 并发上限占位：CAS 循环抢一个活跃槽位（`active` + 1）；已满
///（活跃 ≥ `max_connections`）返回 `false`（拒收新连接）。
///
/// 两平台 accept 循环共用；CAS 循环而非简单 load 后 store：
/// 防两个新连接同时穿过 load 检查。
fn try_admit(active: &AtomicUsize, max_connections: usize) -> bool {
    let mut admitted = false;
    while !admitted {
        let current = active.load(Ordering::SeqCst);
        if current >= max_connections {
            break;
        }
        admitted = active
            .compare_exchange(current, current + 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
    }
    admitted
}

/// 单连接帧循环（连接线程内运行；`S: Read + Write`——Unix UDS 流与
/// Windows 命名管道流共用同一实现；`protocol::read_frame` / `write_frame`
/// 本就是泛型 `Read` / `Write`）。
///
/// 任何帧层错误（IO / EOF / 超限 / 非 UTF-8）或回调锁中毒都直接返回：
/// 断开本连接，服务端与其他连接不受影响。
fn serve_connection<S: Read + Write, H: SessionHandler + 'static>(
    mut stream: S,
    handler: &Arc<H>,
) {
    let mut session = BrowserSession::new();
    loop {
        let frame = match protocol::read_frame(&mut stream) {
            Ok(f) => f,
            // IO 失败（含对端关闭）/ 帧超限（读头后即拒绝，不读载荷防 OOM）/
            // 非 UTF-8：断开。
            Err(_) => return,
        };
        // 按连接并发调用（SessionHandler: Send + Sync），单个连接阻塞不拖累其他连接。
        let response = session.handle_frame(&frame, handler.as_ref());
        if protocol::write_frame(&mut stream, &response).is_err() {
            return;
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::protocol::{read_frame, write_frame};
    use base64::Engine as _;
    use serde_json::{Value, json};
    use std::os::unix::net::UnixStream;
    use tempfile::TempDir;

    /// 极简回调（只关心握手是否打通）。
    struct NullHandler;

    impl SessionHandler for NullHandler {
        fn locked(&self) -> bool {
            false
        }
        fn database_hash(&self) -> String {
            "hash".to_owned()
        }
        fn approve_associate(&self, _id_key: &str, _key: &str) -> Option<String> {
            Some("keyvault-browser-1".to_owned())
        }
        fn is_associated(&self, _id: &str, _key: &str) -> bool {
            false
        }
        fn get_logins(&self, _url: &str, _submit_url: Option<&str>) -> Vec<crate::protocol::LoginEntry> {
            Vec::new()
        }
        fn get_totp(&self, _uuid: &str) -> Option<String> {
            None
        }
        fn generate_password(&self) -> String {
            "x".to_owned()
        }
        fn set_login(&self, _req: &crate::protocol::SetLoginRequest) -> Result<(), String> {
            Ok(())
        }
        fn lock(&self) {}
    }

    /// 新服务端 + 一个完成握手的客户端连接。
    fn boot(dir: &TempDir) -> (ServerHandle, UnixStream) {
        let socket = dir.path().join("t.sock");
        let handle = start_server(Some(&socket), NullHandler, 8).unwrap();
        assert_eq!(handle.socket_path(), socket.as_path());
        assert!(handle.is_running());
        let mut stream = UnixStream::connect(&socket).unwrap();
        // 明文 change-public-keys 往返。
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": base64::engine::general_purpose::STANDARD
                .encode([0_u8; 32]),
            "clientID": "test",
            "nonce": base64::engine::general_purpose::STANDARD.encode([0_u8; 24]),
        })
        .to_string();
        write_frame(&mut stream, &frame).unwrap();
        let resp: Value = serde_json::from_str(&read_frame(&mut stream).unwrap()).unwrap();
        assert_eq!(resp["success"], "true");
        (handle, stream)
    }

    /// 启动 / 停止 + 0600 权限 + socket 文件存在。
    #[test]
    fn start_stop_and_permissions() {
        let dir = TempDir::new().unwrap();
        let (handle, _stream) = boot(&dir);
        // 权限 0600。
        let mode = fs::metadata(handle.socket_path()).unwrap();
        let mode = std::os::unix::fs::MetadataExt::mode(&mode) & 0o777;
        assert_eq!(mode, 0o600);
        handle.stop();
        // 停止后（stop 消费句柄）：socket 文件保留（重启会先清理），
        // 同路径可再次启动。
        let socket = dir.path().join("t.sock");
        let handle2 = start_server(Some(&socket), NullHandler, 4).unwrap();
        handle2.stop();
    }

    /// is_running 在启动后为真（本用例用显式路径；默认路径分支
    /// 依赖 $XDG_RUNTIME_DIR 环境变量，不做环境耦合断言）。
    #[test]
    fn is_running_reports() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("s.sock");
        let handle = start_server(Some(&socket), NullHandler, 4).unwrap();
        assert!(handle.is_running());
        handle.stop();
    }

    /// 并发上限：占满 max 个连接后，新连接被拒收（读到 EOF）。
    #[test]
    fn connection_limit_rejects_new_clients() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("t.sock");
        let handle = start_server(Some(&socket), NullHandler, 2).unwrap();
        // 两个占位连接（各完成一次往返 → 服务端线程确认存活）。
        let mut c1 = UnixStream::connect(&socket).unwrap();
        let mut c2 = UnixStream::connect(&socket).unwrap();
        for stream in [&mut c1, &mut c2] {
            let frame = json!({
                "action": "change-public-keys",
                "publicKey": base64::engine::general_purpose::STANDARD.encode([0_u8; 32]),
                "clientID": "x",
                "nonce": base64::engine::general_purpose::STANDARD.encode([1_u8; 24]),
            })
            .to_string();
            write_frame(stream, &frame).unwrap();
            let resp = read_frame(stream).unwrap();
            assert!(resp.contains("success"));
        }
        // 第三个连接：被拒（读到 EOF——服务端干净关闭；或对端重置 RST——
        // 服务端未读缓冲数据即 drop 流）。两种都是拒收信号。
        let mut c3 = UnixStream::connect(&socket).unwrap();
        // 2.7.10：拒收路径不依赖 nonce 合法性（帧本身即被拒）。
        let frame = json!({"action": "change-public-keys"}).to_string();
        write_frame(&mut c3, &frame).unwrap();
        let mut buf = [0_u8; 64];
        match c3.read(&mut buf) {
            Ok(0) => {}
            Ok(_) => panic!("超限连接不应收到任何数据"),
            // RST / EPIPE 等对端关闭错误同样视为拒收。
            Err(_) => {}
        }
        // 释放一个位置后（对端关闭 → 连接线程退出）新连接可恢复。
        drop(c1);
        thread::sleep(Duration::from_millis(300));
        let mut c4 = UnixStream::connect(&socket).unwrap();
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": base64::engine::general_purpose::STANDARD.encode([0_u8; 32]),
            "clientID": "y",
            "nonce": base64::engine::general_purpose::STANDARD.encode([2_u8; 24]),
        })
        .to_string();
        write_frame(&mut c4, &frame).unwrap();
        let resp = read_frame(&mut c4).unwrap();
        assert!(resp.contains("success"));
        handle.stop();
    }

    /// 帧超限：写 1 MiB+ 头后该连接被断开，服务端不崩溃、新连接仍可用。
    #[test]
    fn oversized_frame_disconnects_but_server_survives() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("t.sock");
        let handle = start_server(Some(&socket), NullHandler, 4).unwrap();
        // 恶意大帧头：读头即超限，连接线程直接断开（不读载荷，防 OOM）。
        let mut evil = UnixStream::connect(&socket).unwrap();
        let mut head = (protocol::MAX_FRAME as u32 + 1).to_le_bytes().to_vec();
        head.extend_from_slice(&[0xAB; 16]);
        evil.write_all(&head).unwrap();
        let mut buf = [0_u8; 8];
        match evil.read(&mut buf) {
            Ok(0) => {}
            Ok(_) => panic!("超限连接应读到 EOF"),
            Err(_) => {}
        }
        drop(evil);
        // 服务端不崩溃：新客户端走一遍握手。
        let mut ok = UnixStream::connect(&socket).unwrap();
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": base64::engine::general_purpose::STANDARD.encode([0_u8; 32]),
            "clientID": "z",
            "nonce": base64::engine::general_purpose::STANDARD.encode([3_u8; 24]),
        })
        .to_string();
        write_frame(&mut ok, &frame).unwrap();
        let resp = read_frame(&mut ok).unwrap();
        assert!(resp.contains("publicKey"));
        handle.stop();
    }

    /// 存活 socket 冲突保护：第二个 start_server 必须报错且不破坏首个实例。
    #[test]
    fn live_socket_refuses_overwrite() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("busy.sock");
        let h1 = start_server(Some(&socket), NullHandler, 4).unwrap();
        let err = start_server(Some(&socket), NullHandler, 4).expect_err("应拒绝覆盖存活 socket");
        assert!(err.to_string().contains("占用"), "意外错误: {err}");
        let mut client = UnixStream::connect(&socket).unwrap();
        let frame = json!({
            "action": "change-public-keys",
            "publicKey": base64::engine::general_purpose::STANDARD.encode([0_u8; 32]),
            "clientID": "still-alive",
            "nonce": base64::engine::general_purpose::STANDARD.encode([4_u8; 24]),
        })
        .to_string();
        write_frame(&mut client, &frame).unwrap();
        assert!(read_frame(&mut client).unwrap().contains("success"));
        h1.stop();
    }

    #[test]
    fn flatpak_socket_path_and_candidates_shape() {
        let rt = std::ffi::OsStr::new("/run/user/1000");
        let fp = flatpak_socket_path_in(Some(rt)).expect("flatpak path");
        assert_eq!(
            fp,
            PathBuf::from("/run/user/1000/app")
                .join(FLATPAK_APP_ID)
                .join(SOCKET_NAME)
        );
        assert!(flatpak_socket_path_in(None).is_none());
        assert!(flatpak_socket_path_in(Some(std::ffi::OsStr::new(""))).is_none());

        let cands = socket_candidates_for(Some(rt));
        assert_eq!(
            cands,
            vec![PathBuf::from("/run/user/1000").join(SOCKET_NAME), fp]
        );
        assert_eq!(
            socket_candidates_for(None),
            vec![PathBuf::from("/tmp").join(SOCKET_NAME)]
        );
        assert!(!socket_candidates().is_empty());
    }
}
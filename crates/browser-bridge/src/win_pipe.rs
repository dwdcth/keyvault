//! Windows Named Pipe 底层（Wave 6；本模块整体 `#[cfg(windows)]`，仅
//! Windows 目标编译）。**契约冻结：公共 API 签名不得改动**（`daemon` /
//! `app::daemon_client` / browser-host 三方共用；ssh-agent 走独立副本
//! `win_sec.rs`——依赖隔离红线）。
//!
//! # 安全三件套（铁律，缺一不可）
//! 1. `PIPE_REJECT_REMOTE_CLIENTS` —— 拒绝 SMB 远端客户端连入；
//! 2. `FILE_FLAG_FIRST_PIPE_INSTANCE` —— **仅首实例**（防同名管道劫持；
//!    `accept` 轮转出的后续实例不带——首实例存活期带上它必得
//!    ERROR_ACCESS_DENIED，且它也不再是"第一个"实例）；
//! 3. 当前用户 SID 独占 DACL —— [`SecurityDescriptorGuard`]
//!    （SDDL `D:(A;;GA;;;<USER_SID>)`，仅当前用户 Generic All）。
//!
//! # 全双工死锁红线
//! 同步（非 overlapped）Named Pipe 句柄会**串行化** `ReadFile`/`WriteFile`
//! ——上行（stdin→pipe）与下行（pipe→stdout）并发读写直接死锁。本模块
//! 所有管道句柄一律 `FILE_FLAG_OVERLAPPED`，**每次操作独立** manual-reset
//! 事件（`CreateEventW`）+ `GetOverlappedResult`；超时 → `CancelIoEx(该
//! 操作)`；`split()` 后读 / 写半柄共享 `Arc<PipeHandle>` + 各自独立事件，
//! 互不阻塞。
//!
//! # 其他铁律
//! - 严禁对 `\\.\pipe\...` 调用 `std::fs::remove_file`（无文件语义）；
//! - `LocalAlloc` 族裸指针一律 RAII（[`LocalPtr`] / 显式 `Drop`）；内核
//!   句柄一律 [`HandleGuard`]（null 与 `INVALID_HANDLE_VALUE` 都不是
//!   有效句柄，不 `CloseHandle`——误关会波及句柄表其他条目）；
//! - `as_security_attributes()` 指针仅 Guard 存活期内有效（创建管道时
//!   内核即复制 SD，同帧使用安全）。
//! 纯字符串辅助在跨平台 [`crate::ipc_path`]（Linux 宿主可单测）。

pub use crate::ipc_path::{current_username_sanitized, format_user_pipe_path};

use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::core::{PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER, PSID, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, WaitForSingleObject,
};

/// ERROR_BROKEN_PIPE（109）本地别名（`ERROR_NO_DATA` 等家族常量已导入；
/// 此值用于 EOF / BrokenPipe 映射，避免再扩导入面）。
const ERROR_BROKEN_PIPE: i32 = 109;

/// ERROR_OPERATION_ABORTED（995）本地别名：`CancelIoEx` 取消未决 IO 的
/// 错误码——半关闭 EOF 收割判定用（`closed` 置位后打断的读 → 干净 EOF）。
const ERROR_OPERATION_ABORTED: i32 = 995;

/// 管道实例缓冲区大小（字节模式内核缓冲；帧协议层另有 1 MiB 上限）。
const PIPE_BUF_SIZE: u32 = 4096;

/// 当前用户专属管道名：`\\.\pipe\{base}_{USERNAME}`（用户名清洗）。
pub fn user_pipe_path(base: &str) -> String {
    format_user_pipe_path(base, &current_username_sanitized())
}

/// `LocalFree` 族裸指针 RAII（SID 字符串等）。
struct LocalPtr<T>(*mut T);

impl<T> Drop for LocalPtr<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

/// 内核句柄 RAII（`Drop` 关闭）。null（`CreateEventW` 失败值）与
/// `INVALID_HANDLE_VALUE`（`CreateFileW`/`CreateNamedPipeW` 失败值）都
/// 不是有效句柄——误 `CloseHandle` 会波及句柄表其他条目。
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// 字符串 → UTF-16 零结尾缓冲（FFI 入参形式）。
fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// UTF-16 零结尾缓冲 → `String`（`PWSTR` 读取辅助）。
unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
}

// ===== 安全三件套之三：当前用户 SID 独占 DACL =====

/// 当前用户 SID 独占 DACL 的 `SECURITY_ATTRIBUTES` 守卫。
///
/// 流程：`OpenProcessToken(TOKEN_QUERY)` → `GetTokenInformation(TokenUser)`
/// （**两段式**：首查定需长——缓冲含 TOKEN_USER + 可变长 SID，实测
/// 44-84 字节）→ `ConvertSidToStringSidW` → SDDL `D:(A;;GA;;;<SID>)`
/// （仅当前用户 Generic All；`bInheritHandle = 0` 子进程不继承）→
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW`。任一步失败即
/// `io::Error`，零泄漏（RAII 全覆盖）。
pub struct SecurityDescriptorGuard {
    /// 交由内核 / `create_with_security_attributes_raw` 使用的 SA。
    sa: SECURITY_ATTRIBUTES,
    /// SD 本体（`LocalAlloc` 族分配；显式 `Drop` 释放——读字段即消 dead_code）。
    sd: *mut c_void,
}

// SAFETY：SD 指针由本 Guard 独占（仅此对象引用它；`LocalFree` 线程安全），
// 跨线程**转移**即转移唯一所有权——`Send` 安全。无共享场景，不提供
// `Sync`（同 ssh-agent 侧 `win_sec.rs` 的论证；`PipeListener` 包一层
// `Mutex` 后即满足共享需求——`Mutex<T: Send>: Sync`）。
unsafe impl Send for SecurityDescriptorGuard {}

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe { LocalFree(self.sd as HLOCAL) };
        }
    }
}

impl SecurityDescriptorGuard {
    /// 构造当前用户独占安全描述符。
    pub fn new() -> io::Result<Self> {
        unsafe {
            // ① 进程令牌（TOKEN_QUERY 足够读取 TokenUser）。
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let token = HandleGuard(token);

            // ② TokenUser 两段式查询（首查 null 缓冲定需长）。
            let mut len: u32 = 0;
            GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len);
            if len == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buf = vec![0u8; len as usize];
            if GetTokenInformation(
                token.0,
                TokenUser,
                buf.as_mut_ptr() as *mut c_void,
                len,
                &mut len,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let sid: PSID = user.User.Sid;

            // ③ SID → 字符串（LocalFree RAII；SDDL 转换后即不再需要）。
            let mut sid_pwstr: PWSTR = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut sid_pwstr) == 0 {
                return Err(io::Error::last_os_error());
            }
            let sid_pwstr = LocalPtr(sid_pwstr);
            let sid_text = pwstr_to_string(sid_pwstr.0);

            // ④ SDDL → 自包含安全描述符（SD 复制后与 SID 字符串解耦）。
            let sddl: String = format!("D:(A;;GA;;;{sid_text})");
            let sddl_utf16: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_utf16.as_ptr() as PCWSTR,
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                sa: SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: sd,
                    bInheritHandle: 0,
                },
                sd,
            })
        }
    }

    /// `SECURITY_ATTRIBUTES` 裸指针（传给 tokio
    /// `ServerOptions::create_with_security_attributes_raw` 或本模块
    /// [`PipeListener::bind`]；**Guard 存活期内有效**——创建管道时内核即
    /// 复制 SD，同帧使用无生命周期问题）。
    pub fn as_security_attributes(&self) -> *mut c_void {
        &self.sa as *const SECURITY_ATTRIBUTES as *mut c_void
    }
}

// ===== OVERLAPPED 操作机制（每次操作独立事件；全双工核心） =====

/// 创建单次操作用 manual-reset 事件（初始非信号态）。
fn create_op_event() -> io::Result<HANDLE> {
    // manual-reset(1) + non-signaled(0) + 无名。
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(event)
}

/// 等待 OVERLAPPED 完成并收割结果。
///
/// 超时（`WaitForSingleObject != WAIT_OBJECT_0`，典型 `WAIT_TIMEOUT=258`）：
/// `CancelIoEx(该操作)` 取消 + `GetOverlappedResult(bWait=1)` 排空取消完成
/// （防事件与内核资源悬挂），返回 `TimedOut`。
unsafe fn finish_overlapped(
    handle: HANDLE,
    ol: &OVERLAPPED,
    event: HANDLE,
    wait_ms: u32,
) -> io::Result<usize> {
    let rc = unsafe { WaitForSingleObject(event, wait_ms) };
    if rc != WAIT_OBJECT_0 {
        unsafe { CancelIoEx(handle, ol) };
        let mut transferred = 0u32;
        let _ = unsafe { GetOverlappedResult(handle, ol, &mut transferred, 1) };
        return Err(io::Error::new(io::ErrorKind::TimedOut, "named pipe 操作超时"));
    }
    let mut transferred = 0u32;
    if unsafe { GetOverlappedResult(handle, ol, &mut transferred, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(transferred as usize)
}

/// 毫秒等待时长（None → `INFINITE` 阻塞；饱和钳到 u32）。
fn wait_ms(timeout: Option<Duration>) -> u32 {
    timeout.map_or(INFINITE, |d| d.as_millis().min(u32::MAX as u128) as u32)
}

/// 带超时的 OVERLAPPED 读（每次独立事件——不与其他操作串行化；
/// `closed` 为半关闭 EOF 标志，见 [`PipeWriter::close_for_eof`]）。
fn overlapped_read(
    handle: HANDLE,
    timeout: Option<Duration>,
    closed: &AtomicBool,
    buf: &mut [u8],
) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    // 半关闭 EOF 已置位：直接返回 0，消除 `close_for_eof()` 恰好落在
    // 两次 `read_frame()` 间隙时的竞态阻塞（此时没有未决读可供 `CancelIoEx` 打断）。
    if closed.load(Ordering::Acquire) {
        return Ok(0);
    }
    let event = create_op_event()?;
    // RAII 关闭事件（本帧操作完成即关；下划线前缀 = 有意不直接引用）。
    let _event_guard = HandleGuard(event);
    let mut ol: OVERLAPPED = OVERLAPPED::default();
    ol.hEvent = event;
    let ok = unsafe { ReadFile(handle, buf.as_mut_ptr(), buf.len() as u32, std::ptr::null_mut(), &mut ol) };
    let result = if ok != 0 {
        // 同步完成：字节数也从 OVERLAPPED 收割（ReadFile 的出参在
        // OVERLAPPED 模式下可能不填——统一走 GetOverlappedResult）。
        let mut transferred = 0u32;
        if unsafe { GetOverlappedResult(handle, &ol, &mut transferred, 0) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(transferred as usize)
        }
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            unsafe { finish_overlapped(handle, &ol, event, wait_ms(timeout)) }
        } else {
            Err(err)
        }
    };
    // EOF 映射：
    // - 半关闭 EOF（`close_for_eof` 置位 + `CancelIoEx` 打断未决读 →
    //   ERROR_OPERATION_ABORTED=995）→ Ok(0)：Windows 命名管道无 Unix
    //   `shutdown(Write)` 半关闭语义，这是 browser-host 主线程干净
    //   退出的唯一通路；
    // - 对端关闭（BrokenPipe=109 / NoData=232）→ Ok(0)，与 UnixStream
    //   EOF 语义一致（调用方读到 0 结束帧循环）。
    match result {
        Err(e) if closed.load(Ordering::Acquire) && e.raw_os_error() == Some(ERROR_OPERATION_ABORTED) => {
            Ok(0)
        }
        Err(e)
            if e.raw_os_error() == Some(ERROR_BROKEN_PIPE) || e.raw_os_error() == Some(ERROR_NO_DATA as i32) =>
        {
            Ok(0)
        }
        other => other,
    }
}

/// 带超时的 OVERLAPPED 写（每次独立事件；EOF 类错误 → `BrokenPipe`）。
fn overlapped_write(handle: HANDLE, timeout: Option<Duration>, buf: &[u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let event = create_op_event()?;
    // RAII 关闭事件（同上：有意不直接引用）。
    let _event_guard = HandleGuard(event);
    let mut ol: OVERLAPPED = OVERLAPPED::default();
    ol.hEvent = event;
    let ok = unsafe { WriteFile(handle, buf.as_ptr(), buf.len() as u32, std::ptr::null_mut(), &mut ol) };
    let result = if ok != 0 {
        let mut transferred = 0u32;
        if unsafe { GetOverlappedResult(handle, &ol, &mut transferred, 0) } == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(transferred as usize)
        }
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            unsafe { finish_overlapped(handle, &ol, event, wait_ms(timeout)) }
        } else {
            Err(err)
        }
    };
    // 对端关闭 → BrokenPipe（与 UnixStream EPIPE 一致）。
    match result {
        Err(e)
            if e.raw_os_error() == Some(ERROR_BROKEN_PIPE) || e.raw_os_error() == Some(ERROR_NO_DATA as i32) =>
        {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "named pipe 对端已关闭"))
        }
        other => other,
    }
}

// ===== 监听器（同步 accept + 轮转实例）=====

/// 同步命名管道监听器（安全三件套齐备；`accept` 阻塞等待、`wakeup` 打断）。
///
/// - `bind`：**首个**监听实例三件套齐备（含 `FILE_FLAG_FIRST_PIPE_INSTANCE`
///   防劫持）——失败（含同名管道已存在）返回 `io::Error`；
/// - `accept`：`ConnectNamedPipe`（OVERLAPPED + 事件等待）阻塞等客户端；
///   连上后**轮转**——先创建下一监听实例（带第 2/3 件套），再把当前已连
///   实例作为 `PipeStream` 返回（`ERROR_PIPE_CONNECTED`：create 与 connect
///   之间客户端已连——直接成功）；
/// - 退出：服务侧置停止标志后 [`wakeup`] 自连唤醒 `accept`，唤醒连接由
///   服务循环查标志后丢弃（< 5ms 不挂死语义）；
/// - 严禁 `std::fs::remove_file`（`\\.\pipe\` 命名空间无文件语义）。
pub struct PipeListener {
    /// 监听态（句柄 + SA 守卫；`accept` 轮转需内部可变）。
    inner: Mutex<PipeListenerInner>,
    /// 完整管道名（轮转创建实例用）。
    pipe_name: String,
}

struct PipeListenerInner {
    /// 当前监听实例（overlapped；连上后移交为 `PipeStream` 句柄）。
    listen: HANDLE,
    /// 三件套之三守卫（轮转实例复用其 SA；存续整个监听期）。
    guard: SecurityDescriptorGuard,
}

// SAFETY：`listen` 句柄由本结构独占（accept 循环线程唯一使用者，随
// `PipeListener` 整体移入监听线程——纯所有权转移）；`guard` 已 `Send`。
// 置入 `Mutex` 后满足跨线程共享（`Mutex<T: Send>: Sync`）。
unsafe impl Send for PipeListenerInner {}

impl Drop for PipeListener {
    fn drop(&mut self) {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // guard 的 Drop 自会释放 SD；这里只关监听句柄（null 与
        // INVALID_HANDLE_VALUE 都不是有效句柄）。
        if !inner.listen.is_null() && inner.listen != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(inner.listen) };
        }
    }
}

/// 创建监听实例（首实例三件套齐备；轮转实例带第 2/3 件套、不带首实例
/// 标志——见 [`PipeListener`] 类型文档）。
fn create_listen_instance(wide_name: &[u16], sa: *mut c_void, first: bool) -> io::Result<HANDLE> {
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    // SAFETY：wide_name 零结尾；SA 指针由调用方 Guard 存活保证。
    let handle = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUF_SIZE,
            PIPE_BUF_SIZE,
            0,
            sa as *const SECURITY_ATTRIBUTES,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

impl PipeListener {
    /// 绑定并监听（见类型文档；`pipe_name` 为完整 `\\.\pipe\...` 路径）。
    pub fn bind(pipe_name: &str) -> io::Result<Self> {
        let guard = SecurityDescriptorGuard::new()?;
        let wide = to_wide(pipe_name);
        let listen = create_listen_instance(&wide, guard.as_security_attributes(), true)?;
        Ok(Self {
            inner: Mutex::new(PipeListenerInner { listen, guard }),
            pipe_name: pipe_name.to_owned(),
        })
    }

    /// 阻塞等待下一连接（轮转新实例；返回 OVERLAPPED 全双工流）。
    ///
    /// 被唤醒连接（`wakeup` 自连）同样返回 `Ok`——由服务循环查停止标志
    /// 后丢弃；这是「停止 → 唤醒 → < 5ms 退出」退出协议的服务侧出口。
    pub fn accept(&self) -> io::Result<PipeStream> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // 每次 accept 独立事件（不复用信号态——manual-reset 事件一旦信号
        // 化会保持，复用会把下一次等待直接跳成"已完成"）。
        let event = create_op_event()?;
        let event_guard = HandleGuard(event);
        let mut ol: OVERLAPPED = OVERLAPPED::default();
        ol.hEvent = event;
        // SAFETY：listen 为有效监听句柄；ol 本帧存活直至完成收割。
        let ok = unsafe { ConnectNamedPipe(inner.listen, &mut ol) };
        if ok == 0 {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error();
            if code != Some(ERROR_IO_PENDING as i32) && code != Some(ERROR_PIPE_CONNECTED as i32) {
                return Err(err);
            }
            if code == Some(ERROR_IO_PENDING as i32) {
                // 阻塞等待客户端（或 wakeup 自连唤醒）；INFINITE——
                // 退出打断只走 wakeup 路线，不做超时。
                let rc = unsafe { WaitForSingleObject(event, INFINITE) };
                if rc != WAIT_OBJECT_0 {
                    return Err(io::Error::last_os_error());
                }
                let mut transferred = 0u32;
                if unsafe { GetOverlappedResult(inner.listen, &ol, &mut transferred, 0) } == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            // ERROR_PIPE_CONNECTED：create 与 connect 之间客户端已连——跳过等待直接成功。
        }
        // 轮转：先创建下一监听实例（2/3 件套），当前已连实例移交为 PipeStream。
        let next = create_listen_instance(
            &to_wide(&self.pipe_name),
            inner.guard.as_security_attributes(),
            false,
        )?;
        let connected = std::mem::replace(&mut inner.listen, next);
        drop(event_guard);
        Ok(PipeStream::from_handle(connected))
    }

    /// 自连即断：打断 `accept` 阻塞（`CreateFileW` 连上监听实例后立即
    /// 关闭句柄——服务侧 `ServerHandle::stop` 置标志后调用）。无监听者
    /// 时静默失败（无事可打断）。
    pub fn wakeup(pipe_name: &str) {
        if let Ok(handle) = open_pipe(pipe_name) {
            // SAFETY：open_pipe 返回的有效句柄，本帧即关。
            unsafe { CloseHandle(handle) };
        }
    }
}

// ===== 客户端流（OVERLAPPED 全双工）=====

/// 管道句柄共享体（`split` 后读 / 写半柄共用；`Drop` 取消全部未决
/// 操作并关句柄——双半柄全 drop 时才真正关闭）。
struct PipeHandle {
    handle: HANDLE,
    /// 读超时（None = 无限阻塞；`split` 后半柄各自可改）。
    read_timeout: Mutex<Option<Duration>>,
    /// 写超时（None = 无限阻塞）。
    write_timeout: Mutex<Option<Duration>>,
    /// 半关闭 EOF 标志（`shutdown_write` / `close_for_eof` 置位；
    /// `overlapped_read` 据此把 `CancelIoEx` 打断的读映射为干净 EOF）。
    closed: AtomicBool,
}

// SAFETY：HANDLE 由本对象独占；跨线程并发调用内核 IO 系统调用
//（ReadFile / WriteFile / CancelIoEx / CloseHandle——内核自身串行化）
// 是安全的，且每操作用独立 `OVERLAPPED` 事件、无共享可变态（超时字段
// 由 `Mutex` 保护、`closed` 为原子）——`Send` + `Sync` 都成立；
// `split` 半柄跨线程共享 `Arc` 正是全双工代理的线程结构。
unsafe impl Send for PipeHandle {}
unsafe impl Sync for PipeHandle {}

impl Drop for PipeHandle {
    fn drop(&mut self) {
        // SAFETY：本对象独占句柄；CancelIoEx(null) 取消全部未决操作
        //（双半柄全 drop 时另一个半柄也已不存在，无并发操作可误伤）。
        unsafe { CancelIoEx(self.handle, std::ptr::null()) };
        if self.handle != std::ptr::null_mut() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

/// 打开管道客户端句柄（`FILE_FLAG_OVERLAPPED` 全双工红线——绝不许
/// 同步句柄串行化并发读写）。
fn open_pipe(pipe_name: &str) -> io::Result<HANDLE> {
    let wide = to_wide(pipe_name);
    open_pipe_w(&wide)
}

fn open_pipe_w(wide: &[u16]) -> io::Result<HANDLE> {
    // SAFETY：wide 零结尾；无模板句柄。
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

/// 命名管道客户端流（`FILE_FLAG_OVERLAPPED` 真全双工；`Read`/`Write`
/// 同步语义 + 可设超时；`split` 拆分独立半柄）。
pub struct PipeStream {
    inner: std::sync::Arc<PipeHandle>,
}

impl PipeStream {
    /// 从已连句柄构造（`PipeListener::accept` 轮转移交用）。
    fn from_handle(handle: HANDLE) -> Self {
        Self {
            inner: std::sync::Arc::new(PipeHandle {
                handle,
                read_timeout: Mutex::new(None),
                write_timeout: Mutex::new(None),
                closed: AtomicBool::new(false),
            }),
        }
    }

    /// 连接服务端管道（`CreateFileW` + `FILE_FLAG_OVERLAPPED`）。
    pub fn connect(pipe_name: &str) -> io::Result<Self> {
        let handle = open_pipe(pipe_name)?;
        Ok(Self::from_handle(handle))
    }

    /// 有界等待连接：忙（`ERROR_PIPE_BUSY`）时 `WaitNamedPipeW` 等实例
    /// 空闲后重试，至 deadline 返回 `TimedOut`；管道不存在
    /// （`ERROR_FILE_NOT_FOUND`）立即 `NotFound`——探测场景防阻塞。
    pub fn connect_timeout(pipe_name: &str, timeout: Duration) -> io::Result<Self> {
        let wide = to_wide(pipe_name);
        let deadline = Instant::now() + timeout;
        loop {
            match open_pipe_w(&wide) {
                Ok(handle) => return Ok(Self::from_handle(handle)),
                Err(e) => {
                    // 仅「全部实例忙」值得等；其余（无管道等）直接报。
                    if e.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                        return Err(e);
                    }
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "named pipe 连接超时"));
            }
            // 有界片段等待（上限 200ms 一轮，循环逼近 deadline）。
            let slice = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(200));
            // SAFETY：wide 零结尾。
            let ok = unsafe { WaitNamedPipeW(wide.as_ptr(), wait_ms(Some(slice))) };
            if ok == 0 {
                let we = io::Error::last_os_error();
                if we.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) {
                    // 监听者已消失——立即 NotFound（探测语义）。
                    return Err(io::Error::new(io::ErrorKind::NotFound, "named pipe 不存在"));
                }
                // ERROR_SEM_TIMEOUT 等：循环重试直到 deadline。
            }
        }
    }

    /// 读超时（None = 无限阻塞；默认无限）。
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        *self
            .inner
            .read_timeout
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = timeout;
        Ok(())
    }

    /// 写超时（None = 无限阻塞；默认无限）。
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        *self
            .inner
            .write_timeout
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = timeout;
        Ok(())
    }

    /// 拆分为独立读 / 写半柄（共享 `Arc<PipeHandle>` + 每次操作各自独立
    /// `OVERLAPPED` 事件——并发读写互不阻塞，**杜绝同步句柄死锁**；
    /// 这是 browser-host 上行/下行代理的核心）。双半柄全 drop 后句柄
    /// 才关闭；对端断开时读得 EOF（Ok(0)）、写得 `BrokenPipe`。
    pub fn split(self) -> io::Result<(PipeReader, PipeWriter)> {
        let PipeStream { inner } = self;
        Ok((
            PipeReader {
                inner: std::sync::Arc::clone(&inner),
            },
            PipeWriter { inner },
        ))
    }

    /// 关闭写半边（对端读到 EOF）。Windows 命名管道**无** Unix
    /// `shutdown(Write)` 半关闭语义，也不调 `FlushFileBuffers`（对端
    /// 未读时它会阻塞——正是 browser-host 挂死隐患的来源）；字节模式
    /// 管道的 `WriteFile` 完成即数据已进内核缓冲，无需用户态刷净。
    /// 半关闭由「`closed` 置位 + `CancelIoEx(全部)`」实现：本句柄上的
    /// 未决读被打断（ERROR_OPERATION_ABORTED=995），`closed` 为真即
    /// 映射为干净 EOF（`Ok(0)`）。
    pub fn shutdown_write(&self) {
        self.inner.closed.store(true, Ordering::Release);
        // SAFETY：handle 有效；null = 取消本句柄全部未决操作。
        unsafe { CancelIoEx(self.inner.handle, std::ptr::null()) };
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = *self
            .inner
            .read_timeout
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        overlapped_read(self.inner.handle, timeout, &self.inner.closed, buf)
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = *self
            .inner
            .write_timeout
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        overlapped_write(self.inner.handle, timeout, buf)
    }

    /// 字节模式管道内核侧无用户态缓冲语义——刷净由 `shutdown_write`
    /// 显式触发，此处恒成功。
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 读半柄（每次读独立 `OVERLAPPED` 事件；`Drop` 放弃未决读）。
pub struct PipeReader {
    inner: std::sync::Arc<PipeHandle>,
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let timeout = *self
            .inner
            .read_timeout
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        overlapped_read(self.inner.handle, timeout, &self.inner.closed, buf)
    }
}

/// 写半柄（每次写独立 `OVERLAPPED` 事件；`close_for_eof` 半关闭）。
pub struct PipeWriter {
    inner: std::sync::Arc<PipeHandle>,
}

impl PipeWriter {
    /// 半关闭 EOF（Windows 命名管道版 `shutdown(Write)`）：写完最后一帧
    /// 后调用——`closed` 置位 + `CancelIoEx(全部)` 打断本句柄上的未决读，
    /// 读半柄的下一次 `overlapped_read` 即按 `closed` 映射为干净 EOF
    /// （`Ok(0)`）。**不**用 `FlushFileBuffers`（对端未读时会阻塞——
    /// 挂死隐患）。browser-host 的 `stdin→pipe` 子线程在 stdin EOF 后
    /// 调用本方法，主线程读循环得以立即退出（不挂僵尸）。
    pub fn close_for_eof(&self) {
        self.inner.closed.store(true, Ordering::Release);
        // SAFETY：handle 有效；null = 取消本句柄全部未决操作。
        unsafe { CancelIoEx(self.inner.handle, std::ptr::null()) };
    }
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let timeout = *self
            .inner
            .write_timeout
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        overlapped_write(self.inner.handle, timeout, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
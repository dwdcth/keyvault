//! Windows 命名管道安全层（Wave 6 Track B；本文件整体 `#[cfg(windows)]`，由 `lib.rs` 引入，宿主零编译面）。
//!
//! 安全三件套（铁律，缺一不可；spec §0.4）：`first_pipe_instance`——**仅首实例**（防同名管道劫持；轮转出的后续实例不带：首实例存活期带上必得 ERROR_ACCESS_DENIED，且它也不再是"第一个"实例）；`reject_remote_clients`——每一实例都带（拒绝 SMB 远端连入）；当前用户 SID 独占 DACL（`SecurityDescriptorGuard`，SDDL `D:(A;;GA;;;<USER_SID>)`，仅当前用户 Generic All）。
//!
//! 为何自包：ssh-agent-lib 0.6 内建 `agent::NamedPipeListener` 只设第 1 件（缺 2 / 3，spec Track B.1 已核实）；且依赖隔离红线（不把 keyvault-browser-bridge 引入 ssh-agent 依赖树）要求本文件自含最小 SID / SDDL FFI（windows-sys 纯 Rust 绑定，仅链 kernel32 / advapi32）。铁律：严禁对 `\\.\pipe\...` 调 `std::fs::remove_file`（无文件语义）；裸指针资源一律 RAII（错误路径零泄漏）；`as_security_attributes()` 指针仅在 Guard 存活期内有效（创建管道时内核即复制 SD，同帧使用安全）。

use std::ffi::c_void;
use std::fmt;
use std::io;

use ssh_agent_lib::agent::ListeningSocket;
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::core::{BOOL, PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// WIN32 BOOL 非零断言（零 → `io::Error::last_os_error()`）。
fn os_check(ok: BOOL) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// `LocalFree` 族裸指针 RAII（SID 字符串 / 安全描述符本体）。
struct LocalPtr<T>(*mut T);

impl<T> Drop for LocalPtr<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { LocalFree(self.0 as HLOCAL) };
        }
    }
}

/// 内核句柄 RAII（`Drop` → `CloseHandle`；null 安全）。
struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// 当前用户 SID 独占 DACL 的 `SECURITY_ATTRIBUTES` 守卫（三件套之三）：
/// `OpenProcessToken(TOKEN_QUERY)` → `GetTokenInformation(TokenUser)` →
/// `ConvertSidToStringSidW` → SDDL `D:(A;;GA;;;<SID>)`（`bInheritHandle=0`
/// 子进程不继承）→ `ConvertStringSecurityDescriptorToSecurityDescriptorW`。
pub struct SecurityDescriptorGuard {
    sa: SECURITY_ATTRIBUTES,
    /// SD 本体（裸指针；显式 `Drop` 读字段释放——drop-glue 处置不算 read）。
    sd: *mut c_void,
}

/// SD 指针由本 Guard 独占（仅此对象引用），跨线程**转移**安全 →
/// `Send`；无共享场景，不提供 `Sync`。
unsafe impl Send for SecurityDescriptorGuard {}

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.sd.is_null() { unsafe { LocalFree(self.sd) }; }
    }
}

impl fmt::Debug for SecurityDescriptorGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecurityDescriptorGuard(<user DACL>)")
    }
}

impl SecurityDescriptorGuard {
    /// 构造当前用户独占安全描述符（任一步失败即 `io::Error`，RAII 零泄漏）。
    pub fn new() -> io::Result<Self> {
        // ① 进程令牌（TOKEN_QUERY 足够读 TokenUser）。
        let mut token: HANDLE = std::ptr::null_mut();
        os_check(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
        let token = HandleGuard(token);
        // ② TokenUser 两段式查询（首查定需长——缓冲实测 44-84 字节，固定 16 字节小缓冲必得 ERROR_INSUFFICIENT_BUFFER）。
        let mut len: u32 = 0;
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; len as usize];
        os_check(unsafe { GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) })?;
        let user: &TOKEN_USER = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
        // ③ SID → 字符串（LocalFree RAII；SDDL 转换后即弃）。
        let mut sid_pwstr: PWSTR = std::ptr::null_mut();
        os_check(unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_pwstr) })?;
        let sid_ptr = LocalPtr(sid_pwstr);
        let mut text_len = 0usize;
        while unsafe { *sid_ptr.0.add(text_len) } != 0 { text_len += 1; }
        let sid_text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_ptr.0, text_len) });
        // ④ SDDL → 自包含 SD（内核复制后与 SID 字符串解耦）。
        let sddl: Vec<u16> = format!("D:(A;;GA;;;{sid_text})").encode_utf16().chain([0]).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        os_check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr() as PCWSTR, SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
        })?;
        Ok(Self {
            sa: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
            sd,
        })
    }

    /// SA 裸指针（`ServerOptions::create_with_security_attributes_raw` 消费；Guard 存活期内有效）。
    pub fn as_security_attributes(&self) -> *mut c_void {
        std::ptr::from_ref(&self.sa).cast_mut().cast()
    }
}

/// 安全命名管道监听器（三件套齐备），`agent::listen` 的自定义
/// `ListeningSocket`（`Stream = NamedPipeServer`）。**accept 轮转**：
/// 等客户端连上 `pending` 实例后**先**创建下一实例（带第 2 / 3 件套、
/// 不带第 1 件）换入 `pending`，再把当前已连接实例作为 `Stream` 返回
/// ——管道名全程有人监听、每个轮转实例都带 `reject_remote_clients`
/// 与用户 DACL（内建版两样皆缺）。
#[derive(Debug)]
pub struct SecureNamedPipeListener {
    pending: NamedPipeServer,
    path: String,
    guard: SecurityDescriptorGuard,
}

impl SecureNamedPipeListener {
    /// 绑定首实例（三件套齐备；同名管道已存在 → 防劫持检查失败）。
    pub fn bind(pipe_name: &str) -> io::Result<Self> {
        let guard = SecurityDescriptorGuard::new()?;
        // SAFETY：SA 指针由 guard 存活保证；创建时内核即复制 SD。
        let pending = unsafe {
            ServerOptions::new().first_pipe_instance(true).reject_remote_clients(true)
                .create_with_security_attributes_raw(pipe_name, guard.as_security_attributes())?
        };
        Ok(Self { pending, path: pipe_name.to_owned(), guard })
    }

    /// 创建轮转后续监听实例（带第 2 / 3 件套；**不带** `first_pipe_instance`——首实例存活期带上它必然失败，且它也不再是"第一个"实例）。SAFETY：SA 指针由 guard 在 `self` 存活期内保证（同 bind）。
    fn next_instance(&self) -> io::Result<NamedPipeServer> {
        unsafe {
            ServerOptions::new().reject_remote_clients(true)
                .create_with_security_attributes_raw(self.path.as_str(),
                    self.guard.as_security_attributes())
        }
    }
}

#[ssh_agent_lib::async_trait]
impl ListeningSocket for SecureNamedPipeListener {
    type Stream = NamedPipeServer;

    /// 等待客户端连接 → 先轮转下一实例再返回当前已连接实例。
    async fn accept(&mut self) -> io::Result<Self::Stream> {
        self.pending.connect().await?;
        let next = self.next_instance()?;
        Ok(std::mem::replace(&mut self.pending, next))
    }
}
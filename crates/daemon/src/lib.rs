//! # KeyVault Daemon（`keyvaultd`）— 后台常驻服务（Wave 5）
//!
//! **目标 1（省内存常驻）**：关闭 CPUI 界面后彻底释放字体 / 渲染缓冲 / 窗口
//! 内存，仅保留 ~3–8 MB 的纯无头 Rust 服务进程持续服务浏览器插件、SSH Agent、
//! 定时备份与云同步。**目标 2**：局域网单端部署（lan-server 托管，见 B 轨）。
//!
//! ## 冻结契约（Wave 5 子代理 A 实现者请勿更改公共签名）
//!
//! ### 进程模型（低内存工程约束）
//! - `run(cfg)` 在**当前线程**跑 `tokio::runtime::Builder::new_current_thread()`
//!   （严禁多线程工作栈；browser-bridge / ssh-agent 各自的 std 服务线程照旧）；
//! - 控制 IPC：`$XDG_RUNTIME_DIR/keyvaultd.sock`（`cfg.socket_path` 覆盖），
//!   **权限 0600** + Linux `SO_PEERCRED` 同 UID 校验（非同 UID 连接立即断开）；
//!   Windows：`\\.\pipe\keyvaultd_<USERNAME>` 命名管道（SDDL DACL 同
//!   SID 等价校验，见 `ipc_win`；安全等价论证在 `ipc::handle_conn`）；
//! - **Argon2id 峰值回收**：每次解锁 / 保存（KDF 完成）后 `drop` 临时缓冲并
//!   `#[cfg(target_os = "linux")] libc::malloc_trim(0)`（64 MiB 临时 arena 归还
//!   内核，防 glibc RSS 虚高）——封装为 `pub fn trim_heap()` 供测试断言不炸；
//! - 托管：browser-bridge UDS（关闭 GUI 后 KeePassXC-Browser 依旧工作）、
//!   ssh-agent UDS、自动锁定计时、定期自动备份（`core::backup::due_for_snapshot`）；
//! - LAN：`Op::Lan` 系列经 `lan_server::serve` 生命周期管理（B 轨契约）。
//!
//! ### 审批联动（`--prompt` 拉起）
//! 浏览器配对 / SSH 签名请求到达而 UI 未运行（最近 120 秒无任何控制连接 /
//! Attach）且 `cfg.spawn_prompt_app` 时：`Command::new(keyvault-app).args(["--prompt", id])`
//! 拉起薄客户端审批窗口；PromptHub（`pub struct PromptHub`）承载
//! `register / snapshot / respond`，浏览器侧等待上限 60 秒、SSH 侧 30 秒。
//!
//! ### 模块 API 冻结契约
//! ```ignore
//! pub mod proto;                    // 控制协议（已冻结实现，勿改形状）
//!
//! pub struct DaemonConfig {
//!     pub vault_path: std::path::PathBuf,
//!     pub config_path: std::path::PathBuf,
//!     pub socket_path: Option<std::path::PathBuf>,  // None → default_socket_path()
//!     pub spawn_prompt_app: bool,                   // 测试置 false
//!     pub prompt_app_path: Option<std::path::PathBuf>, // None → 同目录 keyvault-app / PATH
//! }
//!
//! pub fn default_socket_path() -> std::path::PathBuf;
//! // $XDG_RUNTIME_DIR/keyvaultd.sock；XDG 缺失回退 $TMPDIR / /tmp。
//!
//! pub fn run(cfg: DaemonConfig) -> Result<(), String>;
//! // 阻塞运行直至 `Op::Quit`（同 UID 控制连接）或 SIGTERM/SIGINT；返回最终状态。
//!
//! pub fn trim_heap();               // Linux: malloc_trim(0)；其他平台 no-op。
//! ```
//!
//! ### 控制协议（`proto` 模块，行分帧 JSON；一次请求一行、一行一响应）
//! 请求 `{"id":N,"op":…}`，响应 `{"id":N,"ok":bool,"error"?,"result"?}`；
//! 具体操作与结果载荷结构见 `proto.rs` 文档（已完整冻结并带单测）。
//!
//! ## 测试纪律（`tests/ipc_e2e.rs`，tempfile + 真实 UDS，无 GUI）
//! tempdir 内 `store::create` 测试库（含 TOTP 条目）→ 专用线程 `run(cfg)` →
//! 客户端有界重试连接（≤5s / 20ms 步进，严禁无限 sleep 轮询）→
//! status(locked) → unlock → status(unlocked) → list → get（密码一致）→
//! totp（6 位）→ generate → backup_now → lock → get 失败 → quit。
//! 另覆盖：错误密码 `ok:false`、未解锁 list 空、PromptHub 注册 / 应答。
pub mod proto;
pub mod secret_service;

mod browser_host;
mod ipc;
#[cfg(windows)]
mod ipc_win;
mod prompt;
mod ssh_host;
mod state;
mod supervisor;
mod tasks;

use std::path::{Path, PathBuf};

/// daemon 版本（`status.result.version` 回填）。
pub const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");

/// daemon 运行配置。
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// 保险库文件路径。
    pub vault_path: PathBuf,
    /// 应用配置文件路径（`[daemon]` / `[lan]` / `[backup]` 段）。
    pub config_path: PathBuf,
    /// 控制 IPC socket 路径（`None` → [`default_socket_path`]）。
    pub socket_path: Option<PathBuf>,
    /// 是否允许在 UI 不在场时拉起 `keyvault-app --prompt`（测试置 false）。
    pub spawn_prompt_app: bool,
    /// 薄客户端路径（`None` → 当前可执行文件同目录 `keyvault-app`，回退 PATH）。
    pub prompt_app_path: Option<PathBuf>,
}

/// 控制 IPC 默认 socket 路径：Unix `$XDG_RUNTIME_DIR/keyvaultd.sock`
/// （XDG 缺失回退 `$TMPDIR` / `/tmp`）；Windows 当前用户专属命名管道
/// `\\.\pipe\keyvaultd_<USERNAME>`（`win_pipe::user_pipe_path`）。
pub fn default_socket_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(keyvault_browser_bridge::win_pipe::user_pipe_path("keyvaultd"))
    }
    #[cfg(not(windows))]
    {
        fn base() -> PathBuf {
            if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
                && !dir.is_empty()
            {
                return PathBuf::from(dir);
            }
            if let Some(tmp) = std::env::var_os("TMPDIR")
                && !tmp.is_empty()
            {
                return PathBuf::from(tmp);
            }
            PathBuf::from("/tmp")
        }
        base().join("keyvaultd.sock")
    }
}

/// KDF 峰值内存回收：Linux 上 `malloc_trim(0)` 把 Argon2id 的 64 MiB 临时
/// arena 立刻归还内核（glibc 的 free 不缩 RSS）；其他平台 no-op。
pub fn trim_heap() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(not(target_os = "linux"))]
    {}
}

/// 阻塞运行 daemon（契约见模块文档；实现见 `supervisor` 模块）。
pub fn run(cfg: DaemonConfig) -> Result<(), String> {
    supervisor::run(cfg)
}

/// 解析 socket 路径参数（空串 / `None` → 默认路径；透传 `~` 不要求展开）。
pub fn resolve_socket_path(configured: Option<&str>) -> PathBuf {
    match configured.filter(|s| !s.is_empty()) {
        Some(s) => PathBuf::from(s),
        None => default_socket_path(),
    }
}

/// 确保父目录存在（socket / 数据文件创建前调用；静默失败由调用方处理）。
#[allow(dead_code)]
pub(crate) fn ensure_parent(path: &Path) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
}

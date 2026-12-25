//! # KeyVault SSH Agent（`keyvault-ssh-agent`）
//!
//! SSH Agent 守护进程核心（纯库，零 UI 依赖，100% 可单测）：在 Unix Domain
//! Socket 上以 **0600 权限**监听，向 `ssh` / `git ssh` 暴露保险库中的
//! Ed25519 密钥（`request_identities` / `sign`），底层 `ssh-agent-lib 0.6`。
//!
//! ## 模块 API 冻结契约（实现者请勿更改签名）
//!
//! ```ignore
//! // ===== keys：密钥条目与快照 =====
//! pub struct SshKeyEntry {
//!     pub public_key: String,     // OpenSSH 单行公钥（ssh-ed25519 AAAA... comment）
//!     pub private_key: String,    // OpenSSH PEM 私钥（保险库 SshKeyData 原样透传）
//!     pub comment: String,        // 注释（弹窗展示用）
//!     pub fingerprint: String,    // "SHA256:<base64-nopad>"（ssh-key 0.6 计算）
//! }
//! pub type KeySnapshot = std::sync::Arc<std::sync::RwLock<Vec<SshKeyEntry>>>;
//! pub fn fingerprint_of(public_key: &str) -> Result<String, AgentError>;
//!
//! // ===== approve：可插拔签名审批 =====
//! pub struct SignRequestInfo {
//!     pub fingerprint: String,    // 请求使用的密钥指纹
//!     pub comment: String,        // 密钥注释
//!     pub data_len: usize,        // 待签名数据字节数（不透传内容本身）
//! }
//! pub trait SignApproval: Send + Sync {
//!     /// 返回 true 允许签名；false / 超时 / Err → 拒绝（签名请求失败）。
//!     fn approve(&self, info: &SignRequestInfo) -> bool;
//! }
//! pub struct AlwaysApprove;      // 测试 / 关闭确认时用
//! impl SignApproval for AlwaysApprove { fn approve(&self, _: &SignRequestInfo) -> bool { true } }
//!
//! // ===== service：UDS 守护进程 =====
//! pub fn default_socket_path() -> std::path::PathBuf;
//! // $XDG_RUNTIME_DIR/keyvault-ssh-agent.sock；XDG 缺失回退 $TMPDIR / /tmp。
//!
//! pub struct AgentHandle { /* 停止信号 + 工作线程 JoinHandle */ }
//! impl AgentHandle {
//!     pub fn stop(self) -> String;  // 停止监听并 join 线程，返回最终状态文案
//! }
//!
//! pub fn serve(
//!     socket_path: &std::path::Path,
//!     snapshot: KeySnapshot,
//!     require_confirm: std::sync::Arc<std::sync::atomic::AtomicBool>,
//!     approval: std::sync::Arc<dyn SignApproval>,
//!     on_status: impl Fn(String) + Send + Sync + 'static,
//! ) -> AgentHandle;
//! // 在独立 std 线程内跑 tokio current_thread 运行时：
//! // 1. 删除已存在的旧 socket 文件 → UnixListener::bind → chmod 0600（nix/stat 均可，
//! //    用 std::os::unix::fs::PermissionsExt）→ on_status("监听中")；
//! // 2. bind 失败 → on_status("启动失败：<io 错误>") 后线程退出；
//! // 3. ssh_agent_lib::agent::listen(listener, session) 服务循环；
//! //    Session 实现（Clone）持有 snapshot / approval / require_confirm；
//! // 4. request_identities：快照读锁内逐条 PublicKey::from_openssh →
//! //    Identity { credential: PublicCredential::Key(key_data), comment }；
//! //    解析失败的条目静默跳过（不让一条脏数据毁掉整个 agent）；
//! // 5. sign(request)：按 credential.key_data() 与快照公钥比对定位条目 →
//! //    未命中 → AgentError::other("key not found")；命中且 require_confirm →
//! //    先 approval.approve(&info)（false → 拒绝）→
//! //    PrivateKey::from_openssh(私钥字符串) → KeypairData::Ed25519(kp) →
//! //    ed25519_dalek::SigningKey::from(&kp.private)（ssh-key 0.6 提供该 From）→
//! //    sign(&request.data) → Signature::new(Algorithm::Ed25519, &sig.to_bytes())；
//! // 6. AgentHandle::stop：经 tokio shutdown 通道退出 listen 循环，join 线程，
//! //    删除 socket 文件，返回最终状态文案（"已停止" / 错误详情）。
//!
//! pub fn resolve_socket_path(configured: &str) -> std::path::PathBuf;
//! // 空 → default_socket_path()；非空原样（展开 ~ 不要求）。
//! ```
//!
//! ## 测试纪律（UDS 回环，绝不依赖外部 ssh 二进制）
//!
//! `tests/loopback.rs`：tempfile 临时目录内 socket；用 `ssh_agent_lib::client`
//! （blocking 客户端连接 UDS）真实走一遍：
//! 1. `request_identities` 返回条目数与注释正确；
//! 2. `sign` 拿到签名后用公钥侧 `ed25519_dalek::VerifyingKey::verify` 验签通过；
//! 3. 篡改一字节后验签失败；
//! 4. `require_confirm = true` + 自定义审批（拒绝）→ 签名请求返回 Err；
//! 5. 快照清空（模拟锁定）→ identities 为空列表；
//! 6. 旧 socket 文件残留时 serve 能覆盖启动。
//!
//! 密钥生成复用 `keyvault_core::generator::generate_ed25519_keypair`（测试内
//! 直接构造 OpenSSH 字符串亦可：ssh-key 0.6 的 `Ed25519Keypair::random`）。
pub mod approve;
pub mod keys;
pub mod push;
pub mod service;
#[cfg(windows)]
pub mod win_sec;

pub use approve::{AlwaysApprove, SignApproval, SignRequestInfo};
pub use keys::{fingerprint_of, KeySnapshot, SshKeyEntry};
pub use push::{default_push_socket, push_keys, remove_tracked, resolve_push_socket};
pub use service::{default_socket_path, resolve_socket_path, serve, AgentHandle};

/// `ssh-key` 0.6 门面重导出（app 层 `tracked: Vec<ssh_key::PublicKey>` 等
/// 类型引用走本 crate，免向 app 增加直连依赖）。
pub use ssh_key;

/// 本 crate 错误类型（thiserror；对 UI 层只呈现字符串文案）。
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    /// 密钥字符串解析失败（非 OpenSSH 格式 / 损坏）。
    #[error("密钥解析失败：{0}")]
    Key(String),
    /// 签名失败。
    #[error("签名失败：{0}")]
    Sign(String),
    /// 与系统 SSH Agent 的连接 / 协议交互失败（Push 模式）。
    #[error("Agent 交互失败：{0}")]
    Agent(String),
    /// 监听 / IO 失败。
    #[error("IO 错误：{0}")]
    Io(#[from] std::io::Error),
}

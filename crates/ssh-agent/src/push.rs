//! # SSH Agent 推送模式（Wave 7.5，Track B）
//!
//! 对接**已有系统 SSH Agent**（Windows `\\.\pipe\openssh-ssh-agent` / Unix
//! `$SSH_AUTH_SOCK`）：把保险库内 Ed25519 密钥推入系统 Agent，免设
//! `SSH_AUTH_SOCK`，签名由系统 Agent 策略接管。
//!
//! ## 同步语义（增量、精确、可重入）
//!
//! - [`push_keys`]：以 `tracked`（本应用已推入的公钥记录）为基线做**增量**
//!   同步——先逐个 `remove_identity` 掉 `tracked` 中已不在 `entries` 公钥
//!   集合里的旧钥，再对 `entries` 中尚未推入的 Ed25519 新钥
//!   `add_identity`，最后原地更新 `tracked`，返回本次新增把数；
//! - [`remove_tracked`]：仅逐个移除 `tracked` 里的公钥（锁定 / 停用 /
//!   退出时调用），返回移除把数；
//! - **安全红线：严禁调用 `remove_all_identities`**（会误删用户自己加载在
//!   系统 Agent 里的其他密钥）——本模块的全部删除都是逐钥精确删除。
//!
//! ## 运行时纪律
//!
//! 每次调用内部起**短生命周期** `current_thread` tokio runtime 执行一次
//! 同步后立即销毁，不常驻后台线程（调用方须在非 async 上下文调用）。
//!
//! ssh-agent-lib 0.6 精确签名（本地缓存实读核实）：
//! - `proto::AddIdentity { credential: PrivateCredential }`，
//!   `PrivateCredential::Key { privkey: ssh_key::KeypairData, comment: String }`
//!   （`proto/message/credential.rs:20`；`PrivateKey::key_data()` 返回
//!   `&KeypairData`——字段本身私有，取 clone）；
//! - `proto::RemoveIdentity { credential: PublicCredential }`，
//!   `PublicCredential::Key(ssh_key::KeyData)`（`add_remove.rs:117`）；
//! - `client::Client::new(stream)`（`Stream: Debug + AsyncRead + AsyncWrite
//!   + Send + Unpin + 'static`；`agent::Session` 方法另需 `Sync`）；
//! - `agent::Session` trait：`add_identity(&mut self, AddIdentity)` /
//!   `remove_identity(&mut self, RemoveIdentity)` / `request_identities()`。

use std::path::{Path, PathBuf};

use ssh_agent_lib::agent::Session as _;
use ssh_agent_lib::client::Client;
use ssh_agent_lib::proto::{AddIdentity, PrivateCredential, PublicCredential, RemoveIdentity};

use crate::keys::SshKeyEntry;
use crate::AgentError;

/// 推送客户端底层流（平台分支：Unix UDS / Windows 命名管道）。
#[cfg(unix)]
type PushStream = tokio::net::UnixStream;
#[cfg(windows)]
type PushStream = tokio::net::windows::named_pipe::NamedPipeClient;
/// 其余平台占位（不会被构造，仅保住类型可命名）。
#[cfg(not(any(unix, windows)))]
type PushStream = tokio::net::TcpStream;

/// Windows `ERROR_PIPE_BUSY`（命名管道实例全忙时的原生错误码）。
#[cfg(windows)]
const ERROR_PIPE_BUSY: i32 = 231;
/// 命名管道全忙的有界重试参数：10 次 × 50ms ≈ 500ms（严禁无限循环挂死）。
#[cfg(windows)]
const PIPE_RETRY_TIMES: usize = 10;
#[cfg(windows)]
const PIPE_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// 默认推送目标：Windows 为系统 OpenSSH Agent 管道；Unix 读
/// `$SSH_AUTH_SOCK`（未设置 → 空 `PathBuf`，UI 提示配置）。
pub fn default_push_socket() -> PathBuf {
    #[cfg(windows)]
    fn platform_default() -> PathBuf {
        PathBuf::from(r"\\.\pipe\openssh-ssh-agent")
    }
    #[cfg(unix)]
    fn platform_default() -> PathBuf {
        std::env::var_os("SSH_AUTH_SOCK")
            .map(PathBuf::from)
            .unwrap_or_default()
    }
    #[cfg(not(any(unix, windows)))]
    fn platform_default() -> PathBuf {
        PathBuf::new()
    }
    platform_default()
}

/// 解析配置的推送目标（空串 → [`default_push_socket`]）。
pub fn resolve_push_socket(configured: &str) -> PathBuf {
    if configured.trim().is_empty() {
        default_push_socket()
    } else {
        PathBuf::from(configured.trim())
    }
}

/// 增量推送保险库密钥到系统 Agent（冻结 API，签名不得改动）。
///
/// - 先精确移除 `tracked` 中已不在 `entries` 公钥集合里的旧钥
///   （`remove_identity`；agent 是否认账都从本地记录剔除——系统 Agent
///   重启丢钥后不该卡住后续同步）；
/// - 再对 `entries` 中尚未推入的 **Ed25519** 新钥 `add_identity`（公钥 /
///   私钥解析失败的脏条目与加密私钥静默跳过，不让一条毁掉整次同步）；
/// - 原地更新 `tracked`，返回本次新增把数（重复推送幂等返回 0）。
///
/// 连接失败（服务未启动 / socket 不存在）快速返回 `Err`，`tracked` 保持
/// 调用前状态供重试。**严禁 `remove_all_identities`**。
pub fn push_keys(
    socket: &Path,
    entries: &[SshKeyEntry],
    tracked: &mut Vec<ssh_key::PublicKey>,
) -> Result<usize, AgentError> {
    with_runtime(|rt| {
        rt.block_on(async move {
            let mut client = connect(socket).await?;

            // ① 精确移除：tracked 中已不在 entries 公钥集合里的旧钥。
            //    单钥移除失败（agent 重启丢钥返回 Failure）不中断——本地
            //    记录照常剔除，保住后续增量同步的正确基线。
            let mut idx = 0;
            while idx < tracked.len() {
                let gone = !entries.iter().any(|e| {
                    ssh_key::PublicKey::from_openssh(&e.public_key)
                        .is_ok_and(|p| p.key_data() == tracked[idx].key_data())
                });
                if !gone {
                    idx += 1;
                    continue;
                }
                let stale = tracked.remove(idx);
                let request = RemoveIdentity {
                    credential: PublicCredential::Key(stale.key_data().clone()),
                };
                let _ = client.remove_identity(request).await;
            }

            // ② 增量推入：尚未 tracked 的 Ed25519 新钥。
            let mut added = 0;
            for entry in entries {
                let Ok(public) = ssh_key::PublicKey::from_openssh(&entry.public_key) else {
                    continue; // 脏公钥条目：跳过
                };
                if tracked
                    .iter()
                    .any(|t| t.key_data() == public.key_data())
                {
                    continue; // 已在系统 Agent（本次会话基线内）：幂等跳过
                }
                let Ok(private) = ssh_key::PrivateKey::from_openssh(&entry.private_key) else {
                    continue; // 脏私钥条目：跳过
                };
                if !matches!(
                    private.key_data(),
                    ssh_key::private::KeypairData::Ed25519(_)
                ) {
                    continue; // 仅推 Ed25519（与监听模式能力面对齐）
                }
                client
                    .add_identity(AddIdentity {
                        credential: PrivateCredential::Key {
                            privkey: private.key_data().clone(),
                            comment: entry.comment.clone(),
                        },
                    })
                    .await
                    .map_err(|e| AgentError::Agent(e.to_string()))?;
                tracked.push(public);
                added += 1;
            }
            Ok(added)
        })
    })
}

/// 逐个移除本应用推入的全部密钥（锁定 / 停用 / 退出时调用；冻结 API）。
///
/// 返回移除把数；连接失败返回 `Err` 且 `tracked` 原样保留（下次可重试）。
/// 单钥移除失败（agent 侧本就没有）不视为错误——本地记录仍照常清空。
pub fn remove_tracked(
    socket: &Path,
    tracked: &mut Vec<ssh_key::PublicKey>,
) -> Result<usize, AgentError> {
    with_runtime(|rt| {
        rt.block_on(async move {
            let mut client = connect(socket).await?;
            let mut removed = 0;
            while let Some(key) = tracked.pop() {
                let request = RemoveIdentity {
                    credential: PublicCredential::Key(key.key_data().clone()),
                };
                let _ = client.remove_identity(request).await;
                removed += 1;
            }
            Ok(removed)
        })
    })
}

/// 起一次性 `current_thread` runtime 执行同步（调用后即弃，不常驻线程；
/// 严禁在 tokio runtime 上下文内调用——会 panic）。
fn with_runtime<T>(
    f: impl FnOnce(&tokio::runtime::Runtime) -> Result<T, AgentError>,
) -> Result<T, AgentError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AgentError::Agent(format!("运行时创建失败：{e}")))?;
    f(&runtime)
}

/// 连接系统 Agent：Unix 走 UDS；Windows 走命名管道（`ERROR_PIPE_BUSY`
/// 有界重试 ≤500ms，超限报错返回，防挂死）。
async fn connect(socket: &Path) -> Result<Client<PushStream>, AgentError> {
    #[cfg(unix)]
    {
        return Ok(Client::new(tokio::net::UnixStream::connect(socket).await?));
    }
    #[cfg(windows)]
    {
        let Some(pipe) = socket.to_str() else {
            return Err(AgentError::Agent("管道名含非 UTF-8 字符".to_owned()));
        };
        for attempt in 0..=PIPE_RETRY_TIMES {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(pipe) {
                Ok(client) => return Ok(Client::new(client)),
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    if attempt == PIPE_RETRY_TIMES {
                        return Err(AgentError::Agent(
                            "系统 Agent 管道持续繁忙（已重试约 500ms）".to_owned(),
                        ));
                    }
                    tokio::time::sleep(PIPE_RETRY_INTERVAL).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
        unreachable!("重试循环必然经 return 退出")
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = socket;
        return Err(AgentError::Agent("当前平台暂不支持推送模式".to_owned()));
    }
}

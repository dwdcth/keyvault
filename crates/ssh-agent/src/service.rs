//! UDS 守护进程（冻结契约见 `lib.rs`）。
//!
//! 生命周期：[`serve`] 在独立 std 线程内跑 tokio current_thread 运行时，
//! bind → chmod 0600 → `ssh_agent_lib::agent::listen` 服务循环；
//! [`AgentHandle::stop`] 经 watch 通道让 `tokio::select!` 退出监听、join
//! 线程并清理 socket 文件。

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError as LibError;
use ssh_agent_lib::proto::{Identity, PublicCredential, SignRequest};

use crate::approve::{SignApproval, SignRequestInfo};
use crate::keys::KeySnapshot;

/// 拒绝签名时的错误文案（客户端表现为签名请求失败）。
const DENIED: &str = "签名已被拒绝";
/// 未在快照中定位到请求的公钥。
const KEY_NOT_FOUND: &str = "key not found";

/// 快照读守卫（锁中毒时取回内部数据：一条脏快照不值得拖垮整个 agent）。
fn read_snapshot(snapshot: &KeySnapshot) -> std::sync::RwLockReadGuard<'_, Vec<crate::keys::SshKeyEntry>> {
    snapshot.read().unwrap_or_else(|e| e.into_inner())
}

/// `listen` 的会话实现（每连接 Clone 一份；共享快照与审批开关）。
#[derive(Clone)]
struct VaultSession {
    /// 密钥快照（UI 线程重刷，服务侧只读）。
    snapshot: KeySnapshot,
    /// 每次签名需审批的共享开关（UI 线程每帧同步）。
    require_confirm: Arc<AtomicBool>,
    /// 可插拔审批器（桌面弹窗 / 测试注入）。
    approval: Arc<dyn SignApproval>,
}

#[ssh_agent_lib::async_trait]
impl Session for VaultSession {
    /// 列出快照内全部可解析的公钥（脏条目静默跳过）。
    async fn request_identities(&mut self) -> Result<Vec<Identity>, LibError> {
        let entries = read_snapshot(&self.snapshot);
        let mut identities = Vec::with_capacity(entries.len());
        for entry in entries.iter() {
            let Ok(public) = ssh_key::PublicKey::from_openssh(&entry.public_key) else {
                continue; // 脏条目：不让一条毁掉整个 agent
            };
            identities.push(Identity {
                credential: PublicCredential::Key(public.key_data().clone()),
                comment: entry.comment.clone(),
            });
        }
        Ok(identities)
    }

    /// 定位密钥 → 审批（按需）→ Ed25519 裸签名（agent 协议，非 SshSig）。
    async fn sign(&mut self, request: SignRequest) -> Result<ssh_key::Signature, LibError> {
        let target = request.credential.key_data();
        let entries = read_snapshot(&self.snapshot);
        let Some(entry) = entries.iter().find(|e| {
            ssh_key::PublicKey::from_openssh(&e.public_key).is_ok_and(|p| p.key_data() == target)
        }) else {
            return Err(std::io::Error::other(KEY_NOT_FOUND).into());
        };

        // 桌面确认：approval 内部阻塞等待 UI 回复（30 秒超时按拒绝）。
        if self
            .require_confirm
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let info = SignRequestInfo {
                fingerprint: entry.fingerprint.clone(),
                comment: entry.comment.clone(),
                data_len: request.data.len(),
            };
            if !self.approval.approve(&info) {
                return Err(std::io::Error::other(DENIED).into());
            }
        }

        // 私钥解析 + 裸 Ed25519 签名（`PrivateKey::sign` 是 SshSig 格式，勿用）。
        let private = ssh_key::PrivateKey::from_openssh(&entry.private_key)
            .map_err(|e| LibError::other(crate::AgentError::Sign(format!("私钥解析失败：{e}"))))?;
        let ssh_key::private::KeypairData::Ed25519(kp) = private.key_data() else {
            return Err(std::io::Error::other("仅支持 Ed25519 密钥签名").into());
        };
        let signing = ed25519_dalek::SigningKey::from(&kp.private);
        use ed25519_dalek::Signer as _;
        let sig = signing.sign(&request.data);
        ssh_key::Signature::new(ssh_key::Algorithm::Ed25519, sig.to_bytes())
            .map_err(LibError::other)
    }
}

/// 服务句柄（停止监听用）。
pub struct AgentHandle {
    /// 停止信号（drop 即视为停止；`stop` 显式发送后 join）。
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    /// 工作线程 JoinHandle。
    join: Option<std::thread::JoinHandle<()>>,
    /// socket 文件路径（stop 时兜底清理）。
    socket_path: PathBuf,
}

impl AgentHandle {
    /// 工作线程是否已退出（bind 失败等；UI 据此允许重新 start）。
    pub fn is_finished(&self) -> bool {
        self.join.as_ref().is_some_and(|j| j.is_finished())
    }

    /// 停止监听并 join 工作线程，返回最终状态文案。
    ///
    /// 幂等安全：线程退出前会自删 socket 文件，此处再兜底删一次。
    pub fn stop(mut self) -> String {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
        "已停止".to_owned()
    }
}

/// 默认 socket 路径：`$XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`
/// （XDG 缺失回退 `$TMPDIR` / `/tmp`）。
pub fn default_socket_path() -> PathBuf {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    dir.join("keyvault-ssh-agent.sock")
}

/// 解析配置的 socket 路径（空串 → 默认路径）。
pub fn resolve_socket_path(configured: &str) -> PathBuf {
    if configured.trim().is_empty() {
        default_socket_path()
    } else {
        PathBuf::from(configured.trim())
    }
}

/// 启动守护进程（独立 std 线程内跑 tokio current_thread 运行时）。
///
/// 启动结果经 `on_status` 异步回报（「监听中」/「启动失败：<io 错误>」），
/// [`serve`] 本身立即返回句柄；旧 socket 文件残留时先删除再 bind。
#[allow(clippy::too_many_arguments)]
pub fn serve(
    socket_path: &std::path::Path,
    snapshot: KeySnapshot,
    require_confirm: Arc<AtomicBool>,
    approval: Arc<dyn SignApproval>,
    on_status: impl Fn(String) + Send + Sync + 'static,
) -> AgentHandle {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let bind_path = socket_path.to_path_buf();
    let thread_path = bind_path.clone();
    let join = std::thread::Builder::new()
        .name("keyvault-ssh-agent".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    on_status(format!("启动失败：{e}"));
                    return;
                }
            };
            runtime.block_on(async move {
                #[cfg(not(unix))]
                {
                    let _ = (&thread_path, &snapshot, require_confirm, &approval, &shutdown_rx);
                    on_status("当前平台暂不支持 Unix Domain Socket SSH Agent".to_owned());
                }
                #[cfg(unix)]
                {
                    // 覆盖残留 socket → bind → 收紧权限 0600。
                    let _ = std::fs::remove_file(&thread_path);
                    let listener = match tokio::net::UnixListener::bind(&thread_path) {
                        Ok(l) => l,
                        Err(e) => {
                            on_status(format!("启动失败：{e}"));
                            return;
                        }
                    };
                    let perm = std::fs::Permissions::from_mode(0o600);
                    if let Err(e) = std::fs::set_permissions(&thread_path, perm) {
                        on_status(format!("启动失败：{e}"));
                        return;
                    }
                    on_status("监听中".to_owned());

                    let session = VaultSession {
                        snapshot,
                        require_confirm,
                        approval,
                    };
                    let mut shutdown = shutdown_rx;
                    tokio::select! {
                        _ = shutdown.changed() => {}
                        result = ssh_agent_lib::agent::listen(listener, session) => {
                            if let Err(e) = result {
                                on_status(format!("监听中断：{e}"));
                            }
                        }
                    }
                    let _ = std::fs::remove_file(&thread_path);
                }
            });
        })
        .expect("SSH Agent 工作线程创建失败");
    AgentHandle {
        shutdown: Some(shutdown_tx),
        join: Some(join),
        socket_path: bind_path,
    }
}

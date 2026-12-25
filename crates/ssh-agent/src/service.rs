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

    /// 定位密钥 → **释放快照读锁** → 审批（按需）→ Ed25519 裸签名。
    ///
    /// Wave 8 P0-4：审批回调（桌面弹窗）可能反向调用需要 entries 锁的
    /// 服务方法（UI 侧拉取密钥列表）——定位到条目后先把所需字段克隆
    /// 出来并释放读锁，再进入 `approval.approve`（否则 30 秒 UI 死锁：
    /// approve 等锁、锁等 approve 返回）。
    async fn sign(&mut self, request: SignRequest) -> Result<ssh_key::Signature, LibError> {
        let target = request.credential.key_data();
        // 克隆所需字段（private_key PEM / 指纹 / 注释），块结束即释放读守卫。
        let matched = {
            let entries = read_snapshot(&self.snapshot);
            entries.iter().find(|e| {
                ssh_key::PublicKey::from_openssh(&e.public_key)
                    .is_ok_and(|p| p.key_data() == target)
            }).map(|entry| {
                (
                    entry.private_key.clone(),
                    entry.fingerprint.clone(),
                    entry.comment.clone(),
                )
            })
        };
        let Some((private_key_pem, fingerprint, comment)) = matched else {
            return Err(std::io::Error::other(KEY_NOT_FOUND).into());
        };

        // 桌面确认：approval 内部阻塞等待 UI 回复（30 秒超时按拒绝）；
        // 此刻快照读锁已释放，审批链路内回调本 agent 的其他方法不会死锁。
        if self
            .require_confirm
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let info = SignRequestInfo {
                fingerprint,
                comment,
                data_len: request.data.len(),
            };
            if !self.approval.approve(&info) {
                return Err(std::io::Error::other(DENIED).into());
            }
        }

        // 私钥解析 + 裸 Ed25519 签名（`PrivateKey::sign` 是 SshSig 格式，勿用）。
        let private = ssh_key::PrivateKey::from_openssh(&private_key_pem)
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

/// Windows 会话工厂：`listen` 的 `Agent` blanket impl 只覆盖内建三
/// listener（UnixListener / TcpListener / NamedPipeListener），自定义
/// [`SecureNamedPipeListener`](crate::win_sec::SecureNamedPipeListener)
/// 需为 [`VaultSession`] 显式实现（orphan rule 禁在 `win_sec` 里写
/// `impl<T> Agent<...> for T` 泛型形态）；与内建同式：逐连接 Clone 会话。
#[cfg(windows)]
impl ssh_agent_lib::agent::Agent<crate::win_sec::SecureNamedPipeListener> for VaultSession {
    fn new_session(
        &mut self,
        _socket: &tokio::net::windows::named_pipe::NamedPipeServer,
    ) -> impl ssh_agent_lib::agent::Session {
        self.clone()
    }
}

// 平台 libc 的 `umask(2)` 直声明（Wave 8 P0-4：bind 窗口内收紧权限；
// 不为此引入 `libc` crate——平台 C 库本就在链接面内）。
#[cfg(unix)]
unsafe extern "C" {
    fn umask(mask: u32) -> u32;
}

/// 服务句柄（停止监听用）。
pub struct AgentHandle {
    /// 停止信号（drop 即视为停止；`stop` 显式发送后 join）。
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    /// 工作线程 JoinHandle。
    join: Option<std::thread::JoinHandle<()>>,
    /// socket 文件路径（stop 时兜底清理；Windows 命名管道无文件语义）。
    #[cfg(unix)]
    socket_path: PathBuf,
}

impl AgentHandle {
    /// 工作线程是否已退出（bind 失败等；UI 据此允许重新 start）。
    pub fn is_finished(&self) -> bool {
        self.join.as_ref().is_some_and(|j| j.is_finished())
    }

    /// 停止监听并 join 工作线程，返回最终状态文案。
    ///
    /// 幂等安全：线程退出前会自删 socket 文件，此处再兜底删一次
    /// （仅 Unix；Windows 命名管道无文件语义，不清理）。
    pub fn stop(mut self) -> String {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
        #[cfg(unix)]
        let _ = std::fs::remove_file(&self.socket_path);
        "已停止".to_owned()
    }
}

/// 默认 socket 路径：`$XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`
/// （XDG 缺失回退 `$TMPDIR` / `/tmp`）；Windows 命名管道
/// `\\.\pipe\keyvault-ssh-agent_<用户名清洗>`。
pub fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    fn platform_default() -> PathBuf {
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        dir.join("keyvault-ssh-agent.sock")
    }
    #[cfg(windows)]
    fn platform_default() -> PathBuf {
        windows_pipe_path()
    }
    platform_default()
}

/// Windows 默认 SSH Agent 命名管道路径
/// `\\.\pipe\keyvault-ssh-agent_<用户名清洗>`。清洗规则与 bridge
/// `ipc_path` 一致（本地实现，不引其依赖）：读 `USERNAME` 回退
/// `USER`，仅 `[A-Za-z0-9._-]`，截 64，空回退 `default`。
#[cfg(windows)]
fn windows_pipe_path() -> PathBuf {
    let raw = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    let mut name: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    if name.is_empty() {
        name = "default".to_owned();
    }
    PathBuf::from(format!(r"\\.\pipe\keyvault-ssh-agent_{name}"))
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
/// [`serve`] 本身立即返回句柄；旧 socket 文件残留时先删除再 bind
/// （Unix）；Windows 经 `win_sec::SecureNamedPipeListener` 走命名
/// 管道（防劫持 / 拒 SMB 远端 / 用户 SID DACL 三件套齐备）。
#[allow(clippy::too_many_arguments)]
pub fn serve(
    socket_path: &std::path::Path,
    snapshot: KeySnapshot,
    require_confirm: Arc<AtomicBool>,
    approval: Arc<dyn SignApproval>,
    on_status: impl Fn(String) + Send + Sync + 'static,
) -> AgentHandle {
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    #[cfg(unix)]
    let bind_path = socket_path.to_path_buf();
    let thread_path = socket_path.to_path_buf();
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
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = (&thread_path, &snapshot, require_confirm, &approval, &shutdown_rx);
                    on_status("当前平台暂不支持 SSH Agent IPC".to_owned());
                }
                #[cfg(windows)]
                {
                    // Windows Named Pipe：安全三件套（首实例防劫持 / 拒
                    // SMB 远端 / 当前用户 SID DACL）由 SecureNamedPipeListener
                    // 保证；命名管道无文件语义，严禁 remove_file（spec 红线）。
                    let Some(pipe_name) = thread_path.to_str() else {
                        on_status("启动失败：管道名含非 UTF-8 字符".to_owned());
                        return;
                    };
                    let listener =
                        match crate::win_sec::SecureNamedPipeListener::bind(pipe_name) {
                            Ok(l) => l,
                            Err(e) => {
                                on_status(format!("启动失败：{e}"));
                                return;
                            }
                        };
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
                }
                #[cfg(unix)]
                {
                    // 覆盖残留 socket → 收紧 umask → bind → 显式 chmod 0600。
                    // Wave 8 P0-4：bind 前置 `umask(0o077)` 让 socket 文件
                    // **创建即 0600**（消除 bind → chmod 之间的权限窗口；
                    // 回环目录（$XDG_RUNTIME_DIR 等）属主已是本用户，socket
                    // 文件自身的 mode 是最后一道面）。
                    let _ = std::fs::remove_file(&thread_path);
                    let previous_umask = unsafe { umask(0o077) };
                    let listener = match tokio::net::UnixListener::bind(&thread_path) {
                        Ok(l) => l,
                        Err(e) => {
                            unsafe { umask(previous_umask) };
                            on_status(format!("启动失败：{e}"));
                            return;
                        }
                    };
                    unsafe { umask(previous_umask) };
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
        #[cfg(unix)]
        socket_path: bind_path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// 审批器：回调内**先取快照读锁**（复刻 UI 在审批弹窗期间刷新密钥
    /// 列表的路径）再批准——若 sign 仍持有 entries 读锁则此处死锁。
    struct LockingApprove {
        snapshot: KeySnapshot,
    }

    impl SignApproval for LockingApprove {
        fn approve(&self, _info: &SignRequestInfo) -> bool {
            // 回调内读快照（需要 entries 锁的服务方法核心路径）。
            let entries = read_snapshot(&self.snapshot);
            !entries.is_empty()
        }
    }

    /// P0-4 回归：`sign` 在进入 `approval.approve` 前已释放快照读锁，
    /// 审批回调内再取同一把锁不死锁（2 秒短超时 channel 断言完成）。
    #[test]
    fn approve_callback_taking_snapshot_lock_does_not_deadlock() {
        // 确定性 Ed25519 密钥（无 rand 依赖：固定 seed 构造）。
        let signing = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let keypair = ssh_key::private::Ed25519Keypair {
            public: ssh_key::public::Ed25519PublicKey::from(&signing.verifying_key()),
            private: ssh_key::private::Ed25519PrivateKey::from(signing),
        };
        let private = ssh_key::PrivateKey::from(keypair);
        let private_pem = private
            .to_openssh(ssh_key::LineEnding::LF)
            .expect("私钥 OpenSSH 编码失败")
            .to_string();
        let public_key = private.public_key().to_openssh().expect("公钥编码失败");
        let fingerprint = private.fingerprint(ssh_key::HashAlg::Sha256).to_string();

        let snapshot: KeySnapshot = Arc::new(std::sync::RwLock::new(vec![crate::keys::SshKeyEntry {
            public_key,
            private_key: private_pem,
            comment: "deadlock-test".to_owned(),
            fingerprint,
        }]));

        let session = VaultSession {
            snapshot: Arc::clone(&snapshot),
            require_confirm: Arc::new(true.into()),
            approval: Arc::new(LockingApprove { snapshot: Arc::clone(&snapshot) }),
        };
        let request = SignRequest {
            credential: ssh_agent_lib::proto::PublicCredential::Key(
                private.public_key().key_data().clone(),
            ),
            data: b"payload-to-sign".to_vec(),
            flags: 0,
        };

        // sign 是 async fn（async_trait）：独立线程跑 current_thread 运行时，
        // 主线程 2 秒短超时等待——死锁表现为超时收不到结果。
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("测试运行时构建失败");
            let mut session = session;
            let result =
                rt.block_on(async { ssh_agent_lib::agent::Session::sign(&mut session, request).await });
            let _ = tx.send(result.is_ok());
        });
        let signed = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("sign 应在 2 秒内完成（approve 回调持锁死锁则超时）");
        assert!(signed, "审批通过后签名应成功");
    }
}

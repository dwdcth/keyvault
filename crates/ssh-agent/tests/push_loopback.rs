//! Push 模式回环集成测试（Unix；真实 agent 协议，绝不依赖外部 ssh 二进制）。
//!
//! tempfile 目录内起一个**内存假 agent**（实现 `ssh_agent_lib::agent::Session`，
//! 预置一把外部用户钥匙 `external-key`），把 `push::push_keys` /
//! `push::remove_tracked` 当真实客户端打过去，验证增量同步语义与
//! **外部钥匙绝不误删**红线（`remove_all_identities` 全程不存在）。

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ssh_agent_lib::agent::Session;
use ssh_agent_lib::error::AgentError as LibError;
use ssh_agent_lib::proto::{
    AddIdentity, Identity, PrivateCredential, PublicCredential, RemoveIdentity,
};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};

use keyvault_ssh_agent::push::{push_keys, remove_tracked};
use keyvault_ssh_agent::SshKeyEntry;

/// 内存假 agent 会话：`Arc<Mutex<Vec<(公钥, 注释)>>>` 承载已加载身份。
/// 逐连接 Clone（`listen` 的 blanket `Agent` impl 要求）。
#[derive(Clone)]
struct FakeAgent {
    keys: Arc<Mutex<Vec<(KeyData, String)>>>,
}

/// 锁守卫（测试线程与 agent 线程共享；中毒直接取回内部数据）。
fn lock_keys(keys: &Arc<Mutex<Vec<(KeyData, String)>>>) -> std::sync::MutexGuard<'_, Vec<(KeyData, String)>> {
    keys.lock().unwrap_or_else(|e| e.into_inner())
}

#[ssh_agent_lib::async_trait]
impl Session for FakeAgent {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, LibError> {
        Ok(lock_keys(&self.keys)
            .iter()
            .map(|(key, comment)| Identity {
                credential: PublicCredential::Key(key.clone()),
                comment: comment.clone(),
            })
            .collect())
    }

    async fn add_identity(&mut self, identity: AddIdentity) -> Result<(), LibError> {
        let PrivateCredential::Key { privkey, comment } = identity.credential else {
            return Err(std::io::Error::other("假 agent 仅支持普通密钥").into());
        };
        // 从私钥材料推公钥（测试面仅 Ed25519）。
        let KeypairData::Ed25519(kp) = privkey else {
            return Err(std::io::Error::other("假 agent 仅支持 Ed25519").into());
        };
        let data = KeyData::Ed25519(kp.public);
        let mut keys = lock_keys(&self.keys);
        if let Some(slot) = keys.iter_mut().find(|(k, _)| *k == data) {
            slot.1 = comment; // 同钥重推：覆盖注释（对齐真实 agent 行为）
        } else {
            keys.push((data, comment));
        }
        Ok(())
    }

    async fn remove_identity(&mut self, identity: RemoveIdentity) -> Result<(), LibError> {
        let PublicCredential::Key(data) = identity.credential else {
            return Err(std::io::Error::other("假 agent 仅支持普通密钥").into());
        };
        let mut keys = lock_keys(&self.keys);
        let before = keys.len();
        keys.retain(|(k, _)| *k != data);
        if keys.len() == before {
            // 对齐真实 OpenSSH agent：移除不存在的钥返回 FAILURE。
            return Err(std::io::Error::other("key not found in fake agent").into());
        }
        Ok(())
    }
}

/// 固定种子确定性生成一条 Ed25519 密钥条目（与 loopback.rs 同款做法）。
fn make_entry(seed: u8, comment: &str) -> SshKeyEntry {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let keypair = Ed25519Keypair::from(&signing);
    let private = PrivateKey::new(KeypairData::Ed25519(keypair), comment).expect("构造私钥失败");
    SshKeyEntry {
        public_key: private
            .public_key()
            .to_openssh()
            .expect("公钥编码失败"),
        private_key: private
            .to_openssh(LineEnding::LF)
            .expect("私钥 PEM 编码失败")
            .to_string(),
        comment: comment.to_owned(),
        fingerprint: private.fingerprint(HashAlg::Sha256).to_string(),
    }
}

/// 在 `socket` 起假 agent（独立线程跑 current_thread tokio runtime +
/// `ssh_agent_lib::agent::listen`），预置外部用户钥匙 `external-key`；
/// 返回共享身份表（测试断言直接读）。
fn start_fake_agent(socket: &Path) -> Arc<Mutex<Vec<(KeyData, String)>>> {
    let keys: Arc<Mutex<Vec<(KeyData, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let external = make_entry(200, "external-key");
    let external_data = PublicKey::from_openssh(&external.public_key)
        .expect("外部钥匙公钥解析失败")
        .key_data()
        .clone();
    lock_keys(&keys).push((external_data, "external-key".to_owned()));

    let agent = FakeAgent { keys: keys.clone() };
    let bind_path = socket.to_path_buf();
    std::thread::Builder::new()
        .name("fake-agent".to_owned())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("假 agent runtime 创建失败");
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&bind_path).expect("假 agent bind 失败");
                // 服务循环跑到测试进程结束（每次断言都开新连接，无需停止机制）。
                let _ = ssh_agent_lib::agent::listen(listener, agent).await;
            });
        })
        .expect("假 agent 线程创建失败");

    // 有界等待 socket 就绪（bind 在工作线程内完成，需同步屏障）。
    let deadline = Instant::now() + Duration::from_secs(5);
    while (!socket.exists() || std::fs::metadata(socket).is_err()) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(socket.exists(), "假 agent 启动超时");
    keys
}

/// 经阻塞客户端走真实协议取 agent 当前身份注释列表（按注断言）。
fn agent_comments(socket: &Path) -> Vec<String> {
    let mut client =
        ssh_agent_lib::blocking::Client::new(UnixStream::connect(socket).expect("连接假 agent 失败"));
    client
        .request_identities()
        .expect("identities 请求失败")
        .into_iter()
        .map(|i| i.comment)
        .collect()
}

/// 主场景：推 2 把 → 3 把（外部钥匙无损）；幂等重推不加；改推 1 新删 1 旧；
/// `remove_tracked` 后只剩外部钥匙；空集推送（锁定语义）等效全移除。
#[test]
fn push_sync_and_remove_preserve_external_keys() {
    let dir = tempfile::tempdir().expect("临时目录创建失败");
    let socket = dir.path().join("push.sock");
    start_fake_agent(&socket);

    let e1 = make_entry(1, "laptop@keyvault");
    let e2 = make_entry(2, "server@keyvault");
    let e3 = make_entry(3, "new@keyvault");

    // ① 首推 2 把 → agent 共 3 把且含 external-key。
    let mut tracked: Vec<PublicKey> = Vec::new();
    let added = push_keys(&socket, &[e1.clone(), e2.clone()], &mut tracked).expect("推送失败");
    assert_eq!(added, 2, "首推应新增 2 把");
    assert_eq!(tracked.len(), 2);
    let comments = agent_comments(&socket);
    assert_eq!(comments.len(), 3, "2 把 KeyVault 钥 + 1 把外部钥匙");
    assert!(comments.contains(&"external-key".to_owned()));
    assert!(comments.contains(&"laptop@keyvault".to_owned()));

    // ② 幂等：同集重推不再新增。
    let added = push_keys(&socket, &[e1.clone(), e2.clone()], &mut tracked).expect("重推失败");
    assert_eq!(added, 0, "重复推送应幂等返回 0");
    assert_eq!(agent_comments(&socket).len(), 3);

    // ③ 改推 [e1, e3]：删 e2 增 e3 → agent 仍是 3 把，外部钥匙无损。
    let added = push_keys(&socket, &[e1.clone(), e3.clone()], &mut tracked).expect("变更推送失败");
    assert_eq!(added, 1, "应只新增 e3 一把");
    assert_eq!(tracked.len(), 2);
    let comments = agent_comments(&socket);
    assert_eq!(comments.len(), 3);
    assert!(comments.contains(&"new@keyvault".to_owned()));
    assert!(!comments.contains(&"server@keyvault".to_owned()), "旧钥应被精确移除");
    assert!(comments.contains(&"external-key".to_owned()));

    // ④ remove_tracked → 只剩外部钥匙（红线：绝不波及）。
    let removed = remove_tracked(&socket, &mut tracked).expect("移除失败");
    assert_eq!(removed, 2);
    assert!(tracked.is_empty());
    let comments = agent_comments(&socket);
    assert_eq!(comments, vec!["external-key".to_owned()]);

    // ⑤ 锁定语义：推 1 把后以空集再推 → 等效全部移除，外部钥匙仍在。
    let added = push_keys(&socket, std::slice::from_ref(&e1), &mut tracked).expect("再推失败");
    assert_eq!(added, 1);
    let added = push_keys(&socket, &[], &mut tracked).expect("空集推送失败");
    assert_eq!(added, 0);
    assert!(tracked.is_empty(), "空集应清空 tracked");
    assert_eq!(agent_comments(&socket), vec!["external-key".to_owned()]);
}

/// 连接失败（socket 不存在）：报错返回且 tracked 原样保留供重试。
#[test]
fn push_to_dead_socket_keeps_tracked_intact() {
    let dir = tempfile::tempdir().expect("临时目录创建失败");
    let socket = dir.path().join("nonexistent.sock");
    let entry = make_entry(11, "dead@keyvault");
    let mut tracked: Vec<PublicKey> = Vec::new();
    assert!(
        push_keys(&socket, &[entry], &mut tracked).is_err(),
        "连接不存在的 socket 应报错"
    );
    assert!(tracked.is_empty(), "失败时 tracked 不得被污染");
    assert!(remove_tracked(&socket, &mut tracked).is_err());
}

/// 系统 Agent 重启丢钥（tracked 里的钥 agent 已不认）：移除失败不中断
/// 同步，本地 tracked 照常清掉（保住后续增量同步的正确基线）。
#[test]
fn tracked_survives_agent_restart() {
    let dir = tempfile::tempdir().expect("临时目录创建失败");
    let socket = dir.path().join("restart.sock");
    let keys = start_fake_agent(&socket);

    let mut tracked: Vec<PublicKey> = Vec::new();
    push_keys(&socket, &[make_entry(21, "a@keyvault")], &mut tracked).expect("推送失败");
    assert_eq!(tracked.len(), 1);

    // 模拟 agent 重启丢钥：仅保留外部钥匙。
    lock_keys(&keys).retain(|(_, comment)| comment == "external-key");

    let added = push_keys(&socket, &[], &mut tracked).expect("agent 丢钥不应中断同步");
    assert_eq!(added, 0);
    assert!(tracked.is_empty(), "本地基线应照常清空");
    assert_eq!(agent_comments(&socket), vec!["external-key".to_owned()]);
}

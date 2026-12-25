//! UDS 回环集成测试（真实 agent 协议，绝不依赖外部 ssh 二进制）。
//!
//! 用 `ssh_agent_lib::blocking::Client` 连 `std::os::unix::net::UnixStream`
//! 走完整编解码路径；密钥用固定种子确定性生成（ed25519-dalek →
//! ssh-key 0.6 OpenSSH 字符串），与生产侧解析链路完全一致。

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use ed25519_dalek::Verifier;
use ssh_agent_lib::blocking::Client;
use ssh_agent_lib::proto::SignRequest;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};

use keyvault_ssh_agent::approve::{SignApproval, SignRequestInfo};
use keyvault_ssh_agent::{AlwaysApprove, SshKeyEntry};

/// 恒拒绝审批（测试「require_confirm + 拒绝 → 签名失败」）。
struct DenyAll;

impl SignApproval for DenyAll {
    fn approve(&self, _info: &SignRequestInfo) -> bool {
        false
    }
}

/// 固定种子确定性生成一条 Ed25519 密钥条目（OpenSSH 字符串形态）。
fn make_entry(seed: u8, comment: &str) -> SshKeyEntry {
    let signing = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let keypair = Ed25519Keypair::from(&signing);
    let private = PrivateKey::new(KeypairData::Ed25519(keypair), comment).expect("构造私钥失败");
    let private_key = private
        .to_openssh(LineEnding::LF)
        .expect("私钥 PEM 编码失败")
        .to_string();
    let public_key = private.public_key().to_openssh().expect("公钥编码失败");
    let fingerprint = private.fingerprint(HashAlg::Sha256).to_string();
    SshKeyEntry {
        public_key,
        private_key,
        comment: comment.to_owned(),
        fingerprint,
    }
}

/// 启动服务并等待「监听中」状态（bind 在工作线程内完成，需同步屏障）。
/// 返回（句柄，快照，require_confirm 共享开关）。
fn start_agent(
    socket: &Path,
    entries: Vec<SshKeyEntry>,
    require_confirm: bool,
    approval: Arc<dyn SignApproval>,
) -> (
    keyvault_ssh_agent::AgentHandle,
    Arc<std::sync::RwLock<Vec<SshKeyEntry>>>,
    Arc<AtomicBool>,
) {
    let snapshot = Arc::new(std::sync::RwLock::new(entries));
    let flag = Arc::new(AtomicBool::new(require_confirm));
    let (tx, rx) = mpsc::channel::<String>();
    let handle = keyvault_ssh_agent::serve(socket, snapshot.clone(), flag.clone(), approval, move |s| {
        let _ = tx.send(s);
    });
    let status = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("等待启动状态超时");
    assert_eq!(status, "监听中", "服务应成功监听");
    (handle, snapshot, flag)
}

/// 连接 socket 构造阻塞客户端。
fn connect(socket: &Path) -> Client<UnixStream> {
    Client::new(UnixStream::connect(socket).expect("连接 socket 失败"))
}

/// 从公钥条目解析 dalek 验签钥。
fn verifying_key(entry: &SshKeyEntry) -> ed25519_dalek::VerifyingKey {
    let public = PublicKey::from_openssh(&entry.public_key).expect("公钥解析失败");
    let KeyData::Ed25519(pk) = public.key_data() else {
        panic!("测试条目应为 Ed25519");
    };
    ed25519_dalek::VerifyingKey::try_from(pk).expect("验签钥构造失败")
}

/// 1+2+3：identities 列表正确；签名可验签；篡改一字节后验签失败。
#[test]
fn identities_and_sign_roundtrip() {
    let dir = tempfile::tempdir().expect("临时目录创建失败");
    let socket = dir.path().join("agent.sock");
    let entries = vec![
        make_entry(1, "laptop@keyvault"),
        make_entry(2, "server@keyvault"),
    ];
    let (handle, _snapshot, _flag) =
        start_agent(&socket, entries.clone(), false, Arc::new(AlwaysApprove));

    // 1. identities 条目数与注释正确。
    let mut client = connect(&socket);
    let identities = client.request_identities().expect("identities 请求失败");
    assert_eq!(identities.len(), 2, "应返回 2 条身份");
    let comments: Vec<&str> = identities.iter().map(|i| i.comment.as_str()).collect();
    assert!(comments.contains(&"laptop@keyvault"));
    assert!(comments.contains(&"server@keyvault"));
    // 指纹格式抽查（SHA256: 前缀）。
    assert!(entries[0].fingerprint.starts_with("SHA256:"));

    // 2. 用第一条身份签名 → 公钥侧验签通过。
    let data = b"keyvault loopback payload".to_vec();
    let request = SignRequest {
        credential: identities[0].credential.clone(),
        data: data.clone(),
        flags: 0,
    };
    let sig = client.sign(request).expect("签名请求失败");
    assert_eq!(sig.algorithm(), ssh_key::Algorithm::Ed25519);
    let dalek_sig =
        ed25519_dalek::Signature::from_slice(sig.as_bytes()).expect("签名长度非法");
    assert!(
        verifying_key(&entries[0])
            .verify(&data, &dalek_sig)
            .is_ok(),
        "验签应通过"
    );

    // 3. 篡改一字节后验签失败。
    let mut tampered = data.clone();
    tampered[0] ^= 0x01;
    assert!(
        verifying_key(&entries[0]).verify(&tampered, &dalek_sig).is_err(),
        "篡改数据后验签应失败"
    );

    // 停止后 socket 文件应被清理。
    let final_status = handle.stop();
    assert_eq!(final_status, "已停止");
    assert!(!socket.exists(), "停止后 socket 文件应删除");
}

/// 4. require_confirm + 拒绝审批 → 签名请求返回 Err；
///    共享开关运行中翻回 false → 不再咨询审批，签名成功。
#[test]
fn sign_denied_by_approval() {
    let dir = tempfile::tempdir().expect("临时目录创建失败");
    let socket = dir.path().join("deny.sock");
    let entries = vec![make_entry(7, "denied@keyvault")];
    let (handle, _snapshot, flag) =
        start_agent(&socket, entries.clone(), true, Arc::new(DenyAll));

    let mut client = connect(&socket);
    let identities = client.request_identities().expect("identities 请求失败");
    let request = SignRequest {
        credential: identities[0].credential.clone(),
        data: b"must be denied".to_vec(),
        flags: 0,
    };
    assert!(client.sign(request).is_err(), "拒绝审批下签名应失败");

    // UI 线程把共享开关翻回 false（poll 每帧同步语义）→ 恒拒绝审批器
    // 不再被咨询，签名直接放行。
    flag.store(false, Ordering::Relaxed);
    let request = SignRequest {
        credential: identities[0].credential.clone(),
        data: b"now allowed".to_vec(),
        flags: 0,
    };
    let sig = client.sign(request).expect("关闭确认后签名应成功");
    let dalek_sig =
        ed25519_dalek::Signature::from_slice(sig.as_bytes()).expect("签名长度非法");
    assert!(
        verifying_key(&entries[0])
            .verify(b"now allowed", &dalek_sig)
            .is_ok(),
        "关闭确认后的签名应可验签"
    );

    let _ = handle.stop();
}

/// 5. 快照清空（模拟锁定）→ identities 为空列表。
#[test]
fn locked_snapshot_yields_no_identities() {
    let dir = tempfile::tempdir().expect("临时目录创建失败");
    let socket = dir.path().join("locked.sock");
    let entries = vec![make_entry(3, "gone@keyvault")];
    let (handle, snapshot, _flag) =
        start_agent(&socket, entries, false, Arc::new(AlwaysApprove));

    // 模拟锁定：UI 线程清空快照 → 服务侧立即返回空列表。
    snapshot.write().expect("快照写锁失败").clear();
    let mut client = connect(&socket);
    let identities = client.request_identities().expect("identities 请求失败");
    assert!(identities.is_empty(), "锁定后应返回空列表");

    let _ = handle.stop();
}

/// 6. 旧 socket 文件残留时 serve 能覆盖启动。
#[test]
fn stale_socket_file_is_overwritten() {
    let dir = tempfile::tempdir().expect("临时目录创建失败");
    let socket = dir.path().join("stale.sock");
    // 残留一个普通文件在 socket 路径上。
    std::fs::write(&socket, b"stale").expect("残留文件写入失败");
    assert!(socket.exists());

    let entries = vec![make_entry(9, "fresh@keyvault")];
    let (handle, _snapshot, _flag) =
        start_agent(&socket, entries, false, Arc::new(AlwaysApprove));

    let mut client = connect(&socket);
    let identities = client.request_identities().expect("identities 请求失败");
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].comment, "fresh@keyvault");

    let _ = handle.stop();
}

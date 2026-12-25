//! 密钥条目与快照（冻结契约见 `lib.rs`）。

use crate::AgentError;

/// 一条可被 SSH Agent 暴露的 Ed25519 密钥（OpenSSH 格式字符串承载）。
#[derive(Debug, Clone)]
pub struct SshKeyEntry {
    /// OpenSSH 单行公钥（`ssh-ed25519 AAAA… comment`）。
    pub public_key: String,
    /// OpenSSH PEM 私钥（保险库 `SshKeyData.private_key` 原样透传）。
    pub private_key: String,
    /// 注释（审批弹窗展示用）。
    pub comment: String,
    /// 指纹（`SHA256:<base64-nopad>`）。
    pub fingerprint: String,
}

/// 密钥快照（服务线程与 UI 线程共享；UI 侧重刷、服务侧只读）。
pub type KeySnapshot = std::sync::Arc<std::sync::RwLock<Vec<SshKeyEntry>>>;

/// 计算公钥指纹（`SHA256:` 前缀 Base64 无填充）。
///
/// 输入须为 OpenSSH 单行公钥；解析失败返回 [`AgentError::Key`]
/// （调用方据此决定跳过该条目或提示用户）。
pub fn fingerprint_of(public_key: &str) -> Result<String, AgentError> {
    let key = ssh_key::PublicKey::from_openssh(public_key)
        .map_err(|e| AgentError::Key(e.to_string()))?;
    Ok(key.fingerprint(ssh_key::HashAlg::Sha256).to_string())
}

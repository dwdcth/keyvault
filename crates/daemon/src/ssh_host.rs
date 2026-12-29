//! SSH Agent 宿主逻辑（无 UI 版）：保险库 → 密钥快照收集 + PromptHub 签名审批。
//!
//! 对应桌面侧 `crates/app/src/ssh_agent_ui.rs` 的 `refresh_snapshot` / `UiApproval`，
//! 差异仅在于审批走 PromptHub（薄客户端 / 控制连接应答）而非桌面弹窗。

use std::sync::Arc;
use std::time::Duration;

use keyvault_core::model::{ItemKind, Vault};
use keyvault_ssh_agent::{fingerprint_of, SshKeyEntry, SignApproval, SignRequestInfo};

use crate::prompt::{PromptHub, SpawnConfig};

/// SSH 签名审批等待上限（桌面侧同为 30 秒）。
const SIGN_WAIT: Duration = Duration::from_secs(30);

/// 从保险库收集 SSH 密钥条目为 agent 快照（锁定 / 空 → 空表）。
///
/// - 仅取非回收站的 `SshKey` 条目；
/// - 指纹缺失的旧数据现场补算（失败留空）；
/// - 注释缺省回退条目名；
/// - 逐条独立处理，单条异常不影响其余（脏数据不毁掉整个 agent）。
pub fn collect_ssh_entries(vault: Option<&Vault>) -> Vec<SshKeyEntry> {
    let Some(vault) = vault else {
        return Vec::new();
    };
    vault
        .items
        .iter()
        .filter(|item| !item.deleted && matches!(item.kind, ItemKind::SshKey(_)))
        .filter_map(|item| {
            let ItemKind::SshKey(data) = &item.kind else {
                return None;
            };
            if data.public_key.is_empty() {
                return None;
            }
            let fingerprint = if data.fingerprint.is_empty() {
                fingerprint_of(&data.public_key).unwrap_or_default()
            } else {
                data.fingerprint.clone()
            };
            Some(SshKeyEntry {
                public_key: data.public_key.clone(),
                private_key: data.private_key.as_str().to_owned(),
                comment: if data.comment.is_empty() {
                    item.name.clone()
                } else {
                    data.comment.clone()
                },
                fingerprint,
            })
        })
        .collect()
}

/// daemon 版签名审批器：注册 `ssh_sign` 提示 → 可选拉起薄客户端 → 30s 等待。
pub struct HubSignApproval {
    /// 审批提示中枢。
    pub hub: Arc<PromptHub>,
    /// `--prompt` 拉起配置。
    pub spawn: SpawnConfig,
}

impl SignApproval for HubSignApproval {
    fn approve(&self, info: &SignRequestInfo) -> bool {
        let comment = if info.comment.is_empty() { "（无注释）" } else { &info.comment };
        let summary = format!("SSH 签名请求：{}（{}）", info.fingerprint, comment);
        let (id, rx) = self.hub.register("ssh_sign", summary);
        if self.hub.should_spawn(&self.spawn) {
            self.spawn.try_spawn(&id);
        }
        // 超时 / 通道关闭（daemon 停机）一律按拒绝。
        rx.recv_timeout(SIGN_WAIT).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{Account, AccountKind, SshKeyData, SecretString, VaultItem};

    fn ssh_item(name: &str, public_key: &str) -> VaultItem {
        let now = chrono::Utc::now();
        VaultItem {
            id: format!("ssh-{name}"),
            account_id: "a".to_owned(),
            name: name.to_owned(),
            username: String::new(),
            password: SecretString::default(),
            urls: Vec::new(),
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: ItemKind::SshKey(SshKeyData {
                public_key: public_key.to_owned(),
                private_key: SecretString::new("私钥占位"),
                key_type: "ssh-ed25519".to_owned(),
                fingerprint: String::new(),
                comment: String::new(),
            certificate: String::new(),
            }),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: now,
            updated_at: now,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    fn vault_with(items: Vec<VaultItem>) -> Vault {
        let now = chrono::Utc::now();
        Vault {
            accounts: vec![Account {
                id: "a".to_owned(),
                label: "本地".to_owned(),
                kind: AccountKind::Local,
                color_seed: 0,
                locked: false,
                created_at: now,
                updated_at: now,
                last_sync_at: None,
            }],
            folders: Vec::new(),
            items,
            sends: Vec::new(),
            sync_state: Default::default(),
            passkeys: Vec::new(),
            gen_history: Vec::new(),
            resource_key: None,
        }
    }

    #[test]
    fn collect_filters_trash_and_backfills_fingerprint() {
        assert!(collect_ssh_entries(None).is_empty(), "锁定 → 空快照");
        // 合法 ed25519 公钥（ssh-key 常见示例 blob）：指纹可现场补算。
        let mut good = ssh_item(
            "好密钥",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIaF4Mk9Kq9rxPcNmUfdTH+fljsVikZ/9OdDoWZkcsCV",
        );
        if let ItemKind::SshKey(data) = &mut good.kind {
            data.comment = "工作笔记本".to_owned();
        }
        // 公钥损坏但未删除：收集层透传（指纹留空），由服务层逐条静默跳过。
        let broken = ssh_item("坏密钥", "这不是公钥");
        let mut trashed = ssh_item("回收站密钥", "ssh-ed25519 AAAA");
        trashed.deleted = true; // 回收站条目不收集
        let entries =
            collect_ssh_entries(Some(&vault_with(vec![good, broken.clone(), trashed])));
        assert_eq!(entries.len(), 2, "回收站被过滤，损坏条目透传");
        assert_eq!(entries[0].comment, "工作笔记本", "注释缺省回退条目名前优先用注释");
        assert!(!entries[0].fingerprint.is_empty(), "指纹现场补算");
        assert!(entries[1].fingerprint.is_empty(), "无法解析的公钥指纹留空");
        assert_eq!(entries[1].comment, "坏密钥", "注释缺省回退条目名");
    }
}

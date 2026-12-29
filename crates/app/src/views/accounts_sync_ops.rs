//! Wave A 远端操作与 `refresh_token` 持久化辅助（挂载于 `accounts_sync::ops`）。
//!
//! 职责：
//! - `persist_refresh_token`：把轮换后的 `refresh_token` 加密写入 `.kvlt` 内的
//!   `SyncAccountPrefs::bw_refresh_token`（绝不写 `config.toml` 或明文日志）；
//! - `queue_remote_trash` / `queue_remote_restore` / `queue_remote_purge`：
//!   后台执行 Bitwarden 回收站 / 还原 / 永久删除（401 自动 `refresh_login` 重试），
//!   不修改既有 `AppMsg` 枚举；
//! - `poll_remote_op_toast`：在 `app_run.rs` 的 `App::update` 中每帧调用，消费
//!   后台远端操作警告 / Passkey 跳过提示与轮换后的会话令牌。

use std::sync::Mutex;

use keyvault_core::bitwarden::BitwardenClient;
use keyvault_core::model::{AccountKind, SecretString, SyncAccountPrefs, SyncMode};

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, UiBus};

/// 后台远端操作回传给 UI 线程的轻量事件队列（零 `AppMsg` 契约改动）。
enum RemoteQueueEvent {
    Toast {
        tone: ToastTone,
        title: String,
        body: String,
    },
    RotatedSession {
        epoch: u64,
        account_id: String,
        client: Box<BitwardenClient>,
    },
}

static REMOTE_OP_EVENTS: Mutex<Vec<RemoteQueueEvent>> = Mutex::new(Vec::new());

/// 将轮换后的 Bitwarden `refresh_token` 写入加密 `.kvlt` 的 `SyncAccountPrefs`。
///
/// 安全红线：仅随 `.kvlt` 整体加密保存，绝不写入 `config.toml` 或明文日志。
/// - `Some(t)`（去空白非空）：写入或轮换 `bw_refresh_token`；
/// - `None` 或空串：清空 `bw_refresh_token`；若其余字段全为默认值则移除空条目。
///
/// 返回 `true` 表示内存态实际变化。
pub fn persist_refresh_token(
    app: &mut KeyVaultApp,
    account_id: &str,
    token: Option<&str>,
) -> bool {
    let Some(vault) = app.vault.as_mut() else {
        return false;
    };
    let clean = token.map(str::trim).filter(|t| !t.is_empty());
    match clean {
        Some(value) => {
            let entry = vault
                .sync_state
                .account_prefs
                .entry(account_id.to_owned())
                .or_default();
            if entry.bw_refresh_token.as_ref().map(SecretString::as_str) == Some(value) {
                return false;
            }
            entry.bw_refresh_token = Some(SecretString::new(value.to_owned()));
            true
        }
        None => {
            let Some(entry) = vault.sync_state.account_prefs.get_mut(account_id) else {
                return false;
            };
            if entry.bw_refresh_token.is_none() {
                return false;
            }
            entry.bw_refresh_token = None;
            let all_default = !entry.remember_password
                && !entry.auto_sync
                && entry.saved_password.is_none()
                && !entry.bidirectional
                && entry.auto_sync_interval_mins
                    == SyncAccountPrefs::default().auto_sync_interval_mins;
            if all_default {
                vault.sync_state.account_prefs.remove(account_id);
            }
            true
        }
    }
}

/// 后台线程推入一条远端操作提示（由 `poll_remote_op_toast` 消费展示）。
pub(crate) fn push_remote_op_toast(
    tone: ToastTone,
    title: impl Into<String>,
    body: impl Into<String>,
) {
    REMOTE_OP_EVENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(RemoteQueueEvent::Toast {
            tone,
            title: title.into(),
            body: body.into(),
        });
}

/// 后台线程上报发生 `refresh_token` 轮换的新会话（避免单次令牌后续失效）。
pub(crate) fn record_rotated_session(epoch: u64, account_id: String, client: BitwardenClient) {
    REMOTE_OP_EVENTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(RemoteQueueEvent::RotatedSession {
            epoch,
            account_id,
            client: Box::new(client),
        });
}

/// 每帧在 `app_run.rs` 的 `App::update` 调用：消费远端操作提示并持久化轮换令牌。
pub fn poll_remote_op_toast(app: &mut KeyVaultApp) {
    let events: Vec<RemoteQueueEvent> =
        std::mem::take(&mut *REMOTE_OP_EVENTS.lock().unwrap_or_else(|e| e.into_inner()));
    let mut need_save = false;
    for event in events {
        match event {
            RemoteQueueEvent::Toast { tone, title, body } => {
                app.push_toast(tone, title, body);
            }
            RemoteQueueEvent::RotatedSession {
                epoch,
                account_id,
                client,
            } => {
                if epoch != app.lock_epoch || app.locked {
                    continue;
                }
                if app.bw_session_account.as_deref() == Some(account_id.as_str()) {
                    app.bw_session = Some((*client).clone());
                }
                if persist_refresh_token(app, &account_id, client.refresh_token()) {
                    need_save = true;
                }
            }
        }
    }
    if need_save && let Err(e) = app.save_vault() {
        app.toast_err("保存令牌失败", e.to_string());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteCipherOp {
    Trash,
    Restore,
    Purge,
}

impl RemoteCipherOp {
    const fn label(self) -> &'static str {
        match self {
            Self::Trash => "移入回收站",
            Self::Restore => "恢复",
            Self::Purge => "永久删除",
        }
    }
}

/// 本地 `retain` / 落盘前预快照的远端操作载荷（防本地删映射后丢失 `cipher_id`）。
pub(crate) struct PreparedRemoteOp {
    op: RemoteCipherOp,
    epoch: u64,
    account_id: String,
    client: BitwardenClient,
    bus: UiBus,
    cipher_ids: Vec<String>,
}

impl PreparedRemoteOp {
    /// 投递后台线程执行远端操作（401 自动续期重试一次）。
    pub(crate) fn dispatch(self) {
        let PreparedRemoteOp {
            op,
            epoch,
            account_id,
            mut client,
            bus,
            cipher_ids,
        } = self;
        let initial_refresh = client.refresh_token().map(str::to_owned);
        bus.spawn(move |worker_bus| {
            let mut failed = 0_usize;
            let mut first_err = String::new();
            for cipher_id in &cipher_ids {
                let res = client.retry_on_401(|c| match op {
                    RemoteCipherOp::Trash => c.trash_cipher(cipher_id),
                    RemoteCipherOp::Restore => c.restore_cipher(cipher_id),
                    RemoteCipherOp::Purge => c.purge_cipher(cipher_id),
                });
                if let Err(err) = res {
                    failed += 1;
                    if first_err.is_empty() {
                        first_err = err.to_string();
                    }
                }
            }
            let rotated = client.refresh_token() != initial_refresh.as_deref();
            if rotated {
                record_rotated_session(epoch, account_id, client);
            }
            if failed > 0 {
                push_remote_op_toast(
                    ToastTone::Warning,
                    format!("远端{}失败", op.label()),
                    format!("本地已生效；{failed} 条远端未同步：{first_err}"),
                );
            }
            if rotated || failed > 0 {
                worker_bus.send(AppMsg::Redraw);
            }
        });
    }
}

fn prepare_remote_op(
    app: &KeyVaultApp,
    item_ids: &[String],
    op: RemoteCipherOp,
) -> Option<PreparedRemoteOp> {
    if item_ids.is_empty() {
        return None;
    }
    let vault = app.vault.as_ref()?;
    let account_id = app.bw_session_account.as_deref()?;
    let client = app.bw_session.as_ref()?;
    let bus = app.bus.as_ref()?;
    if vault.sync_mode(account_id) != SyncMode::Bidirectional {
        return None;
    }
    let active_bw = vault.accounts.iter().any(|acc| {
        acc.id == account_id
            && !acc.locked
            && matches!(acc.kind, AccountKind::Bitwarden { .. })
    });
    if !active_bw {
        return None;
    }
    let mut cipher_ids = Vec::new();
    for item_id in item_ids {
        if let Some(mapping) = vault.item_mapping(account_id, item_id)
            && !cipher_ids.contains(&mapping.cipher_id)
        {
            cipher_ids.push(mapping.cipher_id.clone());
        }
    }
    if cipher_ids.is_empty() {
        return None;
    }
    Some(PreparedRemoteOp {
        op,
        epoch: app.lock_epoch,
        account_id: account_id.to_owned(),
        client: client.clone(),
        bus: bus.clone(),
        cipher_ids,
    })
}

/// 预快照待远端移入回收站的条目载荷（配合本地 `save_vault()` 成功后派发）。
pub(crate) fn prepare_remote_trash(
    app: &KeyVaultApp,
    item_ids: &[String],
) -> Option<PreparedRemoteOp> {
    prepare_remote_op(app, item_ids, RemoteCipherOp::Trash)
}

/// 预快照待远端永久删除的条目载荷（必须在本地 `vault.items.retain` 前调用）。
pub(crate) fn prepare_remote_purge(
    app: &KeyVaultApp,
    item_ids: &[String],
) -> Option<PreparedRemoteOp> {
    prepare_remote_op(app, item_ids, RemoteCipherOp::Purge)
}

/// 后台将已映射条目移入 Bitwarden 回收站（仅 `Bidirectional` 活跃会话生效）。
pub fn queue_remote_trash(app: &KeyVaultApp, item_ids: &[String]) {
    if let Some(plan) = prepare_remote_op(app, item_ids, RemoteCipherOp::Trash) {
        plan.dispatch();
    }
}

/// 后台将已映射条目从 Bitwarden 回收站恢复（仅 `Bidirectional` 活跃会话生效）。
pub fn queue_remote_restore(app: &KeyVaultApp, item_ids: &[String]) {
    if let Some(plan) = prepare_remote_op(app, item_ids, RemoteCipherOp::Restore) {
        plan.dispatch();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{Account, CipherMapping};

    #[test]
    fn persist_refresh_token_updates_and_prunes_cleanly() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Accounts, false);
        let acc = "bw-tok-test";
        // 无 remember_password 时也可写入加密 vault 的 account_prefs。
        assert!(persist_refresh_token(&mut app, acc, Some("ref-1")));
        assert!(!persist_refresh_token(&mut app, acc, Some("ref-1")), "同值不重复标记变化");
        assert!(persist_refresh_token(&mut app, acc, Some("ref-2")));
        assert_eq!(
            app.vault
                .as_ref()
                .and_then(|v| v.sync_state.account_prefs.get(acc))
                .and_then(|p| p.bw_refresh_token.as_ref())
                .map(SecretString::as_str),
            Some("ref-2")
        );
        // 全默认条目清空 token 后自动移除空记录。
        assert!(persist_refresh_token(&mut app, acc, None));
        assert!(
            app.vault
                .as_ref()
                .and_then(|v| v.sync_state.account_prefs.get(acc))
                .is_none()
        );
        // 含 remember_password 的条目清空 token 时仅置 None，不删除其他偏好。
        if let Some(vault) = app.vault.as_mut() {
            vault.sync_state.account_prefs.insert(
                acc.to_owned(),
                SyncAccountPrefs {
                    remember_password: true,
                    saved_password: Some(SecretString::new("pw")),
                    bw_refresh_token: Some(SecretString::new("ref-3")),
                    ..SyncAccountPrefs::default()
                },
            );
        }
        assert!(persist_refresh_token(&mut app, acc, Some("  ")));
        let prefs = app
            .vault
            .as_ref()
            .and_then(|v| v.sync_state.account_prefs.get(acc))
            .expect("保留其余偏好");
        assert!(prefs.remember_password);
        assert!(prefs.bw_refresh_token.is_none());
    }

    #[test]
    fn prepare_remote_op_respects_sync_mode_and_dedups() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Accounts, false);
        let (tx, _rx) = std::sync::mpsc::channel();
        app.bus = Some(UiBus::new(tx, cpui::Waker::new(|| {})));
        let acc_id = "bw-remote-op".to_owned();
        let item_id = app.vault.as_ref().unwrap().items[0].id.clone();
        if let Some(vault) = app.vault.as_mut() {
            vault.accounts.push(Account {
                id: acc_id.clone(),
                label: "BW".to_owned(),
                kind: AccountKind::Bitwarden {
                    server_url: "https://vw.example.com".to_owned(),
                    email: "u@example.com".to_owned(),
                },
                color_seed: 0,
                locked: false,
                created_at: chrono::Utc::now(),
                updated_at: chrono::Utc::now(),
                last_sync_at: None,
            });
            vault.set_item_mapping(
                &acc_id,
                &item_id,
                CipherMapping {
                    cipher_id: "cipher-1".to_owned(),
                    revision_date: chrono::Utc::now(),
                    dirty: false,
                },
            );
            vault.set_sync_mode(&acc_id, SyncMode::ReadOnly);
        }
        app.bw_session = Some(BitwardenClient::new("https://vw.example.com").unwrap());
        app.bw_session_account = Some(acc_id.clone());

        let ids = vec![item_id.clone(), item_id];
        assert!(prepare_remote_purge(&app, &ids).is_none(), "ReadOnly 禁止远端删除");

        app.vault.as_mut().unwrap().set_sync_mode(&acc_id, SyncMode::Bidirectional);
        let plan = prepare_remote_purge(&app, &ids).expect("Bidirectional 应生成计划");
        assert_eq!(plan.cipher_ids, vec!["cipher-1".to_owned()]);
    }
}

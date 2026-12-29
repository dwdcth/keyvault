//! 账户页同步 / 推送机制（Wave 10 审查拆分，控行数红线；自 `accounts.rs`
//! 迁出——渲染卡片与账户 CRUD 留在原文件）。
//!
//! 内容：推送批次收集（`collect_push_batch`，含实际跳过类型与警示文案
//! 的一致性契约）、手动 / 自动同步派发、Bitwarden 登录 worker（2FA 经
//! `modals_twofa` 弹窗索取验证码）与推送 worker（部分 ack 语义）。
//!
//! 兼容层：`accounts.rs` 对本模块的公开项做 `pub use` 再导出，
//! `bw_auto_sync.rs` / `app_run.rs` / `modals_sync.rs` 等既有调用路径零改动。

use std::collections::HashSet;

use keyvault_core::bitwarden::BitwardenClient;
use keyvault_core::model::{SyncMode, Vault, VaultItem};

use crate::app::{KeyVaultApp, ToastTone};
use crate::bus::{AppMsg, SyncOutcome, UiBus};
use crate::i18n::{is_en, tr};

use super::accounts::CardKind;

// P0-1 / P1-7：`refresh_token` 持久化、远端回收站 / 还原 / 永久删除与提示轮询。
#[path = "accounts_sync_ops.rs"]
mod ops;

pub use ops::{
    persist_refresh_token, poll_remote_op_toast, queue_remote_restore, queue_remote_trash,
};
pub(crate) use ops::{
    prepare_remote_purge, prepare_remote_trash, push_remote_op_toast, record_rotated_session,
};

fn is_account_locked(app: &KeyVaultApp, id: &str) -> bool {
    app.vault
        .as_ref()
        .and_then(|v| v.accounts.iter().find(|a| a.id == id))
        .is_some_and(|a| a.locked)
}

pub(crate) fn matches_passkey(
    item: &VaultItem,
    passkeys: &[keyvault_core::passkeys::PasskeyCredential],
) -> bool {
    matches!(item.kind, keyvault_core::model::ItemKind::Login(_))
        && item.urls.iter().any(|url| {
            passkeys
                .iter()
                .any(|pk| keyvault_core::passkeys::rp_id_matches(&pk.rp_id, url))
        })
}

fn matching_passkeys(
    item: &VaultItem,
    passkeys: &[keyvault_core::passkeys::PasskeyCredential],
) -> Vec<keyvault_core::passkeys::PasskeyCredential> {
    if !matches!(item.kind, keyvault_core::model::ItemKind::Login(_)) {
        return Vec::new();
    }
    passkeys
        .iter()
        .filter(|pk| {
            item.urls
                .iter()
                .any(|url| keyvault_core::passkeys::rp_id_matches(&pk.rp_id, url))
        })
        .cloned()
        .collect()
}

/// 收集某 Bitwarden 账户待推送的安全条目批（手动与双向自动推送共用）。
///
/// - `ReadOnly`（单向只读）：始终返回空批次，绝不向远端推送；
/// - `Bidirectional`（双向同步）：遍历**本软件全部未删除条目**（含其他账户与本地条目），
///   按该账户独立的映射（`vault.item_mapping`）拆分脏条目更新与未映射条目新增。
///   Wave A P1-22：关联 Passkey 的登录条目不再整条跳过，交由推送 worker 调用
///   `*_with_passkeys_reported` 回写 ES256 凭据（仅非 ES256 / 不可编码项跳过并提示）；
///   仅跳过未映射远端载荷的 5 类本地专属类型。
pub fn collect_push_batch(
    vault: &Vault,
    account_id: &str,
    skip_item_ids: &HashSet<String>,
) -> (Vec<(VaultItem, String)>, Vec<VaultItem>, usize, usize) {
    if vault.sync_mode(account_id) == SyncMode::ReadOnly {
        return (Vec::new(), Vec::new(), 0, 0);
    }
    let mut skipped_unsupported = 0_usize;
    let skipped_passkey = 0_usize;
    let mut dirty = Vec::new();
    let mut unmapped = Vec::new();
    for item in &vault.items {
        if item.deleted || skip_item_ids.contains(&item.id) {
            continue;
        }
        match vault.item_mapping(account_id, &item.id) {
            Some(mapping) if mapping.dirty => {
                dirty.push((item.clone(), mapping.cipher_id.clone()));
            }
            Some(_) => {}
            None => {
                if matches!(
                    item.kind,
                    keyvault_core::model::ItemKind::Env(_)
                        | keyvault_core::model::ItemKind::BankAccount(_)
                        | keyvault_core::model::ItemKind::DriversLicense(_)
                        | keyvault_core::model::ItemKind::Passport(_)
                        | keyvault_core::model::ItemKind::GpgKey(_)
                ) {
                    skipped_unsupported += 1;
                    continue;
                }
                unmapped.push(item.clone());
            }
        }
    }
    (dirty, unmapped, skipped_unsupported, skipped_passkey)
}

/// 推送跳过原因文案（P1-15 / P1-22：本地专属类型跳过提示 + 非 ES256 Passkey 跳过提示）；
/// `None` = 无跳过不提示。
fn push_skip_warning(skipped_unsupported: usize, skipped_passkey: usize) -> Option<String> {
    if skipped_unsupported == 0 && skipped_passkey == 0 {
        return None;
    }
    let mut reasons = Vec::new();
    if is_en() {
        if skipped_unsupported > 0 {
            reasons.push(format!("{skipped_unsupported} unsupported type(s) (Env/Bank/Driver's License/Passport/GPG)"));
        }
        if skipped_passkey > 0 {
            reasons.push(format!("{skipped_passkey} non-ES256 / unencodable passkey(s) (other fields pushed normally)"));
        }
        return Some(format!("Push skipped {}", reasons.join(", ")));
    }
    if skipped_unsupported > 0 {
        reasons.push(format!(
            "{skipped_unsupported} 条暂不支持的类型（环境变量/银行/驾照/护照/GPG）"
        ));
    }
    if skipped_passkey > 0 {
        reasons.push(format!(
            "{skipped_passkey} 个非 ES256 / 不可编码 Passkey（其余字段已正常推送）"
        ));
    }
    Some(format!("推送跳过 {}", reasons.join("、")))
}

/// 若会话匹配且空闲、账户处于「双向同步」，为指定 Bitwarden 账户发起无冲突后台推送。
///
/// 跳过 `app.sync_conflicts.queue` 中的全部冲突条目；启动成功返回 `true`。
pub fn start_auto_push_if_ready(app: &mut KeyVaultApp, account_id: &str) -> bool {
    if app.sync_busy || is_account_locked(app, account_id) {
        return false;
    }
    if app.bw_session_account.as_deref() != Some(account_id) {
        return false;
    }
    let (Some(bus), Some(client), Some(vault)) = (
        app.bus.clone(),
        app.bw_session.clone(),
        app.vault.as_ref(),
    ) else {
        return false;
    };
    if vault.sync_mode(account_id) != SyncMode::Bidirectional {
        return false;
    }
    let skip_ids: HashSet<String> = app
        .sync_conflicts
        .queue
        .iter()
        .map(|pair| pair.local.id.clone())
        .collect();
    let (dirty, unmapped, _, _) = collect_push_batch(vault, account_id, &skip_ids);
    if dirty.is_empty() && unmapped.is_empty() {
        return false;
    }
    let passkeys = vault.passkeys.clone();
    crate::bw_auto_sync::clear_push_due(account_id);
    app.sync_busy = true;
    start_push_worker(
        &bus,
        app.lock_epoch,
        account_id.to_owned(),
        client,
        dirty,
        unmapped,
        passkeys,
    );
    true
}

/// 同步按钮：按账户类型派发——Bitwarden 打开同步口令弹窗（`modals_sync`
/// 消费 `bw_sync_target`）；Kdbx 提示写回能力；Local 实时保存无需同步。
/// Wave 8：同步进行中（`sync_busy`）一律拒绝并提示。
pub(super) fn dispatch_sync(app: &mut KeyVaultApp, pending: Vec<(String, CardKind)>) {
    for (id, kind) in pending {
        if is_account_locked(app, &id) {
            app.push_toast(ToastTone::Warning, tr("账户已锁定"), tr("请先解锁该账户后再执行同步"));
            continue;
        }
        if app.sync_busy {
            app.push_toast(ToastTone::Info, tr("云端操作进行中"), tr("请等待当前同步 / 推送完成后再试"));
            continue;
        }
        match kind {
            CardKind::Bitwarden => {
                // P0-1：若当前会话匹配账户且端点一致、持有 refresh_token，优先续期拉取免重输密码 + 2FA。
                let reuse_info = app
                    .vault
                    .as_ref()
                    .and_then(|v| v.accounts.iter().find(|a| a.id == id))
                    .and_then(|acc| match &acc.kind {
                        keyvault_core::model::AccountKind::Bitwarden { server_url, email } => {
                            let session = (app.bw_session_account.as_deref() == Some(id.as_str()))
                                .then_some(app.bw_session.as_ref())
                                .flatten()
                                .filter(|c| {
                                    c.refresh_token().is_some()
                                        && c.base_url().trim_end_matches('/')
                                            == server_url.trim_end_matches('/')
                                })
                                .cloned()?;
                            let saved_pw = app
                                .vault
                                .as_ref()
                                .and_then(|v| v.sync_state.account_prefs.get(&id))
                                .filter(|p| p.remember_password)
                                .and_then(|p| p.saved_password.clone())
                                .unwrap_or_default();
                            Some((server_url.clone(), email.clone(), saved_pw, session))
                        }
                        _ => None,
                    });
                if let (Some(bus), Some((server_url, email, saved_pw, session))) =
                    (app.bus.clone(), reuse_info)
                {
                    crate::bw_auto_sync::mark_attempted(app.lock_epoch, &id);
                    app.sync_busy = true;
                    start_sync_worker_with_session(
                        &bus,
                        app.lock_epoch,
                        id,
                        server_url,
                        email,
                        saved_pw,
                        Some(session),
                        None,
                        false,
                    );
                } else {
                    // 打开同步口令弹窗（登录 + 拉取云端后建立会话）。
                    app.bw_sync_target = Some(id);
                }
            }
            CardKind::Kdbx => {
                // Wave 10 P1-23：同步闭环——弹窗收口令/密钥文件后后台执行
                //（外部变更拉取 + 本地为准回写，见 modals_kdbx::render_sync）。
                super::modals_kdbx::request_sync(&id);
            }
            CardKind::Local => app.push_toast(
                ToastTone::Info,
                tr("本地账户"),
                tr("本地保险库实时保存，无需手动同步"),
            ),
        }
    }
}

/// 推送按钮：已有**该账户**的登录会话 → 直接推送；否则打开口令弹窗
/// （登录并拉取云端后即可推送本地修改）。Wave 8：`sync_busy` 门控。
pub(super) fn dispatch_push(app: &mut KeyVaultApp, pending: Vec<(String, CardKind)>) {
    for (id, kind) in pending {
        if kind != CardKind::Bitwarden {
            continue;
        }
        if is_account_locked(app, &id) {
            app.push_toast(ToastTone::Warning, tr("账户已锁定"), tr("请先解锁该账户后再执行推送"));
            continue;
        }
        if app.sync_busy {
            app.push_toast(ToastTone::Info, tr("云端操作进行中"), tr("请等待当前同步 / 推送完成后再试"));
            continue;
        }
        if app.vault.as_ref().is_some_and(|v| v.sync_mode(&id) == SyncMode::ReadOnly) {
            app.push_toast(
                ToastTone::Info,
                tr("当前为单向（只读）"),
                tr("请先在账户卡片切换为「双向同步」，再推送全库密码到 Bitwarden"),
            );
            continue;
        }
        let session_ready =
            app.bw_session.is_some() && app.bw_session_account.as_deref() == Some(id.as_str());
        if !session_ready {
            app.push_toast(
                ToastTone::Info,
                tr("需要先登录同步"),
                tr("将打开主密码弹窗：登录并拉取云端后即可推送本地修改"),
            );
            app.bw_sync_target = Some(id);
            continue;
        }
        let Some(bus) = app.bus.clone() else { continue };
        let Some(client) = app.bw_session.clone() else { continue };
        let skip_ids: HashSet<String> = app
            .sync_conflicts
            .queue
            .iter()
            .map(|pair| pair.local.id.clone())
            .collect();
        let (dirty, unmapped, skipped_unsupported, skipped_passkey) = app
            .vault
            .as_ref()
            .map(|vault| collect_push_batch(vault, &id, &skip_ids))
            .unwrap_or_default();
        if let Some(text) = push_skip_warning(skipped_unsupported, skipped_passkey) {
            app.push_toast(ToastTone::Warning, tr("已跳过部分条目"), text);
        }
        if dirty.is_empty() && unmapped.is_empty() {
            if skipped_unsupported == 0 && skipped_passkey == 0 {
                if !skip_ids.is_empty() {
                    app.push_toast(
                        ToastTone::Warning,
                        tr("请先处理同步冲突"),
                        tr("待推送条目均处于冲突队列中，解决后再推送"),
                    );
                } else {
                    app.toast_ok(tr("无需推送"), tr("没有待推送的本地修改"));
                }
            }
            continue;
        }
        let passkeys = app
            .vault
            .as_ref()
            .map(|vault| vault.passkeys.clone())
            .unwrap_or_default();
        crate::bw_auto_sync::clear_push_due(&id);
        app.sync_busy = true;
        start_push_worker(&bus, app.lock_epoch, id, client, dirty, unmapped, passkeys);
    }
}

/// 同步 worker：prelogin → 密码登录 → 拉取解密 → `BitwardenSyncDone` 回报。
///
/// 无 2FA UI：服务器要求两步验证时以错误文本回报（回调传 `None`）；
/// `modals_sync::render_bw_sync` 确认后调用。
#[allow(clippy::too_many_arguments)]
pub fn start_sync_worker(
    bus: &UiBus,
    epoch: u64,
    account_id: String,
    server_url: String,
    email: String,
    password: keyvault_core::model::SecretString,
    pending_prefs: Option<keyvault_core::model::SyncAccountPrefs>,
    is_auto: bool,
) {
    start_sync_worker_with_session(
        bus,
        epoch,
        account_id,
        server_url,
        email,
        password,
        None,
        pending_prefs,
        is_auto,
    );
}

/// 同步 worker（支持先尝试复用已有会话的 `refresh_token` 续期拉取，失败再按需回退密码登录）。
#[allow(clippy::too_many_arguments)]
pub fn start_sync_worker_with_session(
    bus: &UiBus,
    epoch: u64,
    account_id: String,
    server_url: String,
    email: String,
    password: keyvault_core::model::SecretString,
    existing_session: Option<BitwardenClient>,
    pending_prefs: Option<keyvault_core::model::SyncAccountPrefs>,
    is_auto: bool,
) {
    let expected_endpoint = (server_url.clone(), email.clone());
    bus.spawn(move |bus| {
        let result = Box::new(sync_worker_body_with_session(
            epoch,
            &account_id,
            &server_url,
            &email,
            password.as_str(),
            existing_session,
        ));
        bus.send(AppMsg::BitwardenSyncDone {
            epoch,
            account_id,
            expected_endpoint,
            pending_prefs,
            is_auto,
            result,
        });
    });
}

fn sync_worker_body_with_session(
    epoch: u64,
    account_id: &str,
    server_url: &str,
    email: &str,
    password: &str,
    existing_session: Option<BitwardenClient>,
) -> Result<SyncOutcome, String> {
    let mut refresh_err: Option<String> = None;
    if let Some(mut client) = existing_session
        && client.base_url().trim_end_matches('/') == server_url.trim_end_matches('/')
        && client.refresh_token().is_some()
    {
        let initial_refresh = client.refresh_token().map(str::to_owned);
        match client.refresh_login() {
            Ok(()) => {
                let rotated = client.refresh_token() != initial_refresh.as_deref();
                match client.sync() {
                    Ok(sync) => return Ok(SyncOutcome { client, sync }),
                    Err(e) => {
                        if rotated {
                            record_rotated_session(epoch, account_id.to_owned(), client);
                        }
                        let msg = if is_en() { format!("Failed to pull cloud data: {e}") } else { format!("拉取云端数据失败: {e}") };
                        if !e.to_string().contains("HTTP 401") || password.is_empty() {
                            return Err(msg);
                        }
                        refresh_err = Some(msg);
                    }
                }
            }
            Err(e) => {
                let msg = if is_en() { format!("Failed to refresh session: {e}") } else { format!("续期会话失败: {e}") };
                if password.is_empty() {
                    return Err(if is_en() { format!("{msg} (please re-enter master password to sign in)") } else { format!("{msg}（请重新输入主密码登录）") });
                }
                refresh_err = Some(msg);
            }
        }
    }
    if password.is_empty() {
        return Err(refresh_err.unwrap_or_else(|| tr("缺少主密码或有效会话，请重新登录").to_owned()));
    }
    sync_worker_body(server_url, email, password)
}

/// 同步 worker 主体（错误文本统一带中文上下文）。
fn sync_worker_body(server_url: &str, email: &str, password: &str) -> Result<SyncOutcome, String> {
    let mut client = BitwardenClient::new(server_url)
        .map_err(|e| if is_en() { format!("Failed to build Bitwarden client: {e}") } else { format!("Bitwarden 客户端构建失败: {e}") })?;
    let kdf = client
        .prelogin(email)
        .map_err(|e| if is_en() { format!("Failed to fetch login parameters: {e}") } else { format!("获取登录参数失败: {e}") })?;
    // Wave 10 P0-1：2FA 经弹窗 UI 索取验证码（不再硬传 None；TOTP/Email +
    // 重发邮件，线程协议见 modals_twofa 模块文档）。
    let two_factor =
        crate::views::modals_twofa::UiTwoFactorCallback::new(server_url, email, password, kdf.clone());
    client
        .login_with_password(email, password, &kdf, Some(&two_factor))
        .map_err(|e| if is_en() { format!("Bitwarden sign-in failed: {e}") } else { format!("Bitwarden 登录失败: {e}") })?;
    let sync = client.sync().map_err(|e| if is_en() { format!("Failed to pull cloud data: {e}") } else { format!("拉取云端数据失败: {e}") })?;
    Ok(SyncOutcome { client, sync })
}

/// 推送 worker：已映射脏条目 `update_cipher_with_passkeys_reported` + 未映射条目
/// `create_cipher_with_passkeys_reported` → acks（`BitwardenPushDone`；映射推进由 UI 层完成）。
fn start_push_worker(
    bus: &UiBus,
    epoch: u64,
    account_id: String,
    mut client: BitwardenClient,
    dirty: Vec<(VaultItem, String)>,
    unmapped: Vec<VaultItem>,
    passkeys: Vec<keyvault_core::passkeys::PasskeyCredential>,
) {
    bus.spawn(move |bus| {
        let initial_refresh = client.refresh_token().map(str::to_owned);
        let (result, skipped_passkeys) =
            push_worker_body(&mut client, dirty, unmapped, &passkeys);
        if client.refresh_token() != initial_refresh.as_deref() {
            record_rotated_session(epoch, account_id.clone(), client);
        }
        if skipped_passkeys > 0 {
            let msg = if is_en() {
                format!("Skipped {skipped_passkeys} non-ES256 / unencodable passkey(s) (other fields pushed normally)")
            } else {
                format!("已跳过 {skipped_passkeys} 个非 ES256 / 不可编码 Passkey（其余字段已正常推送）")
            };
            push_remote_op_toast(ToastTone::Warning, tr("部分 Passkey 未同步"), msg);
        }
        bus.send(AppMsg::BitwardenPushDone { epoch, account_id, result });
    });
}

/// 推送 worker 主体：逐条更新 / 创建（含 ES256 Passkey 回写与 401 续期重试）；
/// 任一失败**不回滚已成功条目**——Wave 8：`Err` 载荷携带已确认的部分 ack。
fn push_worker_body(
    client: &mut BitwardenClient,
    dirty: Vec<(VaultItem, String)>,
    unmapped: Vec<VaultItem>,
    passkeys: &[keyvault_core::passkeys::PasskeyCredential],
) -> (Result<crate::bus::PushAcks, (crate::bus::PushAcks, String)>, usize) {
    let mut acks = Vec::new();
    let mut skipped_passkeys = 0_usize;
    // 已映射脏条目 → PUT 更新（cipher UUID 已在映射中）。
    for (item, cipher_id) in dirty {
        let item_pks = matching_passkeys(&item, passkeys);
        match client.retry_on_401(|c| c.update_cipher_with_passkeys_reported(&cipher_id, &item, &item_pks)) {
            Ok(skipped) => {
                skipped_passkeys += skipped;
                acks.push((item.id, cipher_id));
            }
            Err(e) => {
                let msg = if is_en() { format!("Failed to update item \"{}\": {e}", item.name) } else { format!("更新条目「{}」失败: {e}", item.name) };
                return (Err((acks, msg)), skipped_passkeys);
            }
        }
    }
    // 未映射条目 → POST 创建（新 cipher UUID 回填映射）。
    for item in unmapped {
        let item_pks = matching_passkeys(&item, passkeys);
        match client.retry_on_401(|c| c.create_cipher_with_passkeys_reported(&item, &item_pks)) {
            Ok((cipher_id, skipped)) => {
                skipped_passkeys += skipped;
                acks.push((item.id, cipher_id));
            }
            Err(e) => {
                let msg = if is_en() { format!("Failed to create item \"{}\": {e}", item.name) } else { format!("创建条目「{}」失败: {e}", item.name) };
                return (Err((acks, msg)), skipped_passkeys);
            }
        }
    }
    (Ok(acks), skipped_passkeys)
}
#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{ItemKind, VaultItem};

    /// P1-15 回归：跳过警示文案与 `collect_push_batch` 实际跳过的类型一致。
    #[test]
    fn push_skip_warning_matches_actual_skips() {
        // 无跳过 → 不提示。
        assert!(push_skip_warning(0, 0).is_none());
        // 两类都有 → 一条合并文案。
        let text = push_skip_warning(2, 1).expect("应提示");
        assert!(text.contains("2 条暂不支持的类型"), "{text}");
        assert!(text.contains("1 个非 ES256"), "{text}");

        // 行为对照：构造账户 + 各类型条目，SSH / 卡片 / 身份可推送，
        // Env / 银行 / 驾照 / 护照 / GPG 被跳过——文案不得再声称前三者不支持。
        let mut vault = Vault::default();
        vault.accounts.push(keyvault_core::model::Account {
            id: "acc".to_owned(),
            label: "测试".to_owned(),
            kind: keyvault_core::model::AccountKind::Bitwarden {
                server_url: "https://vw".to_owned(),
                email: "a@b.c".to_owned(),
            },
            color_seed: 0,
            locked: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            last_sync_at: None,
        });
        let mk = |kind: ItemKind, id: &str| VaultItem {
            id: id.to_owned(),
            account_id: "acc".to_owned(),
            name: format!("条目{id}"),
            username: String::new(),
            password: keyvault_core::model::SecretString::new("x"),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        };
        vault.set_sync_mode("acc", SyncMode::Bidirectional);
        vault.items.push(mk(ItemKind::SshKey(Default::default()), "ssh"));
        vault.items.push(mk(ItemKind::Card(Default::default()), "card"));
        vault.items.push(mk(ItemKind::Identity(Default::default()), "id"));
        vault.items.push(mk(ItemKind::Env(Default::default()), "env"));
        vault.items.push(mk(ItemKind::BankAccount(Default::default()), "bank"));
        vault.items.push(mk(ItemKind::DriversLicense(Default::default()), "dl"));
        vault.items.push(mk(ItemKind::Passport(Default::default()), "pp"));
        vault.items.push(mk(ItemKind::GpgKey(Default::default()), "gpg"));
        let (dirty, unmapped, unsupported, passkey) =
            collect_push_batch(&vault, "acc", &Default::default());
        assert_eq!((unsupported, passkey), (5, 0), "Env/Bank/驾照/护照/GPG 共 5 条");
        let pushed: Vec<&str> = dirty
            .iter()
            .map(|(it, _)| it.id.as_str())
            .chain(unmapped.iter().map(|it| it.id.as_str()))
            .collect();
        for expect in ["ssh", "card", "id"] {
            assert!(
                pushed.contains(&expect),
                "{expect} 应可推送（Wave 10 起解除跳过）"
            );
        }
        // 文案不再声称 SSH / 支付卡 / 身份不支持。
        let text = push_skip_warning(unsupported, passkey).expect("应提示");
        assert!(!text.contains("SSH"), "旧文案误导：{text}");
        assert!(!text.contains("支付卡"), "旧文案误导：{text}");
        assert!(!text.contains("身份"), "旧文案误导：{text}");
        assert!(text.contains("环境变量"), "应列出环境变量：{text}");

        // 跨账户条目在 Bidirectional 模式下同样被收集；ReadOnly 模式不收集任何条目。
        let mut other_item = mk(ItemKind::Login(Default::default()), "local-extra");
        other_item.account_id = "local-acc".to_owned();
        other_item.urls = vec!["https://example.com".to_owned()];
        vault.items.push(other_item);
        // P1-22 回归：匹配 Passkey 的登录条目不再被 collect_push_batch 跳过。
        vault.passkeys.push(keyvault_core::passkeys::PasskeyCredential {
            id: "pk-1".to_owned(),
            raw_id: vec![1, 2, 3],
            rp_id: "example.com".to_owned(),
            user_name: "u@example.com".to_owned(),
            user_display_name: "User".to_owned(),
            user_id: vec![1],
            alg: keyvault_core::passkeys::PasskeyAlg::Es256,
            private_key: keyvault_core::model::SecretString::new("pem"),
            cose_public_key: vec![],
            sign_count: 0,
            created_at: chrono::Utc::now(),
        });
        let (_, unmapped_bi, _, skipped_pk) =
            collect_push_batch(&vault, "acc", &Default::default());
        assert_eq!(skipped_pk, 0, "P1-22 起关联 Passkey 的登录条目应正常进入推送批次");
        assert!(unmapped_bi.iter().any(|i| i.id == "local-extra"), "双向应推送全部未删除条目");
        assert_eq!(
            matching_passkeys(
                unmapped_bi.iter().find(|i| i.id == "local-extra").unwrap(),
                &vault.passkeys
            )
            .len(),
            1
        );
        vault.set_sync_mode("acc", SyncMode::ReadOnly);
        let (d_ro, u_ro, _, _) = collect_push_batch(&vault, "acc", &Default::default());
        assert!(d_ro.is_empty() && u_ro.is_empty(), "单向只读不得推送");
    }
}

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
#[path = "accounts_sync_attachments.rs"]
mod bw_attachments;

pub use bw_attachments::{drain_attachment_events, handle_bw_push_done, handle_bw_sync_done};
pub use ops::{
    poll_remote_op_toast, queue_remote_restore, queue_remote_trash,
};
#[cfg(test)]
pub use ops::persist_refresh_token;
#[cfg(not(test))]
pub(super) use ops::persist_refresh_token;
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

/// 精确计算某条登录条目应当归属的 Passkeys（防同域多账号重复串挂）：
/// 1. 已记录 `owner_cid` 的 Passkey 仅绑定到对应 `cipher_id` 的条目；
/// 2. 未记录归属的本地 Passkey 若用户名均非空则要求大小写不敏感相等；
///    否则仅归属到首个同域登录条目。
fn matching_passkeys_for_item(
    vault: &Vault,
    account_id: &str,
    item: &VaultItem,
    passkeys: &[keyvault_core::passkeys::PasskeyCredential],
) -> Vec<keyvault_core::passkeys::PasskeyCredential> {
    if !matches!(item.kind, keyvault_core::model::ItemKind::Login(_)) {
        return Vec::new();
    }
    let my_cid = vault.item_mapping(account_id, &item.id).map(|m| m.cipher_id.as_str());
    let owners = vault.sync_state.passkey_cipher_owners.get(account_id);
    let mut out = Vec::new();
    for pk in passkeys {
        if !item
            .urls
            .iter()
            .any(|url| keyvault_core::passkeys::rp_id_matches(&pk.rp_id, url))
        {
            continue;
        }
        if let Some(owner_cid) = owners.and_then(|m| m.get(&pk.id)) {
            if my_cid == Some(owner_cid.as_str()) {
                out.push(pk.clone());
            }
            continue;
        }
        // 未记录归属的本地 Passkey：按用户名精确匹配，无用户名时只挂首个匹配条目。
        let item_user = item.username.trim();
        let pk_user = pk.user_name.trim();
        if !pk_user.is_empty() && !item_user.is_empty() {
            if item_user.eq_ignore_ascii_case(pk_user) {
                out.push(pk.clone());
            }
        } else {
            let first_id = vault.items.iter().find(|cand| {
                !cand.deleted
                    && matches!(cand.kind, keyvault_core::model::ItemKind::Login(_))
                    && cand
                        .urls
                        .iter()
                        .any(|url| keyvault_core::passkeys::rp_id_matches(&pk.rp_id, url))
                    && (pk_user.is_empty()
                        || cand.username.trim().is_empty()
                        || cand.username.trim().eq_ignore_ascii_case(pk_user))
            }).map(|cand| cand.id.as_str());
            if first_id == Some(item.id.as_str()) {
                out.push(pk.clone());
            }
        }
    }
    out
}

#[cfg(test)]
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
/// - `Bidirectional`（双向同步）：遍历**本软件全部未删除条目**（含全部 10 类条目——
///   5 类玄钥专属类型以 `SecureNote` + `kv:type` 自定义字段无损编码）；
///   跳过远端只读组织条目（`edit == false`）。
pub fn collect_push_batch(
    vault: &Vault,
    account_id: &str,
    skip_item_ids: &HashSet<String>,
) -> (Vec<(VaultItem, String)>, Vec<VaultItem>, usize, usize) {
    if vault.sync_mode(account_id) == SyncMode::ReadOnly {
        return (Vec::new(), Vec::new(), 0, 0);
    }
    let read_only = vault.sync_state.read_only_ciphers.get(account_id);
    let mut skipped_readonly = 0_usize;
    let skipped_passkey = 0_usize;
    let mut dirty = Vec::new();
    let mut unmapped = Vec::new();
    for item in &vault.items {
        if item.deleted || skip_item_ids.contains(&item.id) {
            continue;
        }
        match vault.item_mapping(account_id, &item.id) {
            Some(mapping) => {
                let needs_push = mapping.dirty
                    || bw_attachments::has_pending_attachment_sync(vault, account_id, item);
                if needs_push {
                    if read_only.is_some_and(|set| set.contains(&mapping.cipher_id)) {
                        skipped_readonly += 1;
                        continue;
                    }
                    dirty.push((item.clone(), mapping.cipher_id.clone()));
                }
            }
            None => {
                unmapped.push(item.clone());
            }
        }
    }
    (dirty, unmapped, skipped_readonly, skipped_passkey)
}

/// 推送跳过原因文案（只读组织条目跳过 + 不可编码 Passkey 跳过）；`None` = 无跳过。
fn push_skip_warning(skipped_readonly: usize, skipped_passkey: usize) -> Option<String> {
    if skipped_readonly == 0 && skipped_passkey == 0 {
        return None;
    }
    let mut reasons = Vec::new();
    if is_en() {
        if skipped_readonly > 0 {
            reasons.push(format!("{skipped_readonly} read-only org item(s)"));
        }
        if skipped_passkey > 0 {
            reasons.push(format!("{skipped_passkey} unencodable passkey(s) (other fields pushed normally)"));
        }
        return Some(format!("Push skipped {}", reasons.join(", ")));
    }
    if skipped_readonly > 0 {
        reasons.push(format!("{skipped_readonly} 条只读组织条目"));
    }
    if skipped_passkey > 0 {
        reasons.push(format!("{skipped_passkey} 个不可编码 Passkey（其余字段已正常推送）"));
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
    let mut client = client;
    if let Some(meta) = vault.sync_state.cipher_org_meta.get(account_id) {
        client.seed_org_metadata(meta);
    }
    let passkeys_map = build_item_passkeys_map(vault, account_id, &dirty, &unmapped);
    let att_plan = bw_attachments::prepare_push_attachments(app, account_id, &dirty, &unmapped);
    crate::bw_auto_sync::clear_push_due(account_id);
    app.sync_busy = true;
    start_push_worker(
        &bus,
        app.lock_epoch,
        account_id.to_owned(),
        client,
        dirty,
        unmapped,
        passkeys_map,
        att_plan,
    );
    true
}

fn build_item_passkeys_map(
    vault: &Vault,
    account_id: &str,
    dirty: &[(VaultItem, String)],
    unmapped: &[VaultItem],
) -> std::collections::BTreeMap<String, Vec<keyvault_core::passkeys::PasskeyCredential>> {
    let mut map = std::collections::BTreeMap::new();
    for (item, _) in dirty {
        let pks = matching_passkeys_for_item(vault, account_id, item, &vault.passkeys);
        if !pks.is_empty() {
            map.insert(item.id.clone(), pks);
        }
    }
    for item in unmapped {
        let pks = matching_passkeys_for_item(vault, account_id, item, &vault.passkeys);
        if !pks.is_empty() {
            map.insert(item.id.clone(), pks);
        }
    }
    map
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
        let (passkeys_map, att_plan, org_meta) = app
            .vault
            .as_ref()
            .map(|vault| {
                (
                    build_item_passkeys_map(vault, &id, &dirty, &unmapped),
                    bw_attachments::prepare_push_attachments(app, &id, &dirty, &unmapped),
                    vault.sync_state.cipher_org_meta.get(&id).cloned(),
                )
            })
            .unwrap_or_default();
        att_plan.warn_missing_if_any(app);
        let mut client = client;
        if let Some(meta) = org_meta.as_ref() {
            client.seed_org_metadata(meta);
        }
        crate::bw_auto_sync::clear_push_due(&id);
        app.sync_busy = true;
        start_push_worker(&bus, app.lock_epoch, id, client, dirty, unmapped, passkeys_map, att_plan);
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
/// `create_cipher_with_passkeys_reported` + 附件上传/删除 → acks。
#[allow(clippy::too_many_arguments)]
fn start_push_worker(
    bus: &UiBus,
    epoch: u64,
    account_id: String,
    mut client: BitwardenClient,
    dirty: Vec<(VaultItem, String)>,
    unmapped: Vec<VaultItem>,
    passkeys_map: std::collections::BTreeMap<String, Vec<keyvault_core::passkeys::PasskeyCredential>>,
    mut att_plan: bw_attachments::PreparedPushAttachments,
) {
    bus.spawn(move |bus| {
        let initial_refresh = client.refresh_token().map(str::to_owned);
        let (result, skipped_passkeys) =
            push_worker_body(&mut client, epoch, &account_id, dirty, unmapped, &passkeys_map, &mut att_plan);
        if client.refresh_token() != initial_refresh.as_deref() {
            record_rotated_session(epoch, account_id.clone(), client);
        }
        if skipped_passkeys > 0 {
            let msg = if is_en() {
                format!("Skipped {skipped_passkeys} unencodable passkey(s) (other fields pushed normally)")
            } else {
                format!("已跳过 {skipped_passkeys} 个不可编码 Passkey（其余字段已正常推送）")
            };
            push_remote_op_toast(ToastTone::Warning, tr("部分 Passkey 未同步"), msg);
        }
        bus.send(AppMsg::BitwardenPushDone { epoch, account_id, result });
    });
}

/// 推送 worker 主体：逐条更新 / 创建（含 ES256/Ed25519 Passkey 回写、附件同步与 401 续期重试）。
fn push_worker_body(
    client: &mut BitwardenClient,
    epoch: u64,
    account_id: &str,
    dirty: Vec<(VaultItem, String)>,
    unmapped: Vec<VaultItem>,
    passkeys_map: &std::collections::BTreeMap<String, Vec<keyvault_core::passkeys::PasskeyCredential>>,
    att_plan: &mut bw_attachments::PreparedPushAttachments,
) -> (Result<crate::bus::PushAcks, (crate::bus::PushAcks, String)>, usize) {
    let mut acks = Vec::new();
    let mut skipped_passkeys = 0_usize;
    for (item, cipher_id) in dirty {
        let item_pks = passkeys_map.get(&item.id).map(Vec::as_slice).unwrap_or(&[]);
        match client.retry_on_401(|c| c.update_cipher_with_passkeys_reported(&cipher_id, &item, item_pks)) {
            Ok(skipped) => {
                skipped_passkeys += skipped;
                bw_attachments::execute_push_attachments(client, epoch, account_id, &item.id, &cipher_id, att_plan);
                acks.push((item.id, cipher_id));
            }
            Err(e) => {
                let msg = if is_en() { format!("Failed to update item \"{}\": {e}", item.name) } else { format!("更新条目「{}」失败: {e}", item.name) };
                return (Err((acks, msg)), skipped_passkeys);
            }
        }
    }
    for item in unmapped {
        let item_pks = passkeys_map.get(&item.id).map(Vec::as_slice).unwrap_or(&[]);
        match client.retry_on_401(|c| c.create_cipher_with_passkeys_reported(&item, item_pks)) {
            Ok((cipher_id, skipped)) => {
                skipped_passkeys += skipped;
                bw_attachments::execute_push_attachments(client, epoch, account_id, &item.id, &cipher_id, att_plan);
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

    /// 回归：全部 10 类条目均参与推送，仅跳过只读组织条目；同域多账号 Passkey 精准归属。
    #[test]
    fn push_skip_warning_matches_actual_skips() {
        assert!(push_skip_warning(0, 0).is_none());
        let text = push_skip_warning(2, 1).expect("应提示");
        assert!(text.contains("2 条只读组织条目"), "{text}");
        assert!(text.contains("1 个不可编码"), "{text}");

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
        let mut ro_item = mk(ItemKind::Login(Default::default()), "ro-org");
        ro_item.urls = vec!["https://example.com".to_owned()];
        vault.items.push(ro_item);
        vault.set_item_mapping(
            "acc",
            "ro-org",
            keyvault_core::model::CipherMapping {
                cipher_id: "cipher-ro".to_owned(),
                revision_date: chrono::Utc::now(),
                dirty: true,
            },
        );
        vault.sync_state.read_only_ciphers.insert("acc".to_owned(), ["cipher-ro".to_owned()].into_iter().collect());

        let (dirty, unmapped, skipped_ro, passkey) =
            collect_push_batch(&vault, "acc", &Default::default());
        assert_eq!((skipped_ro, passkey), (1, 0), "仅跳过 1 条只读组织条目");
        assert!(dirty.is_empty());
        let pushed: Vec<&str> = unmapped.iter().map(|it| it.id.as_str()).collect();
        for expect in ["ssh", "card", "id", "env", "bank", "dl", "pp", "gpg"] {
            assert!(pushed.contains(&expect), "{expect} 应全部纳入推送批次");
        }

        // 同域多账号 Passkey 精准归属。
        let mut a1 = mk(ItemKind::Login(Default::default()), "gh-a1");
        a1.username = "alice".to_owned();
        a1.urls = vec!["https://github.com".to_owned()];
        let mut a2 = mk(ItemKind::Login(Default::default()), "gh-a2");
        a2.username = "bob".to_owned();
        a2.urls = vec!["https://github.com".to_owned()];
        vault.items.extend([a1.clone(), a2.clone()]);
        vault.set_item_mapping(
            "acc",
            "gh-a1",
            keyvault_core::model::CipherMapping {
                cipher_id: "c-gh-a1".to_owned(),
                revision_date: chrono::Utc::now(),
                dirty: false,
            },
        );
        vault.set_item_mapping(
            "acc",
            "gh-a2",
            keyvault_core::model::CipherMapping {
                cipher_id: "c-gh-a2".to_owned(),
                revision_date: chrono::Utc::now(),
                dirty: false,
            },
        );
        vault.passkeys.push(keyvault_core::passkeys::PasskeyCredential {
            id: "pk-bob".to_owned(),
            raw_id: vec![1, 2, 3],
            rp_id: "github.com".to_owned(),
            user_name: "bob".to_owned(),
            user_display_name: "Bob".to_owned(),
            user_id: vec![1],
            alg: keyvault_core::passkeys::PasskeyAlg::Es256,
            private_key: keyvault_core::model::SecretString::new("pem"),
            cose_public_key: vec![],
            sign_count: 0,
            created_at: chrono::Utc::now(),
        });
        vault.sync_state.passkey_cipher_owners.insert("acc".to_owned(), [("pk-bob".to_owned(), "c-gh-a2".to_owned())].into_iter().collect());
        assert!(matching_passkeys_for_item(&vault, "acc", &a1, &vault.passkeys).is_empty());
        assert_eq!(matching_passkeys_for_item(&vault, "acc", &a2, &vault.passkeys).len(), 1);
        assert_eq!(matching_passkeys(&a2, &vault.passkeys).len(), 1);

        vault.set_sync_mode("acc", SyncMode::ReadOnly);
        let (d_ro, u_ro, _, _) = collect_push_batch(&vault, "acc", &Default::default());
        assert!(d_ro.is_empty() && u_ro.is_empty(), "单向只读不得推送");
    }
}

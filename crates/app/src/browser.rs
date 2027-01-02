//! 浏览器集成（KeePassXC-Browser 协议桥接）：UDS 监听线程生命周期、
//! `SessionHandler` 的 UI 线程代理（经 `UiBus` 回传领域决策）、配对审批
//! 状态与凭据匹配回调。
//!
//! 安全原则：连接线程只做协议编解码，所有保险库访问 / 配对审批都在
//! UI 主线程的 [`on_browser_request`] 内完成；`keyvault-browser-host`
//! 永不接触 `.kvlt` 与主密码。

use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use keyvault_browser_bridge as bridge;
use keyvault_browser_bridge::{LoginEntry, PairedClient, SessionHandler, SetLoginRequest};

use crate::app::KeyVaultApp;
use crate::bus::{AppMsg, BrowserReply, BrowserRequest, BrowserRequestKind, UiBus};

/// UI 侧浏览器集成状态（`KeyVaultApp::browser` 字段）。
#[derive(Debug, Default)]
pub struct BrowserUiState {
    /// 监听状态文案（`None` = 未启动；「监听中」/ 错误详情）。
    pub status: Option<String>,
    /// socket 路径展示（启动后填充）。
    pub socket_path: String,
    /// 已关联浏览器（设置页列表与撤销用；与磁盘 pairings 文件同步）。
    pub pairings: Vec<PairedClient>,
    /// 上次同步磁盘 pairings 文件的 mtime（供 app/daemon 互通）。
    pub pairings_mtime: Option<std::time::SystemTime>,
    /// 待审批配对（弹窗按钮点击时取走 `reply` 回传结果）。
    pub pending_pairing: Option<PendingPairing>,
    /// 待审批的 Passkey 注册 / 登录请求（唤起主窗弹窗确认）。
    pub pending_passkey: Option<passkeys::PendingPasskey>,
    /// 配对审批弹窗开关。
    pub modal_pair: bool,
    /// 等待解锁完成的浏览器连接回传队列（附入队时刻用于超时清理）。
    pub pending_unlocks: Vec<(std::time::Instant, mpsc::Sender<BrowserReply>)>,
    /// 服务句柄（停止监听用）。
    pub server: Option<bridge::server::ServerHandle>,
}

/// 一条待审批配对（`reply` 只能被取走一次）。
#[derive(Debug)]
pub struct PendingPairing {
    /// 浏览器永久识别公钥（base64）。
    pub id_key: String,
    /// 会话公钥（base64）。
    pub key: String,
    /// 回传通道（批准发送 `PairApproved(id)`；拒绝发送 `PairRejected`）。
    pub reply: Option<mpsc::Sender<BrowserReply>>,
}

/// 连接线程到 UI 线程的领域决策代理（阻塞等待 UI 回复，默认 60 秒超时）。
/// 无状态：全部连接共享一个代理（配对审批一次只处理一条，符合
/// 「单个审批弹窗」的交互形态）。
struct ProxyHandler {
    /// 消息总线（session 线程发请求并 wake）。
    bus: UiBus,
}

impl ProxyHandler {
    /// 发送请求并阻塞等待回复；超时或总线关闭返回 `None`（按拒绝处理）。
    fn ask(&self, kind: BrowserRequestKind) -> Option<BrowserReply> {
        let (tx, rx) = mpsc::channel();
        self.bus.send(AppMsg::Browser(BrowserRequest { kind, reply: tx }));
        rx.recv_timeout(Duration::from_secs(60)).ok()
    }
}

impl SessionHandler for ProxyHandler {
    fn locked(&self) -> bool {
        matches!(self.ask(BrowserRequestKind::Locked), Some(BrowserReply::Locked))
    }

    fn trigger_unlock(&self) -> bool {
        matches!(
            self.ask(BrowserRequestKind::TriggerUnlock),
            Some(BrowserReply::Unlocked)
        )
    }

    fn database_hash(&self) -> String {
        match self.ask(BrowserRequestKind::DatabaseHash) {
            Some(BrowserReply::DatabaseHash(hash)) => hash,
            _ => String::new(),
        }
    }

    fn approve_associate(&self, id_key: &str, key: &str) -> Option<String> {
        match self.ask(BrowserRequestKind::ApprovePairing {
            id_key: id_key.to_owned(),
            key: key.to_owned(),
        }) {
            Some(BrowserReply::PairApproved(id)) => Some(id),
            _ => None,
        }
    }

    fn is_associated(&self, id: &str, key: &str) -> bool {
        matches!(
            self.ask(BrowserRequestKind::IsPaired {
                id: id.to_owned(),
                key: key.to_owned(),
            }),
            Some(BrowserReply::Paired(true))
        )
    }

    fn get_logins(&self, url: &str, submit_url: Option<&str>) -> Vec<LoginEntry> {
        match self.ask(BrowserRequestKind::GetLogins {
            url: url.to_owned(),
            submit_url: submit_url.map(str::to_owned),
        }) {
            Some(BrowserReply::Logins(entries)) => entries,
            _ => Vec::new(),
        }
    }

    fn get_totp(&self, uuid: &str) -> Option<String> {
        match self.ask(BrowserRequestKind::GetTotp {
            uuid: uuid.to_owned(),
        }) {
            Some(BrowserReply::Totp(code)) => code,
            _ => None,
        }
    }

    fn generate_password(&self) -> String {
        match self.ask(BrowserRequestKind::GeneratePassword) {
            Some(BrowserReply::Password(pw)) => pw,
            _ => String::new(),
        }
    }

    fn set_login(&self, req: &SetLoginRequest) -> Result<(), String> {
        match self.ask(BrowserRequestKind::SetLogin {
            request: req.clone(),
        }) {
            Some(BrowserReply::SetLoginOk) => Ok(()),
            Some(BrowserReply::SetLoginErr(err)) => Err(err),
            Some(_) => Err("UI 回复类型不符".to_owned()),
            None => Err("UI 回复超时".to_owned()),
        }
    }

    fn get_database_groups(&self) -> Option<serde_json::Value> {
        match self.ask(BrowserRequestKind::GetDatabaseGroups) {
            Some(BrowserReply::DatabaseGroups(groups)) => groups,
            _ => None,
        }
    }

    fn create_new_group(&self, name: &str) -> Option<(String, String)> {
        match self.ask(BrowserRequestKind::CreateNewGroup {
            name: name.to_owned(),
        }) {
            Some(BrowserReply::CreatedGroup(res)) => res,
            _ => None,
        }
    }

    fn request_autotype(&self, search: &str) -> bool {
        matches!(
            self.ask(BrowserRequestKind::RequestAutoType {
                search: search.to_owned(),
            }),
            Some(BrowserReply::AutoTypeAck(true))
        )
    }

    fn passkeys_register(
        &self,
        req: &bridge::passkeys::PasskeysPayload,
    ) -> Result<bridge::passkeys::PasskeysResponse, String> {
        match self.ask(BrowserRequestKind::PasskeysRegister { request: req.clone() }) {
            Some(BrowserReply::PasskeysOk(resp)) => Ok(resp),
            Some(BrowserReply::PasskeysErr(err)) => Err(err),
            Some(_) => Err("UI 回复类型不符".to_owned()),
            None => Err("UI 回复超时".to_owned()),
        }
    }

    fn passkeys_get(
        &self,
        req: &bridge::passkeys::PasskeysPayload,
    ) -> Result<bridge::passkeys::PasskeysResponse, String> {
        match self.ask(BrowserRequestKind::PasskeysGet { request: req.clone() }) {
            Some(BrowserReply::PasskeysOk(resp)) => Ok(resp),
            Some(BrowserReply::PasskeysErr(err)) => Err(err),
            Some(_) => Err("UI 回复类型不符".to_owned()),
            None => Err("UI 回复超时".to_owned()),
        }
    }

    fn lock(&self) {
        let _ = self.ask(BrowserRequestKind::Lock);
    }
}

/// 连接并发上限（每连接独立线程，超过则拒绝新连接）。
const MAX_CONNECTIONS: usize = 16;

/// 启动 UDS 监听（设置开关「打开」时调用）。
///
/// socket 路径：`app.cfg.browser.socket_path` 非空用之，否则走
/// `$XDG_RUNTIME_DIR` 缺省；启动成功后回填状态与路径。
pub fn start_bridge(app: &mut KeyVaultApp) {
    let running = app
        .browser
        .server
        .as_ref()
        .is_some_and(bridge::server::ServerHandle::is_running);
    if running {
        return;
    }
    let Some(bus) = app.bus.clone() else {
        app.browser.status = Some("启动失败：消息总线未初始化".to_owned());
        return;
    };
    let socket = resolve_socket_path(&app.cfg.browser.socket_path);
    let result = bridge::server::start_server(
        Some(&socket),
        ProxyHandler { bus },
        MAX_CONNECTIONS,
    );
    match result {
        Ok(handle) => {
            app.browser.socket_path = handle.socket_path().display().to_string();
            app.browser.status = Some("监听中".to_owned());
            app.browser.server = Some(handle);
            app.push_toast(
                crate::toast_state::ToastTone::Success,
                "浏览器集成已启动",
                "请在设置页安装 Native Messaging 清单并启用 KeePassXC-Browser 扩展",
            );
        }
        Err(e) => {
            app.browser.status = Some(format!("启动失败：{e}"));
        }
    }
}

/// 停止 UDS 监听（设置开关「关闭」/ 应用退出时调用）。
pub fn stop_bridge(app: &mut KeyVaultApp) {
    // 先释放等待解锁或配对审批的连接线程，防止 handle.stop() 悬挂 60 秒。
    cancel_pending(app);
    if let Some(handle) = app.browser.server.take() {
        handle.stop();
    }
    app.browser.status = Some("已停止".to_owned());
    app.browser.socket_path.clear();
}

/// 解锁完成后唤醒全部等待中的浏览器连接。
pub fn notify_unlocked(app: &mut KeyVaultApp) {
    for (_, reply) in app.browser.pending_unlocks.drain(..) {
        let _ = reply.send(BrowserReply::Unlocked);
    }
}

/// 取消全部待决浏览器请求（配对拒绝 + 解锁等待返回 `Locked` + Passkey 取消），防线程悬挂。
pub fn cancel_pending(app: &mut KeyVaultApp) {
    app.browser.modal_pair = false;
    if let Some(mut pending) = app.browser.pending_pairing.take()
        && let Some(reply) = pending.reply.take()
    {
        let _ = reply.send(BrowserReply::PairRejected);
    }
    passkeys::cancel_pending(app);
    for (_, reply) in app.browser.pending_unlocks.drain(..) {
        let _ = reply.send(BrowserReply::Locked);
    }
}

/// UI 线程处理一条浏览器桥接请求（`app_run::update` 中调用）。
///
/// 除 `ApprovePairing`（转入弹窗，用户点击时经
/// [`resolve_pending_pairing`] 回传）外，其余请求就地回复。
pub fn on_browser_request(app: &mut KeyVaultApp, request: BrowserRequest) {
    let BrowserRequest { kind, reply } = request;
    match kind {
        BrowserRequestKind::Locked => {
            let answer = if app.locked {
                BrowserReply::Locked
            } else {
                BrowserReply::Unlocked
            };
            let _ = reply.send(answer);
        }
        BrowserRequestKind::TriggerUnlock => {
            if !app.locked {
                let _ = reply.send(BrowserReply::Unlocked);
                return;
            }
            app.browser
                .pending_unlocks
                .retain(|(at, _)| at.elapsed() < Duration::from_secs(60));
            let first_waiter = app.browser.pending_unlocks.is_empty();
            if app.browser.pending_unlocks.len() >= MAX_CONNECTIONS {
                let (_, old) = app.browser.pending_unlocks.remove(0);
                let _ = old.send(BrowserReply::Locked);
            }
            app.browser
                .pending_unlocks
                .push((std::time::Instant::now(), reply));
            app.request_open_main(None);
            if first_waiter {
                app.push_toast(
                    crate::toast_state::ToastTone::Info,
                    "浏览器请求解锁保险库",
                    "完成解锁后将自动响应浏览器扩展",
                );
            }
        }
        BrowserRequestKind::DatabaseHash => {
            let _ = reply.send(BrowserReply::DatabaseHash(database_hash(app)));
        }
        BrowserRequestKind::ApprovePairing { id_key, key } => {
            // 若已有旧配对请求在等待，先回传拒绝避免其线程悬挂超时。
            if let Some(mut old) = app.browser.pending_pairing.take()
                && let Some(old_reply) = old.reply.take()
            {
                let _ = old_reply.send(BrowserReply::PairRejected);
            }
            // 弹窗审批：不在此帧回复，由 resolve_pending_pairing 回传，并唤起主窗前置。
            app.browser.pending_pairing = Some(PendingPairing {
                id_key,
                key,
                reply: Some(reply),
            });
            app.browser.modal_pair = true;
            app.request_open_main(None);
            crate::platform::activate_app_foreground();
        }
        BrowserRequestKind::IsPaired { id, key } => {
            sync_pairings_from_disk(app);
            let paired = app
                .browser
                .pairings
                .iter()
                .any(|p| p.id == id && p.id_key == key);
            let _ = reply.send(BrowserReply::Paired(paired));
        }
        BrowserRequestKind::GetLogins { url, submit_url } => {
            let entries = vault_logins(app, &url, submit_url.as_deref());
            let _ = reply.send(BrowserReply::Logins(entries));
        }
        BrowserRequestKind::GetTotp { uuid } => {
            let code = app.vault.as_ref().filter(|_| !app.locked).and_then(|vault| {
                let item = vault.item(&uuid)?;
                if item.deleted || account_locked(vault, &item.account_id) {
                    return None;
                }
                if item.urls.iter().any(|u| {
                    keyvault_core::url_match::is_blocked(&app.cfg.url_rules.blocked_uris, u)
                }) {
                    return None;
                }
                item.totp
                    .as_ref()
                    .map(|cfg| keyvault_core::totp::code(cfg, unix_now()))
            });
            let _ = reply.send(BrowserReply::Totp(code));
        }
        BrowserRequestKind::GeneratePassword => {
            let g = &app.cfg.generator_opts;
            let opts = keyvault_core::generator::PasswordOptions {
                length: g.password_length,
                upper: g.password_upper,
                lower: g.password_lower,
                digits: g.password_digits,
                symbols: g.password_symbols,
                exclude_ambiguous: g.password_exclude_ambiguous,
            };
            let pw = keyvault_core::generator::generate_password(&opts)
                .or_else(|_| {
                    keyvault_core::generator::generate_password(
                        &keyvault_core::generator::PasswordOptions::default(),
                    )
                })
                .unwrap_or_default();
            let _ = reply.send(BrowserReply::Password(pw));
        }
        BrowserRequestKind::SetLogin { request } => {
            let outcome = browser_set_login::set_login_item(app, &request);
            let answer = match outcome {
                Ok(()) => BrowserReply::SetLoginOk,
                Err(err) => BrowserReply::SetLoginErr(err),
            };
            let _ = reply.send(answer);
        }
        BrowserRequestKind::GetDatabaseGroups => {
            let groups = (!app.locked)
                .then_some(app.vault.as_ref())
                .flatten()
                .map(|vault| browser_set_login::database_groups_json(&vault.folders));
            let _ = reply.send(BrowserReply::DatabaseGroups(groups));
        }
        BrowserRequestKind::CreateNewGroup { name } => {
            let created = if app.locked {
                None
            } else {
                browser_set_login::create_group(app, &name)
            };
            let _ = reply.send(BrowserReply::CreatedGroup(created));
        }
        BrowserRequestKind::RequestAutoType { search } => {
            let trimmed = search.trim();
            if !trimmed.is_empty() {
                app.vault_search = trimmed.to_owned();
            }
            app.request_open_main(None);
            crate::views::quick_search::trigger_auto_type();
            let _ = reply.send(BrowserReply::AutoTypeAck(true));
        }
        BrowserRequestKind::Lock => {
            app.lock_now();
            let _ = reply.send(BrowserReply::LockedOk);
        }
        BrowserRequestKind::PasskeysRegister { request } => {
            passkeys::handle_register(app, request, reply);
            if app.browser.pending_passkey.is_some() {
                crate::platform::activate_app_foreground();
            }
        }
        BrowserRequestKind::PasskeysGet { request } => {
            passkeys::handle_get(app, request, reply);
            if app.browser.pending_passkey.is_some() {
                crate::platform::activate_app_foreground();
            }
        }
    }
}

/// 弹窗审批结果回传（`modals_browser` 的批准 / 拒绝按钮调用）。
pub fn resolve_pending_pairing(app: &mut KeyVaultApp, approve: bool) {
    app.browser.modal_pair = false;
    let Some(mut pending) = app.browser.pending_pairing.take() else {
        return;
    };
    let Some(reply) = pending.reply.take() else {
        return;
    };
    if approve {
        let id = bridge::pairing::next_id(&app.browser.pairings);
        app.browser.pairings.push(PairedClient {
            id: id.clone(),
            id_key: pending.id_key.clone(),
            key: pending.key.clone(),
            name: None,
            paired_at: chrono::Utc::now(),
        });
        save_pairings(app);
        let _ = reply.send(BrowserReply::PairApproved(id.clone()));
        app.push_toast(
            crate::toast_state::ToastTone::Success,
            "浏览器配对已批准",
            format!("关联 ID：{id}"),
        );
    } else {
        let _ = reply.send(BrowserReply::PairRejected);
    }
}

/// 数据库稳定标识：保险库文件路径的 SHA-256 hex（不泄露主密码）。
fn database_hash(app: &KeyVaultApp) -> String {
    use sha2::Digest;
    let bytes = app.vault_path.as_os_str().as_encoded_bytes();
    let digest = sha2::Sha256::digest(bytes);
    hex::encode(digest)
}

/// 撤销一条配对（设置页列表操作）。
pub fn revoke_pairing(app: &mut KeyVaultApp, id: &str) {
    app.browser.pairings.retain(|p| p.id != id);
    save_pairings(app);
    app.push_toast(crate::toast_state::ToastTone::Info, "已撤销浏览器关联", id);
}

/// 从磁盘载入配对列表（启动时调用）。
pub fn load_pairings(app: &mut KeyVaultApp) {
    let path = bridge::pairing::pairings_default_path();
    app.browser.pairings_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    app.browser.pairings = bridge::pairing::load_pairings(&path);
}

/// 磁盘 mtime 变化时重载配对列表（app/daemon 互通）。
fn sync_pairings_from_disk(app: &mut KeyVaultApp) {
    let path = bridge::pairing::pairings_default_path();
    let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    if mtime != app.browser.pairings_mtime {
        app.browser.pairings = bridge::pairing::load_pairings(&path);
        app.browser.pairings_mtime = mtime;
    }
}

/// 持久化配对列表（失败仅 Toast 提示，不中断调用方流程）。
fn save_pairings(app: &mut KeyVaultApp) {
    let path = bridge::pairing::pairings_default_path();
    let outcome = bridge::pairing::save_pairings(&path, &app.browser.pairings);
    if let Err(err) = outcome {
        app.push_toast(
            crate::toast_state::ToastTone::Error,
            "配对保存失败",
            err.to_string(),
        );
    } else {
        app.browser.pairings_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    }
}

/// 判断条目所属账户是否处于锁定态。
fn account_locked(vault: &keyvault_core::model::Vault, account_id: &str) -> bool {
    vault
        .accounts
        .iter()
        .any(|a| a.id == account_id && a.locked)
}

/// 浏览器视角的凭据匹配（matcher 域名规则 + 回收站/锁定账户过滤 + 黑名单拦截）。
fn vault_logins(app: &KeyVaultApp, url: &str, submit_url: Option<&str>) -> Vec<LoginEntry> {
    // Blocked URIs（Wave 4）：命中黑名单的页面永不自动填充（含表单 URL 命中）。
    if keyvault_core::url_match::is_blocked(&app.cfg.url_rules.blocked_uris, url)
        || submit_url.is_some_and(|s| keyvault_core::url_match::is_blocked(&app.cfg.url_rules.blocked_uris, s))
    {
        return Vec::new();
    }
    let Some(vault) = &app.vault else {
        return Vec::new();
    };
    let locked_accounts: std::collections::HashSet<&str> = vault
        .accounts
        .iter()
        .filter(|a| a.locked)
        .map(|a| a.id.as_str())
        .collect();
    let mut entries: Vec<LoginEntry> = vault
        .items
        .iter()
        .filter(|item| {
            matches!(item.kind, keyvault_core::model::ItemKind::Login(_))
                && !locked_accounts.contains(item.account_id.as_str())
                && bridge::matcher::item_matches_domains(
                    item,
                    url,
                    submit_url,
                    &vault.sync_state.equivalent_domains,
                )
        })
        .map(|item| {
            let group = vault
                .folder_name(item.folder_id.as_deref())
                .unwrap_or_default()
                .to_owned();
            LoginEntry {
                login: item.username.clone(),
                password: expand_template(item.password.as_str(), item, vault),
                name: item.name.clone(),
                uuid: item.id.clone(),
                group,
                totp: item
                    .totp
                    .as_ref()
                    .map(|cfg| keyvault_core::totp::code(cfg, unix_now())),
                string_fields: item
                    .fields
                    .iter()
                    .map(|f| bridge::protocol::StringField {
                        key: f.label.clone(),
                        value: expand_template(f.value.as_str(), item, vault),
                    })
                    .collect(),
                // Wave 8 P2-2：条目已过期（与 `detail_fields.rs` 统一 `<=` 口径）时标注。
                expired: item
                    .expires_at
                    .is_some_and(|t| t <= chrono::Utc::now())
                    .then(|| "true".to_owned()),
            }
        })
        .collect();
    bridge::matcher::sort_login_entries(&mut entries);
    entries
}

/// 安全占位符展开（浏览器填充路径）：值含 `{` 才尝试展开，失败保留原串，
/// 绝不阻断正常填充、不打印明文（Wave 4 `placeholders` 契约）。
fn expand_template(
    template: &str,
    item: &keyvault_core::model::VaultItem,
    vault: &keyvault_core::model::Vault,
) -> String {
    if !template.contains('{') {
        return template.to_owned();
    }
    keyvault_core::placeholders::expand(template, item, vault, unix_now())
        .unwrap_or_else(|_| template.to_owned())
}

/// 当前 Unix 秒（TOTP 计算）。
fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// socket 路径解析（空串走 `$XDG_RUNTIME_DIR` 缺省）。
pub fn resolve_socket_path(configured: &str) -> PathBuf {
    if configured.trim().is_empty() {
        bridge::server::default_socket_path()
    } else {
        PathBuf::from(configured.trim())
    }
}

/// Passkey 桌面确认与选择流程。
#[path = "browser_passkeys.rs"]
pub mod passkeys;

/// `set-login` 合并 / 保留语义（Wave 8 拆出，控本文件行数红线）。
#[path = "browser_set_login.rs"]
mod browser_set_login;

#[cfg(test)]
mod match_tests {
    use super::*;

    #[test]
    fn vault_logins_matches_sibling_subdomain_and_equivalent_domains() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let vault = app.vault.as_mut().expect("demo vault");
        let acc_id = vault.accounts[0].id.clone();
        vault.sync_state.equivalent_domains = vec![vec![
            "example.com".to_owned(),
            "example.org".to_owned(),
        ]];
        let mut it = vault.items[0].clone();
        it.id = "isstech-sso".to_owned();
        it.account_id = acc_id;
        it.name = "ISS SSO".to_owned();
        it.username = "alice@isstech.com".to_owned();
        it.urls = vec![
            "https://passport.isstech.com/".to_owned(),
            "https://login.example.com/".to_owned(),
        ];
        it.deleted = false;
        vault.items.push(it);

        let mail_hits = vault_logins(&app, "https://mail.isstech.com/owa/auth/logon.aspx", None);
        assert!(mail_hits.iter().any(|e| e.uuid == "isstech-sso"));

        let eq_hits = vault_logins(&app, "https://portal.example.org/signin", None);
        assert!(eq_hits.iter().any(|e| e.uuid == "isstech-sso"));
    }

    #[test]
    fn trigger_unlock_wakes_queues_and_notifies_waiters() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);

        // 已解锁 → 立即回复 Unlocked。
        let (tx_now, rx_now) = mpsc::channel();
        on_browser_request(
            &mut app,
            BrowserRequest {
                kind: BrowserRequestKind::TriggerUnlock,
                reply: tx_now,
            },
        );
        assert!(matches!(rx_now.try_recv(), Ok(BrowserReply::Unlocked)));
        assert!(app.browser.pending_unlocks.is_empty());

        // 锁定态 → 唤起主窗并入队，notify_unlocked 后全部收到 Unlocked。
        app.lock_now();
        app.reopen_main = false;
        let (tx1, rx1) = mpsc::channel();
        on_browser_request(
            &mut app,
            BrowserRequest {
                kind: BrowserRequestKind::TriggerUnlock,
                reply: tx1,
            },
        );
        assert!(app.reopen_main, "锁定时应请求唤起主窗");
        assert_eq!(app.browser.pending_unlocks.len(), 1);
        assert!(rx1.try_recv().is_err());

        notify_unlocked(&mut app);
        assert!(matches!(rx1.try_recv(), Ok(BrowserReply::Unlocked)));
        assert!(app.browser.pending_unlocks.is_empty());

        // lock_now / cancel_pending 会释放等待中的请求并返回 Locked。
        let (tx2, rx2) = mpsc::channel();
        on_browser_request(
            &mut app,
            BrowserRequest {
                kind: BrowserRequestKind::TriggerUnlock,
                reply: tx2,
            },
        );
        app.lock_now();
        assert!(matches!(rx2.try_recv(), Ok(BrowserReply::Locked)));
        assert!(app.browser.pending_unlocks.is_empty());
    }

    #[test]
    fn approve_pairing_opens_main_and_rejects_previous_waiter() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        app.reopen_main = false;
        let (tx1, rx1) = mpsc::channel();
        on_browser_request(
            &mut app,
            BrowserRequest {
                kind: BrowserRequestKind::ApprovePairing {
                    id_key: "old-id".to_owned(),
                    key: "old-key".to_owned(),
                },
                reply: tx1,
            },
        );
        assert!(app.browser.modal_pair);
        assert!(app.reopen_main, "配对请求应唤起主窗前置");

        let (tx2, rx2) = mpsc::channel();
        on_browser_request(
            &mut app,
            BrowserRequest {
                kind: BrowserRequestKind::ApprovePairing {
                    id_key: "new-id".to_owned(),
                    key: "new-key".to_owned(),
                },
                reply: tx2,
            },
        );
        assert!(matches!(rx1.try_recv(), Ok(BrowserReply::PairRejected)));
        assert!(rx2.try_recv().is_err());
        assert_eq!(
            app.browser.pending_pairing.as_ref().map(|p| p.id_key.as_str()),
            Some("new-id")
        );
    }
}

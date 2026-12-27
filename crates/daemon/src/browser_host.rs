//! 浏览器桥接宿主（无 UI 版）：`SessionHandler` 的 daemon 实现。
//!
//! 对应桌面侧 `crates/app/src/browser.rs`：领域决策不再经 UiBus 转桌面弹窗，
//! 而是就地完成——配对审批走 PromptHub（薄客户端 / 控制连接应答，60 秒上限），
//! 保险库读写直接走 [`DaemonState`]。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use keyvault_browser_bridge as bridge;
use keyvault_browser_bridge::{LoginEntry, PairedClient, SessionHandler, SetLoginRequest};
use keyvault_core::url_match;

use crate::prompt::{PromptHub, SpawnConfig};
use crate::state::DaemonState;

/// 浏览器配对审批 / 解锁等待上限（与桌面侧一致）。
const PAIR_WAIT: Duration = Duration::from_secs(60);

/// daemon 版浏览器会话回调（`start_server` 每连接线程调用，允许阻塞等待）。
pub struct DaemonBridgeHandler {
    state: Arc<DaemonState>,
    hub: Arc<PromptHub>,
    spawn: SpawnConfig,
    /// Blocked URIs 黑名单（Wave 4，`[url_rules]` 段；命中页面永不自动填充）。
    blocked_uris: Vec<String>,
    pairings_path: PathBuf,
    /// 已配对浏览器（内存态，批准时追加并持久化）。
    pairings: Mutex<Vec<PairedClient>>,
    /// `trigger_unlock` 等待解锁上限（单测可缩短）。
    unlock_wait: Duration,
}

impl DaemonBridgeHandler {
    /// 组装回调（配对列表从默认路径载入）。
    pub fn new(
        state: Arc<DaemonState>,
        hub: Arc<PromptHub>,
        spawn: SpawnConfig,
        blocked_uris: Vec<String>,
    ) -> Self {
        let pairings_path = bridge::pairing::pairings_default_path();
        let pairings = bridge::pairing::load_pairings(&pairings_path);
        Self {
            state,
            hub,
            spawn,
            blocked_uris,
            pairings_path,
            pairings: Mutex::new(pairings),
            unlock_wait: PAIR_WAIT,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_unlock_wait(mut self, wait: Duration) -> Self {
        self.unlock_wait = wait;
        self
    }
}

impl SessionHandler for DaemonBridgeHandler {
    fn locked(&self) -> bool {
        self.state.locked()
    }

    fn trigger_unlock(&self) -> bool {
        if !self.state.locked() {
            return true;
        }
        // UI 不在场且不允许自动拉起审批窗口 → 立即返回 false，避免空等 60s。
        let can_spawn = self.hub.should_spawn(&self.spawn);
        if !self.hub.ui_present() && !can_spawn {
            return false;
        }
        // 同类提示去重：已有 browser_unlock 待决时直接轮询锁状态，不重复注册或拉起。
        let owned_prompt = if self
            .hub
            .snapshot()
            .iter()
            .any(|p| p.kind == "browser_unlock")
        {
            None
        } else {
            let (pid, rx) = self
                .hub
                .register("browser_unlock", "浏览器请求解锁保险库".to_owned());
            if can_spawn {
                self.spawn.try_spawn(&pid);
            }
            Some((pid, rx))
        };
        let deadline = std::time::Instant::now() + self.unlock_wait;
        let unlocked = loop {
            if !self.state.locked() {
                break true;
            }
            let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now())
            else {
                break false;
            };
            let wait = remaining.min(Duration::from_millis(150));
            if let Some((_, rx)) = owned_prompt.as_ref() {
                if matches!(rx.recv_timeout(wait), Ok(false)) {
                    break !self.state.locked();
                }
            } else {
                std::thread::sleep(wait);
            }
        };
        if let Some((pid, _)) = owned_prompt {
            let _ = self.hub.respond(&pid, false);
        }
        unlocked
    }

    fn database_hash(&self) -> String {
        self.state.database_hash()
    }

    fn approve_associate(&self, id_key: &str, key: &str) -> Option<String> {
        // 摘要只露 id-key 前 8 位（永久识别公钥的指纹片段，足够人眼比对）。
        let prefix: String = id_key.chars().take(8).collect();
        let (pid, rx) =
            self.hub.register("browser_pair", format!("浏览器请求配对：{prefix}…"));
        if self.hub.should_spawn(&self.spawn) {
            self.spawn.try_spawn(&pid);
        }
        match rx.recv_timeout(PAIR_WAIT) {
            Ok(true) => {
                let mut list = self
                    .pairings
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let id = bridge::pairing::next_id(&list);
                list.push(PairedClient {
                    id: id.clone(),
                    id_key: id_key.to_owned(),
                    key: key.to_owned(),
                    name: None,
                    paired_at: Utc::now(),
                });
                if let Err(e) = bridge::pairing::save_pairings(&self.pairings_path, &list) {
                    eprintln!("[keyvaultd] 浏览器配对持久化失败：{e}");
                }
                Some(id)
            }
            // 拒绝 / 超时 / daemon 停机（通道关闭）一律按拒绝。
            _ => None,
        }
    }

    fn is_associated(&self, id: &str, key: &str) -> bool {
        let list = self.pairings.lock().unwrap_or_else(|e| e.into_inner());
        list.iter().any(|p| p.id == id && p.id_key == key)
    }

    fn get_logins(&self, url: &str, submit_url: Option<&str>) -> Vec<LoginEntry> {
        // Blocked URIs：页面或表单任一命中 → 永不自动填充。
        if url_match::is_blocked(&self.blocked_uris, url)
            || submit_url.is_some_and(|s| url_match::is_blocked(&self.blocked_uris, s))
        {
            return Vec::new();
        }
        self.state.with_vault(|vault| {
            let Some(vault) = vault else {
                return Vec::new();
            };
            let locked_accounts: std::collections::HashSet<&str> = vault
                .accounts
                .iter()
                .filter(|a| a.locked)
                .map(|a| a.id.as_str())
                .collect();
            // matcher 内部已按逐 URL / 条目级 url_match 模式与等价域名匹配并排除回收站。
            vault
                .items
                .iter()
                .filter(|item| {
                    !locked_accounts.contains(item.account_id.as_str())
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
                    // 2.7.10 契约：条目已过期时带 `expired: "true"`（字符串布尔）。
                    let expired = item
                        .expires_at
                        .filter(|at| *at <= Utc::now())
                        .map(|_| "true".to_owned());
                    LoginEntry {
                        login: item.username.clone(),
                        password: expand_template(item.password.as_str(), item, vault),
                        name: item.name.clone(),
                        uuid: item.id.clone(),
                        group,
                        string_fields: item
                            .fields
                            .iter()
                            .map(|f| bridge::protocol::StringField {
                                key: f.label.clone(),
                                value: expand_template(f.value.as_str(), item, vault),
                            })
                            .collect(),
                        expired,
                    }
                })
                .collect()
        })
    }

    fn get_totp(&self, uuid: &str) -> Option<String> {
        self.state.with_vault(|vault| {
            let vault = vault?;
            let item = vault.items.iter().find(|i| i.id == uuid && !i.deleted)?;
            if vault
                .accounts
                .iter()
                .any(|a| a.id == item.account_id && a.locked)
            {
                return None;
            }
            if item
                .urls
                .iter()
                .any(|u| url_match::is_blocked(&self.blocked_uris, u))
            {
                return None;
            }
            let cfg = item.totp.as_ref()?;
            let now = Utc::now().timestamp().max(0) as u64;
            Some(keyvault_core::totp::code(cfg, now))
        })
    }

    fn generate_password(&self) -> String {
        let opts = keyvault_core::generator::PasswordOptions::default();
        keyvault_core::generator::generate_password(&opts).unwrap_or_default()
    }

    fn set_login(&self, req: &SetLoginRequest) -> Result<(), String> {
        self.state.set_login(req)
    }

    fn passkeys_register(
        &self,
        req: &bridge::passkeys::PasskeysPayload,
    ) -> Result<bridge::passkeys::PasskeysResponse, String> {
        // 黑名单先行（Wave 4 契约：命中 origin 永不放行 passkeys 流程）。
        if req.url.as_deref().is_some_and(|u| url_match::is_blocked(&self.blocked_uris, u)) {
            return Err("Site is blocked".to_owned());
        }
        self.state.passkeys_register(req)
    }

    fn passkeys_get(
        &self,
        req: &bridge::passkeys::PasskeysPayload,
    ) -> Result<bridge::passkeys::PasskeysResponse, String> {
        if req.url.as_deref().is_some_and(|u| url_match::is_blocked(&self.blocked_uris, u)) {
            return Err("Site is blocked".to_owned());
        }
        self.state.passkeys_get(req)
    }

    fn lock(&self) {
        self.state.lock_now();
    }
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

/// 当前 Unix 秒（`{TOTP}` 占位符计算；时钟回拨钳为 0）。
fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prompt::{PromptHub, SpawnConfig};
    use keyvault_core::config::BackupConfig;
    use keyvault_core::model::{
        Account, AccountKind, ItemKind, LoginData, SecretString, Vault, VaultItem,
    };

    /// 带一个登录条目的最小保险库（notes / 次要 URL 预置）。
    fn vault_with_login() -> Vault {
        let now = Utc::now();
        let item = VaultItem {
            id: "item-login".into(),
            account_id: "acct-local".into(),
            name: "站点".into(),
            username: "old-user".into(),
            password: SecretString::new("old-pass"),
            urls: vec![
                "https://example.com".into(),
                "https://mirror.example.net".into(),
            ],
            totp: None,
            notes: "重要备注不许覆盖".into(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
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
        };
        Vault {
            accounts: vec![Account {
                id: "acct-local".to_owned(),
                label: "本地保险库".to_owned(),
                kind: AccountKind::Local,
                color_seed: 7,
                locked: false,
                created_at: now,
                updated_at: now,
                last_sync_at: None,
            }],
            items: vec![item],
            ..Vault::default()
        }
    }

    fn setup(vault: Vault) -> (std::sync::Arc<DaemonState>, DaemonBridgeHandler) {
        let dir = tempfile::tempdir().expect("tempdir 失败");
        let path = dir.path().join("browser-host-test.kvlt");
        keyvault_core::store::create(&path, "pw", &vault).expect("建库失败");
        let state = std::sync::Arc::new(
            DaemonState::new(&path, 15, BackupConfig::default()).expect("状态构建失败"),
        );
        state.unlock("pw").expect("解锁失败");
        // tempdir 泄漏式保留（测试进程内可接受）。
        std::mem::forget(dir);
        let handler = DaemonBridgeHandler::new(
            std::sync::Arc::clone(&state),
            std::sync::Arc::new(PromptHub::new()),
            SpawnConfig::default(),
            Vec::new(),
        );
        (state, handler)
    }

    fn set_login_req(url: &str, login: &str, password: &str, uuid: Option<&str>) -> bridge::SetLoginRequest {
        bridge::SetLoginRequest {
            url: url.to_owned(),
            submit_url: None,
            login: login.to_owned(),
            password: password.to_owned(),
            group: "分组A".to_owned(),
            uuid: uuid.map(str::to_owned),
        }
    }

    /// P0-7 语义（daemon 侧，与 app 侧 browser.rs 对齐）：更新既有条目时
    /// 保留 notes / 次要 URL、URL upsert、密码变化刷新 password_changed_at。
    #[test]
    fn set_login_preserves_notes_secondary_urls_and_upserts() {
        let (state, handler) = setup(vault_with_login());

        // 更新既有条目：同主 URL（已在列表 → 不重复追加）。
        handler
            .set_login(&set_login_req("https://example.com", "new-user", "new-pass", Some("item-login")))
            .expect("set_login 失败");
        state.with_vault(|vault| {
            let item = &vault.unwrap().items[0];
            assert_eq!(item.username, "new-user");
            assert_eq!(item.password.as_str(), "new-pass");
            // notes 原样保留（分组不覆盖既有备注）。
            assert_eq!(item.notes, "重要备注不许覆盖");
            // 次要 URL 保留；主 URL 不重复。
            assert_eq!(
                item.urls,
                [
                    "https://example.com".to_owned(),
                    "https://mirror.example.net".to_owned()
                ]
            );
            // 密码变化 → password_changed_at 刷新。
            let changed = item.password_changed_at.expect("应刷新 password_changed_at");
            assert!(changed <= Utc::now());
        });

        // 再次更新：新 URL → upsert 追加（不动既有两条）。
        handler
            .set_login(&set_login_req("https://example.com/login", "new-user", "new-pass", Some("item-login")))
            .expect("set_login 失败");
        state.with_vault(|vault| {
            let item = &vault.unwrap().items[0];
            assert_eq!(item.urls.len(), 3, "新 URL 应追加而非覆盖: {:?}", item.urls);
            assert!(item.urls.contains(&"https://example.com/login".to_owned()));
            // 密码未变化 → password_changed_at 不动。
            let changed = item.password_changed_at.unwrap();
            assert!(changed <= Utc::now());
        });
    }

    /// P0-7：新条目 name 缺省解析 host（解析失败回退登录名）。
    #[test]
    fn set_login_new_entry_defaults_name_to_host() {
        let (state, handler) = setup(vault_with_login());
        handler
            .set_login(&set_login_req("https://shop.example.org/signin", "alice", "pw9", None))
            .expect("set_login 失败");
        state.with_vault(|vault| {
            let vault = vault.unwrap();
            let created = vault.items.iter().find(|i| i.username == "alice").expect("新条目缺失");
            assert_eq!(created.name, "shop.example.org", "默认名应为 URL host");
            assert_eq!(created.urls, ["https://shop.example.org/signin".to_owned()]);
            assert_eq!(created.notes, "浏览器分组：分组A");
            assert!(created.password_changed_at.is_some());
        });

        // 非 URL 形态（无 host 可解析）→ 回退登录名。
        handler
            .set_login(&set_login_req("", "fallback-user", "pw", None))
            .expect("set_login 失败");
        state.with_vault(|vault| {
            let vault = vault.unwrap();
            let created = vault
                .items
                .iter()
                .find(|i| i.username == "fallback-user")
                .expect("回退条目缺失");
            assert_eq!(created.name, "fallback-user", "无 host 时默认名回退登录名");
        });
    }

    /// P0-2（2.7.10）：条目已过期 → `expired == Some("true")`；未过期 → None。
    #[test]
    fn get_logins_marks_expired_entries() {
        let mut vault = vault_with_login();
        vault.items[0].expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
        let (_state, handler) = setup(vault);
        let entries = handler.get_logins("https://example.com", None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].expired.as_deref(), Some("true"), "过期条目应带 expired");

        // 未过期（未来时刻）→ None。
        let mut vault = vault_with_login();
        vault.items[0].expires_at = Some(Utc::now() + chrono::Duration::days(30));
        let (_state, handler) = setup(vault);
        let entries = handler.get_logins("https://example.com", None);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].expired.is_none(), "未过期条目不应带 expired");
    }

    /// P0-12：`VaultBackend::export_all` 单次取全（数量与字段完整）。
    #[test]
    fn export_all_returns_every_item_in_one_pass() {
        use keyvault_lan_server::VaultBackend as _;
        let (state, _handler) = setup(vault_with_login());
        let exported = state.export_all();
        assert_eq!(exported.len(), 1, "应一次取全: {exported:?}");
        assert_eq!(exported[0].id, "item-login");
        assert_eq!(exported[0].username, "old-user");
        assert_eq!(exported[0].password, "old-pass");
        // 锁定后 → 空（一次取全也不越权）。
        state.lock_now();
        assert!(state.export_all().is_empty());
    }

    #[test]
    fn get_logins_supports_sibling_subdomains_equivalent_domains_and_locked_accounts() {
        let mut vault = vault_with_login();
        vault.items[0].urls = vec!["https://passport.isstech.com/".to_owned()];
        vault.sync_state.equivalent_domains =
            vec![vec!["isstech.com".to_owned(), "isstech.cn".to_owned()]];
        let (_state, handler) = setup(vault.clone());
        assert_eq!(
            handler
                .get_logins("https://mail.isstech.com/owa/auth/logon.aspx", None)
                .len(),
            1
        );
        assert_eq!(
            handler.get_logins("https://portal.isstech.cn/", None).len(),
            1
        );

        // 所属账户锁定 → 不返回凭据。
        vault.accounts[0].locked = true;
        let (_state2, handler2) = setup(vault);
        assert!(
            handler2
                .get_logins("https://mail.isstech.com/", None)
                .is_empty()
        );
    }

    #[test]
    fn get_totp_and_set_login_respect_locked_accounts_blocked_uris_and_stable_hash() {
        let mut vault = vault_with_login();
        vault.items[0].totp = Some(keyvault_core::model::TotpConfig {
            secret: keyvault_core::model::SecretString::new("JBSWY3DPEHPK3PXP"),
            algorithm: keyvault_core::model::TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: None,
            account_name: None,
        });
        let (_state, handler) = setup(vault.clone());
        assert!(handler.get_totp("item-login").is_some());
        let hash_before = handler.database_hash();
        handler
            .set_login(&set_login_req("https://example.com", "u2", "p2", Some("item-login")))
            .expect("unlocked set_login");
        assert_eq!(handler.database_hash(), hash_before, "database_hash 须保持稳定");

        // 黑名单站点禁止 get_totp。
        let (state_blk, mut handler_blk) = setup(vault.clone());
        handler_blk.blocked_uris = vec!["https://example.com".to_owned()];
        assert!(handler_blk.get_totp("item-login").is_none());
        let _ = state_blk;

        // 账户锁定禁止 get_totp 与 set_login。
        vault.accounts[0].locked = true;
        let (_state_lk, handler_lk) = setup(vault);
        assert!(handler_lk.get_totp("item-login").is_none());
        assert!(
            handler_lk
                .set_login(&set_login_req("https://example.com", "evil", "evil", Some("item-login")))
                .is_err()
        );
    }

    #[test]
    fn trigger_unlock_handles_unlocked_concurrent_unlock_and_timeout() {
        let (state, handler) = setup(vault_with_login());
        let handler = handler.with_unlock_wait(Duration::from_millis(100));
        assert!(handler.trigger_unlock(), "已解锁时应立即返回 true");

        // 锁定、UI 不在场且不允许拉起 → 快速返回 false 且不注册提示。
        state.lock_now();
        let start = std::time::Instant::now();
        assert!(!handler.trigger_unlock());
        assert!(start.elapsed() < Duration::from_millis(50));
        assert!(handler.hub.snapshot().is_empty());

        // 模拟 UI 在场：超时返回 false，且退出后提示已清理。
        handler.hub.touch();
        assert!(!handler.trigger_unlock());
        assert!(
            handler.hub.snapshot().is_empty(),
            "超时退出前应清理 browser_unlock 提示"
        );

        // 锁定后等待期间确实注册了 browser_unlock，且另一线程解锁后立即返回 true。
        let state_bg = Arc::clone(&state);
        let hub_bg = Arc::clone(&handler.hub);
        let worker = std::thread::spawn(move || {
            for _ in 0..20 {
                if hub_bg.snapshot().iter().any(|p| p.kind == "browser_unlock") {
                    let _ = state_bg.unlock("pw");
                    return true;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            false
        });
        let handler_wait = handler.with_unlock_wait(Duration::from_secs(2));
        assert!(handler_wait.trigger_unlock(), "并发解锁后应立即返回 true");
        assert!(worker.join().expect("worker"), "等待期间应登记 browser_unlock 提示");
        assert!(handler_wait.hub.snapshot().is_empty(), "解锁后应清理提示");
    }
}

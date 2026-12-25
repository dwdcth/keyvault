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

/// 浏览器配对审批等待上限（与桌面侧一致）。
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
        }
    }
}

impl SessionHandler for DaemonBridgeHandler {
    fn locked(&self) -> bool {
        self.state.locked()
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
            // matcher 内部已按条目级 url_match 模式（Wave 4 六模式）匹配并排除回收站。
            vault
                .items
                .iter()
                .filter(|item| bridge::matcher::item_matches(item, url, submit_url))
                .map(|item| {
                    let group = vault
                        .folder_name(item.folder_id.as_deref())
                        .unwrap_or_default()
                        .to_owned();
                    LoginEntry {
                        login: item.username.clone(),
                        password: item.password.as_str().to_owned(),
                        name: item.name.clone(),
                        uuid: item.id.clone(),
                        group,
                        string_fields: item
                            .fields
                            .iter()
                            .map(|f| bridge::protocol::StringField {
                                key: f.label.clone(),
                                value: f.value.as_str().to_owned(),
                            })
                            .collect(),
                    }
                })
                .collect()
        })
    }

    fn get_totp(&self, uuid: &str) -> Option<String> {
        self.state.totp_info(uuid).map(|t| t.code)
    }

    fn generate_password(&self) -> String {
        let opts = keyvault_core::generator::PasswordOptions::default();
        keyvault_core::generator::generate_password(&opts).unwrap_or_default()
    }

    fn set_login(&self, req: &SetLoginRequest) -> Result<(), String> {
        self.state.set_login(req)
    }

    fn lock(&self) {
        self.state.lock_now();
    }
}

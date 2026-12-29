//! Linux Freedesktop Secret Service Provider（`org.freedesktop.secrets`）。
//!
//! - **纯 Rust**：基于 `zbus 5.19.0`（无 `libdbus` / 无 `libsecret` C 依赖）；
//! - **零明文落盘**：直接复用 `Arc<DaemonState>` 内存中的已解锁保险库，锁定态下
//!   查询返回空、读写返回锁定错误，绝不在 `.kvlt` 之外落盘明文；
//! - **优雅降级**：无会话 D-Bus 或总线名已被占用时仅打印告警并退出监听线程，
//!   绝不崩溃 `keyvaultd`；非 Linux 平台提供无操作存根。

#[cfg(any(target_os = "linux", test))]
use std::collections::HashMap;
use std::sync::Arc;

#[cfg(any(target_os = "linux", test))]
use keyvault_browser_bridge::SetLoginRequest;
#[cfg(any(target_os = "linux", test))]
use keyvault_core::model::VaultItem;

use crate::state::DaemonState;

/// D-Bus 服务名。
pub const SERVICE_NAME: &str = "org.freedesktop.secrets";
/// Secret Service 主对象路径。
pub const SERVICE_PATH: &str = "/org/freedesktop/secrets";
/// 默认集合对象路径。
pub const DEFAULT_COLLECTION_PATH: &str = "/org/freedesktop/secrets/collection/default";

#[cfg(target_os = "linux")]
const SESSION_PREFIX: &str = "/org/freedesktop/secrets/session/";
#[cfg(any(target_os = "linux", test))]
const ITEM_PREFIX: &str = "/org/freedesktop/secrets/collection/default/i_";
#[cfg(target_os = "linux")]
const ROOT_PATH: &str = "/";
#[cfg(any(target_os = "linux", test))]
const CONTENT_TYPE_PLAIN: &str = "text/plain; charset=utf8";
#[cfg(target_os = "linux")]
const ALGORITHM_PLAIN: &str = "plain";
#[cfg(target_os = "linux")]
const SS_ITEM_LABEL: &str = "org.freedesktop.Secret.Item.Label";
#[cfg(target_os = "linux")]
const SS_ITEM_ATTRIBUTES: &str = "org.freedesktop.Secret.Item.Attributes";

/// Secret Service D-Bus `Secret` 结构体线形态：`(session, parameters, value, content_type)`。
pub type SecretWire<P> = (P, Vec<u8>, Vec<u8>, String);

/// Secret Service 后台监听句柄（调用 [`Self::stop`] 或 Drop 均可优雅停机）。
pub struct SecretServiceHandle {
    #[cfg(target_os = "linux")]
    stop_tx: tokio::sync::watch::Sender<bool>,
    #[cfg(target_os = "linux")]
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SecretServiceHandle {
    /// 通知 D-Bus 服务线程退出并等待其回收（幂等）。
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    pub fn stop(mut self) {
        #[cfg(target_os = "linux")]
        {
            let _ = self.stop_tx.send(true);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for SecretServiceHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

/// 在后台独立线程启动 `org.freedesktop.secrets` D-Bus Provider（非 Linux 为 no-op）。
pub fn spawn(state: Arc<DaemonState>) -> SecretServiceHandle {
    #[cfg(target_os = "linux")]
    {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let thread = std::thread::Builder::new()
            .name("keyvault-secret-service".to_owned())
            .spawn(move || zbus::block_on(linux::run_provider(state, stop_rx)));
        match thread {
            Ok(handle) => SecretServiceHandle { stop_tx, thread: Some(handle) },
            Err(e) => {
                eprintln!("[keyvaultd] Secret Service 线程创建失败（已忽略）：{e}");
                SecretServiceHandle { stop_tx, thread: None }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = state;
        SecretServiceHandle {}
    }
}

/// 将任意条目 ID 无损编码为合法 D-Bus 对象路径（仅 `[0-9a-f]`，避免连字符等非法字符）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn item_object_path(item_id: &str) -> String {
    format!("{ITEM_PREFIX}{}", hex::encode(item_id.as_bytes()))
}

/// 从条目对象路径解码原始条目 ID（前缀或十六进制无效 → `None`）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn decode_item_id(path: &str) -> Option<String> {
    let encoded = path.strip_prefix(ITEM_PREFIX).filter(|s| !s.is_empty())?;
    String::from_utf8(hex::decode(encoded).ok()?).ok()
}

/// 由保险库条目提取可检索的 D-Bus 属性表（跳过 `hidden` 自定义字段，避免敏感值明文暴露）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn item_attributes(item: &VaultItem) -> HashMap<String, String> {
    let mut attrs = HashMap::from([("keyvault:id".to_owned(), item.id.clone())]);
    if !item.name.is_empty() {
        attrs.insert("Title".to_owned(), item.name.clone());
    }
    if !item.username.is_empty() {
        attrs.insert("UserName".to_owned(), item.username.clone());
        attrs.insert("username".to_owned(), item.username.clone());
    }
    if let Some(url) = item.primary_url().filter(|u| !u.is_empty()) {
        attrs.insert("URL".to_owned(), url.to_owned());
        attrs.insert("url".to_owned(), url.to_owned());
    }
    for field in item.fields.iter().filter(|f| !f.hidden && !f.label.is_empty()) {
        attrs.insert(field.label.clone(), field.value.as_str().to_owned());
    }
    attrs
}

/// 属性精确子集匹配（空查询匹配全部存活条目）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn matches_attributes(
    item_attrs: &HashMap<String, String>,
    query: &HashMap<String, String>,
) -> bool {
    query.iter().all(|(k, expected)| item_attrs.get(k).is_some_and(|got| got == expected))
}

/// 构造 `Secret` 结构体线形态（`plain` 会话：`parameters` 为空）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn format_secret_wire<P>(session: P, plaintext: &[u8]) -> SecretWire<P> {
    (session, Vec::new(), plaintext.to_vec(), CONTENT_TYPE_PLAIN.to_owned())
}

/// 列出保险库中匹配属性查询的存活条目 ID（未解锁时恒返回空列表）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn matching_item_ids(
    state: &DaemonState,
    query: &HashMap<String, String>,
) -> Vec<String> {
    state.with_vault(|vault| {
        let Some(vault) = vault else { return Vec::new() };
        vault
            .items
            .iter()
            .filter(|i| !i.deleted && matches_attributes(&item_attributes(i), query))
            .map(|i| i.id.clone())
            .collect()
    })
}

/// 取单条存活条目的明文密码字节（未解锁 / 不存在 / 已删除 → `None`）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn secret_bytes_for_item(state: &DaemonState, item_id: &str) -> Option<Vec<u8>> {
    state.with_vault(|vault| {
        vault?
            .items
            .iter()
            .find(|i| !i.deleted && i.id == item_id)
            .map(|i| i.password.as_str().as_bytes().to_vec())
    })
}

/// 将 `CreateItem` 属性表映射到 `DaemonState::set_login` 请求（仅写回 `.kvlt`）。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn build_create_login_request(
    label: &str,
    attrs: &HashMap<String, String>,
    password: String,
    replace: bool,
    state: &DaemonState,
) -> SetLoginRequest {
    let pick = |keys: &[&str]| -> String {
        keys.iter()
            .find_map(|k| attrs.get(*k).map(|s| s.trim()).filter(|s| !s.is_empty()))
            .unwrap_or("")
            .to_owned()
    };
    let url = pick(&["url", "URL", "server"]);
    let login = pick(&["username", "UserName", "user", "account"]);
    let group = if !label.trim().is_empty() {
        label.trim().to_owned()
    } else {
        pick(&["service", "application", "Title"])
    };
    let uuid = replace.then(|| find_replace_target(state, attrs, &url, &login)).flatten();
    SetLoginRequest {
        url,
        submit_url: None,
        login,
        password,
        group,
        group_uuid: None,
        name: None,
        uuid,
    }
}

/// 定位 `replace == true` 时的待覆盖条目 ID。
#[cfg(any(target_os = "linux", test))]
fn find_replace_target(
    state: &DaemonState,
    attrs: &HashMap<String, String>,
    url: &str,
    login: &str,
) -> Option<String> {
    if !attrs.is_empty()
        && let Some(id) = matching_item_ids(state, attrs).into_iter().next()
    {
        return Some(id);
    }
    if url.is_empty() && login.is_empty() {
        return None;
    }
    state.with_vault(|vault| {
        vault?.items.iter().find_map(|item| {
            if item.deleted {
                return None;
            }
            let url_ok = url.is_empty() || item.urls.iter().any(|u| u == url);
            let login_ok = login.is_empty() || item.username == login;
            (url_ok && login_ok).then(|| item.id.clone())
        })
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Str};
    use zbus::{ObjectServer, fdo, interface};

    use super::*;

    struct SessionRegistry {
        next_id: AtomicU64,
        active: Mutex<HashSet<String>>,
    }

    impl SessionRegistry {
        fn new() -> Self {
            Self { next_id: AtomicU64::new(1), active: Mutex::new(HashSet::new()) }
        }
        fn open(&self) -> String {
            let path = format!("{SESSION_PREFIX}{}", self.next_id.fetch_add(1, Ordering::Relaxed));
            self.active.lock().unwrap_or_else(|e| e.into_inner()).insert(path.clone());
            path
        }
        fn contains(&self, path: &str) -> bool {
            self.active.lock().unwrap_or_else(|e| e.into_inner()).contains(path)
        }
        fn close(&self, path: &str) {
            self.active.lock().unwrap_or_else(|e| e.into_inner()).remove(path);
        }
    }

    fn root_path() -> OwnedObjectPath {
        OwnedObjectPath::from(ObjectPath::from_static_str_unchecked(ROOT_PATH))
    }

    fn default_collection_path() -> OwnedObjectPath {
        OwnedObjectPath::from(ObjectPath::from_static_str_unchecked(DEFAULT_COLLECTION_PATH))
    }

    fn check_session(sessions: &SessionRegistry, session: &OwnedObjectPath) -> fdo::Result<()> {
        if sessions.contains(session.as_str()) {
            Ok(())
        } else {
            Err(fdo::Error::InvalidArgs("无效或已关闭的会话".to_owned()))
        }
    }

    fn lock_targets_vault(objects: &[OwnedObjectPath]) -> bool {
        objects.iter().any(|p| {
            let s = p.as_str();
            s == SERVICE_PATH || s == DEFAULT_COLLECTION_PATH || s.starts_with(ITEM_PREFIX)
        })
    }

    /// 懒注册条目对象到 ObjectServer（若已存在则 `at()` 返回 `Ok(false)` 无副作用）。
    async fn ensure_items_registered(
        object_server: &ObjectServer,
        state: &Arc<DaemonState>,
        sessions: &Arc<SessionRegistry>,
        item_ids: &[String],
    ) -> fdo::Result<Vec<OwnedObjectPath>> {
        let mut paths = Vec::with_capacity(item_ids.len());
        for item_id in item_ids {
            let path_str = item_object_path(item_id);
            let obj_path = OwnedObjectPath::try_from(path_str.as_str())
                .map_err(|e| fdo::Error::Failed(format!("无效条目路径：{e}")))?;
            let iface = ItemInterface {
                item_id: item_id.clone(),
                state: Arc::clone(state),
                sessions: Arc::clone(sessions),
            };
            object_server
                .at(path_str.as_str(), iface)
                .await
                .map_err(|e| fdo::Error::Failed(format!("条目对象注册失败：{e}")))?;
            paths.push(obj_path);
        }
        Ok(paths)
    }

    pub(super) async fn run_provider(
        state: Arc<DaemonState>,
        mut stop_rx: tokio::sync::watch::Receiver<bool>,
    ) {
        let sessions = Arc::new(SessionRegistry::new());
        let service = ServiceInterface { state: Arc::clone(&state), sessions: Arc::clone(&sessions) };
        let collection = CollectionInterface { state, sessions };

        let builder = match zbus::connection::Builder::session() {
            Ok(b) => b,
            Err(e) => {
                eprintln!("[keyvaultd] 会话 D-Bus 不可用（已忽略 Secret Service）：{e}");
                return;
            }
        };
        let conn = match builder
            .serve_at(SERVICE_PATH, service)
            .and_then(|b| b.serve_at(DEFAULT_COLLECTION_PATH, collection))
            .and_then(|b| b.name(SERVICE_NAME))
        {
            Ok(ready) => match ready.build().await {
                Ok(conn) => conn,
                Err(e) => {
                    eprintln!("[keyvaultd] Secret Service 注册失败（已降级忽略）：{e}");
                    return;
                }
            },
            Err(e) => {
                eprintln!("[keyvaultd] Secret Service 对象构建失败（已降级忽略）：{e}");
                return;
            }
        };

        eprintln!("[keyvaultd] Secret Service 已就绪：{SERVICE_NAME}");
        while !*stop_rx.borrow_and_update() && stop_rx.changed().await.is_ok() {}
        drop(conn);
    }

    struct ServiceInterface {
        state: Arc<DaemonState>,
        sessions: Arc<SessionRegistry>,
    }

    #[interface(name = "org.freedesktop.Secret.Service")]
    impl ServiceInterface {
        #[zbus(out_args("output", "result"))]
        async fn open_session(
            &self,
            algorithm: &str,
            _input: OwnedValue,
            #[zbus(object_server)] object_server: &ObjectServer,
        ) -> fdo::Result<(OwnedValue, OwnedObjectPath)> {
            if algorithm != ALGORITHM_PLAIN {
                return Err(fdo::Error::NotSupported(format!("仅支持 plain 算法，不支持：{algorithm}")));
            }
            let path_str = self.sessions.open();
            let obj_path = OwnedObjectPath::try_from(path_str.as_str())
                .map_err(|e| fdo::Error::Failed(format!("无效会话路径：{e}")))?;
            let iface = SessionInterface { path: path_str.clone(), sessions: Arc::clone(&self.sessions) };
            object_server
                .at(path_str.as_str(), iface)
                .await
                .map_err(|e| fdo::Error::Failed(format!("会话注册失败：{e}")))?;
            Ok((OwnedValue::from(Str::from_static("")), obj_path))
        }

        #[zbus(out_args("unlocked", "locked"))]
        async fn search_items(
            &self,
            attributes: HashMap<String, String>,
            #[zbus(object_server)] object_server: &ObjectServer,
        ) -> fdo::Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>)> {
            if self.state.locked() {
                return Ok((Vec::new(), Vec::new()));
            }
            let ids = matching_item_ids(&self.state, &attributes);
            let paths = ensure_items_registered(object_server, &self.state, &self.sessions, &ids).await?;
            Ok((paths, Vec::new()))
        }

        fn get_secrets(
            &self,
            items: Vec<OwnedObjectPath>,
            session: OwnedObjectPath,
        ) -> fdo::Result<HashMap<OwnedObjectPath, SecretWire<OwnedObjectPath>>> {
            check_session(&self.sessions, &session)?;
            if self.state.locked() {
                return Ok(HashMap::new());
            }
            let mut out = HashMap::new();
            for path in items {
                if let Some(id) = decode_item_id(path.as_str())
                    && let Some(secret) = secret_bytes_for_item(&self.state, &id)
                {
                    out.insert(path, format_secret_wire(session.clone(), &secret));
                }
            }
            Ok(out)
        }

        fn read_alias(&self, name: &str) -> fdo::Result<OwnedObjectPath> {
            Ok(if name == "default" { default_collection_path() } else { root_path() })
        }

        #[zbus(out_args("unlocked", "prompt"))]
        fn unlock(&self, objects: Vec<OwnedObjectPath>) -> fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
            // 不绕过主密码：锁定态返回空列表，已解锁态回显对象。
            Ok((if self.state.locked() { Vec::new() } else { objects }, root_path()))
        }

        #[zbus(out_args("locked", "prompt"))]
        fn lock(&self, objects: Vec<OwnedObjectPath>) -> fdo::Result<(Vec<OwnedObjectPath>, OwnedObjectPath)> {
            if lock_targets_vault(&objects) {
                self.state.lock_now();
                Ok((objects, root_path()))
            } else {
                Ok((Vec::new(), root_path()))
            }
        }

        #[zbus(property)]
        fn collections(&self) -> Vec<OwnedObjectPath> {
            vec![default_collection_path()]
        }
    }

    struct CollectionInterface {
        state: Arc<DaemonState>,
        sessions: Arc<SessionRegistry>,
    }

    #[interface(name = "org.freedesktop.Secret.Collection")]
    impl CollectionInterface {
        #[zbus(property)]
        fn label(&self) -> String { "KeyVault".to_owned() }

        #[zbus(property)]
        fn locked(&self) -> bool { self.state.locked() }

        #[zbus(property)]
        fn items(&self) -> Vec<OwnedObjectPath> {
            if self.state.locked() {
                return Vec::new();
            }
            matching_item_ids(&self.state, &HashMap::new())
                .into_iter()
                .filter_map(|id| OwnedObjectPath::try_from(item_object_path(&id)).ok())
                .collect()
        }

        async fn search_items(
            &self,
            attributes: HashMap<String, String>,
            #[zbus(object_server)] object_server: &ObjectServer,
        ) -> fdo::Result<Vec<OwnedObjectPath>> {
            if self.state.locked() {
                return Ok(Vec::new());
            }
            let ids = matching_item_ids(&self.state, &attributes);
            ensure_items_registered(object_server, &self.state, &self.sessions, &ids).await
        }

        #[zbus(out_args("item", "prompt"))]
        async fn create_item(
            &self,
            properties: HashMap<String, OwnedValue>,
            secret: SecretWire<OwnedObjectPath>,
            replace: bool,
            #[zbus(object_server)] object_server: &ObjectServer,
        ) -> fdo::Result<(OwnedObjectPath, OwnedObjectPath)> {
            let (session, _params, value, _content_type) = secret;
            check_session(&self.sessions, &session)?;
            if self.state.locked() {
                return Err(fdo::Error::AccessDenied("保险库已锁定".to_owned()));
            }
            let password = String::from_utf8(value)
                .map_err(|_| fdo::Error::InvalidArgs("密钥载荷必须为 UTF-8 文本".to_owned()))?;
            let label = properties.get(SS_ITEM_LABEL).and_then(|v| <&str>::try_from(v).ok()).unwrap_or("");
            let attrs = properties
                .get(SS_ITEM_ATTRIBUTES)
                .cloned()
                .and_then(|v| HashMap::<String, String>::try_from(v).ok())
                .unwrap_or_default();

            let req = build_create_login_request(label, &attrs, password, replace, &self.state);
            let target_hint = req.uuid.clone();
            let (login_m, url_m, pw_m) = (req.login.clone(), req.url.clone(), req.password.clone());
            self.state.set_login(&req).map_err(fdo::Error::Failed)?;

            let item_id = target_hint
                .or_else(|| {
                    self.state.with_vault(|vault| {
                        vault?.items.iter().rev().find_map(|item| {
                            let url_ok = url_m.is_empty() || item.urls.iter().any(|u| u == &url_m);
                            (!item.deleted && item.username == login_m && item.password.as_str() == pw_m && url_ok)
                                .then(|| item.id.clone())
                        })
                    })
                })
                .ok_or_else(|| fdo::Error::Failed("写入后未能定位条目".to_owned()))?;

            let obj_path = ensure_items_registered(
                object_server,
                &self.state,
                &self.sessions,
                std::slice::from_ref(&item_id),
            )
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| fdo::Error::Failed("条目对象注册失败".to_owned()))?;
            Ok((obj_path, root_path()))
        }
    }

    struct SessionInterface {
        path: String,
        sessions: Arc<SessionRegistry>,
    }

    #[interface(name = "org.freedesktop.Secret.Session")]
    impl SessionInterface {
        async fn close(&self, #[zbus(object_server)] object_server: &ObjectServer) -> fdo::Result<()> {
            self.sessions.close(&self.path);
            let _ = object_server.remove::<SessionInterface, _>(self.path.as_str()).await;
            Ok(())
        }
    }

    struct ItemInterface {
        item_id: String,
        state: Arc<DaemonState>,
        sessions: Arc<SessionRegistry>,
    }

    impl ItemInterface {
        fn with_item<R>(&self, f: impl FnOnce(&VaultItem) -> R) -> Option<R> {
            self.state.with_vault(|v| v?.items.iter().find(|i| !i.deleted && i.id == self.item_id).map(f))
        }
    }

    #[interface(name = "org.freedesktop.Secret.Item")]
    impl ItemInterface {
        #[zbus(property)]
        fn label(&self) -> String { self.with_item(|i| i.name.clone()).unwrap_or_default() }

        #[zbus(property)]
        fn attributes(&self) -> HashMap<String, String> { self.with_item(item_attributes).unwrap_or_default() }

        #[zbus(property)]
        fn locked(&self) -> bool { self.state.locked() }

        fn get_secret(&self, session: OwnedObjectPath) -> fdo::Result<SecretWire<OwnedObjectPath>> {
            check_session(&self.sessions, &session)?;
            if self.state.locked() {
                return Err(fdo::Error::AccessDenied("保险库已锁定".to_owned()));
            }
            let secret = secret_bytes_for_item(&self.state, &self.item_id)
                .ok_or_else(|| fdo::Error::UnknownObject("条目不存在".to_owned()))?;
            Ok(format_secret_wire(session, &secret))
        }

        fn delete(&self) -> fdo::Result<OwnedObjectPath> {
            if self.state.locked() {
                return Err(fdo::Error::AccessDenied("保险库已锁定".to_owned()));
            }
            Err(fdo::Error::NotSupported("请通过 KeyVault 客户端删除条目".to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use keyvault_core::config::BackupConfig;
    use keyvault_core::model::{Account, AccountKind, CustomField, ItemKind, SecretString, Vault};
    use keyvault_core::store;

    fn sample_item(id: &str, name: &str, user: &str, url: &str, pw: &str) -> VaultItem {
        let now = Utc::now();
        VaultItem {
            id: id.to_owned(),
            account_id: "acct-local".to_owned(),
            name: name.to_owned(),
            username: user.to_owned(),
            password: SecretString::new(pw),
            urls: vec![url.to_owned()],
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: vec![
                CustomField { label: "application".to_owned(), value: SecretString::new("cli"), hidden: false, kind: Default::default() },
                CustomField { label: "api_token".to_owned(), value: SecretString::new("never-expose"), hidden: true, kind: Default::default() },
            ],
            attachments: Vec::new(),
            kind: ItemKind::Login(Default::default()),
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

    fn temp_state_with(items: Vec<VaultItem>) -> (tempfile::TempDir, DaemonState) {
        let dir = tempfile::tempdir().expect("tempdir 失败");
        let path = dir.path().join("ss-test.kvlt");
        let now = Utc::now();
        let vault = Vault {
            accounts: vec![Account {
                id: "acct-local".to_owned(),
                label: "本地".to_owned(),
                kind: AccountKind::Local,
                color_seed: 1,
                locked: false,
                created_at: now,
                updated_at: now,
                last_sync_at: None,
            }],
            items,
            ..Vault::default()
        };
        store::create(&path, "pw", &vault).expect("建库失败");
        let state = DaemonState::new(&path, 15, BackupConfig::default()).expect("状态构建失败");
        (dir, state)
    }

    #[test]
    fn item_path_roundtrip_and_validation() {
        let id = "550e8400-e29b-41d4-a716-446655440000";
        let path = item_object_path(id);
        assert!(path.starts_with(ITEM_PREFIX));
        assert!(path.strip_prefix(DEFAULT_COLLECTION_PATH).unwrap().chars().all(|c| c == '/' || c.is_ascii_alphanumeric() || c == '_'));
        assert_eq!(decode_item_id(&path).as_deref(), Some(id));
        assert!(decode_item_id("/wrong/prefix/i_6162").is_none());
        assert!(decode_item_id(ITEM_PREFIX).is_none());
        assert!(decode_item_id(&format!("{ITEM_PREFIX}zz")).is_none());
    }

    #[test]
    fn attribute_matching_and_hidden_field_exclusion() {
        let item = sample_item("id-1", "GitHub", "banshan", "https://github.com", "pw-1");
        let attrs = item_attributes(&item);
        assert_eq!(attrs.get("keyvault:id").map(String::as_str), Some("id-1"));
        assert_eq!(attrs.get("username").map(String::as_str), Some("banshan"));
        assert_eq!(attrs.get("URL").map(String::as_str), Some("https://github.com"));
        assert_eq!(attrs.get("application").map(String::as_str), Some("cli"));
        assert!(!attrs.contains_key("api_token"), "hidden 字段绝不暴露为属性");
        assert!(matches_attributes(&attrs, &HashMap::new()));
        let hit = HashMap::from([("username".to_owned(), "banshan".to_owned()), ("application".to_owned(), "cli".to_owned())]);
        assert!(matches_attributes(&attrs, &hit));
        assert!(!matches_attributes(&attrs, &HashMap::from([("username".to_owned(), "other".to_owned())])));
    }

    #[test]
    fn secret_wire_format_plain_session() {
        let wire = format_secret_wire("/org/freedesktop/secrets/session/1", b"hunter2");
        assert_eq!(wire.0, "/org/freedesktop/secrets/session/1");
        assert!(wire.1.is_empty());
        assert_eq!(wire.2, b"hunter2");
        assert_eq!(wire.3, CONTENT_TYPE_PLAIN);
    }

    #[test]
    fn lock_state_gates_search_and_secret_access() {
        let mut deleted = sample_item("id-del", "Deleted", "u", "https://del.example", "gone");
        deleted.deleted = true;
        let (_dir, state) = temp_state_with(vec![sample_item("id-1", "GitHub", "alice", "https://github.com", "secret-1"), deleted]);
        let query = HashMap::from([("username".to_owned(), "alice".to_owned())]);
        assert!(matching_item_ids(&state, &query).is_empty());
        assert!(secret_bytes_for_item(&state, "id-1").is_none());
        state.unlock("pw").expect("解锁失败");
        assert_eq!(matching_item_ids(&state, &query), vec!["id-1".to_owned()]);
        assert_eq!(secret_bytes_for_item(&state, "id-1").as_deref(), Some(&b"secret-1"[..]));
        assert!(secret_bytes_for_item(&state, "id-del").is_none());
        state.lock_now();
        assert!(matching_item_ids(&state, &HashMap::new()).is_empty());
        assert!(secret_bytes_for_item(&state, "id-1").is_none());
    }

    #[test]
    fn create_login_request_replace_resolves_existing_item() {
        let (_dir, state) = temp_state_with(vec![sample_item("id-existing", "Site", "bob", "https://site.example", "old-pw")]);
        state.unlock("pw").expect("解锁失败");
        let attrs = HashMap::from([("url".to_owned(), "https://site.example".to_owned()), ("username".to_owned(), "bob".to_owned())]);
        assert!(build_create_login_request("Site", &attrs, "new-pw".to_owned(), false, &state).uuid.is_none());
        assert_eq!(build_create_login_request("Site", &attrs, "new-pw".to_owned(), true, &state).uuid.as_deref(), Some("id-existing"));
    }
}

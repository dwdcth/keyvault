//! daemon 核心状态：保险库锁定 / 解锁、主密码驻留（`SecretString`，Drop 擦除）、
//! 自动锁定计时、上次备份时刻与 LAN 服务句柄，全部收敛在一把互斥锁后面。
//!
//! 纪律：
//! - 每次 `unlock` / `save_vault`（Argon2id KDF 路径）完成后 [`crate::trim_heap`]；
//! - 解锁 / 锁定后刷新 SSH Agent 密钥快照（重建 / 清空）；
//! - 未解锁时 `list` 返回空、`get` / `totp` 返回 `None`（不报错，协议契约）。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use keyvault_core::backup;
use keyvault_core::config::BackupConfig;
use keyvault_core::model::{SecretString, Vault, VaultItem};
use keyvault_core::{search, store, totp};
use keyvault_lan_server::{
    GenerateParams, ItemDetail, ItemSummary, LanStartup, PairingCode, TotpNow, VaultBackend,
};
use keyvault_ssh_agent::KeySnapshot;

use crate::proto;
use crate::ssh_host::collect_ssh_entries;

/// 锁守卫（中毒互斥不阻断服务）。
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// daemon 全局状态（`Arc` 共享给 IPC / 浏览器桥接 / SSH Agent / LAN 后端）。
pub struct DaemonState {
    inner: Mutex<Inner>,
    /// SSH Agent 服务侧密钥快照（锁定清空 / 解锁重建；与服务线程共享）。
    pub ssh_snapshot: KeySnapshot,
}

struct Inner {
    vault_path: PathBuf,
    vault_file: store::VaultFile,
    vault: Option<Vault>,
    /// 缓存的主密钥（Wave 8 P0-7：`MasterKey` Clone + ZeroizeOnDrop，
    /// Debug 遮蔽；解锁时派生一次，写回走 `relock_with_key` 免二次 Argon2id，
    /// 锁定时随 Drop 擦除）。
    master_key: Option<keyvault_core::crypto::MasterKey>,
    auto_lock_minutes: u32,
    auto_lock_deadline: Option<Instant>,
    backup: BackupConfig,
    last_backup: Option<DateTime<Utc>>,
    lan: Option<LanStartup>,
    lan_code: Option<PairingCode>,
}

impl DaemonState {
    /// 打开保险库文件（仅解析头部，不解密）；失败即 daemon 无法服务。
    pub fn new(
        vault_path: &Path,
        auto_lock_minutes: u32,
        backup: BackupConfig,
    ) -> Result<Self, String> {
        let mut vault_file = store::open(vault_path)
            .map_err(|e| format!("保险库文件打开失败（{}）：{e}", vault_path.display()))?;
        vault_file.drop_ciphertext();
        Ok(Self {
            inner: Mutex::new(Inner {
                vault_path: vault_path.to_path_buf(),
                vault_file,
                vault: None,
                master_key: None,
                auto_lock_minutes,
                auto_lock_deadline: None,
                backup,
                last_backup: None,
                lan: None,
                lan_code: None,
            }),
            ssh_snapshot: Arc::new(std::sync::RwLock::new(Vec::new())),
        })
    }

    /// 保险库文件路径（`status` 载荷回填）。
    pub fn vault_path(&self) -> PathBuf {
        lock(&self.inner).vault_path.clone()
    }

    /// 保险库是否锁定。
    pub fn locked(&self) -> bool {
        lock(&self.inner).vault.is_none()
    }

    /// 非回收站条目数（锁定 → 0）。
    pub fn item_count(&self) -> usize {
        lock(&self.inner).vault.as_ref().map_or(0, Vault::alive_count)
    }

    /// 配置的自动锁定分钟数（0 = 关闭）。
    pub fn auto_lock_minutes(&self) -> u32 {
        lock(&self.inner).auto_lock_minutes
    }

    /// 以主密码解锁（Argon2id KDF 只跑一次：派生 `MasterKey` →
    /// `unlock_with_key` 解密 → 缓存密钥供后续 `relock_with_key` 写回；
    /// KDF 后 `trim_heap`；错误密码透传 `BadPassword` 文案）。
    pub fn unlock(&self, password: &str) -> Result<(), String> {
        {
            let mut guard = lock(&self.inner);
            if guard.vault.is_some() {
                return Err("保险库已解锁".to_owned());
            }
            let mut fresh = store::open(&guard.vault_path)
                .map_err(|e| format!("保险库文件打开失败：{e}"))?;
            let key = keyvault_core::crypto::MasterKey::derive(
                password,
                &fresh.salt,
                &fresh.kdf,
            )
            .map_err(|e| e.to_string())?;
            let vault = fresh.unlock_with_key(&key).map_err(|e| e.to_string())?;
            fresh.drop_ciphertext();
            guard.vault_file = fresh;
            guard.vault = Some(vault);
            guard.master_key = Some(key);
        }
        self.refresh_ssh_snapshot();
        self.refresh_activity();
        crate::trim_heap();
        Ok(())
    }

    /// 立即锁定：丢弃明文保险库、密文缓存与主密钥（`MasterKey` Drop 自动 zeroize），并归还 heap arena。
    pub fn lock_now(&self) {
        {
            let mut guard = lock(&self.inner);
            guard.vault = None;
            guard.master_key = None;
            guard.auto_lock_deadline = None;
            guard.vault_file.drop_ciphertext();
        }
        self.refresh_ssh_snapshot();
        crate::trim_heap();
    }

    /// 刷新活动计时（任何 IPC 请求调用；解锁态且分钟数 > 0 才排期）。
    pub fn refresh_activity(&self) {
        let mut guard = lock(&self.inner);
        if guard.vault.is_some() && guard.auto_lock_minutes > 0 {
            let secs = u64::from(guard.auto_lock_minutes) * 60;
            guard.auto_lock_deadline = Some(Instant::now() + Duration::from_secs(secs));
        }
    }

    /// 到点锁定（1 秒心跳调用）。
    pub fn lock_if_due(&self) {
        let due = {
            let guard = lock(&self.inner);
            guard.auto_lock_deadline.is_some_and(|d| Instant::now() >= d)
        };
        if due {
            self.lock_now();
        }
    }

    /// 重新加密写回保险库（Wave 8 P0-7：走缓存的 `MasterKey` +
    /// `relock_with_key`，免二次 Argon2id；写回后重开文件句柄）。
    pub fn save_vault(&self) -> Result<(), String> {
        {
            let mut guard = lock(&self.inner);
            let vault = guard.vault.as_ref().ok_or("保险库未解锁")?;
            let key = guard.master_key.as_ref().ok_or("缺少缓存主密钥，无法保存")?;
            guard
                .vault_file
                .relock_with_key(vault, key)
                .map_err(|e| format!("保险库保存失败：{e}"))?;
            guard.vault_file = store::open(&guard.vault_path)
                .map_err(|e| format!("保险库保存后重开失败：{e}"))?;
            guard.vault_file.drop_ciphertext();
        }
        crate::trim_heap();
        Ok(())
    }

    /// 搜索条目摘要（未解锁 → 空；回收站排除）。
    pub fn list(&self, query: &str, limit: usize) -> Vec<proto::ListItem> {
        let guard = lock(&self.inner);
        let Some(vault) = &guard.vault else {
            return Vec::new();
        };
        let filter = search::SearchFilter { query: query.to_owned(), ..Default::default() };
        search::filter_items(&vault.items, &filter)
            .into_iter()
            .take(limit)
            .map(|item| proto::ListItem {
                id: item.id.clone(),
                name: item.name.clone(),
                username: item.username.clone(),
                urls: item.urls.clone(),
                has_totp: item.has_totp(),
                favorite: item.favorite,
            })
            .collect()
    }

    /// 条目完整详情（未解锁 / 不存在 / 回收站 → `None`）。
    pub fn get(&self, id: &str) -> Option<proto::GetItem> {
        let guard = lock(&self.inner);
        let item = guard
            .vault
            .as_ref()?
            .items
            .iter()
            .find(|i| i.id == id && !i.deleted)?;
        Some(to_get_item(item))
    }

    /// 条目当前 TOTP（未解锁 / 不存在 / 无配置 → `None`）。
    pub fn totp_info(&self, id: &str) -> Option<proto::TotpInfo> {
        let guard = lock(&self.inner);
        let item = guard.vault.as_ref()?.items.iter().find(|i| i.id == id && !i.deleted)?;
        let config = item.totp.as_ref()?;
        let now = unix_now();
        Some(proto::TotpInfo {
            code: totp::code(config, now),
            remaining_secs: totp::remaining_secs(config, now),
        })
    }

    /// 强密码生成（不落库；不要求解锁）。
    pub fn generate(&self, params: &GenerateParams) -> Result<String, String> {
        let opts = keyvault_core::generator::PasswordOptions {
            length: params.length,
            upper: params.upper,
            lower: params.lower,
            digits: params.digits,
            symbols: params.symbols,
            exclude_ambiguous: params.exclude_ambiguous,
        };
        keyvault_core::generator::generate_password(&opts).map_err(|e| e.to_string())
    }

    /// 数据库稳定标识：保险库文件路径 SHA-256 hex（与 app 侧完全一致；锁定 → 空串）。
    pub fn database_hash(&self) -> String {
        let guard = lock(&self.inner);
        if guard.vault.is_none() {
            return String::new();
        }
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(
            guard.vault_path.as_os_str().as_encoded_bytes(),
        ))
    }

    /// 浏览器保存 / 更新登录条目（Wave 8 P0-7 语义）：
    ///
    /// - **更新既有条目**：改 username / password；URL **upsert**（`req.url`
    ///   不在既有 URL 列表才追加，次要 URL 全保留）；**notes 原样保留**；
    ///   密码变化时刷新 `password_changed_at` + `updated_at`，并 `mark_dirty`；
    /// - **新建条目**：`name` 缺省取 URL 解析出的 host（回退登录名）；
    ///   非空分组写入 notes；URL 非空才建列表；`password_changed_at` 置 now；
    /// - 最后 `save_vault` 持久化。
    pub fn set_login(&self, req: &keyvault_browser_bridge::SetLoginRequest) -> Result<(), String> {
        {
            let mut guard = lock(&self.inner);
            let vault = guard.vault.as_mut().ok_or("保险库未解锁")?;
            let account_id = vault
                .primary_account()
                .map(|a| a.id.clone())
                .ok_or("缺少本地账户，无法保存浏览器凭据")?;
            let dirty_target: Option<String> = match &req.uuid {
                Some(uuid) => {
                    let Some(acc_id) = vault.item(uuid).map(|i| i.account_id.clone()) else {
                        return Err(format!("条目不存在：{uuid}"));
                    };
                    if vault.accounts.iter().any(|a| a.id == acc_id && a.locked) {
                        return Err("所属账户已锁定，无法修改条目".to_owned());
                    }
                    let Some(item) = vault.item_mut(uuid) else {
                        return Err(format!("条目不存在：{uuid}"));
                    };
                    let now = Utc::now();
                    item.username = req.login.clone();
                    if item.password.as_str() != req.password {
                        item.password = SecretString::new(&req.password);
                        item.password_changed_at = Some(now);
                    }
                    // URL upsert：主 URL 已在列表则不动，否则追加；
                    // 既有次要 URL 与 notes 原样保留。
                    if !req.url.is_empty() && !item.urls.iter().any(|u| u == &req.url) {
                        item.urls.push(req.url.clone());
                    }
                    item.updated_at = now;
                    Some(uuid.clone())
                }
                None => {
                    if vault.accounts.iter().any(|a| a.id == account_id && a.locked) {
                        return Err("账户已锁定，无法保存浏览器凭据".to_owned());
                    }
                    let now = Utc::now();
                    let notes = if req.group.is_empty() {
                        String::new()
                    } else {
                        format!("浏览器分组：{}", req.group)
                    };
                    let urls = if req.url.is_empty() { Vec::new() } else { vec![req.url.clone()] };
                    vault.items.push(VaultItem {
                        id: Vault::new_uuid(),
                        account_id,
                        // 新条目默认名：URL host（解析失败回退登录名）。
                        name: host_of_url(&req.url).unwrap_or_else(|| req.login.clone()),
                        username: req.login.clone(),
                        password: SecretString::new(&req.password),
                        urls,
                        totp: None,
                        notes,
                        tags: vec!["浏览器".to_owned()],
                        fields: Vec::new(),
                        attachments: Vec::new(),
                        kind: keyvault_core::model::ItemKind::Login(Default::default()),
                        folder_id: None,
                        favorite: false,
                        deleted: false,
                        deleted_at: None,
                        expires_at: None,
                        password_changed_at: Some(now),
                        created_at: now,
                        updated_at: now,
                    reprompt: false,
                    archived_at: None,
                    password_history: Vec::new(),
                    uri_match_modes: Default::default(),
                    });
                    None
                }
            };
            if let Some(uuid) = dirty_target {
                keyvault_core::bitwarden::mark_dirty(vault, &uuid);
            }
        }
        self.save_vault()
    }

    /// Passkey 注册（浏览器桥接）：写 `vault.passkeys` 并保存（Wave 7）。
    ///
    /// 未解锁 → `Err("Database not opened")`（浏览器协议契约文案）；保存
    /// 失败时回滚刚压入的凭据并透传错误（不谎报成功）。
    pub fn passkeys_register(
        &self,
        req: &keyvault_browser_bridge::passkeys::PasskeysPayload,
    ) -> Result<keyvault_browser_bridge::passkeys::PasskeysResponse, String> {
        let registered = {
            let mut guard = lock(&self.inner);
            let vault = guard.vault.as_mut().ok_or("Database not opened")?;
            keyvault_browser_bridge::passkeys::register_into(&mut vault.passkeys, req)
        };
        // 锁已释放（`save_vault` 自身会再拿锁，绝不持锁调用）。
        match registered {
            Ok(resp) => {
                if let Err(e) = self.save_vault() {
                    if let Some(vault) = lock(&self.inner).vault.as_mut() {
                        vault.passkeys.pop(); // 回滚：新凭据必在末尾。
                    }
                    return Err(e);
                }
                Ok(resp)
            }
            Err(err) => Err(err),
        }
    }

    /// Passkey 认证断言（浏览器桥接）：sign_count +1 回写并保存（Wave 7）。
    ///
    /// 保存失败时回滚 sign_count（按 rp_id + 新计数定位断言凭据）。
    pub fn passkeys_get(
        &self,
        req: &keyvault_browser_bridge::passkeys::PasskeysPayload,
    ) -> Result<keyvault_browser_bridge::passkeys::PasskeysResponse, String> {
        let asserted = {
            let mut guard = lock(&self.inner);
            let vault = guard.vault.as_mut().ok_or("Database not opened")?;
            keyvault_browser_bridge::passkeys::assert_from(&mut vault.passkeys, req)
        };
        // 锁已释放（`save_vault` 自身会再拿锁，绝不持锁调用）。
        match asserted {
            Ok(resp) => {
                if let Err(e) = self.save_vault() {
                    rollback_sign_count(&self.inner, req, resp.sign_count.unwrap_or(0));
                    return Err(e);
                }
                Ok(resp)
            }
            Err(err) => Err(err),
        }
    }

    /// 按页面 URL 匹配登录条目（blocked 前置过滤由调用方完成）。
    pub fn with_vault<R>(&self, f: impl FnOnce(Option<&Vault>) -> R) -> R {
        let guard = lock(&self.inner);
        f(guard.vault.as_ref())
    }

    /// 立即执行一次备份快照，返回新备份路径。
    pub fn backup_now(&self) -> Result<PathBuf, String> {
        let (vault_path, dir, keep) = {
            let guard = lock(&self.inner);
            (guard.vault_path.clone(), backup_dir(&guard.backup, &guard.vault_path), guard.backup.keep)
        };
        let now = Utc::now();
        let path = backup::snapshot(&vault_path, &dir, keep, now)
            .map_err(|e| format!("备份失败：{e}"))?;
        lock(&self.inner).last_backup = Some(now);
        Ok(path)
    }

    /// 到点自动备份（60 秒心跳调用；`auto_enabled` 关闭或未到间隔为 no-op）。
    pub fn backup_if_due(&self) {
        let (enabled, last, interval) = {
            let guard = lock(&self.inner);
            (guard.backup.auto_enabled, guard.last_backup, guard.backup.interval_hours)
        };
        if !enabled {
            return;
        }
        if backup::due_for_snapshot(last, interval, Utc::now())
            && let Err(e) = self.backup_now()
        {
            eprintln!("[keyvaultd] 自动备份失败：{e}");
        }
    }

    /// 记录 / 替换 LAN 服务实例（`Op::Lan enable` 与启动编排调用）。
    pub fn set_lan(&self, startup: LanStartup) {
        lock(&self.inner).lan = Some(startup);
    }

    /// LAN 是否在运行（供 `Op::Lan` 与 status 使用）。
    pub fn lan_running(&self) -> bool {
        lock(&self.inner).lan.as_ref().is_some_and(|s| s.handle.is_running())
    }

    /// LAN 状态载荷（未启用 → 全空字段的 `LanInfo`）。
    pub fn lan_info(&self) -> proto::LanInfo {
        let guard = lock(&self.inner);
        let Some(startup) = &guard.lan else {
            return proto::LanInfo {
                enabled: false,
                bind: String::new(),
                tls_sha256: String::new(),
                pqc_tls: false,
                code_active: false,
                devices: Vec::new(),
            };
        };
        proto::LanInfo {
            enabled: startup.handle.is_running(),
            bind: startup.bind_addr.to_string(),
            tls_sha256: startup.tls_sha256_fingerprint.clone(),
            pqc_tls: startup.pqc_tls,
            code_active: guard
                .lan_code
                .as_ref()
                .is_some_and(|c| c.expires_at > Utc::now()),
            devices: startup
                .handle
                .paired_devices()
                .into_iter()
                .map(|d| proto::DeviceInfo {
                    id: d.id,
                    name: d.name,
                    read_only: d.read_only,
                    hide_export: d.hide_export,
                    paired_at: d.paired_at.to_rfc3339(),
                    last_seen: d.last_seen.map(|t| t.to_rfc3339()),
                })
                .collect(),
        }
    }

    /// 生成新 LAN 配对码（未启用 → `None`；记录在案供 `code_active` 判定）。
    pub fn lan_new_code(&self) -> Option<PairingCode> {
        let handle = lock(&self.inner).lan.as_ref().map(|s| s.handle.clone())?;
        let code = handle.new_pairing_code();
        lock(&self.inner).lan_code = Some(code.clone());
        Some(code)
    }

    /// 撤销 LAN 设备（未启用 → `None`；`Some(bool)` 为是否存在）。
    pub fn lan_revoke(&self, device: &str) -> Option<bool> {
        let handle = lock(&self.inner).lan.as_ref().map(|s| s.handle.clone())?;
        Some(handle.revoke(device))
    }

    /// 取走并停止 LAN 服务（disable / 停机调用；未启用 no-op）。
    pub fn shutdown_lan(&self) {
        let startup = lock(&self.inner).lan.take();
        if let Some(startup) = startup {
            startup.handle.stop();
        }
    }

    /// 刷新 SSH Agent 密钥快照（锁定 → 清空；解锁 → 重建）。
    fn refresh_ssh_snapshot(&self) {
        let entries = {
            let guard = lock(&self.inner);
            guard.vault.as_ref().map(|v| collect_ssh_entries(Some(v))).unwrap_or_default()
        };
        if let Ok(mut writer) = self.ssh_snapshot.write() {
            *writer = entries;
        }
    }
}

/// `lan_server::VaultBackend`：daemon 状态的 LAN 只读视图。
impl VaultBackend for DaemonState {
    fn list(&self, query: &str, limit: usize) -> Vec<ItemSummary> {
        self.list(query, limit)
            .into_iter()
            .map(|i| ItemSummary {
                url: i.urls.iter().find(|u| !u.is_empty()).cloned(),
                id: i.id,
                name: i.name,
                username: i.username,
                has_totp: i.has_totp,
                favorite: i.favorite,
            })
            .collect()
    }

    fn get(&self, id: &str) -> Option<ItemDetail> {
        let guard = lock(&self.inner);
        let item = guard
            .vault
            .as_ref()?
            .items
            .iter()
            .find(|i| i.id == id && !i.deleted)?;
        Some(ItemDetail {
            id: item.id.clone(),
            name: item.name.clone(),
            username: item.username.clone(),
            password: item.password.as_str().to_owned(),
            url: item.primary_url().map(str::to_owned),
            notes: item.notes.clone(),
            totp_uri: item.totp.as_ref().map(totp::to_otpauth_url),
            tags: item.tags.clone(),
            updated_at: item.updated_at.to_rfc3339(),
        })
    }

    fn totp(&self, id: &str) -> Option<TotpNow> {
        self.totp_info(id).map(|t| TotpNow { code: t.code, remaining_secs: t.remaining_secs })
    }

    fn generate(&self, params: &GenerateParams) -> Result<String, String> {
        DaemonState::generate(self, params)
    }

    /// P0-12：批量导出覆盖——**单次**锁定全量收集（复用 `list` 的摘要 →
    /// 同一把锁内逐条映射详情），消除默认实现「list 一次锁 + 每条 get
    /// 一次锁」的 N+1 锁往返。
    fn export_all(&self) -> Vec<ItemDetail> {
        let guard = lock(&self.inner);
        let Some(vault) = guard.vault.as_ref() else {
            return Vec::new();
        };
        vault
            .items
            .iter()
            .filter(|item| !item.deleted)
            .map(|item| ItemDetail {
                id: item.id.clone(),
                name: item.name.clone(),
                username: item.username.clone(),
                password: item.password.as_str().to_owned(),
                url: item.primary_url().map(str::to_owned),
                notes: item.notes.clone(),
                totp_uri: item.totp.as_ref().map(totp::to_otpauth_url),
                tags: item.tags.clone(),
                updated_at: item.updated_at.to_rfc3339(),
            })
            .collect()
    }
}

/// IPC `get` 载荷映射。
fn to_get_item(item: &VaultItem) -> proto::GetItem {
    proto::GetItem {
        id: item.id.clone(),
        name: item.name.clone(),
        username: item.username.clone(),
        password: item.password.as_str().to_owned(),
        urls: item.urls.clone(),
        notes: item.notes.clone(),
        totp_uri: item.totp.as_ref().map(totp::to_otpauth_url),
        tags: item.tags.clone(),
        updated_at: item.updated_at.to_rfc3339(),
    }
}

/// 备份目录：配置自定义目录，否则保险库同目录 `backups/`。
fn backup_dir(cfg: &BackupConfig, vault_path: &Path) -> PathBuf {
    if cfg.dir.trim().is_empty() {
        vault_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
            .join("backups")
    } else {
        PathBuf::from(cfg.dir.trim())
    }
}

/// 当前 Unix 秒（TOTP 计算；时钟回拨钳为 0）。
fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// 从站点 URL 解析 host（`set_login` 新条目默认名）。
///
/// 轻量手写解析（daemon 不直依赖 `url` crate）：`scheme://` 之后到首个
/// `/ ? # :` 之前；非标准形态 / 空 host → `None`（调用方回退登录名）。
fn host_of_url(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let end = rest.find(['/', '?', '#', ':'])?;
    let host = &rest[..end];
    (!host.is_empty()).then(|| host.to_owned())
}

/// 自动锁定截止时刻快照（仅测试：ipc 层断言「哪些 op 刷新活动」用）。
#[cfg(test)]
pub(crate) fn auto_lock_deadline_of(state: &DaemonState) -> Option<Instant> {
    lock(&state.inner).auto_lock_deadline
}

/// 断言保存失败的 sign_count 回滚：按请求 rp_id + 新计数定位首条命中凭据 -1。
fn rollback_sign_count(
    inner: &Mutex<Inner>,
    req: &keyvault_browser_bridge::passkeys::PasskeysPayload,
    new_count: u32,
) {
    let Some(rp) = req
        .rp_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
    else {
        return;
    };
    let mut guard = lock(inner);
    let Some(vault) = guard.vault.as_mut() else {
        return;
    };
    let target = vault
        .passkeys
        .iter_mut()
        .find(|c| c.rp_id.eq_ignore_ascii_case(&rp) && c.sign_count == new_count);
    if let Some(cred) = target {
        cred.sign_count = cred.sign_count.wrapping_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_browser_bridge::passkeys::PasskeysPayload;
    use keyvault_core::config::BackupConfig;
    use keyvault_core::model::{Account, AccountKind, Vault};

    /// 最小可解锁保险库（一个本地账户，零条目）。
    fn minimal_vault() -> Vault {
        let now = Utc::now();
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
            folders: Vec::new(),
            items: Vec::new(),
            sends: Vec::new(),
            sync_state: Default::default(),
            passkeys: Vec::new(),
        }
    }

    /// 注册请求载荷（example.com / alice）。
    fn register_payload() -> PasskeysPayload {
        PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            user_name: Some("alice".to_owned()),
            ..PasskeysPayload::default()
        }
    }

    /// 断言请求载荷（credential_ids 空 = 该 RP 首条）。
    fn get_payload() -> PasskeysPayload {
        PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            ..PasskeysPayload::default()
        }
    }

    /// 临时目录里建一个最小保险库并返回路径。
    fn make_vault(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("passkeys.kvlt");
        store::create(&path, "pw", &minimal_vault()).expect("建库失败");
        path
    }

    #[test]
    fn passkeys_register_get_and_persistence() {
        let dir = tempfile::tempdir().expect("tempdir 失败");
        let path = make_vault(dir.path());
        let state = DaemonState::new(&path, 15, BackupConfig::default()).expect("状态构建失败");

        // 未解锁：register / get 均拒绝且文案为协议契约的 "Database not opened"。
        assert_eq!(
            state.passkeys_register(&register_payload()).unwrap_err(),
            "Database not opened"
        );
        assert_eq!(
            state.passkeys_get(&get_payload()).unwrap_err(),
            "Database not opened"
        );

        // 解锁后注册成功。
        state.unlock("pw").expect("解锁失败");
        let reg = state.passkeys_register(&register_payload()).expect("注册失败");
        assert!(!reg.credential_id.is_empty());
        assert!(reg.attestation_object.is_some());
        assert!(reg.client_data_json.is_some());

        // 断言成功且 sign_count 逐次递增（1 → 2）。
        let got1 = state.passkeys_get(&get_payload()).expect("断言 1 失败");
        assert_eq!(got1.sign_count, Some(1));
        assert!(got1.signature.is_some());
        let got2 = state.passkeys_get(&get_payload()).expect("断言 2 失败");
        assert_eq!(got2.sign_count, Some(2));

        // 持久化：重开保险库文件解锁后仍能看到该 passkey。
        drop(state);
        let vault = store::open(&path)
            .expect("重开保险库失败")
            .unlock("pw")
            .expect("二次解锁失败");
        assert_eq!(vault.passkeys.len(), 1);
        assert_eq!(vault.passkeys[0].rp_id, "example.com");
        assert_eq!(vault.passkeys[0].user_name, "alice");
        // 断言计数也已落盘（最后一次 get 为 2）。
        assert_eq!(vault.passkeys[0].sign_count, 2);
    }

    #[test]
    fn passkeys_handler_blocks_blacklisted_origin() {
        use keyvault_browser_bridge::SessionHandler;

        use crate::browser_host::DaemonBridgeHandler;
        use crate::prompt::{PromptHub, SpawnConfig};

        let dir = tempfile::tempdir().expect("tempdir 失败");
        let path = make_vault(dir.path());
        let state = std::sync::Arc::new(
            DaemonState::new(&path, 15, BackupConfig::default()).expect("状态构建失败"),
        );
        let handler = DaemonBridgeHandler::new(
            state,
            std::sync::Arc::new(PromptHub::new()),
            SpawnConfig::default(),
            vec!["https://example.com".to_owned()],
        );
        // 黑名单 origin → "Site is blocked"（先于解锁态检查）。
        let mut req = register_payload();
        req.url = Some("https://example.com/login".to_owned());
        assert_eq!(handler.passkeys_register(&req).unwrap_err(), "Site is blocked");
        assert_eq!(handler.passkeys_get(&req).unwrap_err(), "Site is blocked");
        // 非黑名单 origin → 不被黑名单拦截（此时未解锁 → Database not opened）。
        let mut ok_req = register_payload();
        ok_req.url = Some("https://other.org".to_owned());
        ok_req.rp_id = Some("other.org".to_owned());
        assert_eq!(
            handler.passkeys_register(&ok_req).unwrap_err(),
            "Database not opened"
        );
    }
}

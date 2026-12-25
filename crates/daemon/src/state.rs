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
    master_password: Option<SecretString>,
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
        let vault_file = store::open(vault_path)
            .map_err(|e| format!("保险库文件打开失败（{}）：{e}", vault_path.display()))?;
        Ok(Self {
            inner: Mutex::new(Inner {
                vault_path: vault_path.to_path_buf(),
                vault_file,
                vault: None,
                master_password: None,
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

    /// 以主密码解锁（Argon2id KDF 后 `trim_heap`；错误密码透传 `BadPassword` 文案）。
    pub fn unlock(&self, password: &str) -> Result<(), String> {
        {
            let mut guard = lock(&self.inner);
            if guard.vault.is_some() {
                return Err("保险库已解锁".to_owned());
            }
            let vault = guard.vault_file.unlock(password).map_err(|e| e.to_string())?;
            guard.vault = Some(vault);
            guard.master_password = Some(SecretString::new(password));
        }
        self.refresh_ssh_snapshot();
        self.refresh_activity();
        crate::trim_heap();
        Ok(())
    }

    /// 立即锁定：丢弃明文保险库与主密码（`SecretString` Drop 自动 zeroize）。
    pub fn lock_now(&self) {
        {
            let mut guard = lock(&self.inner);
            guard.vault = None;
            guard.master_password = None;
            guard.auto_lock_deadline = None;
        }
        self.refresh_ssh_snapshot();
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

    /// 重新加密写回保险库（KDF 后 `trim_heap`；写回后重开文件句柄）。
    pub fn save_vault(&self) -> Result<(), String> {
        {
            let mut guard = lock(&self.inner);
            let vault = guard.vault.as_ref().ok_or("保险库未解锁")?;
            let password = guard.master_password.as_ref().ok_or("缺少主密码，无法保存")?;
            guard
                .vault_file
                .relock(vault, password.as_str())
                .map_err(|e| format!("保险库保存失败：{e}"))?;
            guard.vault_file = store::open(&guard.vault_path)
                .map_err(|e| format!("保险库保存后重开失败：{e}"))?;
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

    /// 保险库内容 SHA-256 hex（浏览器协议 databaseHash；锁定 → 空串）。
    pub fn database_hash(&self) -> String {
        let guard = lock(&self.inner);
        let Some(vault) = &guard.vault else {
            return String::new();
        };
        use sha2::Digest;
        serde_json::to_vec(vault)
            .map(|bytes| hex::encode(sha2::Sha256::digest(&bytes)))
            .unwrap_or_default()
    }

    /// 浏览器保存 / 更新登录条目（改 vault + `mark_dirty` + `save_vault`）。
    pub fn set_login(&self, req: &keyvault_browser_bridge::SetLoginRequest) -> Result<(), String> {
        {
            let mut guard = lock(&self.inner);
            let vault = guard.vault.as_mut().ok_or("保险库未解锁")?;
            let account_id = vault
                .primary_account()
                .map(|a| a.id.clone())
                .ok_or("缺少本地账户，无法保存浏览器凭据")?;
            let urls = if req.url.is_empty() { Vec::new() } else { vec![req.url.clone()] };
            let dirty_target: Option<String> = match &req.uuid {
                Some(uuid) => {
                    let Some(item) = vault.item_mut(uuid) else {
                        return Err(format!("条目不存在：{uuid}"));
                    };
                    item.username = req.login.clone();
                    item.password = SecretString::new(&req.password);
                    item.urls = urls;
                    if !req.group.is_empty() {
                        item.notes = format!("浏览器分组：{}", req.group);
                    }
                    item.updated_at = Utc::now();
                    Some(uuid.clone())
                }
                None => {
                    let now = Utc::now();
                    let notes = if req.group.is_empty() {
                        String::new()
                    } else {
                        format!("浏览器分组：{}", req.group)
                    };
                    vault.items.push(VaultItem {
                        id: Vault::new_uuid(),
                        account_id,
                        name: req.login.clone(),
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
                code_active: false,
                devices: Vec::new(),
            };
        };
        proto::LanInfo {
            enabled: startup.handle.is_running(),
            bind: startup.bind_addr.to_string(),
            tls_sha256: startup.tls_sha256_fingerprint.clone(),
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

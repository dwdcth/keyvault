//! SSH Agent 集成：UI 状态与生命周期（服务线程 ↔ UI 线程的薄接线层）。
//!
//! 职责边界：
//! - 本文件持 UI 状态（`app.ssh_agent`）与 start / stop / poll / on_event 生命周期；
//! - 守护进程本体在 `keyvault-ssh-agent` crate（快照 + SignApproval 可插拔审批）；
//! - 设置卡片在 `views/settings_dev.rs`，审批弹窗在 `views/modals_ssh.rs`；
//! - 服务事件（状态变化 / 签名审批请求）经 `UiBus::SshAgent` 消息驱动（保证唤醒重绘）。
//!
//! **工作模式（`cfg.ssh_agent.mode`，Wave 7.5）**：
//! - `Listen`（默认）：本地 `serve()` 常驻监听，支持每次签名弹窗审批（原行为不变）；
//! - `Push`：不起本地服务，把保险库 Ed25519 密钥**增量推送**到已有系统
//!   Agent（Windows `\\.\pipe\openssh-ssh-agent` / Unix `$SSH_AUTH_SOCK`）；
//!   同步在短生命周期后台线程执行（防阻塞 UI），基线公钥记录在本模块
//!   `static Mutex`，锁定 / 停用 / 退出时逐钥精确移除（**严禁全清**）。
//!   推送模式下签名确认由系统 Agent 策略控制，本应用不弹窗。
//!
//! **冻结契约（保持公共字段与四函数签名；私有实现自由）：**
//! - 公共字段：`status` / `socket_path` / `loaded_keys` / `pending_sign`
//!   （settings_dev.rs / modals_ssh.rs 消费）；
//! - `start(app)`：解析 socket 路径 → 收集保险库 Ed25519 条目快照 → 起服务线程 →
//!   事件接 UiBus（幂等）；
//! - `stop(app)`：`AgentHandle::stop` + 状态复位（幂等）；
//! - `poll(app)`：首帧启动引导；锁定/解锁迁移或 SSH 条目数变化 → 重刷快照；
//!   require_confirm 同步进服务共享 AtomicBool；
//! - `on_event(app, event)`：Status → 状态文案 + 徽章刷新；SignRequested → 弹窗置位。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::Duration;

use keyvault_core::config::SshAgentMode;
use keyvault_core::model::ItemKind;
use keyvault_ssh_agent::{AgentHandle, KeySnapshot, SshKeyEntry, SignApproval, SignRequestInfo};

use crate::app::KeyVaultApp;
use crate::bus::{AppMsg, SshAgentEvent, UiBus};

/// 待审批签名请求（弹窗按钮点击时取走 `reply` 回传结果）。
pub struct PendingSignApproval {
    /// 请求使用的密钥指纹（`SHA256:…`）。
    pub fingerprint: String,
    /// 密钥注释。
    pub comment: String,
    /// 审批回传通道（`true` = 允许签名；drop / 超时 = 拒绝）。
    pub reply: mpsc::Sender<bool>,
}

/// SSH Agent UI 状态（`app.ssh_agent`）。
#[derive(Default)]
pub struct SshAgentUiState {
    /// 服务状态文案（`None` = 未启动）。
    pub status: Option<String>,
    /// 实际监听的 socket 路径（未启动时为解析出的默认路径预览）。
    pub socket_path: String,
    /// 已加载的 Ed25519 密钥数（快照长度；锁定后为 0）。
    pub loaded_keys: usize,
    /// 待审批签名请求（审批弹窗消费）。
    pub pending_sign: Option<PendingSignApproval>,
    // ===== 私有内部态（服务句柄 / 快照 / 共享开关 / 迁移检测基线）=====
    /// 服务句柄（停止监听用；`None` = 未运行）。
    server: Option<AgentHandle>,
    /// 服务侧密钥快照（poll 重刷用；与服务线程共享）。
    snapshot: Option<KeySnapshot>,
    /// 「每次签名需确认」共享开关（poll 每帧同步 cfg → 服务）。
    require_flag: Option<Arc<AtomicBool>>,
    /// 是否已做过首帧启动引导（cfg.enabled → start，防重复）。
    bootstrapped: bool,
    /// 上一帧的锁定态（迁移检测）。
    last_locked: bool,
    /// 上一帧的 SSH 条目内容指纹（变化检测：数量 + 各条 id / 名称 / 注释 /
    /// 公钥指纹全文与密钥材料**长度**——敏感材料只进长度，不进哈希明文）。
    key_fp: u64,
}

/// 桌面审批器：经 UiBus 送 UI 线程弹窗，阻塞等待用户决策（30 秒超时按拒绝）。
struct UiApproval {
    /// 消息总线（发 SignRequested 并 wake 重绘）。
    bus: UiBus,
}

impl SignApproval for UiApproval {
    fn approve(&self, info: &SignRequestInfo) -> bool {
        let (tx, rx) = mpsc::channel();
        self.bus.send(AppMsg::SshAgent(SshAgentEvent::SignRequested {
            fingerprint: info.fingerprint.clone(),
            comment: info.comment.clone(),
            reply: tx,
        }));
        // 超时 / UI 侧 drop（如停止服务）→ None → 拒绝。
        rx.recv_timeout(Duration::from_secs(30)).unwrap_or(false)
    }
}

// ===== Push 模块级共享态（后台同步线程 ↔ UI 线程；零改动 app.rs）=====
// UI 状态本体（SshAgentUiState）不属于本线程独占——后台线程无法直接写，
// 故经模块级 static 承载：tracked 基线 / 上次同步指纹 / 状态文案，
// poll 每帧回读进 app.ssh_agent（try_lock，绝不卡 UI 帧）。

/// 推送基线公钥类型（ssh-key 0.6，经 keyvault-ssh-agent 门面重导出）。
type PushKey = keyvault_ssh_agent::ssh_key::PublicKey;

/// Push 模式共享态。
struct PushShared {
    /// 本应用已推入系统 Agent 的公钥记录（逐钥精确移除的依据；**严禁全清**）。
    tracked: Vec<PushKey>,
    /// 上次**发起**同步时的内容指纹（`u64::MAX` = 从未同步；失败也置位，
    /// 防每帧重试风暴——重试经「立即同步」手动触发）。
    last_synced: u64,
    /// 后台线程回写的状态文案（poll 回读进 `app.ssh_agent.status`）。
    status: Option<String>,
}

/// Push 模式共享单例（Mutex 中毒按取回内部数据恢复——推送不值得拖垮 UI）。
static PUSH_SHARED: Mutex<PushShared> = Mutex::new(PushShared {
    tracked: Vec::new(),
    last_synced: u64::MAX,
    status: None,
});
/// 是否有同步线程在途（防每帧重复开线程）。
static PUSH_INFLIGHT: AtomicBool = AtomicBool::new(false);
/// 手动触发标记（设置页「立即同步」按钮置位；poll 消费）。
static PUSH_FORCE: AtomicBool = AtomicBool::new(false);

/// 取 Push 共享态锁（中毒恢复，惯用法同 service.rs `read_snapshot`）。
fn lock_push() -> MutexGuard<'static, PushShared> {
    PUSH_SHARED.lock().unwrap_or_else(|e| e.into_inner())
}

/// 是否处于 Push 工作模式。
fn is_push_mode(app: &KeyVaultApp) -> bool {
    app.cfg.ssh_agent.mode == SshAgentMode::Push
}

/// 推送内容指纹 = 条目内容指纹 + 目标 socket（任一变化都应重新同步）。
fn push_fingerprint(entries_fp: u64, socket: &std::path::Path) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    entries_fp.hash(&mut hasher);
    socket.hash(&mut hasher);
    hasher.finish()
}

/// 连接失败的追加提示（Windows：系统 ssh-agent 服务常未默认启动）。
fn push_hint() -> &'static str {
    if cfg!(windows) {
        "（请确认系统 ssh-agent 服务已启动）"
    } else {
        ""
    }
}

/// 「立即同步」按钮入口：置手动触发标记，poll 下一帧发起推送。
pub fn request_push_sync() {
    PUSH_FORCE.store(true, Ordering::Release);
}

/// 启动 SSH Agent（配置开启时 / 设置页开关打开时调用；幂等）。
/// 按工作模式分派：Listen 起本地服务；Push 仅置状态与同步基线。
pub fn start(app: &mut KeyVaultApp) {
    if is_push_mode(app) {
        start_push(app);
    } else {
        start_listen(app);
    }
}

/// 停止 SSH Agent（开关关闭 / 模式切换 / 退出时调用；幂等）。
/// Push 模式：同步逐个移除已推入密钥（有界，连接失败快速返回）。
pub fn stop(app: &mut KeyVaultApp) {
    if is_push_mode(app) {
        stop_push(app);
    } else {
        stop_listen(app);
    }
}

/// Push 模式启动：无常驻服务线程，仅置目标显示并复位同步基线，
/// 实际推送由 `poll` 下一帧检测「从未同步」后调度。
fn start_push(app: &mut KeyVaultApp) {
    app.ssh_agent.socket_path = keyvault_ssh_agent::resolve_push_socket(&app.cfg.ssh_agent.push_socket)
        .display()
        .to_string();
    app.ssh_agent.status = None;
    app.ssh_agent.loaded_keys = 0;
    lock_push().last_synced = u64::MAX; // 从未同步 → 触发首次全量推送
}

/// Push 模式停止：逐钥移除已推入密钥（**严禁 remove_all_identities**，
/// 系统 Agent 里用户自己的其他密钥绝不能动）。
fn stop_push(app: &mut KeyVaultApp) {
    let socket = keyvault_ssh_agent::resolve_push_socket(&app.cfg.ssh_agent.push_socket);
    let mut shared = lock_push();
    if shared.tracked.is_empty() {
        shared.status = Some("推送已停止".to_owned());
    } else {
        match keyvault_ssh_agent::remove_tracked(&socket, &mut shared.tracked) {
            Ok(n) => shared.status = Some(format!("已从系统 Agent 移除 {n} 把密钥")),
            Err(e) => shared.status = Some(format!(
                "移除失败（密钥可能残留在系统 Agent 中）：{e}{}",
                push_hint()
            )),
        }
    }
    shared.last_synced = u64::MAX; // 再次启用时重新全量同步
    app.ssh_agent.status = shared.status.clone();
    app.ssh_agent.loaded_keys = shared.tracked.len();
}

/// Listen 模式启动（原 start 主体，行为不变）。
fn start_listen(app: &mut KeyVaultApp) {
    // 幂等：已在运行（句柄存活）→ 忽略重复 start。
    if let Some(handle) = &app.ssh_agent.server
        && !handle.is_finished() {
        return;
    }
    // 上一 handle 已死（如上次 bind 失败）→ 清残骸再重启。
    if let Some(dead) = app.ssh_agent.server.take() {
        let _ = dead.stop();
    }
    let Some(bus) = app.bus.clone() else {
        app.ssh_agent.status = Some("启动失败：消息总线未初始化".to_owned());
        return;
    };

    let socket = keyvault_ssh_agent::resolve_socket_path(&app.cfg.ssh_agent.socket_path);
    let snapshot: KeySnapshot = Arc::new(std::sync::RwLock::new(Vec::new()));
    let require_flag = Arc::new(AtomicBool::new(app.cfg.ssh_agent.require_confirm));
    app.ssh_agent.snapshot = Some(Arc::clone(&snapshot));
    app.ssh_agent.require_flag = Some(Arc::clone(&require_flag));
    // 先填快照再监听（request_identities 到达时密钥已就位）。
    refresh_snapshot(app);

    let status_bus = bus.clone();
    let handle = keyvault_ssh_agent::serve(
        &socket,
        snapshot,
        require_flag,
        Arc::new(UiApproval { bus }),
        move |text| {
            status_bus.send(AppMsg::SshAgent(SshAgentEvent::Status(text)));
        },
    );
    app.ssh_agent.server = Some(handle);
    app.ssh_agent.socket_path = socket.display().to_string();
    // 启动结果由服务线程经 Status 事件回报（「监听中」/「启动失败：…」）。
    app.ssh_agent.status = None;
}

/// Listen 模式停止（原 stop 主体，行为不变）。
fn stop_listen(app: &mut KeyVaultApp) {
    // 先丢弃待审批：reply Sender drop → 服务侧阻塞中的 approve 立即返回
    // 拒绝，避免句柄 join 等待审批超时。
    app.ssh_agent.pending_sign = None;
    if let Some(handle) = app.ssh_agent.server.take() {
        let final_status = handle.stop();
        app.ssh_agent.status = Some(final_status);
    }
    app.ssh_agent.snapshot = None;
    app.ssh_agent.require_flag = None;
    app.ssh_agent.loaded_keys = 0;
    app.ssh_agent.socket_path.clear();
}

/// update 每帧调用：锁定/解锁迁移或 SSH 条目数变化时重刷密钥快照。
pub fn poll(app: &mut KeyVaultApp) {
    // ① 首帧启动引导（cfg 开启 → start；私有 bool 防重复）。
    if !app.ssh_agent.bootstrapped {
        app.ssh_agent.bootstrapped = true;
        app.ssh_agent.last_locked = app.locked;
        app.ssh_agent.key_fp = ssh_key_fingerprint(app);
        if app.cfg.ssh_agent.enabled {
            start(app);
        }
        return;
    }
    // Push 模式分支：状态回读 + 增量同步调度（Listen 逻辑全不走）。
    if is_push_mode(app) {
        poll_push(app);
        return;
    }
    // ② 锁定↔解锁迁移或 SSH 条目内容变化（数量 / 注释 / 密钥材料长度等，
    //    经轻量指纹检测——原「条目数变化」检测对"数量不变、内容已变"的
    //    原地编辑不敏感）→ 重刷快照（锁定 → 清空为 0 条）。
    let locked = app.locked;
    let fp = ssh_key_fingerprint(app);
    if locked != app.ssh_agent.last_locked || fp != app.ssh_agent.key_fp {
        app.ssh_agent.last_locked = locked;
        app.ssh_agent.key_fp = fp;
        if app.ssh_agent.snapshot.is_some() {
            refresh_snapshot(app);
        }
    }
    // ③ require_confirm 同步进服务共享开关（运行中每帧生效）。
    if let Some(flag) = &app.ssh_agent.require_flag {
        flag.store(app.cfg.ssh_agent.require_confirm, Ordering::Relaxed);
    }
}

/// Push 模式每帧调度：回读后台状态 → 变化 / 手动触发时后台线程增量同步。
fn poll_push(app: &mut KeyVaultApp) {
    // 回读后台线程结果（try_lock：同步进行中宁可跳过本帧也不卡 UI）。
    if let Ok(shared) = PUSH_SHARED.try_lock() {
        app.ssh_agent.status = shared.status.clone();
        app.ssh_agent.loaded_keys = shared.tracked.len();
        drop(shared);
    }
    if !app.cfg.ssh_agent.enabled {
        return;
    }
    // 目标未配置（Unix 无 $SSH_AUTH_SOCK 且未手填）→ 配置提示，不空跑连接。
    let socket = keyvault_ssh_agent::resolve_push_socket(&app.cfg.ssh_agent.push_socket);
    if socket.as_os_str().is_empty() {
        let mut shared = lock_push();
        shared.status =
            Some("未配置推送目标：请设置 $SSH_AUTH_SOCK 或填写系统 Agent socket 路径".to_owned());
        app.ssh_agent.status = shared.status.clone();
        return;
    }
    let fp = {
        // Wave 8 P0-5：Push 分支**每帧重算**内容指纹（锁定 → 0）——此前沿用
        // 仅在首帧 bootstrap / Listen 分支更新的 `key_fp`，解锁、编辑、锁定
        // 三态迁移后指纹永不变化，推送只发生一次即失效。重算后：
        // 解锁（0 → 非 0）推送、编辑（内容变）同步、锁定（→ 0）移除。
        let entries_fp = ssh_key_fingerprint(app);
        app.ssh_agent.key_fp = entries_fp;
        push_fingerprint(entries_fp, &socket)
    };
    let force = PUSH_FORCE.swap(false, Ordering::AcqRel);
    let need = {
        let mut shared = lock_push();
        let need = force || shared.last_synced != fp;
        if need {
            // 先占位（失败也置位）：防连接失败后每帧重试风暴；手动重试走 FORCE。
            shared.last_synced = fp;
        }
        need
    };
    if need && !PUSH_INFLIGHT.load(Ordering::Acquire) {
        // 锁定 → 空集（等效全部移除）；解锁 / 条目变化 → 当前全集。
        let entries = if app.locked {
            Vec::new()
        } else {
            collect_entries(app)
        };
        spawn_push_sync(socket, entries, fp);
    }
}

/// 起后台线程执行一次增量推送（短生命周期，完成即退出；不常驻）。
/// tracked 基线在 PUSH_SHARED 内由 push_keys 原地更新（锁内同步，天然串行）。
fn spawn_push_sync(socket: PathBuf, entries: Vec<SshKeyEntry>, fp: u64) {
    if PUSH_INFLIGHT.swap(true, Ordering::AcqRel) {
        return; // 已有同步在途：其完成后指纹对比会自动补拍最新状态
    }
    let spawned = std::thread::Builder::new()
        .name("keyvault-ssh-push".to_owned())
        .spawn(move || {
            // 持锁执行（IO 有界：连接快速失败 + 少量协议往返），
            // 与 stop_push 的移除天然互斥，tracked 无并发写。
            let result = {
                let mut shared = lock_push();
                keyvault_ssh_agent::push_keys(&socket, &entries, &mut shared.tracked)
            };
            let mut shared = lock_push();
            match result {
                Ok(added) => {
                    shared.last_synced = fp;
                    shared.status = Some(if entries.is_empty() {
                        "已从系统 Agent 移除全部已推送密钥".to_owned()
                    } else if added == 0 {
                        format!("系统 Agent 密钥已是最新（共 {} 把）", shared.tracked.len())
                    } else {
                        format!(
                            "已推送 {added} 把密钥到系统 Agent（共 {} 把）",
                            shared.tracked.len()
                        )
                    });
                }
                Err(e) => {
                    // last_synced 已在调度时占位，这里不再回退（防重试风暴）。
                    shared.status = Some(format!("推送失败：{e}{}", push_hint()));
                }
            }
            drop(shared);
            PUSH_INFLIGHT.store(false, Ordering::Release);
        });
    if spawned.is_err() {
        // 线程创建失败：复位在途标志，别把推送能力永久卡死。
        PUSH_INFLIGHT.store(false, Ordering::Release);
    }
}

/// 服务事件消费（`AppMsg::SshAgent` → 本函数）。
pub fn on_event(app: &mut KeyVaultApp, event: crate::bus::SshAgentEvent) {
    match event {
        SshAgentEvent::Status(text) => {
            // 监听成功时顺带回填徽章（快照长度与 UI 显示对齐）。
            if text == "监听中" {
                if let Some(snapshot) = &app.ssh_agent.snapshot
                    && let Ok(entries) = snapshot.read() {
                        app.ssh_agent.loaded_keys = entries.len();
                    }
                app.push_toast(
                    crate::toast_state::ToastTone::Success,
                    "SSH Agent 已监听",
                    format!("socket：{}", app.ssh_agent.socket_path),
                );
            } else {
                app.push_toast(crate::toast_state::ToastTone::Error, "SSH Agent 状态变化", &text);
            }
            app.ssh_agent.status = Some(text);
        }
        SshAgentEvent::SignRequested {
            fingerprint,
            comment,
            reply,
        } => {
            // 弹窗下一帧弹出；若已有待审批，旧 reply 被 drop（按拒绝处理）。
            app.ssh_agent.pending_sign = Some(PendingSignApproval {
                fingerprint,
                comment,
                reply,
            });
        }
    }
}

/// 保险库内（未删除的）SSH 密钥条目轻量内容指纹（**空集 / 锁定 → 0**，
/// 与 doc 契约一致——Wave 8 P0-5 修复：此前空集哈希出非零常量，导致锁定
/// 态与空库态不可区分，Push 模式无法感知「锁定 → 全移除」迁移）。
fn ssh_key_fingerprint(app: &KeyVaultApp) -> u64 {
    // 敏感数据纪律：密钥材料（public_key / private_key / key_type）只取
    // **字节长度**；id / 名称 / 注释取全文（均为 UI 层公开文本），公钥指纹
    // （SHA256:…）取全文——agent 协议本就公开的标识。DefaultHasher
    // （SipHash-13，进程内稳定）输出 u64、不可逆推密钥内容。
    use std::hash::{DefaultHasher, Hash, Hasher};
    let items = ssh_key_items(app);
    if items.is_empty() {
        return 0;
    }
    let mut hasher = DefaultHasher::new();
    items.len().hash(&mut hasher);
    for item in items {
        let ItemKind::SshKey(data) = &item.kind else {
            continue;
        };
        hasher.write(item.id.as_bytes());
        hasher.write(item.name.as_bytes());
        hasher.write(&(data.public_key.len()).to_le_bytes());
        hasher.write(&(data.private_key.len()).to_le_bytes());
        hasher.write(data.comment.as_bytes());
        hasher.write(data.fingerprint.as_bytes());
    }
    hasher.finish()
}

/// 收集 SSH 密钥条目引用（锁定 → 空）。
fn ssh_key_items(app: &KeyVaultApp) -> Vec<&keyvault_core::model::VaultItem> {
    let Some(vault) = &app.vault else {
        return Vec::new();
    };
    vault
        .items
        .iter()
        .filter(|item| !item.deleted && matches!(item.kind, ItemKind::SshKey(_)))
        .collect()
}

/// 收集保险库内全部 SSH 密钥条目（Listen 快照与 Push 推送共用；
/// 锁定 → 空；含旧数据缺失指纹的现场兜底计算）。
fn collect_entries(app: &KeyVaultApp) -> Vec<SshKeyEntry> {
    let mut entries = Vec::new();
    for item in ssh_key_items(app) {
        let ItemKind::SshKey(data) = &item.kind else {
            continue;
        };
        let fingerprint = if data.fingerprint.is_empty() {
            // 旧数据指纹缺失 → 现场计算（失败留空，弹窗仍可用注释定位）。
            keyvault_ssh_agent::fingerprint_of(&data.public_key).unwrap_or_default()
        } else {
            data.fingerprint.clone()
        };
        entries.push(SshKeyEntry {
            public_key: data.public_key.clone(),
            private_key: data.private_key.as_str().to_owned(),
            comment: if data.comment.is_empty() {
                item.name.clone()
            } else {
                data.comment.clone()
            },
            fingerprint,
        });
    }
    entries
}

/// 重刷服务侧密钥快照：锁定 → 清空；解锁 → 全量重建（含指纹兜底计算）。
fn refresh_snapshot(app: &mut KeyVaultApp) {
    let Some(snapshot) = app.ssh_agent.snapshot.clone() else {
        return;
    };
    let entries = collect_entries(app);
    let count = entries.len();
    if let Ok(mut guard) = snapshot.write() {
        *guard = entries;
    }
    app.ssh_agent.loaded_keys = count;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Tab;
    use crate::visual_tests::make_demo_app;

    /// 三态转换核心语义（P0-5）：解锁 → 非零指纹（驱动推送）；锁定 → 0
    /// （驱动全移除）；原地编辑（注释变化，条目数不变）→ 指纹变化（驱动同步）。
    #[test]
    fn push_fingerprint_tracks_lock_unlock_edit_transitions() {
        let mut app = make_demo_app(Tab::Vault, false);
        // 解锁态：演示库含 1 条 SSH 密钥条目 → 非零。
        let unlocked_fp = ssh_key_fingerprint(&app);
        assert_ne!(unlocked_fp, 0, "解锁且有 SSH 条目 → 指纹非零（触发推送）");
        // 锁定 → 0（触发移除）。解锁前备份同一 vault（demo_vault 每次生成
        // 新 UUID，重新构造会让「恢复后指纹稳定」比较失效）。
        let vault_backup = app.vault.clone();
        app.lock_now();
        assert_eq!(ssh_key_fingerprint(&app), 0, "锁定 → 指纹归零（触发移除）");
        // 恢复同一 vault → 指纹回到解锁值（同内容跨锁定周期稳定）。
        app.vault = vault_backup;
        app.locked = false;
        assert_eq!(ssh_key_fingerprint(&app), unlocked_fp);
        // 原地编辑：注释变化（条目数不变）→ 指纹变化（触发同步）。
        let vault = app.vault.as_mut().unwrap();
        let ssh_id = vault
            .items
            .iter()
            .find(|i| matches!(i.kind, ItemKind::SshKey(_)))
            .map(|i| i.id.clone())
            .expect("演示库应有 SSH 条目");
        if let Some(item) = vault.item_mut(&ssh_id)
            && let ItemKind::SshKey(data) = &mut item.kind {
                data.comment = "edited-comment".to_owned();
            }
        let edited_fp = ssh_key_fingerprint(&app);
        assert_ne!(edited_fp, unlocked_fp, "内容变化 → 指纹变化（触发同步）");
        assert_ne!(edited_fp, 0);
    }

    /// 目标 socket 参与指纹：换目标（如用户改配置）必须重新同步。
    #[test]
    fn push_fingerprint_combines_socket() {
        let a = push_fingerprint(42, std::path::Path::new("/run/agent-a.sock"));
        let b = push_fingerprint(42, std::path::Path::new("/run/agent-b.sock"));
        assert_ne!(a, b);
        assert_eq!(a, push_fingerprint(42, std::path::Path::new("/run/agent-a.sock")));
        // 空条目指纹（0）变化同样驱动差异（锁定 → 解锁的底层依据）。
        assert_ne!(push_fingerprint(0, std::path::Path::new("/s")), a);
    }
}

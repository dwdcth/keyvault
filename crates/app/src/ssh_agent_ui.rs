//! SSH Agent 集成：UI 状态与生命周期（服务线程 ↔ UI 线程的薄接线层）。
//!
//! 职责边界：
//! - 本文件持 UI 状态（`app.ssh_agent`）与 start / stop / poll / on_event 生命周期；
//! - 守护进程本体在 `keyvault-ssh-agent` crate（快照 + SignApproval 可插拔审批）；
//! - 设置卡片在 `views/settings_dev.rs`（主代理），审批弹窗在 `views/modals_ssh.rs`；
//! - 服务事件（状态变化 / 签名审批请求）经 `UiBus::SshAgent` 消息驱动（保证唤醒重绘）。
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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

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

/// 启动 SSH Agent 守护进程（配置开启时 / 设置页开关打开时调用；幂等）。
pub fn start(app: &mut KeyVaultApp) {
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

/// 停止 SSH Agent 守护进程（开关关闭 / 退出时调用；幂等）。
pub fn stop(app: &mut KeyVaultApp) {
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

/// 保险库内（未删除的）SSH 密钥条目轻量内容指纹（空集 / 锁定 → 0）。
fn ssh_key_fingerprint(app: &KeyVaultApp) -> u64 {
    // 敏感数据纪律：密钥材料（public_key / private_key / key_type）只取
    // **字节长度**；id / 名称 / 注释取全文（均为 UI 层公开文本），公钥指纹
    // （SHA256:…）取全文——agent 协议本就公开的标识。DefaultHasher
    // （SipHash-13，进程内稳定）输出 u64、不可逆推密钥内容。
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    let items = ssh_key_items(app);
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

/// 重刷服务侧密钥快照：锁定 → 清空；解锁 → 全量重建（含指纹兜底计算）。
fn refresh_snapshot(app: &mut KeyVaultApp) {
    let Some(snapshot) = app.ssh_agent.snapshot.clone() else {
        return;
    };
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
    let count = entries.len();
    if let Ok(mut guard) = snapshot.write() {
        *guard = entries;
    }
    app.ssh_agent.loaded_keys = count;
}

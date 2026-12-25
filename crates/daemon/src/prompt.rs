//! 审批提示中枢（PromptHub）：浏览器配对 / SSH 签名等待方与薄客户端
//! （`keyvault-app --prompt <id>`）之间的会合点。
//!
//! - 等待方（连接线程）`register` 后 `recv_timeout`（浏览器 60s / SSH 30s）；
//! - 薄客户端经控制 IPC `prompt list / get / respond` 查看与应答；
//! - UI 在场追踪：`attach` 或任何控制请求 `touch`，120 秒内视为在场
//!   （在场时不再 `--prompt` 拉起新窗口）。

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::proto::PromptSummary;

/// UI 在场判定窗口（最近一次控制连接 / Attach 后该时长内视为在场）。
const UI_PRESENT_WINDOW: Duration = Duration::from_secs(120);

/// 提示最长存活：等待方超时放弃后条目自动过期（清理在每次访问时顺带完成）。
const PROMPT_TTL: Duration = Duration::from_secs(120);

/// 锁守卫（中毒互斥不阻断服务）。
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 审批提示中枢（`Arc` 共享给 IPC / 浏览器桥接 / SSH 审批方）。
pub struct PromptHub {
    inner: Mutex<HubInner>,
    /// 最近一次 UI 在场时刻（`None` / 超窗 = 不在场）。
    ui_seen: Mutex<Option<Instant>>,
}

#[derive(Default)]
struct HubInner {
    next_id: u64,
    prompts: Vec<Pending>,
}

struct Pending {
    id: String,
    kind: String,
    summary: String,
    registered_at: Instant,
    reply: Option<mpsc::Sender<bool>>,
}

impl PromptHub {
    /// 空枢纽。
    pub fn new() -> Self {
        Self { inner: Mutex::new(HubInner::default()), ui_seen: Mutex::new(None) }
    }

    /// 注册一条待审批提示，返回（提示 ID，应答接收端）。
    ///
    /// 等待方拿到 `Receiver` 后自行 `recv_timeout`；超时 / 通道关闭按拒绝处理。
    pub fn register(&self, kind: &str, summary: String) -> (String, Receiver<bool>) {
        let mut guard = lock(&self.inner);
        guard.next_id += 1;
        let id = format!("p-{}", guard.next_id);
        let (tx, rx) = mpsc::channel();
        prune(&mut guard.prompts);
        guard.prompts.push(Pending {
            id: id.clone(),
            kind: kind.to_owned(),
            summary,
            registered_at: Instant::now(),
            reply: Some(tx),
        });
        (id, rx)
    }

    /// 待决提示快照（过期条目顺带清理）。
    pub fn snapshot(&self) -> Vec<PromptSummary> {
        let mut guard = lock(&self.inner);
        prune(&mut guard.prompts);
        guard
            .prompts
            .iter()
            .map(|p| PromptSummary {
                id: p.id.clone(),
                kind: p.kind.clone(),
                summary: p.summary.clone(),
            })
            .collect()
    }

    /// 取单条详情（不存在 / 已过期 → `None`）。
    pub fn get(&self, id: &str) -> Option<PromptSummary> {
        let mut guard = lock(&self.inner);
        prune(&mut guard.prompts);
        guard.prompts.iter().find(|p| p.id == id).map(|p| PromptSummary {
            id: p.id.clone(),
            kind: p.kind.clone(),
            summary: p.summary.clone(),
        })
    }

    /// 应答提示（批准 / 拒绝）；返回提示是否存在且未答复过。
    ///
    /// 等待方已超时放弃（接收端 drop）不影响本函数结果——条目仍被消费。
    pub fn respond(&self, id: &str, approved: bool) -> bool {
        let mut guard = lock(&self.inner);
        prune(&mut guard.prompts);
        let Some(pos) = guard.prompts.iter().position(|p| p.id == id) else {
            return false;
        };
        let pending = guard.prompts.remove(pos);
        if let Some(reply) = pending.reply {
            let _ = reply.send(approved);
        }
        true
    }

    /// 刷新 UI 在场时刻（Attach / 任何控制请求调用）。
    pub fn touch(&self) {
        *lock(&self.ui_seen) = Some(Instant::now());
    }

    /// UI 是否在场（120 秒窗口内有过控制连接）。
    pub fn ui_present(&self) -> bool {
        lock(&self.ui_seen).is_some_and(|at| at.elapsed() < UI_PRESENT_WINDOW)
    }

    /// 是否需要 `--prompt` 拉起薄客户端：开关开启且 UI 不在场。
    pub fn should_spawn(&self, cfg: &SpawnConfig) -> bool {
        cfg.enabled && !self.ui_present()
    }
}

/// 丢弃过期条目（等待方 60s/30s 超时后条目最迟 120s 内消失，防泄漏堆积）。
fn prune(prompts: &mut Vec<Pending>) {
    prompts.retain(|p| p.registered_at.elapsed() < PROMPT_TTL);
}

/// `--prompt` 拉起配置（来自 [`crate::DaemonConfig`]；测试置 `enabled: false`）。
#[derive(Debug, Clone, Default)]
pub struct SpawnConfig {
    /// 是否允许拉起薄客户端。
    pub enabled: bool,
    /// 薄客户端路径（`None` → 当前可执行文件同目录 `keyvault-app`，回退 PATH）。
    pub app_path: Option<PathBuf>,
}

impl SpawnConfig {
    /// 从 daemon 运行配置提取。
    pub fn from_daemon(cfg: &crate::DaemonConfig) -> Self {
        Self { enabled: cfg.spawn_prompt_app, app_path: cfg.prompt_app_path.clone() }
    }

    /// 拉起 `keyvault-app --prompt <id>`；返回是否成功启动进程。
    ///
    /// 失败静默（stderr 一行提示）：无 GUI 环境下等待方仍可经控制 IPC 手工应答。
    pub fn try_spawn(&self, prompt_id: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(path) = &self.app_path {
            candidates.push(path.clone());
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            candidates.push(dir.join("keyvault-app"));
        }
        candidates.push(PathBuf::from("keyvault-app")); // PATH 回退
        for program in candidates {
            match std::process::Command::new(&program)
                .args(["--prompt", prompt_id])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(_) => return true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    eprintln!("[keyvaultd] 拉起审批窗口失败（{}）：{e}", program.display());
                    return false;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_snapshot_respond_wait_for() {
        let hub = PromptHub::new();
        let (id, rx) = hub.register("browser_pair", "浏览器请求配对：abcd1234".to_owned());
        assert!(id.starts_with("p-"), "提示 ID 形态：{id}");

        let snap = hub.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].kind, "browser_pair");
        assert_eq!(snap[0].summary, "浏览器请求配对：abcd1234");
        assert_eq!(snap[0].id, id);
        assert!(hub.get(&id).is_some());
        assert!(hub.get("p-999").is_none());

        // 批准 → 等待方收到 true；条目消费后再 respond 失败。
        assert!(hub.respond(&id, true));
        assert!(!hub.respond(&id, true));
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)), Ok(true));
        assert!(hub.snapshot().is_empty());
    }

    #[test]
    fn respond_reject_delivers_false() {
        let hub = PromptHub::new();
        let (id, rx) = hub.register("ssh_sign", "SSH 签名请求：SHA256:xxx".to_owned());
        assert!(hub.respond(&id, false));
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)), Ok(false));
    }

    #[test]
    fn ui_present_and_spawn_gate() {
        let hub = PromptHub::new();
        assert!(!hub.ui_present(), "从未连接过 → 不在场");
        let disabled = SpawnConfig { enabled: false, app_path: None };
        assert!(!hub.should_spawn(&disabled), "开关关闭 → 永不拉起");

        hub.touch();
        assert!(hub.ui_present());
        let enabled = SpawnConfig { enabled: true, app_path: None };
        assert!(!hub.should_spawn(&enabled), "UI 在场 → 不拉起");
    }
}

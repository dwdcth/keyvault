//! `UiBus`：后台线程 → 主循环的异步消息桥（`mpsc::Sender<AppMsg>` + `cpui::Waker`）。

use std::sync::mpsc;

/// 后台线程与 UI 主循环之间的消息总线。
///
/// 后台任务完成后 `send` 自动 `wake()`，由 `App::update` 统一 `try_recv` 消费。
#[derive(Clone)]
pub struct UiBus {
    tx: mpsc::Sender<AppMsg>,
    waker: cpui::Waker,
}

/// 后台消息（UI 线程在 `App::update` 中消费）。
#[derive(Debug)]
pub enum AppMsg {
    /// 外部工具自动探测完成：`tool` 为 `"git-ssh"` / `"browser"`，`path` 为找到的可执行文件。
    ToolDetected {
        /// 工具标识。
        tool: &'static str,
        /// 探测到的可执行文件路径（`None` = 未找到）。
        path: Option<String>,
    },
    /// 浏览器桥接请求（session 连接线程 → UI 线程；`reply` 必须回传结果，
    /// `ApprovePairing` 由配对审批弹窗在用户点击时回传）。
    Browser(BrowserRequest),
}

/// 浏览器桥接回调请求：领域决策代理到 UI 线程。
#[derive(Debug)]
pub struct BrowserRequest {
    /// 请求种类。
    pub kind: BrowserRequestKind,
    /// 回传通道（session 连接线程阻塞等待）。
    pub reply: mpsc::Sender<BrowserReply>,
}

/// 请求种类（与 `keyvault_browser_bridge::SessionHandler` 一一对应）。
#[derive(Debug)]
pub enum BrowserRequestKind {
    /// 保险库是否锁定。
    Locked,
    /// 数据库稳定标识（SHA-256 hex）。
    DatabaseHash,
    /// 配对审批：浏览器永久识别公钥 + 会话公钥（均 base64）。
    ApprovePairing {
        /// 浏览器永久识别公钥。
        id_key: String,
        /// 会话公钥。
        key: String,
    },
    /// 校验关联：`id` + `key`（base64）是否已配对。
    IsPaired {
        /// 关联 ID。
        id: String,
        /// 浏览器永久识别公钥。
        key: String,
    },
    /// 按 URL 匹配凭据。
    GetLogins {
        /// 页面 URL。
        url: String,
        /// 表单提交 URL。
        submit_url: Option<String>,
    },
    /// 按条目 UUID 取 TOTP。
    GetTotp {
        /// 条目 UUID。
        uuid: String,
    },
    /// 生成强密码。
    GeneratePassword,
    /// 创建 / 更新登录条目。
    SetLogin {
        /// 请求负载（浏览器协议形态）。
        request: keyvault_browser_bridge::protocol::SetLoginRequest,
    },
    /// 锁定保险库。
    Lock,
}

/// 回复（UI 线程 → session 连接线程）。
#[derive(Debug)]
pub enum BrowserReply {
    /// 锁定态询问：是。
    Locked,
    /// 锁定态询问：否。
    Unlocked,
    /// 数据库稳定标识。
    DatabaseHash(String),
    /// 配对批准（分配的关联 ID）。
    PairApproved(String),
    /// 配对拒绝（用户拒绝 / 超时）。
    PairRejected,
    /// 关联校验结果。
    Paired(bool),
    /// 命中凭据（协议形态，已过滤回收站）。
    Logins(Vec<keyvault_browser_bridge::protocol::LoginEntry>),
    /// TOTP 验证码（`None` = 无 TOTP）。
    Totp(Option<String>),
    /// 生成的强密码。
    Password(String),
    /// set-login 结果。
    SetLoginOk,
    /// set-login 错误文本。
    SetLoginErr(String),
    /// 锁定完成（`lock-database` 回复）。
    LockedOk,
}

impl UiBus {
    /// 以发送端与 Waker 构建。
    pub fn new(tx: mpsc::Sender<AppMsg>, waker: cpui::Waker) -> Self {
        Self { tx, waker }
    }

    /// 后台线程发送一条消息并请求重绘。
    pub fn send(&self, msg: AppMsg) {
        if self.tx.send(msg).is_ok() {
            self.waker.wake();
        }
    }

    /// 在后台线程执行 `f`（拿到总线克隆以便回报）。
    pub fn spawn<F>(&self, f: F)
    where
        F: FnOnce(UiBus) + Send + 'static,
    {
        let bus = self.clone();
        std::thread::spawn(move || f(bus));
    }
}
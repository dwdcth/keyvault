//! `UiBus`：后台线程 → 主循环的异步消息桥（`mpsc::Sender<AppMsg>` + `cpui::Waker`）。

use std::sync::mpsc;

use keyvault_core::backup::BackupInfo;
use keyvault_core::bitwarden::{BitwardenClient, DecryptedSync};
use keyvault_core::model::SendItem;
use keyvault_core::sends::SendLink;
use keyvault_core::watchtower::WatchtowerReport;

/// 后台线程与 UI 主循环之间的消息总线。
///
/// 后台任务完成后 `send` 自动 `wake()`，由 `App::update` 统一 `try_recv` 消费。
#[derive(Clone)]
pub struct UiBus {
    tx: mpsc::Sender<AppMsg>,
    waker: cpui::Waker,
}

/// KDBX 导入完成载荷：（源库名, 条目列表, 文件夹列表——kdbx::sync 拉取的
/// 组→文件夹按 id/(名,父) 去重合并）。
pub type KdbxImportPayload = (
    String,
    Vec<keyvault_core::model::VaultItem>,
    Vec<keyvault_core::model::Folder>,
);

/// 后台消息（UI 线程在 `App::update` 中消费）。
///
/// 推送确认对类型别名（条目 ID ↔ cipher UUID；`Ok` 全量 / `Err` 携带部分）。
pub type PushAcks = Vec<(String, String)>;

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
    /// HIBP 在线泄露检测完成（命中条目 ID 列表 / 错误文本）。
    HibpDone {
        /// 派发时的锁定纪元（不匹配则忽略）。
        epoch: u64,
        /// 检测结果。
        result: Result<Vec<String>, String>,
    },
    /// Bitwarden 拉取同步完成（登录会话 + 解密远端载荷 / 错误文本）。
    BitwardenSyncDone {
        /// 派发时的锁定纪元（不匹配则忽略，防跨库污染）。
        epoch: u64,
        /// 同步的本地账户 ID。
        account_id: String,
        /// 派发时的 Bitwarden `(server_url, email)` 快照（端点变更则丢弃）。
        expected_endpoint: (String, String),
        /// 手动同步待验证成功后才落盘的偏好快照（`None` = 不变更或自动同步）。
        pending_prefs: Option<keyvault_core::model::SyncAccountPrefs>,
        /// 是否由后台自动同步发起（用于失败退避与会话防劫持）。
        is_auto: bool,
        /// 会话 + 解密载荷（或错误文本；装箱避免拉高 `AppMsg` 栈尺寸）。
        result: Box<Result<SyncOutcome, String>>,
    },
    /// Bitwarden 推送写回完成（本地条目 ID ↔ cipher UUID 确认对 / 错误文本）。
    ///
    /// Wave 8：`Err` 载荷附带**已确认的部分 ack**（逐条推送中途失败时，
    /// 成功过的条目映射仍需持久化——重推幂等，丢弃会造成映射漂移）。
    BitwardenPushDone {
        /// 派发时的锁定纪元（不匹配则忽略）。
        epoch: u64,
        /// 推送目标账户 ID（用于写入 `account_mappings`）。
        account_id: String,
        /// 推送确认对或部分失败结果。
        result: Result<PushAcks, (PushAcks, String)>,
    },
    /// Bitwarden 云端 Sends 动作完成。
    CloudSendDone {
        /// 派发时的锁定纪元（不匹配则忽略）。
        epoch: u64,
        /// Sends 操作结果。
        result: Result<CloudSendOutcome, String>,
    },
    /// SSH Agent 服务事件（服务线程 → UI 线程；Wave 2）。
    SshAgent(SshAgentEvent),
    /// keyvaultd 待决审批摘要（Track C 心跳轮询 `prompt_list()` 的回报；空 vec = 无待决）。
    DaemonPrompts(Vec<String>),
    /// 系统生物识别可用性探测结果。
    BiometricAvailability(bool),
    /// 密钥环存在性异步缓存刷新完成（仅用于唤醒重绘）。
    BiometricCacheUpdated,
    /// 系统生物识别验证完成（Unlock / Enable / Test）。
    BiometricDone {
        /// 本次验证用途。
        purpose: crate::biometric::BioPurpose,
        /// 发起验证时的保险库路径快照（防止验证期间切库解错库）。
        vault_path: std::path::PathBuf,
        /// 发起验证时的锁定纪元。
        epoch: u64,
        /// 验证结果（`Err` 为中文错误提示）。
        result: Result<(), String>,
    },
    /// keyvaultd 探测完成（`None` = 未运行 / 连接失败）。
    DaemonProbed(Option<crate::daemon_client::StatusInfo>),
    /// 中继邮箱（email-relay）创建完成：`Ok` 为使用说明 / 链接文本。
    RelayCreated(Result<String, String>),
    /// KDBX 导入 / 导出等重操作完成：`Ok` 为结果反馈文本。
    KdbxOpDone(Result<String, String>),
    /// KDBX 后台导入完成（`create_account` 卸载的 `import_kdbx`）：
    /// `Ok` 为（源库名, 已改挂到目标账户的条目列表）。
    KdbxImportDone {
        /// 派发时的锁定纪元（不匹配则忽略）。
        epoch: u64,
        /// 导入目标账户 ID（条目 `account_id` 已在后台改挂完毕）。
        account_id: String,
        /// 源库名、条目列表与文件夹列表（或错误文本；装箱控制 `AppMsg` 栈尺寸）。
        result: Box<Result<KdbxImportPayload, String>>,
    },
    /// 加密备份后台导出完成（`export_encrypted_backup` 卸载）：
    /// `Ok` 为落盘路径展示文本。
    BackupExported(Result<String, String>),
    /// 备份目录列表就绪（`backup::list_backups` 异步回报）。
    BackupListReady(Vec<BackupInfo>),
    /// GPG 工具操作（keygen / export 等）完成：`Ok` 为结果反馈文本。
    GpgOpDone(Result<String, String>),
    /// 安全体检后台扫描完成（zxcvbn / HIBP 异步回报，UI 线程只做赋值）。
    WatchtowerDone {
        /// 派发时的锁定纪元（不匹配则忽略）。
        epoch: u64,
        /// 体检报告。
        report: WatchtowerReport,
    },
    /// 后台解锁完成（Argon2id + 全库解密移出 UI 线程）。
    UnlockDone {
        /// 派发时的锁定纪元（不匹配则丢弃）。
        epoch: u64,
        /// 发起解锁时的保险库路径快照。
        vault_path: std::path::PathBuf,
        /// 是否来自生物识别自动解锁（`BadPassword` 时需清理陈旧密钥环凭据）。
        from_biometric: bool,
        /// 解锁成功 Toast 标题。
        toast_title: String,
        /// 解锁成功 Toast 内容。
        toast_body: String,
        /// 解锁载荷或错误（装箱避免拉高 `AppMsg` 栈尺寸）。
        result: Box<Result<UnlockedVaultData, keyvault_core::error::CoreError>>,
    },
    /// 远端 `.kvlt` 同步（WebDAV / 同步文件夹）结果已就绪（唤醒 UI 线程 drain）。
    RemoteSyncReady,
    /// 更新检查完成（Wave 10 P1-28b；设置页按钮显式触发，默认不联网）。
    /// 消费落点：`app_run.rs` 消息臂 → `crate::update_check::on_result(result)`。
    UpdateCheckDone(Result<crate::update_check::ReleaseInfo, String>),
    /// 通用纯唤醒重绘消息（后台结果已写入模块级状态，通知主循环消费刷新）。
    Redraw,
}

/// SSH Agent 服务事件（`UiBus::SshAgent` 载荷）。
#[derive(Debug)]
pub enum SshAgentEvent {
    /// 监听状态变化（「监听中」/「已停止：…」/「启动失败：…」）。
    Status(String),
    /// 签名审批请求（审批弹窗按钮点击时经 `reply` 回传；30 秒未决策服务侧超时拒绝）。
    SignRequested {
        /// 请求使用的密钥指纹（`SHA256:…`）。
        fingerprint: String,
        /// 密钥注释。
        comment: String,
        /// 审批回传通道（`true` = 允许）。
        reply: mpsc::Sender<bool>,
    },
}

/// 后台解锁成功载荷（手写 `Debug` 遮蔽主密钥与主密码）。
pub struct UnlockedVaultData {
    /// 已剥离密文的保险库文件句柄。
    pub vault_file: keyvault_core::store::VaultFile,
    /// 解密后的明文保险库。
    pub vault: keyvault_core::model::Vault,
    /// 缓存的主密钥（用于后续写回免二次 Argon2id）。
    pub master_key: keyvault_core::crypto::MasterKey,
    /// 主密码（`SecretString` Drop 零化）。
    pub master_password: keyvault_core::model::SecretString,
}

impl std::fmt::Debug for UnlockedVaultData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVaultData")
            .field("items", &self.vault.items.len())
            .field("master_key", &"[REDACTED]")
            .field("master_password", &"[REDACTED]")
            .finish()
    }
}

/// 拉取同步 worker 的完成载荷：登录会话 + 解密后的远端状态。
///
/// `client` 的 `Debug` 遮蔽密钥材料；会话交由 UI 层常驻复用（推送 /
/// Sends 云端动作，见 `KeyVaultApp::bw_session`）。
#[derive(Debug)]
pub struct SyncOutcome {
    /// 登录后的 Bitwarden 会话（Bearer + 用户密钥 / RSA 私钥 / 组织密钥表）。
    pub client: BitwardenClient,
    /// 解密后的远端载荷（条目 / 文件夹 / cipher 映射，`apply_sync` 消费）。
    pub sync: DecryptedSync,
}

/// 云端 Sends 动作结果（`CloudSendDone` 载荷）。
#[derive(Debug)]
pub enum CloudSendOutcome {
    /// 拉取的云端发送列表（`list_remote_sends`）。
    Listed(Vec<SendItem>),
    /// 创建成功（分享链接；**Send key 仅创建端可得**，链接只此一条）。
    Uploaded(SendLink),
    /// 删除成功（Send UUID）。
    Deleted(String),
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
    /// 锁定时唤醒主窗并等待用户解锁（回传 `Unlocked` / `Locked`）。
    TriggerUnlock,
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
    /// 获取数据库分组树。
    GetDatabaseGroups,
    /// 创建分组（支持 `"父/子"` 路径）。
    CreateNewGroup {
        /// 分组名或路径。
        name: String,
    },
    /// 请求全局 Auto-Type。
    RequestAutoType {
        /// 搜索域名/关键词。
        search: String,
    },
    /// 锁定保险库。
    Lock,
    /// WebAuthn 注册 Passkey（Wave 7）。
    PasskeysRegister {
        /// 请求负载（浏览器协议形态）。
        request: keyvault_browser_bridge::passkeys::PasskeysPayload,
    },
    /// WebAuthn 断言登录 Passkey（Wave 7）。
    PasskeysGet {
        /// 请求负载（浏览器协议形态）。
        request: keyvault_browser_bridge::passkeys::PasskeysPayload,
    },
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
    /// 分组树 JSON（`None` = 锁定或无分组）。
    DatabaseGroups(Option<serde_json::Value>),
    /// 新建分组结果 `(末级名, uuid)`。
    CreatedGroup(Option<(String, String)>),
    /// Auto-Type 请求是否已派发。
    AutoTypeAck(bool),
    /// 锁定完成（`lock-database` 回复）。
    LockedOk,
    /// Passkey 注册 / 断言成功（协议响应）。
    PasskeysOk(keyvault_browser_bridge::passkeys::PasskeysResponse),
    /// Passkey 注册 / 断言错误文本。
    PasskeysErr(String),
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
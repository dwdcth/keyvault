//! # KeyVault Browser Bridge — KeePassXC-Browser 协议兼容库（路线 A）
//!
//! 让 KeyVault 直接兼容**官方开源浏览器扩展 KeePassXC-Browser**
//! （Chrome / Edge / Firefox 商店现成可用）的纯 Rust 协议库：
//!
//! ```text
//! 官方浏览器扩展 ──stdin/stdout(u32 LE 帧)──▶ browser-host(独立二进制)
//!   ──Unix Domain Socket──▶ keyvault-app(UDS 监听 + UI 审批) ──▶ 本库 ──▶ keyvault-core
//! ```
//!
//! - 加密：NaCl `crypto_box`（X25519 + XSalsa20-Poly1305，`crypto_box 0.9`
//!   成熟实现，**零自研密码学**）；
//! - 会话状态机：`session::BrowserSession::handle_frame`（纯函数式，可单测）；
//! - 配对存储：JSON + 0600 权限（`pairing`）；
//! - 域名匹配：`url` crate（`matcher`）；
//! - Native Messaging 清单：Chrome / Chromium / Edge / Brave / Firefox
//!   （`manifest`，全部支持自定义 home_dir → tempfile 测试）；
//! - UDS 服务端：`server::start_server`（每连接独立线程 + 并发上限 +
//!   1 MiB 帧上限 + 优雅退出）。
//!
//! ## 模块 API 冻结契约（子模块实现者请勿更改签名）
//!
//! ### `crypto`
//! ```ignore
//! pub struct SessionKeys;                       // 服务端会话密钥对（Drop 擦除）
//! impl SessionKeys {
//!     pub fn generate() -> SessionKeys;                          // 随机密钥对
//!     pub fn public_b64(&self) -> String;                        // base64 临时公钥
//!     pub fn seal(&self, peer_public_b64: &str, nonce: &[u8; 24],
//!                plaintext: &[u8]) -> Result<Vec<u8>, BridgeError>;   // → 发给对端
//!     pub fn open(&self, peer_public_b64: &str, nonce: &[u8; 24],
//!                ciphertext: &[u8]) -> Result<Vec<u8>, BridgeError>;  // ← 对端发来
//! }
//! ```
//! 底层为 `crypto_box::SalsaBox::new(&PublicKey, &SecretKey)` + aead 0.6
//! 的 `encrypt/decrypt`；base64 编解码用 base64 0.23 engine API。
//!
//! ### `session`
//! ```ignore
//! impl BrowserSession {
//!     pub fn new() -> BrowserSession;
//!     /// 处理一帧明文 JSON（含加解密与 nonce/递增规则），返回响应明文 JSON。
//!     /// 任何错误（解密失败 / 未知 action / 非法 JSON）都返回错误响应帧，绝不 panic。
//!     pub fn handle_frame(&mut self, frame: &str, handler: &dyn SessionHandler) -> String;
//!     /// 会话是否已完成密钥交换（未交换的加密消息一律解密失败路径）。
//!     pub fn keys_exchanged(&self) -> bool;
//! }
//! ```
//! 行为规范：`change-public-keys` 明文处理（校验请求 `nonce` 为 24 字节
//! base64——空 / 非法 / 长度错回 `errorCode "3"`；记录 clientID + 客户端
//! 公钥，返回服务端公钥 + `version` + `success:"true"` + `nonce` 为请求
//! nonce + 1，官方 2.7.10 线形态）；加密动作先验 `clientID` 严格
//! 匹配、内层 `nonce == 外层 nonce`、解密成功；响应内外层 nonce 均为请求
//! nonce + 1；未解锁（`handler.locked()`）时 get-databasehash / get-logins /
//! get-totp / set-login / associate 返回 `ERR_DATABASE_NOT_OPEN`；
//! get-logins 需 `keys` 中至少一组已配对（`handler.is_associated`），
//! 否则错误响应；lock-database 与 generate-password 不要求解锁。
//!
//! ### `pairing`
//! ```ignore
//! pub struct PairedClient { pub id: String, pub id_key: String, pub key: String,
//!     pub name: Option<String>, pub paired_at: chrono::DateTime<chrono::Utc> }
//! pub fn load_pairings(path: &Path) -> Vec<PairedClient>;             // 不存在 → 空
//! pub fn save_pairings(path: &Path, list: &[PairedClient]) -> Result<(), BridgeError>;  // 0600
//! pub fn pairings_default_path() -> PathBuf;   // $XDG_DATA_HOME/keyvault/browser-pairings.json
//! pub fn next_id(list: &[PairedClient]) -> String;   // "keyvault-browser-<n>"（n 取首个未用序号）
//! ```
//!
//! ### `matcher`
//! ```ignore
//! /// 条目 URL 与页面 URL 域名匹配：scheme http/https 视为等价、host 大小写不敏感、
//! /// 端口缺省等价；子域：page host 以 "."+item host 结尾（或相等）才算命中；
//! /// 任一 URL 解析失败 → 不命中。
//! pub fn url_matches(item_url: &str, page_url: &str) -> bool;
//! /// 条目任一 URL 命中页面/表单 URL，且非回收站（deleted → 恒 false）。
//! pub fn item_matches(item: &VaultItem, page_url: &str, submit_url: Option<&str>) -> bool;
//! ```
//!
//! ### `manifest`
//! ```ignore
//! #[derive(Debug, Clone, Copy, PartialEq, Eq)]
//! pub enum BrowserKind { Chrome, Chromium, Edge, Brave, Firefox, Vivaldi }
//! pub const ALL_KINDS: [BrowserKind; 6] = [...];
//! pub fn manifest_path(kind: BrowserKind, home_dir: &Path) -> PathBuf;
//! pub fn manifest_json(kind: BrowserKind, exe_path: &str) -> String;
//! pub fn install_manifest(kind: BrowserKind, home_dir: &Path, exe_path: &str)
//!     -> Result<PathBuf, BridgeError>;        // 幂等：覆盖写
//! pub fn uninstall_manifest(kind: BrowserKind, home_dir: &Path)
//!     -> Result<bool, BridgeError>;          // 返回是否删除了文件
//! ```
//! 官方扩展 ID 白名单（manifest.rs 内为常量）：Chrome
//! `chrome-extension://oboonakemofpalcgghocfoadofidjkkk/`、Edge
//! `chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/`；Firefox
//! `allowed_extensions: ["keepassxc-browser@keepassxc.org"]`。
//! Chromium 系 `allowed_origins` 同时包含上述两个 chrome-extension（与官方
//! KeePassXC 一致：一张清单通吃 Chrome/Edge）。
//!
//! ### `server`
//! ```ignore
//! pub struct ServerHandle { /* socket_path + 停止标志 + 线程 */ }
//! impl ServerHandle {
//!     pub fn socket_path(&self) -> &Path;
//!     pub fn stop(self);                    // 置标志 → join（非阻塞 accept + 100ms 轮询退出）
//!     pub fn is_running(&self) -> bool;
//! }
//! pub fn default_socket_path() -> PathBuf;  // Unix：$XDG_RUNTIME_DIR/SOCKET_NAME 或 /tmp/SOCKET_NAME；
//!                                           // Windows：\\.\pipe\SOCKET_NAME_<USERNAME>（Wave 6 win_pipe）
//! pub fn start_server(socket_path: Option<&Path>, handler: impl SessionHandler + 'static,
//!     max_connections: usize) -> Result<ServerHandle, BridgeError>;
//! ```
//! 每连接独立线程处理帧循环（`protocol::read_frame` → `session.handle_frame`
//! → `write_frame`）；0600 权限；启动时先移除遗留 socket 文件。

pub mod crypto;
pub mod ipc_path;
pub mod manifest;
pub mod matcher;
pub mod pairing;
pub mod passkeys;
pub mod protocol;
pub mod server;
pub mod session;

/// Windows 命名管道底层（Wave 6；仅 Windows 目标编译——安全三件套 +
/// OVERLAPPED 全双工 + SDDL 安全描述符，见 `win_pipe` 模块头注释；
/// 纯字符串辅助在跨平台 [`ipc_path`]）。
#[cfg(windows)]
pub mod win_pipe;

pub use crypto::SessionKeys;
pub use manifest::{BrowserKind, ALL_KINDS};
pub use pairing::PairedClient;
pub use passkeys::{PasskeysPayload, PasskeysResponse};
pub use protocol::{
    AssociatedKey, DatabaseGroup, Envelope, FrameError, InnerMessage, LoginEntry, SetLoginRequest,
    StringField, ERR_DATABASE_NOT_OPEN, ERR_DECRYPT_FAILED, ERR_INVALID_ACTION, MAX_FRAME,
    encode_frame, increment_nonce, read_frame, write_frame,
};
pub use session::BrowserSession;

/// 支持的 KeePassXC-Browser 协议版本（响应 `version` 字段回显）。
///
/// Wave 8：升级到 2.7.10 官方线（`change-public-keys` nonce+1、
/// passkeys 顶层 `publicKey` / `response` 对象形态与之配套）。
pub const PROTOCOL_VERSION: &str = "2.7.10";

/// Native Messaging Host 名称（manifest 与服务名对齐）。
pub const HOST_NAME: &str = "org.keepassxc.keepassxc_browser";

/// UDS socket 文件名（KeePassXC 官方路径约定：`org.keepassxc.KeePassXC.BrowserServer`）。
pub const SOCKET_NAME: &str = "org.keepassxc.KeePassXC.BrowserServer";

/// 桥接库统一错误。
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// IO 失败（socket / 文件 / 权限）。
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    /// 协议层错误（非法 base64 / 长度不对 / JSON 结构不符）。
    #[error("协议错误: {0}")]
    Protocol(String),
    /// 加解密失败（crypto_box AEAD 校验不通过等）。
    #[error("加密失败: {0}")]
    Crypto(String),
}

/// 会话处理回调：协议状态机把领域决策委托给宿主实现
/// （keyvault-app 侧由 UI 线程经 UiBus 代理实现；测试侧用内存假保险库实现）。
///
/// 实现方在**连接线程**被调用，允许阻塞等待 UI 回复（默认超时由实现方决定，
/// 建议不超过 60 秒——超时按拒绝处理）。
pub trait SessionHandler: Send + Sync {
    /// 保险库当前是否锁定（决定错误码 `1` 路径）。
    fn locked(&self) -> bool;
    /// 数据库稳定标识（SHA-256 hex；基于保险库内容而非主密码，可空实现返回空串）。
    fn database_hash(&self) -> String;
    /// 浏览器配对审批：`id_key` 为浏览器**永久识别公钥**（base64）、`key` 为本次
    /// 会话公钥（base64）；批准返回 `Some(分配的关联 id)`，拒绝 / 超时返回 `None`。
    fn approve_associate(&self, id_key: &str, key: &str) -> Option<String>;
    /// 校验关联：`id` + 浏览器识别公钥 `key`（base64）是否在已配对列表。
    fn is_associated(&self, id: &str, key: &str) -> bool;
    /// 按页面 URL 匹配凭据（实现方负责只返回非回收站条目；协议层不再过滤）。
    fn get_logins(&self, url: &str, submit_url: Option<&str>) -> Vec<LoginEntry>;
    /// 按条目 UUID 取当前 TOTP 验证码（无 TOTP 返回 `None`）。
    fn get_totp(&self, uuid: &str) -> Option<String>;
    /// 生成强密码（委托 `keyvault_core::generator`）。
    fn generate_password(&self) -> String;
    /// 创建（`uuid == None`）或更新登录条目并保存保险库。
    fn set_login(&self, req: &SetLoginRequest) -> Result<(), String>;
    /// Passkey 注册（Wave 3）：凭据存取与审批由实现方决定；默认未实现（错误响应）。
    fn passkeys_register(
        &self,
        _req: &crate::passkeys::PasskeysPayload,
    ) -> Result<crate::passkeys::PasskeysResponse, String> {
        Err("passkeys 未接入此构建".to_owned())
    }
    /// Passkey 认证断言（Wave 3）：默认未实现（错误响应）。
    fn passkeys_get(
        &self,
        _req: &crate::passkeys::PasskeysPayload,
    ) -> Result<crate::passkeys::PasskeysResponse, String> {
        Err("passkeys 未接入此构建".to_owned())
    }
    /// 保险库锁定且请求允许唤起解锁时，唤醒桌面端并等待解锁完成。
    /// 返回 `true` 表示当前已解锁可继续；`false` 表示超时、取消或未实现。
    fn trigger_unlock(&self) -> bool {
        false
    }
    /// 获取数据库分组树（`get-database-groups`）。返回 `None` 表示不支持或无分组。
    fn get_database_groups(&self) -> Option<serde_json::Value> {
        None
    }
    /// 创建分组（`create-new-group`），支持 `"父/子"` 路径，返回 `(name, uuid)`。
    fn create_new_group(&self, _name: &str) -> Option<(String, String)> {
        None
    }
    /// 请求全局自动输入（`request-autotype`）。
    fn request_autotype(&self, _search: &str) -> bool {
        false
    }
    /// 触发桌面端立即锁定。
    fn lock(&self);
}
//! # KeyVault LAN Server（`keyvault-lan-server`）
//!
//! 局域网安全共享：单台主机运行 `keyvaultd`，其他电脑 / 手机 / 平板**免装客户端**，
//! 通过强制 TLS 的 HTTPS Web UI（零 CDN / 零外部资源，`include_str!` 内嵌原生
//! HTML / CSS / JS）安全访问密码库。同一套 HTTPS + Token API 也供局域网其他
//! 电脑的 `keyvault-cli` / 后续轻客户端直接调用。
//!
//! ## 冻结契约（Wave 5 子代理 B 实现者请勿更改公共签名）
//!
//! ### 服务承载模型（自管线程 + 自管 tokio current_thread 运行时）
//! ```ignore
//! pub fn serve(bind: std::net::SocketAddr, backend: std::sync::Arc<dyn VaultBackend>,
//!     cfg: LanConfig, devices_path: Option<std::path::PathBuf>)
//!     -> std::io::Result<LanStartup>;
//! ```
//! - `serve` 在**调用线程**先 `std::net::TcpListener::bind`（绑定失败立即报错），
//!   再把 listener 移入一个**专用 std 线程**内建的
//!   `tokio::runtime::Builder::new_current_thread()` 中跑 TLS + HTTP 服务循环
//!   （调用方无需自带异步运行时；与 daemon 的 current_thread 纪律一致）；
//! - TLS：`rcgen` 每次启动生成自签证书（SAN 含 bind 的 IP 与 `keyvault.local`），
//!   默认 `rustls` 显式 `ring` provider；启用 `LanConfig.pqc_tls` 时切换为纯 Rust
//!   `rustls-pq-rustcrypto`（`X25519MLKEM768` 抗量子混合密钥交换优先，保留经典回退）；
//!   服务端**只讲 TLS**，绝无明文 HTTP 端口；
//! - `LanStartup.bind_addr`：实际监听地址（`bind` 端口为 0 时为系统分配端口）；
//! - `LanStartup.tls_sha256_fingerprint`：证书 DER 的 SHA-256 hex（**大写、冒号
//!   两两分组**，如 `AA:BB:…`，共 95 字符）——主机 UI 展示给用户比对；
//! - `LanServerHandle::stop(self)`：置停止标志（accept 循环 ≤200ms 心跳检查）
//!   → join 线程 → 删除不了任何持久状态（设备表保留在盘）。
//!
//! ### `VaultBackend`（保险库只读数据源；daemon 侧实现）
//! ```ignore
//! pub trait VaultBackend: Send + Sync + 'static {
//!     fn list(&self, query: &str, limit: usize) -> Vec<ItemSummary>;
//!     fn get(&self, id: &str) -> Option<ItemDetail>;
//!     fn totp(&self, id: &str) -> Option<TotpNow>;
//!     fn generate(&self, params: &GenerateParams) -> Result<String, String>;
//! }
//! ```
//!
//! ### 设备配对 / 会话 Token / 限速（安全红线逐条落实）
//! ```ignore
//! pub struct LanConfig { pub read_only: bool, pub hide_export: bool, pub pqc_tls: bool }
//! pub struct LanStartup { pub bind_addr: SocketAddr,
//!     pub tls_sha256_fingerprint: String, pub pqc_tls: bool, pub handle: LanServerHandle }
//! impl LanServerHandle {
//!     pub fn paired_devices(&self) -> Vec<LanDevice>;
//!     pub fn new_pairing_code(&self) -> PairingCode;   // 6 位数字、5 分钟有效、一次性
//!     pub fn revoke(&self, device_id: &str) -> bool;
//!     pub fn set_device_flags(&self, device_id: &str, read_only: bool, hide_export: bool) -> bool;
//!     pub fn is_running(&self) -> bool;
//!     pub fn stop(self);
//! }
//! pub struct PairingCode { pub code: String, pub expires_at: chrono::DateTime<chrono::Utc> }
//! pub struct LanDevice { pub id: String, pub name: String, pub read_only: bool,
//!     pub hide_export: bool, pub paired_at: DateTime<Utc>, pub last_seen: Option<DateTime<Utc>> }
//! pub fn devices_default_path() -> PathBuf;  // $XDG_DATA_HOME/keyvault/lan-devices.json
//! ```
//! - **一次性 6 位配对码**：`new_pairing_code` 生成（`rand` 数字、非 `0` 开头也
//!   可），5 分钟过期、验证成功即作废；同一时刻至多一个有效码；
//! - **会话 Token**：配对成功发放 32 字节随机 hex（96 字符以上熵源足够），
//!   请求以 `Authorization: Bearer <token>` 携带；**闲置 12 小时自动失效**
//!   （`last_seen` 每请求刷新）；`POST /api/logout` 主动吊销自身；
//! - **防爆破限速**：按客户端 IP 记连续失败次数，指数退避
//!   `delay = min(2^(fails-1), 64)` 秒（`429 Too Many Requests` + `Retry-After`），
//!   配对成功即清零；
//! - **设备表持久化**：`devices_path = Some(p)` 时读写 JSON（权限 0600，
//!   目录不存在则建）；`None` = 纯内存（测试用）。
//!
//! ### HTTP API（全部 `Cache-Control: no-store`；不设任何 CORS 头）
//! | 方法 / 路径 | 鉴权 | 语义 |
//! |---|---|---|
//! | `GET /` | 无 | 内嵌 `index.html` |
//! | `GET /app.css` / `GET /app.js` | 无 | 内嵌静态资源（正确 Content-Type） |
//! | `POST /api/pair` `{code, name?}` | 无 | 配对 → `200 {token, read_only, hide_export}`；码错 `401`；退避中 `429` |
//! | `GET /api/me` | Token | `200 {read_only, hide_export, device_name}` |
//! | `GET /api/items?q=&limit=` | Token | `200 {items:[ItemSummary…]}`（名称/用户名/URL 前缀子串匹配） |
//! | `GET /api/items/{id}` | Token | `200 ItemDetail`；设备 `read_only` → `403`；无此条 → `404` |
//! | `GET /api/items/{id}/totp` | Token | `200 {code, remaining_secs}`；无 TOTP → `404` |
//! | `POST /api/generate` `{length?,…}` | Token | `200 {value}`（生成不落库，任何设备可用） |
//! | `GET /api/export` | Token | 全量 JSON；设备 `read_only` **或** `hide_export` → `403` |
//! | `POST /api/logout` | Token | `204`（吊销自身 Token） |
//! 错误响应统一 `{"error":"…"}`；鉴权失败一律 `401`（不区分 Token 不存在 / 已吊销）。
//!
//! ### Web UI 安全铁律（`assets/`，`include_str!` 内嵌）
//! - **零 CDN / 零外链 / 零字体下载**：复用设备系统字体；
//! - **严禁 `innerHTML`**：一切动态内容用 `document.createElement` + `textContent`
//!   （防条目名称 / 用户名 / URL 注入 XSS）；
//! - 覆盖：登录（配对码输入）、搜索筛选、查看 / 复制账号密码（HTTPS 下
//!   `navigator.clipboard` 可用）、TOTP 倒计时、强密码生成、只读 / 隐藏导出
//!   权限区分（`/api/me` 权限驱动 UI 显隐）。
//!
//! ### v1 已知边界（有意为之，写入交付说明）
//! - LAN 侧 API **全只读**（无创建 / 编辑 / 删除条目端点）；「只读 / 可写权限
//!   区分」以设备级 `read_only` 呈现：`read_only = true` 的设备只能搜索与看
//!   元数据 + TOTP，不能取明文密码 / 导出；
//! - mDNS 发现为可选 feature `mdns`（默认关闭）：广播 `_keyvault._tcp.local`。
//!
//! ## 测试纪律（`tests/https_loopback.rs`，本地回环、绝不依赖真实网卡）
//! `serve(127.0.0.1:0, 内存假 backend, LanConfig, None)` 起真实 TLS 服务，
//! 用 `reqwest::blocking`（rustls + `danger_accept_invalid_certs`，仅测试）逐项断言：
//! 未配对 401 → 错码 401 且连续错触发 429 → 正码配对拿 Token → 列表 / 详情 /
//! TOTP / 生成 / 登出 → `read_only` 设备取详情 403、`hide_export` 设备导出 403 →
//! 主机侧 `revoke` 后原 Token 401 → `Cache-Control: no-store` 与响应头断言。

mod http;
mod pairing;
mod ratelimit;
mod server;
mod tls;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// 保险库只读数据源（daemon 侧实现；lan-server 自身不依赖 keyvault-core）。
pub trait VaultBackend: Send + Sync + 'static {
    /// 搜索（名称 / 用户名子串不敏感；空 query = 全量）截取前 `limit` 条。
    fn list(&self, query: &str, limit: usize) -> Vec<ItemSummary>;
    /// 条目完整详情（含明文密码；服务器侧按设备权限决定是否下发）。
    fn get(&self, id: &str) -> Option<ItemDetail>;
    /// 条目当前 TOTP（无 TOTP → `None`）。
    fn totp(&self, id: &str) -> Option<TotpNow>;
    /// 强密码生成（不落库）。
    fn generate(&self, params: &GenerateParams) -> Result<String, String>;
    /// 批量导出全部条目详情（Wave 8 P0-12：`GET /api/export` 单次取全，
    /// 消除「逐条 get」的 N+1 锁往返）。默认实现按 `list + get` 逐条兜底；
    /// 有单遍数据源的实现方（daemon）应覆盖为一次锁定全量收集。
    fn export_all(&self) -> Vec<ItemDetail> {
        self.list("", usize::MAX)
            .iter()
            .filter_map(|summary| self.get(&summary.id))
            .collect()
    }
}

/// 列表条目摘要（不含明文密码）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemSummary {
    /// 条目 ID。
    pub id: String,
    /// 名称。
    pub name: String,
    /// 用户名。
    pub username: String,
    /// 主 URL（可空）。
    pub url: Option<String>,
    /// 是否配置 TOTP。
    pub has_totp: bool,
    /// 是否收藏。
    pub favorite: bool,
}

/// 条目完整详情（鉴权 + 权限通过后下发）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemDetail {
    /// 条目 ID。
    pub id: String,
    /// 名称。
    pub name: String,
    /// 用户名。
    pub username: String,
    /// 明文密码。
    pub password: String,
    /// 主 URL。
    pub url: Option<String>,
    /// 备注。
    pub notes: String,
    /// TOTP otpauth URI（无则 `None`）。
    pub totp_uri: Option<String>,
    /// 标签。
    pub tags: Vec<String>,
    /// 更新时间（RFC 3339）。
    pub updated_at: String,
}

/// 当前 TOTP 码与剩余秒数。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpNow {
    /// 当前验证码。
    pub code: String,
    /// 本步剩余秒数。
    pub remaining_secs: u32,
}

/// 强密码生成参数（与 `keyvault_core::generator::PasswordOptions` 字段一致，
/// lan-server 侧自持形态避免依赖 core）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GenerateParams {
    /// 长度。
    pub length: usize,
    /// 大写字母。
    pub upper: bool,
    /// 小写字母。
    pub lower: bool,
    /// 数字。
    pub digits: bool,
    /// 符号。
    pub symbols: bool,
    /// 排除易混淆字符。
    pub exclude_ambiguous: bool,
}

impl Default for GenerateParams {
    fn default() -> Self {
        Self {
            length: 20,
            upper: true,
            lower: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: true,
        }
    }
}

/// 服务配置（新配对设备的默认权限与 TLS 模式）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanConfig {
    /// 只读模式（不能取明文密码 / 导出）。
    pub read_only: bool,
    /// 隐藏导出。
    pub hide_export: bool,
    /// 启用纯 Rust 抗量子混合 TLS 密钥交换（`X25519MLKEM768` 优先，保留经典回退）。
    #[serde(default)]
    pub pqc_tls: bool,
}

/// 一次性配对码（6 位数字、5 分钟有效、一次性）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingCode {
    /// 6 位数字串。
    pub code: String,
    /// 过期时刻。
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// 已配对设备。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanDevice {
    /// 设备 ID（`d-<uuid 短形>`）。
    pub id: String,
    /// 设备名（配对时自报，如 `Chrome on Windows`）。
    pub name: String,
    /// 只读模式。
    pub read_only: bool,
    /// 隐藏导出。
    pub hide_export: bool,
    /// 配对时刻。
    pub paired_at: chrono::DateTime<chrono::Utc>,
    /// 最近一次请求时刻（闲置 12 小时 → Token 失效）。
    pub last_seen: Option<chrono::DateTime<chrono::Utc>>,
}

/// 服务启动结果（同步返回：绑定地址 + TLS 指纹 + PQC 标记 + 控制句柄）。
pub struct LanStartup {
    /// 实际监听地址（端口 0 → 系统分配）。
    pub bind_addr: SocketAddr,
    /// 证书 DER SHA-256 指纹（大写冒号分组 hex）。
    pub tls_sha256_fingerprint: String,
    /// 是否启用了抗量子混合 TLS（`X25519MLKEM768` 优先）。
    pub pqc_tls: bool,
    /// 服务控制句柄。
    pub handle: LanServerHandle,
}

/// 服务控制句柄（主机 UI / daemon IPC 侧使用；`Clone` 共享同一服务）。
#[derive(Clone)]
pub struct LanServerHandle {
    inner: Arc<std::sync::Mutex<LanShared>>,
    thread: Option<Arc<server::StopJoin>>,
}

/// 服务线程与主机侧共享的内部状态（实现者自由扩展私有字段）。
#[derive(Default)]
pub struct LanShared {
    /// 停止标志（accept 循环 ≤200ms 心跳检查）。
    pub(crate) stop: bool,
    /// 当前一次性配对码（同一时刻至多一个有效）。
    pairing: pairing::PairingState,
    /// 已配对设备表（Token → 设备；`devices_path = None` 时纯内存）。
    devices: pairing::DeviceRegistry,
    /// 按客户端 IP 的配对端点指数退避限速。
    ratelimit: ratelimit::RateLimiter,
    /// 新配对设备默认权限（`serve()` 注入；`Default` 场景按最严只读处理）。
    cfg: Option<LanConfig>,
}

impl LanServerHandle {
    /// 已配对设备列表（按配对时间倒序）。
    pub fn paired_devices(&self) -> Vec<LanDevice> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.devices.list()
    }

    /// 生成新的一次性配对码（旧码即刻作废）。
    pub fn new_pairing_code(&self) -> PairingCode {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pairing.new_code(chrono::Utc::now())
    }

    /// 撤销设备（吊销其 Token；幂等，返回是否存在）。
    pub fn revoke(&self, device_id: &str) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.devices.revoke_device(device_id)
    }

    /// 修改设备权限（只读 / 隐藏导出；返回是否存在）。
    pub fn set_device_flags(
        &self,
        device_id: &str,
        read_only: bool,
        hide_export: bool,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.devices.set_flags(device_id, read_only, hide_export)
    }

    /// 服务是否仍在运行。
    pub fn is_running(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        !guard.stop
    }

    /// 停止服务（join 服务线程后返回）。
    pub fn stop(self) {
        if let Some(stop_join) = &self.thread {
            {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.stop = true;
            } // 锁先释放再 join，避免与 accept 循环死锁
            let handle = stop_join
                .join
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(handle) = handle {
                let _ = handle.join();
            }
        }
    }
}

/// mDNS 局域网发现（可选 feature `mdns`，默认关闭）：广播
/// `_keyvault._tcp.local`；失败返回 `None` 不影响服务。
#[cfg(feature = "mdns")]
pub fn announce(port: u16) -> Option<mdns_sd::ServiceDaemon> {
    let daemon = mdns_sd::ServiceDaemon::new().ok()?;
    let info = mdns_sd::ServiceInfo::new(
        "_keyvault._tcp.local.",
        "KeyVault",
        "keyvault.local.",
        "",
        port,
        None,
    )
    .ok()?
    .enable_addr_auto();
    daemon.register(info).ok()?;
    Some(daemon)
}

/// 设备表默认持久化路径（`$XDG_DATA_HOME/keyvault/lan-devices.json`）。
pub fn devices_default_path() -> PathBuf {
    let data = std::env::var_os("XDG_DATA_HOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(|home| PathBuf::from(home).join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from("."));
    data.join("keyvault").join("lan-devices.json")
}

/// 启动局域网 HTTPS 服务（契约见模块文档；Wave 5 子代理 B 实现）。
pub fn serve(
    bind: SocketAddr,
    backend: Arc<dyn VaultBackend>,
    cfg: LanConfig,
    devices_path: Option<PathBuf>,
) -> std::io::Result<LanStartup> {
    server::serve_impl(bind, backend, cfg, devices_path)
}

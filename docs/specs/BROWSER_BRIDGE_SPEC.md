# KeyVault Browser Bridge — KeePassXC-Browser 协议兼容规格书（路线 A）

> **目标**：让 **KeyVault** 直接兼容官方开源浏览器插件 **KeePassXC-Browser**（Chrome / Edge / Firefox 商店现成可用），**免写、免维护自研浏览器扩展**。  
> **参考协议**：公开的 KeePassXC-Browser 协议规范（Native Messaging 4 字节小端长度头 JSON + 本地 Unix Domain Socket + NaCl `crypto_box` 会话加密）。  
> **工程红线**：
> - 全部使用成熟开源库（`crypto_box = "0.9.1"`、现有 workspace 的 `serde_json` / `base64` / `rand` / `url` / `sha2` / `hex` / `zeroize` / `thiserror`），严禁手写 X25519 / XSalsa20-Poly1305。
> - 严禁引入 `webkit2gtk` / `gtk` / `wry` / `tao` / `dioxus` / `rfd` / `notify-rust`。
> - **单个 `.rs` 文件严禁超过 800 行**（含测试文件）。
> - 先冻结公共类型与协议接口，再派 **2～3 个子代理并行**实现互不重叠的模块。
> - 严禁执行 `git commit` / `git push` / 交叉编译。

---

## 1. 整体架构（两段式进程边界）

```text
官方 KeePassXC-Browser 浏览器插件 (Chrome / Edge / Firefox)
   │  stdin / stdout（u32 LE 长度头 + UTF-8 JSON，浏览器标准 Native Messaging）
   ▼
crates/browser-host   (独立小型 Rust 二进制: keyvault-browser-host)
   │  Unix Domain Socket (Linux: $XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer
   │  或回退 /tmp/org.keepassxc.KeePassXC.BrowserServer，权限 0600)
   ▼
crates/app            (运行中的 keyvault-app 后台监听线程 → UiBus → 主线程审批/查询)
   │
   ▼
crates/browser-bridge (纯 Rust 协议库：NaCl crypto_box + 消息编解码 + 状态机 + 配对存储 + Manifest 安装)
   │
   ▼
crates/core           (Vault / VaultItem / search / totp / generator / config)
```

> 安全原则：`keyvault-browser-host` **永不**读取 `.kvlt` 或接触主密码；所有解密、域名匹配、配对审批、锁定检查均在运行中的 `keyvault-app` 内完成。

---

## 2. 新增 Crate 与文件划分（单文件均 <= 800 行）

```text
crates/
├── browser-bridge/              # 纯 Rust 协议与加密库（零 UI 依赖，100% 可单测）
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs               # 公共导出与协议常量（PROTOCOL_VERSION = "2.7.0", HOST_NAME = "org.keepassxc.keepassxc_browser"）
│       ├── crypto.rs            # NaCl crypto_box (X25519 + XSalsa20-Poly1305) 会话密钥对、随机 24B nonce、nonce+1 响应校验、加解密封装（依赖 crypto_box 0.9.1）
│       ├── protocol.rs          # 明文外层包 Envelope & 加密内层请求/响应模型（全部支持 serde）
│       ├── session.rs           # 协议会话状态机（处理全部核心 action）
│       ├── pairing.rs           # 浏览器关联（id + identification publicKey）持久化与管理（JSON，权限 0600）
│       ├── matcher.rs           # 基于 url crate 的 URL/域名匹配逻辑（匹配主域名/子域/精确 URL，过滤回收站）
│       ├── manifest.rs          # Native Messaging Host JSON manifest 生成与一键安装/卸载（Chrome / Chromium / Edge / Brave / Firefox）
│       └── server.rs            # Unix Domain Socket 服务端（accept 循环、并发限制、0600 权限、优雅退出、帧大小上限 1 MiB）
└── browser-host/                # 独立 Native Messaging Proxy 二进制
    ├── Cargo.toml
    └── src/
        └── main.rs              # stdin/stdout 4B LE 长度头 ↔ Unix Domain Socket 双向转发 + CLI（--install / --uninstall / --status）
```

> 注意：`crates/app/src/app.rs` 当前已 752 行，**严禁**再往 `app.rs` 塞大段逻辑！浏览器集成逻辑统一放到新增的小文件：
> - `crates/app/src/browser.rs`（启动/停止 Unix Socket 监听线程、处理 `AppMsg::BrowserRequest`、配对审批队列、匹配凭据返回）
> - `crates/app/src/views/settings.rs` 新增简洁的「浏览器集成」卡片（开关、Socket 路径与状态徽章、已关联浏览器列表与撤销、一键安装/卸载 Native Messaging Manifest 按钮）
> - `crates/app/src/views/modals.rs` 或新建 `crates/app/src/views/modals_browser.rs`（浏览器配对审批弹窗，防止 `modals.rs` 超过 800 行！）

---

## 3. KeePassXC-Browser 核心协议动作清单

| Action | 加密 | 行为 |
|---|---|---|
| `change-public-keys` | 明文 | 交换会话临时公钥（`publicKey`），记录 `clientID`，返回服务端临时公钥 + `version` + `success: "true"` |
| `get-databasehash` | 加密 | 保险库已解锁时返回稳定 SHA-256 hex `hash`（基于 vault 根标识或路径哈希，不泄露主密码）；未解锁返回错误码 `1` (`DATABASE_NOT_OPEN`) |
| `test-associate` | 加密 | 校验 `id` + `key`（浏览器永久识别公钥）是否在已配对列表；未找到返回 `success: "false"` |
| `associate` | 加密 | 收到浏览器永久识别公钥 `idKey` + 会话 `key`，触发桌面端审批（支持配置/测试自动审批回调），保存并返回分配的 `id` 与 `hash` |
| `get-logins` | 加密 | 按 `url` / `submitUrl` / `keys`（匹配已配对浏览器）返回 `entries`（`login`/`password`/`name`/`uuid`/`group`/`stringFields`）与 `count`；未解锁返回错误码 `1` |
| `get-totp` | 加密 | 按 `uuid` 查找条目并通过 `totp-rs` 计算当前验证码返回 `totp`；无 TOTP 返回空/false |
| `generate-password` | 加密 | 调用 `keyvault-core::generator` 生成强密码返回 |
| `set-login` | 加密 | 可选创建或更新登录条目并保存保险库（支持 `uuid` 更新或新建），返回 `hash` 与 `success` |
| `lock-database` | 加密 | 触发桌面端立即锁定（`lock_now()`），返回 `success: "true"` |

### 错误码与响应规范
- 遵循 KeePassXC-Browser 规范：`success` 字段在协议中为字符串 `"true"` / `"false"`；
- 响应 `nonce` 规则：**严格等于请求 `nonce` 按小端/无符号大整数加 1**（24 字节递增，进位传播）；
- 未解锁返回 `errorCode: "1"`、`error: "Database not opened"`；
- 解密失败 / 未知 `action` / 非法 JSON 返回对应错误码，**绝不 panic**；
- `clientID` 校验严格匹配，单条消息大小上限 `1 MiB`（防 OOM）。

---

## 4. Native Messaging Host 清单（`manifest.rs`）

- 默认 Host 名称：`org.keepassxc.keepassxc_browser`
- **Chromium 系**（Chrome / Chromium / Edge / Brave）：
  - `~/.config/google-chrome/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json`
  - `~/.config/chromium/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json`
  - `~/.config/microsoft-edge/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json`
  - `~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json`
  - 含官方 KeePassXC-Browser 扩展 ID 白名单（`allowed_origins`）：
    - Chrome: `chrome-extension://oboonakemofpalcgghocfoadofidjkkk/`
    - Edge: `chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/`
- **Firefox 系**：
  - `~/.mozilla/native-messaging-hosts/org.keepassxc.keepassxc_browser.json`
  - `allowed_extensions`: `["keepassxc-browser@keepassxc.org"]`
- 所有路径操作支持传入自定义 `home_dir` / `base_dir` 参数，确保单元测试 100% 走 `tempfile`。

---

## 5. `config.rs` 最小增量字段

在 `AppConfig` 中新增（加 `#[serde(default)]` 保证向后兼容旧 `config.toml`）：
```toml
[browser]
enabled = false
socket_path = ""        # 留空自动使用 $XDG_RUNTIME_DIR/org.keepassxc.KeePassXC.BrowserServer
```

---

## 6. 验证与验收标准

1. **端到端回环测试（`crates/browser-bridge` 集成测试，全走 `tempfile`）**：
   - 在临时路径启动真实 Unix Domain Socket 服务端；
   - 模拟真实 KeePassXC-Browser 客户端（用 `crypto_box` 真实加密/解密）：
     `change-public-keys` → `get-databasehash` → `associate` → `test-associate` → `get-logins`（验证域名匹配命中/不命中/回收站过滤）→ `get-totp` → `generate-password` → `set-login` → `lock-database` → 再次 `get-logins` 返回 `errorCode = "1"`；
   - 验证错误 nonce / 损坏密文 / 超大帧被安全拒绝且服务端不崩溃。
2. **Native Messaging Proxy 测试（`crates/browser-host`）**：
   - 测试 4 字节 LE 长度头帧编解码与 CLI 参数解析；
   - 测试 Manifest 生成内容（JSON 结构、路径、`allowed_origins` / `allowed_extensions`）及 `tempfile` 目录下的安装/卸载幂等性。
3. **UI 与视觉验证**：
   - `settings_light.png` / `settings_dark.png` 重导出并确认新增「浏览器集成」卡片布局美观、无截断；
   - 不影响既有 89 条测试。
4. **全量门禁**：
   - 全部 `.rs` 文件 `<= 800` 行（`wc -l` 核验）；
   - `cargo test --workspace` 全绿；
   - `cargo clippy --workspace --all-targets -- -D warnings` 零警告零错误；
   - `cargo build --release --workspace`（产出 `keyvault-app` 与 `keyvault-browser-host`）；
   - `ldd target/release/keyvault-app` 与 `ldd target/release/keyvault-browser-host` 零 `webkit` / `gtk` / `gdk` / `soup`。

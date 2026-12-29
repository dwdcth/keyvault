# KeyVault — 全量功能补齐规格书（Wave 1 → Wave 3）

> **前置条件**：在 `BROWSER_BRIDGE_SPEC.md`（KeePassXC-Browser 协议兼容）交付并通过全量门禁后再逐波派发执行。  
> **全局红线（贯穿所有 Wave）**：
> - 严格保持 **Clean-Room**，零复制 `AChep/keyguard-app` 的 `All Rights Reserved` 源码。
> - 全部使用成熟开源库（已核实 USTC 镜像可用），严禁手写密码学 / 协议栈 / OpenPGP / SSH Agent 帧。
> - 严禁引入 `webkit2gtk` / `gtk` / `wry` / `tao` / `dioxus` / `rfd` / `notify-rust`。
> - **单个 `.rs` 文件严禁超过 800 行**（含测试文件）；严禁把 `app.rs` / `modals.rs` 撑爆，新逻辑按独立 crate / 子模块拆分。
> - 每波先冻结公共接口，再派 **2～3 个子代理并行**开发互不重叠模块。
> - 每波完成后跑通 `wc -l <= 800`、`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo build --release --workspace`、所有新二进制 `ldd` 审计。
> - 不执行 `git commit` / `git push` / 交叉编译。

---

## Wave 1：云端同步、双向 `.kdbx` 与在线安全情报

### 1.1 Bitwarden / Vaultwarden 真实同步（`crates/core/src/bitwarden/` 子目录拆分）
- **依赖**：`reqwest`（`rustls` / `json` / `blocking`，或异步桥接 `tokio` 线程）、`pbkdf2`、`hkdf`、`hmac`、`aes`、`cbc`、`argon2`、`base64`、`zeroize`。
- **能力**：
  - `POST /api/accounts/prelogin`：自动识别服务器 KDF 类型（PBKDF2-SHA256 / Argon2id）与迭代参数。
  - `POST /identity/connect/token`：密码登录（支持 2FA TOTP / 邮箱验证码回调接口），获取 `access_token`、`refresh_token` 与 `Key`（受保护对称密钥）。
  - 密钥派生与解封：严格实现 Bitwarden `EncString`（`2.iv|ct|mac` AES-256-CBC + HMAC-SHA256；`0.` AES-256-CBC）解封与加密。
  - `GET /api/sync`：拉取个人与组织 ciphers、folders、collections，解密并合并到 `Vault`；支持本地离线缓存与基于 `revisionDate` 的**冲突解决**（本地脏标记 + 远端更新时间戳比对）。
  - 写回接口：`POST /api/ciphers`、`PUT /api/ciphers/{id}`、`DELETE /api/ciphers/{id}`（含软删除到回收站）。
  - **测试**：使用本地 `std::net::TcpListener` 假服务器做完整端到端回环测试（prelogin → token → sync → 解密 → 创建/修改 → 冲突检测），绝不依赖真实外网。

### 1.2 KeePass `.kdbx4` 完整双向写回（`crates/core/src/kdbx.rs` 拆分）
- **依赖**：`keepass = "0.18.9"`（开启 `save_kdbx4` feature）。
- **能力**：将 `Vault` 指定账户条目完整写入 `.kdbx4`（保留文件夹分组树、标题、用户名、密码、URL、TOTP、备注、自定义字段、标签），支持新建 `.kdbx` 导出与已有 `.kdbx` 回写。
- **测试**：`tempfile` 下 `export_kdbx` → `import_kdbx` 往返一致测试（含中文、TOTP、标签、备注）。

### 1.3 HIBP k-Anonymity 在线泄露密码查询（`crates/core/src/hibp.rs`）
- **依赖**：`reqwest` + 现有 `sha1`。
- **隐私铁律**：仅将密码 SHA-1 hex 的**前 5 位**发送至 `https://api.pwnedpasswords.com/range/{prefix}`，本地比对剩余 35 位后缀，明文密码与完整哈希永不离机。
- **UI 集成**：Watchtower 页增加「在线泄露检测」按钮（默认手动触发，避免后台自动外联）+ 结果回写 `wt_compromised` 并重算评分。
- **测试**：本地回环 mock HTTP 服务测试前缀解析、命中判定与网络失败降级。

### 1.4 Bitwarden Sends 真实 API（`crates/core/src/sends.rs`）
- 依托 `bitwarden` 客户端的 `EncString` 与 HTTP 层，支持 Text Send 创建、加密上传、列表同步、删除与复制分享链接（无 Bitwarden 账户时优雅回退本地草稿模式）。

---

## Wave 2：开发者 Agent、CLI 与 MCP Server

### 2.1 SSH Agent 守护进程（`crates/ssh-agent` + `crates/app/src/ssh_agent_ui.rs`）
- **依赖**：`ssh-agent-lib = "0.6.0"`、`ssh-key = "0.7.1"`、`tokio`。
- **能力**：
  - 监听可配置 Unix Domain Socket（默认 `$XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`，权限 `0600`）。
  - 暴露已解锁 `Vault` 中的 Ed25519 SSH 密钥（`request_identities` / `sign`）。
  - 未解锁时返回空身份列表或拒绝签名；可选「每次签名需桌面弹窗确认」（走 `UiBus` + 独立弹窗文件）。
  - 设置页新增「SSH Agent」卡片：开关、Socket 路径、`export SSH_AUTH_SOCK=...` 一键复制按钮、已加载密钥数徽章。
- **测试**：真实 Unix Socket 回环客户端请求 `identities` + `sign` 并验签。

### 2.2 OpenPGP / GPG 工具与密钥管理（`crates/gpg-tools`）
- **依赖**：`pgp = "0.23.1"`（纯 Rust rPGP，零系统 `gpgme` 动态库依赖，保持 `ldd` 极简！）。
- **能力**：
  - 生成 Ed25519/Curve25519 OpenPGP 密钥对、导入/导出 ASCII Armor 公私钥、计算指纹。
  - 纯 Rust 文本签名/验签、加解密（不依赖外部 `gpg` 二进制）。
  - 若后续需要对接 Git `gpg.program`，提供一个轻量 `keyvault-gpg` 或子命令兼容层。
- **测试**：生成 → 签名 → 验签 → 加密 → 解密 → 导出/再导入往返测试。

### 2.3 CLI 与 MCP Server（`crates/cli` → 二进制 `keyvault-cli`）
- **依赖**：`clap = "4.6.10"`、`rmcp = "3.17.0"`（或零重依赖 stdio JSON-RPC 2.0 MCP 实现）、`keyvault-core`、`keyvault-browser-bridge`。
- **CLI 子命令**：
  - `vault status / list / search / get / totp`
  - `gen password / passphrase / pin / ssh`
  - `watchtower scan`
  - `kdbx import / export`
  - `browser-host install / uninstall / status`
  - `mcp serve`（stdio JSON-RPC MCP Server：暴露只读安全工具 `vault_search`、`vault_get_metadata`、`gen_password`、`watchtower_summary`；**默认禁止直接明文倾倒密码**，需显式 `--allow-secrets` 参数开启）
- **测试**：CLI 参数解析与 `tempfile` 保险库端到端命令测试 + MCP stdio 请求/响应单测。

---

## Wave 3：加密附件、系统密钥环快捷解锁与硬件/Passkey 边界

### 3.1 加密附件（`crates/core/src/attachments.rs` + UI 子模块）
- **存储**：附件独立加密存储在保险库同级 `.kvlt.attachments/` 目录（`XChaCha20-Poly1305`，文件名使用 UUID，元数据记录在 `VaultItem.attachments`）。
- **UI**：详情面板支持上传（`ui.show_file_dialog` 无条件轮询）、下载导出、删除、文本附件内置只读预览（大小限制如 256 KiB 防卡顿）。
- **测试**：上传 → 重新打开保险库 → 读取校验哈希 → 删除清理临时文件。

### 3.2 OS 密钥环 / 生物识别辅助快捷解锁（`crates/app/src/keyring_unlock.rs`）
- **依赖**：`keyring = "4.2.0"`（Linux Secret Service / macOS Keychain / Windows Credential Manager）。
- **安全模型**：默认关闭；用户显式开启时将主密码派生密钥（或包装后的解封材料）存入系统密钥环，并在设置页提供「启用 / 清除系统密钥环快捷解锁」。Linux 桌面环境无 Secret Service 时优雅降级，不报错崩溃。

### 3.3 YubiKey Challenge-Response 与 Passkeys 边界
- **KeePass YubiKey Challenge-Response**：开启 `keepass` 的 `challenge_response` feature 并提供统一 trait（无硬件设备时通过 mock trait 完备单测）。
- **Passkeys（WebAuthn 软件凭据）**：在 `crates/core/src/passkeys.rs` 实现标准 ES256/EdDSA WebAuthn 凭据模型、生成与签名接口（可配合 Browser Bridge 扩展的 passkey 请求动作），并保持与硬件 CTAP2 的清晰边界。

---

---

## Wave 4：Vault 高级体验、规则引擎与迁移增强（来自 `keyguard.dev/docs/` 侧边栏全量审计）

> 对照 `https://keyguard.dev/docs/keepass/` 侧边栏 50 项完整文档目录，排除商业/移动端/中继等不需要项后，补齐剩余全部桌面端实用功能：

### 4.1 URL 匹配模式 & 黑名单 URIs（`crates/core/src/url_match.rs` + `browser-bridge/src/matcher.rs`）
- **条目级 URL 匹配模式**：`BaseDomain`（默认）/ `Host` / `Exact` / `StartsWith` / `Regex`（使用成熟 `regex` crate）/ `Never`。
- **Blocked URIs（黑名单）**：`AppConfig` 新增 `blocked_uris: Vec<String>`，设置页可增删；浏览器桥接 `get-logins` 与 `passkeys-get` 命中黑名单时直接返回空结果，永不自动填充。
- **URL Overrides（URL 覆盖）**：支持把匹配到的 URL 按模板改写后再用外部浏览器打开（如特定内网/容器端口映射或隐私前端）。

### 4.2 Bulk Actions（密码库表格批量操作）
- `crates/app/src/views/vault/` 增加多选复选框列（全选/清空）与悬浮批量操作栏：批量移入文件夹、批量标星/取消标星、批量移入回收站、批量恢复、批量永久删除、批量导出 JSON。
- 严格遵守 `ui.table` `.show()` 闭包外延迟收集动作铁律，且所有交互控件包 `ui.key`。

### 4.3 Email Forwarders（邮箱别名生成）
- 新增 `crates/core/src/email_relay.rs`：支持 **SimpleLogin** / **Addy.io (AnonAddy)** / **Firefox Relay** / **DuckDuckGo Email Protection** API 适配器（API Key 加密保存在配置或保险库中；通过本地 `TcpListener` mock HTTP 完整单测）。
- 生成器页新增「邮箱别名」分段标签，一键生成并复制或直接填入新条目。

### 4.4 Quick Search 独立悬浮快速搜索窗
- 按全局热键 `ctrl-alt-f` 时支持打开轻量悬浮快速搜索面板（键盘 ↑/↓ 选条目、Enter 复制密码、Shift+Enter 复制用户名、Ctrl+T 复制 TOTP、Esc 关闭），免切主工作台页面。

### 4.5 Placeholders（占位符）& 完整迁移导入 / 自动备份策略 / 高级搜索语法
- **高级搜索字段限定语法（`crates/core/src/search_query.rs`）**：支持 `user:`/`username:`、`url:`/`site:`/`domain:`、`name:`/`title:`、`note:`、`tag:`、`folder:`、`type:`/`kind:`、`account:`、`has:totp`/`has:attachment`/`has:passkey`、`is:fav`/`is:trash` 及引号含空格值，AND 混用；主搜索框与 Quick Search 共用。
- **Placeholders**：详情复制/浏览器填充/CLI 支持展开安全占位符（如 `{USERNAME}`、`{PASSWORD}`、`{TOTP}`、`{URL}`、`{REF:item_id:password}`），防循环引用（深度上限 4）。
- **多源导入（Migrating）**：在既有 CSV/JSON/KDBX 基础上，扩展 **Bitwarden JSON**、**1Password `.1pif`/CSV**、**Chrome/Firefox 密码 CSV** 导入映射（全部走 `csv` / `serde_json`）。
- **自动备份策略（Automatic Backups）**：支持配置保留份数、定期快照间隔、自定义备份目录与一键恢复备份列表。
- **Environments（环境变量一键注入）**：在已有 `Env` 条目类型基础上，支持 `.env` 文件导入/导出、CLI `env run -- <cmd>` 注入子进程环境变量（明文不落盘）。

### 4.6 明确排除项（不需要 / 非目标）
- 商业授权：`Premium`、`License keys`
- 移动端/穿戴专有：`Android keyboard autofill`、`Wear OS`、`Credential Exchange (Android)`、`Platform support`
- 远端跨设备私有中继：`Linked devices`、`Self-host a relay server`
- 纯文档元页面：`Get started`、`Troubleshooting`、`Send feedback`、`Architecture`、`Custom field conventions`（已内化为模型字段）

---

## 并行子代理分工矩阵（零文件重叠契约）

> 每波派发给 Claude Code 时遵循同一节奏：**主代理先冻结根 `Cargo.toml` + 公共 trait/类型（~2 分钟）→ 同时启动 3 个子代理（A / B / C）并行写互不重叠的文件 → 主代理统一接线与跑全量门禁**。  
> **严禁**任何两个子代理同时修改同一个文件；新 UI 逻辑一律放独立小文件，禁止往已 758 行的 `app.rs` 或 675 行的 `modals.rs` 塞大块代码。

### Wave 2 并行分工（开发者生态 & CLI / MCP）
| 子代理 | 独占文件 / 目录 | 核心交付 & 自测命令 |
|---|---|---|
| **A（SSH Agent + Approvals）** | `crates/ssh-agent/**`、`crates/app/src/ssh_agent_ui.rs`、`crates/app/src/views/modals_ssh.rs` | `ssh-agent-lib` UDS 守护进程（`0600`）、Ed25519 列表/签名、桌面审批弹窗、`cargo test -p keyvault-ssh-agent` |
| **B（OpenPGP / Git Signing）** | `crates/gpg-tools/**` | 纯 Rust `pgp` (rPGP) 密钥生成/导入导出/指纹/签名验签/加解密、`cargo test -p keyvault-gpg-tools` |
| **C（CLI + MCP Server）** | `crates/cli/**` | `clap` 子命令（`vault`/`gen`/`watchtower`/`kdbx`/`browser-host`/`env run`/`mcp serve`）+ 默认只读安全策略、`cargo test -p keyvault-cli` |

> *主代理收口*：统一在 `settings.rs` 加「SSH Agent / GPG」精简卡片入口、在 `app_run.rs` 挂接 `UiBus` 消息路由、跑全量门禁。

### Wave 3 并行分工（附件 / 快捷解锁 / Passkeys / 硬件）
| 子代理 | 独占文件 / 目录 | 核心交付 & 自测命令 |
|---|---|---|
| **A（Encrypted Attachments）** | `crates/core/src/attachments.rs`、`crates/app/src/views/vault/attachments.rs` | `.kvlt.attachments/` 独立 XChaCha20-Poly1305 加密存储、上传/下载/删除/256 KiB 文本预览、`cargo test -p keyvault-core attachments` |
| **B（OS Keyring + YubiKey）** | `crates/app/src/keyring_unlock.rs`、`crates/core/src/yubikey.rs` | `keyring` 快捷解锁与降级、`keepass` `challenge_response` trait + mock 单测、`cargo test -p keyvault-core yubikey` |
| **C（Passkeys + Browser Bridge 扩展）** | `crates/core/src/passkeys.rs`、`crates/browser-bridge/src/passkeys.rs` | WebAuthn ES256/EdDSA 软件凭据 + `passkeys-register` / `passkeys-get` 协议处理器 + 回环测试、`cargo test -p keyvault-browser-bridge` |

> *主代理收口*：在 `browser-bridge/src/session.rs` 注册 `passkeys-register` / `passkeys-get` 分支、在 `vault/detail.rs` 和 `settings.rs` 挂载精简入口、跑全量门禁。

### Wave 4 并行分工（Vault 高级体验、规则引擎与迁移增强）
| 子代理 | 独占文件 / 目录 | 核心交付 & 自测命令 |
|---|---|---|
| **A（规则引擎 & 占位符）** | `crates/core/src/url_match.rs`、`crates/core/src/placeholders.rs`、`crates/core/src/email_relay.rs` | 条目级 URL 匹配模式（含 `regex`）、Blocked URIs、URL Overrides、防循环 `{REF:...}` 占位符、4 大 Email Forwarder 适配器 + mock HTTP 单测 |
| **B（多源导入 & 自动备份 & Env）** | `crates/core/src/importers/**`、`crates/core/src/backup.rs`、`crates/core/src/env_export.rs` | Bitwarden JSON / 1Password / Chrome & Firefox CSV 导入器、自动备份保留策略与一键恢复、`.env` 导入导出与子进程注入器 |
| **C（UI 高级交互）** | `crates/app/src/views/vault/bulk.rs`、`crates/app/src/views/quick_search.rs`、`crates/app/src/views/generator_relay.rs` | 表格多选批量操作栏、独立悬浮 Quick Search 面板、生成器「邮箱别名」分段视图 |

> *主代理收口*：在 `browser-bridge/src/matcher.rs` 接入 `url_match` + `blocked_uris`、在 `views/vault/mod.rs` 挂载 `bulk.rs`、在 `app_run.rs` 绑定 Quick Search 热键、在 `views/generator.rs` 挂载 `generator_relay.rs`、跑全量门禁。

---

## Wave 5：后台常驻服务（`keyvaultd`）与局域网安全共享

> **目标 1（省内存常驻）**：关闭 CPUI 界面后彻底释放字体/渲染缓冲/窗口内存，仅保留 **~3–8 MB** 的纯无头 Rust 服务进程 `keyvaultd` 持续服务浏览器插件、SSH Agent、定时备份与云同步。  
> **目标 2（局域网单端部署）**：局域网内仅在一台主机运行 `keyvaultd`，其他电脑/手机/平板免装客户端，通过加密 HTTPS Web UI（或远端配对）安全访问密码库。

### 5.1 后台常驻服务架构（`crates/daemon` → 二进制 `keyvaultd`）
- **职责拆分**：
  - **`keyvaultd`（无 UI、无 CPUI、无字体依赖）**：
    - 持有解锁态保险库（`zeroize` 内存管理）、自动锁定计时器、定期自动备份、后台 Bitwarden 同步；
    - 托管 `browser-bridge` UDS 监听（关闭 GUI 后 KeePassXC-Browser 依旧正常工作）；
    - 托管 `ssh-agent` UDS 监听（关闭 GUI 后 `ssh` / `git` 依旧正常签名）；
    - 暴露本地控制 IPC（`$XDG_RUNTIME_DIR/keyvaultd.sock`，权限 `0600` + Linux `SO_PEERCRED` 同 UID 校验，Windows Named Pipe）；
    - 提供可选 `systemd --user` 单元模板（`keyvaultd.service`）。
  - **低内存工程约束与实测门禁**：
    - **`keyvaultd` 强制 `tokio::runtime::Builder::new_current_thread()`**（单事件循环线程，禁止多核默认开 8–32 个工作线程栈），且不链接 CPUI / 字体引擎 / 冗余词典；
    - **Argon2id 峰值回收**：每次解锁/加密/保存 KDF 完成后立刻 `drop` 临时缓冲，并在 Linux 上通过 `#[cfg(target_os = "linux")]` 调用 `libc::malloc_trim(0)` 将 64 MiB KDF 临时 arena 立刻归还内核（防止 glibc RSS 虚高）；
    - **默认窗口尺寸控制**：考虑合理默认尺寸（如 `1120×720` 或保持 `1280×800` 可配）控制 Wayland SHM 缓冲面积；
    - **实测内存门禁**（使用 `/proc/<pid>/smaps_rollup` 的 PSS / RssAnon 实测并写入交付报告）：
      - `keyvaultd` 无界面稳态内存：**目标 `< 10 MB`**（预期 3–8 MB）；
      - `keyvault-app` 有界面 1× 稳态 PSS（不含系统共享字体文件页）：**目标 `~30 MB`**（预期 18–32 MB）。
  - **`keyvault-app`（按需启动薄客户端）**：
    - 关闭窗口 = 彻底退出 UI 进程、100% 释放 CPUI 与 CJK 字体内存；
    - 重新启动 = 自动连接 `keyvaultd.sock`，若服务处于解锁态则**秒开直进密码库，无需重输主密码**；
    - 审批联动：当 `keyvaultd` 收到浏览器配对 / SSH 签名 / 同步冲突而 UI 未运行时，发系统通知并支持按需拉起 `keyvault-app --prompt <id>`；
    - 兼容保留：用户也可在设置中切换「单进程模式」vs「`keyvaultd` 服务模式」。

### 5.2 局域网安全共享（`crates/lan-server`）
- **技术选型（已核实 USTC 镜像可用）**：`axum 0.8.9` + `tokio-rustls 0.26.6` + `rcgen 0.14.12` + `mdns-sd 0.23.1`（可选局域网发现）。
- **零安装内嵌 Web UI**：
  - 用 `include_str!` 将零依赖、零 CDN 的原生 `index.html` / `app.css` / `app.js` 打进 `keyvaultd` 二进制（未压缩仅 ~20–70 KB，复用设备系统字体零缺字）；
  - 严禁把条目名称/用户名/URL 拼进 `innerHTML`（统一 `createElement` + `textContent` 防 XSS）；
  - 覆盖：登录/配对、搜索筛选、查看/复制账号密码、TOTP 倒计时、强密码生成、只读/可写权限区分。
- **安全红线（缺一不可）**：
  1. **默认关闭**，仅在用户显式启用并选定监听网卡/端口后启动（避免误暴露公网）。
  2. **强制 TLS（HTTPS）**：使用 `rcgen` 生成局域网自签证书并在主机 UI 显示 **SHA-256 证书指纹**；严禁明文 HTTP 传输凭据（同时保证局域网浏览器 `navigator.clipboard` 正常可用！）。
  3. **设备配对 + 短期会话 Token + 防爆破限速**：新设备访问需输入主机端一次性 6 位配对码（或主机 UI 弹窗审批）+ 独立会话 Token（支持在主机设置页一键查看/撤销设备），失败指数退避限速，闲置自动过期。
  4. **最小权限**：支持为局域网设备勾选「只读模式」/「隐藏导出」；所有请求走严格 CORS 与 `Cache-Control: no-store`。
  5. **可选发现**：可选 mDNS 广播 `_keyvault._tcp.local`，也支持直接访问 `https://<lan-ip>:<port>` 与二维码扫码打开。
- **远端轻客户端/CLI 预留**：同一套 HTTPS + Token API 也供局域网其他电脑的 `keyvault-cli` / 后续轻客户端直接调用。

### 5.3 Wave 5 并行子代理分工矩阵（零文件重叠）
| 子代理 | 独占文件 / 目录 | 核心交付 & 自测命令 |
|---|---|---|
| **A（Daemon 控制协议与服务）** | `crates/daemon/**`、`crates/daemon/systemd/keyvaultd.service` | `keyvaultd.sock` 本地 IPC（`0600` + `SO_PEERCRED`）、托管 browser-bridge & ssh-agent & 定时备份/自动锁定、无 GUI 端到端测试、`cargo test -p keyvault-daemon` |
| **B（LAN HTTPS Server + Web UI）** | `crates/lan-server/**`（含 `assets/{index.html,app.css,app.js}`） | `axum` + `tokio-rustls` + `rcgen` 自签 TLS、配对码审批 + 限速 + 设备撤销、零 XSS 原生 Web UI、本地回环 HTTPS 集成测试、`cargo test -p keyvault-lan-server` |
| **C（App 薄客户端对接 & 设置卡）** | `crates/app/src/daemon_client.rs`、`crates/app/src/views/settings_service.rs` | 连接 `keyvaultd.sock` 状态切换、关闭释放 UI 提示、局域网共享卡片（开关/网卡端口/TLS 指纹/一次性配对码/已配对设备撤销） |

> *主代理收口*：统一在 `main.rs` 支持 `--prompt <id>` 与服务模式启动检测、在 `views/settings.rs` 挂载 `settings_service.rs`、跑全量门禁与 `keyvaultd` RSS 内存实测。

---

## Wave 5.5：长期维护基线与自动化 CI 门禁
- **`UPSTREAM_BASELINE.md`**：记录三大上游基准锚点（`AChep/keyguard-app v3.15.0 / 2026-12-22`、`KeePassXC-Browser protocol 2.7.0`、`Bitwarden / Vaultwarden API`）、`cargo update` / `cargo audit` 升级检查清单、新增功能按小模块接入流程。
- **`.github/workflows/ci.yml`**：自动执行全仓 `wc -l <= 800` 检查、`cargo test --workspace`、`cargo clippy --workspace --all-targets -- -D warnings`、Release 构建 + 全部二进制 `ldd` 零 WebKitGTK/GTK/OpenSSL/gpgme/libdbus/libusb 审计，以及可选定期 `cargo audit`。
- **`README.md` 终版对齐**：汇总 Wave 0 → Wave 5.6 全部已实现能力、构建运行与低内存服务部署指引。

## Wave 5.6：终版体验打磨、性能优化与全界面视觉验收
- **UI 筛选完善**：密码库搜索条补齐 **标签 (`tag`)** 与 **账户 (`account`)** 下拉框（对齐 `filter_items_named`），以及高级搜索限定词语法提示气泡。
- **规则与备份可视化管理**（新独立文件 `crates/app/src/views/settings_rules.rs`）：**Blocked URIs** 黑名单增删、**URL Overrides** 增删、**自动备份策略**（保留份数 / 间隔 / 目录 / 一键恢复）可视化配置。
- **界面更人性化（UX）**：
  - 暗色主题输入框边框对比度微调（解决首轮 PNG 复核指出的偏弱问题）；
  - 收藏列表头与星标对齐统一、空态快捷操作引导、更直观的复制/锁定/报错提示；
  - `SSH Agent` 密钥快照监听 `vault_rev` 自动刷新（修复解锁态原地修改密钥内容不触发重刷的已知边界）。
- **性能优化 & 内存实测**：
  - 仅在主题/强调色/紧凑模式变化时调用 `ui.set_themes` / 减少热路径冗余克隆；
  - 1,000+ 条目过滤与渲染基准自测；
  - Argon2id 解锁/保存后统一 `malloc_trim(0)`（Linux），实测 `keyvaultd`（目标 `< 10 MB`）与 `keyvault-app` 1× 稳态 PSS（目标 `~30 MB`）。
- **离屏 PNG 全界面补拍与肉眼复核**：补拍 `quick_search`、`vault_bulk`、`generator_relay`、`settings_service`、`settings_rules`、`sync_conflict` 弹窗（明/暗主题），核查无截断/重叠/发灰。

---

## 推进顺序
1. 当前：`wG:p2` 完成 **Wave 5**（`keyvaultd` 后台常驻服务 + 局域网 HTTPS 共享 + 低内存实测门禁）。
2. 执行 **Wave 5.5**（`UPSTREAM_BASELINE.md` + `.github/workflows/ci.yml` + `README.md` 终版汇总）。
3. 执行 **Wave 5.6**（UI 筛选/规则可视化/人性化打磨/性能优化 + 全界面离屏 PNG 补拍验收）。

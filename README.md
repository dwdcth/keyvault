# KeyVault

> **Clean-Rust 密码管理器全家桶**：纯 CPU 软件渲染桌面 GUI + 无头低内存常驻守护
> + CLI + MCP server + 浏览器桥接 + 局域网 HTTPS 共享。
> Rust（edition 2024）· cpui 0.4.3 纯软件渲染 · rustls TLS · 纯 Rust rPGP——
> **零 WebKitGTK / GTK / OpenSSL / gpgme / DBus / USB 动态依赖**（4 个二进制
> ldd 实测审计，见「全量门禁」）。

## 1. 项目定位

一个 **9-crate Cargo workspace**，产出 **4 个二进制**：

| 二进制 | 形态 | 用途 |
|---|---|---|
| `keyvault-app` | 桌面 GUI（cpui 0.4.3，纯 CPU 软件渲染） | 主工作台；亦可作 `keyvaultd` 的薄客户端与 `--prompt` 审批窗 |
| `keyvaultd` | 无 UI 低内存常驻守护（实测稳态 Pss 3.3 MB） | 关 GUI 后持续服务浏览器插件 / SSH Agent / 定时备份 / 云同步 / LAN 共享 |
| `keyvault-cli` | 命令行 + MCP stdio server | 脚本化与 Agent 化访问（默认只读安全策略） |
| `keyvault-browser-host` | 独立 Native Messaging 宿主 | 浏览器扩展 ↔ 桥接的双向泵进程 |

**功能对标三大上游**（锚点版本与差距跟踪见
[UPSTREAM_BASELINE.md](UPSTREAM_BASELINE.md)）：

1. `AChep/keyguard-app`（v3.15.0）——桌面密码管理器功能矩阵与交互范式；
2. **KeePassXC-Browser 协议**（2.7.0）——浏览器扩展集成协议；
3. **Bitwarden / Vaultwarden API**——云端同步与 Sends。

**Clean-Room 声明**：本仓库为净室实现，只对标公开文档描述的功能行为，
不复制 / 翻译 / 派生任何上游源码（keyguard-app 为 All Rights Reserved）、
专有图标资源或商标；一切实现均为 Rust + 成熟开源 crate 的独立表达。

**工程红线**（长期不变量）：单 `.rs` 文件 ≤ 800 行（含测试）；
`cargo clippy -D warnings` 零警告；禁引入 webkit2gtk / gtk / wry / tao /
dioxus / rfd / notify-rust；禁手写密码学 / 协议栈 / OpenPGP / SSH Agent 帧。

## 2. 全能力矩阵（Wave 0 → 7.5）

### 保险库与 KDF（Wave 0）

- **加密存储**：Argon2id KDF + XChaCha20-Poly1305 AEAD；原子写 + 3 份轮换备份。
- **密钥安全**：主密码缓冲 `ZeroizeOnDrop` 擦除；常量时间比较。
- **多账户**：Local / Bitwarden / KeePass `.kdbx` 三类账户 + 条目级
  `account_id` 合并视图；回收站（软删除 / 恢复 / 永久删除）、收藏、文件夹树、
  标签；登录 / 卡片 / 身份 / 备注 / SSH 密钥 / 环境变量等多类型条目。
- **桌面 UI**：明 / 暗双主题 + 六套强调色 + 紧凑密度；六页工作台（密码库 /
  生成器 / 安全体检 / 安全发送 / 账户 / 设置）+ 统一弹窗收口；纯 CPU
  矢量徽标（零外部资源）。

### TOTP（Wave 0）

- RFC 6238 官方测试向量校验；6 / 8 位 + SHA-1 / 256 / 512；`otpauth://` URI
  解析与生成；GUI 实时倒计时；CLI `vault totp`。

### 生成器（Wave 0 / 4）

- 强密码（易混字符排除）/ EFF 词表助记词 / PIN / **Ed25519 SSH 密钥对**
  （真实可导入 `~/.ssh`）/ 邮箱别名（Wave 4 转发服务）；熵值评估 +
  zxcvbn 强度评分。

### Watchtower 安全体检（Wave 0 / 1）

- **8 维扫描**：弱密码 / 重复密码 / 未开 2FA / 不安全 HTTP 链接 / 即将过期 /
  重复条目 / 信息不全 / 已泄密哈希前缀；总分制报告 + 分类下钻。
- **HIBP k-匿名在线泄露查询**（Wave 1）：仅 SHA-1 **前 5 位**离机，本地比对
  剩余后缀；手动触发（不后台自动外联）；网络失败优雅降级。

### Bitwarden / Vaultwarden 双向同步（Wave 1）

- `prelogin` 自动识别 KDF 类型与参数；`token` 密码登录（含 2FA 回调接口）；
  `sync` 拉取解密合并；ciphers 增删改（含软删除回收站）；本地离线缓存。
- **冲突解决**：本地脏标记 + `revisionDate` 时间戳比对 + 同步冲突弹窗
  （`modals_sync.rs`）。

### KeePass `.kdbx4` 双向写回（Wave 0 / 1）

- 导入：真实解析 KDBX 4（ChaCha20 / AES，KeePassXC 生成的文件实测兼容）；
- 写回：文件夹分组树 / 标题 / 用户名 / 密码 / URL / TOTP / 备注 / 自定义字段 /
  标签完整写回（`export_kdbx` ⇄ `import_kdbx` 往返一致测试）；
- KVBAK 加密备份格式（导出 / 导入往返校验）。

### 安全发送 Sends（Wave 1）

- Bitwarden Sends 真实 API：创建 / 加密上传 / 列表同步 / 删除 / 分享链接复制；
- 无 Bitwarden 账户时优雅回退本地加密草稿模式。

### SSH Agent 守护（Wave 2）

- `$XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`（0600）暴露保险库 Ed25519 密钥：
  `request_identities` / `sign`；
- **可插拔签名审批 trait**（桌面弹窗确认 / 免确认）；未解锁返回空身份或拒绝；
- 设置页：开关 / socket 路径 / `export SSH_AUTH_SOCK=...` 一键复制 / 已加载
  密钥数徽章；
- `keyvaultd` 托管后**关闭 GUI 也能签名**（`ssh` / `git ssh` 正常工作）。

### 纯 Rust OpenPGP 工具（Wave 2）

- `pgp`（rPGP，零系统 `gpg` / `gpgme` / `libusb` 依赖）：Ed25519 +
  Curve25519 密钥对生成、ASCII Armor 导入导出、指纹计算、detached
  签名 / 验签、文本加解密。

### CLI 与 MCP server（Wave 2 / 4）

- 7 大命令组（详见第 4 节）；`--json` 结构化输出；`KEYVAULT_PASSWORD`
  环境变量。
- **默认只读安全策略**：`vault get` 密码 / TOTP 密钥遮蔽（`•••`），显式
  `--allow-secrets` 才放行明文。
- MCP stdio（行分隔 JSON-RPC 2.0）：`vault_search` / `vault_get_metadata` /
  `gen_password` / `watchtower_summary`；默认不吐密码明文。

### 加密附件（Wave 3）

- `.kvlt.attachments/` 独立目录 XChaCha20-Poly1305 加密存储（UUID 文件名）；
- 上传 / 下载导出 / 删除；≤ 256 KiB 文本附件内置只读预览。

### 系统密钥环快捷解锁（Wave 3）

- `keyring`（Linux Secret Service 走纯 Rust zbus / macOS Keychain /
  Windows Credential Manager）；默认关闭、显式开启；无 Secret Service
  守护时优雅降级不崩溃。

### YubiKey Challenge-Response（Wave 3）

- 统一 trait + mock 完备单测（硬件适配边界清晰，留待按需接线）。

### Passkeys（Wave 3）

- WebAuthn **ES256 / EdDSA 软件凭据**模型、生成与签名；
- 浏览器桥接 `passkeys-register` / `passkeys-get` 动作（与硬件 CTAP2
  清晰边界）。

### 浏览器桥接（Wave 0，KeePassXC-Browser 协议 2.7.0 兼容）

- 官方开源扩展 **KeePassXC-Browser**（Chrome / Edge / Firefox 商店）**直连**，
  零自研扩展维护成本；
- NaCl `crypto_box`（X25519 + XSalsa20-Poly1305）会话加密 + nonce 小端加一；
- 全动作状态机：`change-public-keys` / `get-databasehash` / `associate` /
  `test-associate` / `get-logins` / `get-totp` / `generate-password` /
  `set-login` / `lock-database` + passkeys 两个动作；
- 域名匹配（子域 / 回收站过滤）、配对存储（JSON 0600）、Native Messaging
  清单一键安装（Chrome / Chromium / Edge / Brave / Firefox）、UDS 服务端
  （并发上限 + 1 MiB 帧上限 + 优雅退出）；
- **安全边界**：host 进程永不接触 `.kvlt` 与主密码；锁定时返回错误码；
  端到端回环测试（真实 UDS + 真实双端加解密）。

### URL 匹配规则（Wave 4）

- 条目级匹配模式：`BaseDomain`（默认）/ `Host` / `Exact` / `StartsWith` /
  `Regex` / `Never`；
- **Blocked URIs 黑名单**：命中直接返回空结果，永不自动填充；
- **URL Overrides**：按模板改写匹配 URL 后再打开（内网端口映射 / 隐私前端）。

### 占位符（Wave 4）

- `{USERNAME}` / `{PASSWORD}` / `{TOTP}` / `{URL}` / `{REF:item_id:field}`
  交叉引用展开；深度上限防循环；详情复制 / 浏览器填充 / CLI 共用。

### 批量操作（Wave 4）

- 表格多选（全选 / 清空）+ 悬浮批量操作栏：移入文件夹 / 标星取消标星 /
  移入回收站 / 恢复 / 永久删除 / 导出 JSON。

### Email 转发别名（Wave 4）

- **SimpleLogin / Addy.io (AnonAddy) / Firefox Relay / DuckDuckGo Email
  Protection** 四家 API 适配器（mock HTTP 完整单测）；API Key 加密保存。

### Quick Search 热键悬浮（Wave 4）

- 全局热键 `Ctrl+Alt+F` 拉起轻量悬浮快速搜索面板：`↑`/`↓` 选条目、
  `Enter` 复制密码、`Shift+Enter` 复制用户名、`Ctrl+T` 复制 TOTP、`Esc` 关闭，
  免切主工作台。

### 高级搜索限定语法（Wave 4）

- `user:` / `url:` / `name:` / `note:` / `tag:` / `folder:` / `type:` /
  `account:` / `has:totp` / `has:attachment` / `has:passkey` / `is:fav` /
  `is:trash` + 引号含空格值 + AND 混用；主搜索框与 Quick Search 共用。

### 多源导入（Wave 0 / 4）

- CSV / JSON / `.kdbx` 基础上扩展：**Bitwarden JSON、1Password（.1pif /
  CSV）、Chrome / Firefox 密码 CSV** 导入映射（全部走 `csv` / `serde_json`）。

### 自动备份（Wave 0 / 4 / 5.6）

- 保留份数 / 定期间隔 / 自定义备份目录 / 备份列表**一键恢复**；
- Wave 5.6 起在设置页可视化管理（`settings_rules.rs`）。

### 环境变量注入（Wave 4）

- Env 条目 + `.env` 导入导出 + `env run -- <cmd>` 注入子进程环境变量
  （明文仅存内存**不落盘**；stdio 与退出码透传）。

### keyvaultd 低内存守护（Wave 5）

- **实测稳态 Pss 3.3 MB**（`smaps_rollup`；解锁 KDF 峰值约 70 MB 经
  `malloc_trim(0)` 立即回收）；
- 托管：浏览器桥接 UDS / SSH Agent UDS / 定期自动备份 / 自动锁定计时 /
  后台 Bitwarden 同步 / LAN 服务生命周期；
- 控制 IPC：`$XDG_RUNTIME_DIR/keyvaultd.sock`（**0600 + `SO_PEERCRED`
  同 UID 校验**）；`keyvault-app --prompt <id>` 审批联动（拉起薄客户端
  审批窗，UI 不可用时纯协议往返降级）；
- 部署与模式切换见第 5 节。

### LAN HTTPS 共享（Wave 5）

- `axum` + `tokio-rustls` + `rcgen` 自签 TLS + 内嵌**零 CDN** 原生 Web UI
  （`include_str!` 打进二进制；统一 `textContent` 防 XSS）；
- 覆盖：登录配对 / 搜索筛选 / 查看复制账号密码 / TOTP 倒计时 / 强密码生成 /
  只读与可写权限区分；
- 同一套 HTTPS + Token API 供局域网其他电脑的 `keyvault-cli` / 轻客户端
  直接调用；安全模型五条见第 6 节。

### 规则 / 备份可视化管理（Wave 5.6）

- Blocked URIs / URL Overrides / 自动备份策略（保留份数 / 间隔 / 目录 /
  一键恢复）全部在设置页独立视图（`settings_rules.rs`）可视化增删改。

### Windows Named Pipes 与注册表 Native Messaging（Wave 6）

- **安全命名管道**：`PIPE_REJECT_REMOTE_CLIENTS`（拒 SMB 远端）、
  `FILE_FLAG_FIRST_PIPE_INSTANCE`（首实例防劫持）、当前用户 SID 独占
  SDDL DACL `D:(A;;GA;;;<USER_SID>)`；
- **全双工防死锁**：`browser-bridge::win_pipe` 全程 `FILE_FLAG_OVERLAPPED`
  + 独立读写事件 + `CancelIoEx`（`close_for_eof()` 映射干净 EOF）；
- **浏览器注册表**：`winreg` 读写 `HKCU\Software\<Vendor>\...\NativeMessagingHosts`
  （自动剥离 `\\?\` verbatim 前缀），命名管道遵循 KeePassXC 约定
  `\\.\pipe\org.keepassxc.KeePassXC.BrowserServer_<USERNAME>`；
- **SSH Agent / `keyvaultd`**：自包 `SecureNamedPipeListener` 监听
  `\\.\pipe\keyvault-ssh-agent_<USERNAME>`；`keyvaultd` 走 tokio 轮转实例
  `\\.\pipe\keyvaultd_<USERNAME>` + `ctrl_c()` 停机。

### 端到端接线收尾（Wave 7）

- **Passkeys 端到端**：`Vault::passkeys` 向后兼容持久化；桌面端与
  `keyvaultd` 均已接通 `passkeys-register` / `passkeys-get`（含黑名单拦截与
  保存失败回滚）；详情页支持展示匹配域名的 Passkeys 并删除。
- **多源导入（UI + CLI）**：设置页 `settings_import.rs` 与
  `keyvault-cli import` 支持 Bitwarden JSON / 1Password / Chrome / Firefox CSV
  （文件夹按名去重复用）。
- **占位符 / URL 改写 / `.kdbx4` 导出 UI**：浏览器填充与详情复制接入
  `placeholders::expand`；详情页安全打开 URL（`url::Url::parse` 校验
  `http`/`https` + `resolve_override`；Windows 使用 `rundll32.exe` 杜绝
  `cmd.exe` 注入）；账户页提供 `.kdbx4` 导出弹窗；`keyvault-cli gpg` 提供
  完整 OpenPGP 子命令。
- **`keyvaultd` 心跳与跨平台默认路径**：后台 30s `attach()` +
  `prompt_list()` 轮询；`store.rs` / `config.rs` / `settings.rs` /
  `host_cmd.rs` 统一适配 Windows `%APPDATA%` / `%LOCALAPPDATA%` 与
  `keyvault-browser-host.exe`。

### GUI GPG / `.env`、SSH 推送模式与无感接管（Wave 7.5）

- **GUI GPG 与 `.env` 面板**：`settings_gpg.rs` 提供纯 Rust rPGP 密钥生成 /
  指纹 / 签名验签 / 加解密（私钥口令仅驻留会话内存）；`Env` 条目详情页提供
  `.env` 文件导入 / 导出（Unix 写出 `0600`）。
- **SSH Agent 推送模式**：配置 `[ssh_agent] mode = "listen" | "push"`，推送
  模式复用 `ssh-agent-lib` `Client` 对接系统 `\\.\pipe\openssh-ssh-agent`
  （免设 `SSH_AUTH_SOCK`），严格逐钥增量添加/移除，绝不调用
  `remove_all_identities`。
- **服务模式无感接管**：`cfg.daemon.enabled` 且检测到 `keyvaultd` 已解锁时，
  `keyvault-app` 直接跳过输主密码进入轻量代理视图 `daemon_vault.rs`
  （零本地解密副本，支持搜索 / 复制 / TOTP / 生成 / 备份 / 锁定 / 切回本地）。

### 界面与性能打磨（Wave 5.6）

- 密码库筛选补标签 / 账户下拉框 + 高级搜索语法提示气泡；
- 暗色主题输入框对比度、收藏列表头对齐、空态引导、提示文案优化；
- SSH Agent 密钥快照监听 `vault_rev` 解锁态自动刷新；
- 仅主题 / 强调色 / 紧凑模式变化时调用 `ui.set_themes`；热路径减少冗余克隆；
  1,000+ 条目过滤与渲染基准自测。

### 桌面原生集成（Wave 0）

- Wayland `zbus` SNI 托盘 + close-to-tray 生命周期；XDG Portal 全局热键
  （`Ctrl+Alt+K` 唤窗，可自定义）；系统通知；剪贴板复制 + 倒计时自动清空；
  无操作自动锁定；单实例二次启动自动唤窗；
- **离屏视觉验收**：`visual_tests.rs` 用 `cpui::Offscreen` 1280×800 导出全部
  页面 × 明 / 暗主题 + 锁定页 + 关键弹窗的 PNG 至 `target/visual-review/`，
  并断言像素非空白（无头环境可跑，需系统 CJK 字体）。

## 3. Workspace 结构（9 crates）

| crate（包名） | 类型 | 职责 |
|---|---|---|
| `crates/core`（`keyvault-core`） | 核心库 | 零 UI 依赖的密码管理引擎：模型 / 加密存储 / TOTP / 生成器 / Watchtower / 搜索与限定语法 / 导入导出 / `.kdbx4` 双向 / Bitwarden 同步 / HIBP / Sends / 附件 / Passkeys / YubiKey trait / URL 规则 / 占位符 / 邮箱别名 / 自动备份 / env |
| `crates/app`（`keyvault-app`） | GUI bin | cpui 0.4.3 桌面工作台（六页 + 统一弹窗 + 托盘 / 热键 / 通知 / 剪贴板 / 单实例）+ keyvaultd 薄客户端（`daemon_client.rs`、`--prompt` 审批窗） |
| `crates/browser-bridge`（`keyvault-browser-bridge`） | 协议库 | KeePassXC-Browser 协议 2.7.0 兼容：`crypto_box` 会话加密 / 帧编解码 / 协议状态机 / 配对存储 / 域名匹配 / manifest 安装 / UDS 服务端 |
| `crates/browser-host`（`keyvault-browser-host`） | 宿主 bin | Native Messaging 宿主：stdin/stdout ↔ UDS 双向泵（半关闭退出语义）+ 清单管理 CLI |
| `crates/ssh-agent`（`keyvault-ssh-agent`） | 协议库 | SSH Agent 守护核心：0600 UDS、identities / sign、可插拔 `SignApproval` 审批 |
| `crates/gpg-tools`（`keyvault-gpg-tools`） | 工具库 | 纯 Rust OpenPGP（rPGP）：密钥对生成 / Armor 往返 / 指纹 / 签名验签 / 加解密 |
| `crates/cli`（`keyvault-cli`） | CLI bin | 全命令面（库目标可测）+ MCP stdio server（默认只读安全策略） |
| `crates/lan-server`（`keyvault-lan-server`） | 服务库 | LAN HTTPS：自签 TLS / 配对码 / 限速 / 设备管理 / 内嵌 Web UI / 可选 mDNS |
| `crates/daemon`（`keyvault-daemon` → bin `keyvaultd`） | 守护 bin/库 | 无头低内存常驻：控制 IPC（0600 + `SO_PEERCRED`）、托管桥接 / SSH / 备份 / 自动锁定、`--prompt` 拉起、LAN 生命周期 |

workspace 级约定：`edition 2024`、`publish = false`、全部依赖在根
`Cargo.toml` `workspace.dependencies` 钉具体版本号 + `Cargo.lock` 锁定
（升级纪律见 [UPSTREAM_BASELINE.md](UPSTREAM_BASELINE.md) 第 2 节）。

## 4. 构建与运行

### 构建

```bash
cargo build --release --workspace
# 产出 4 个二进制：
#   target/release/{keyvault-app, keyvault-cli, keyvault-browser-host, keyvaultd}
```

### keyvault-app（桌面 GUI）

```bash
./target/release/keyvault-app          # 首次运行引导创建主密码；锁定页可载入演示数据
./target/release/keyvault-app --prompt <id>   # keyvaultd 拉起的轻量审批窗（独立于主实例）
```

Wayland 全局热键要求
`~/.local/share/applications/keyvault.desktop` 存在且文件名与 `APP_ID`
（`keyvault`）一致（模板见 `crates/app/src/main.rs`）。

### keyvault-cli 子命令概览

```text
keyvault-cli [全局选项] <COMMAND>
  --vault <PATH>     保险库路径（默认 $XDG_DATA_HOME/keyvault/vault.kvlt）
  --password <STR>   主密码（缺省读环境变量 KEYVAULT_PASSWORD；再缺省报错退出）

vault status                                  存在性 / 条目统计 / 账户列表
vault list [--json]                           全部存活条目
vault search <QUERY> [--json]                 名称 / 用户名 / URL 模糊匹配
vault get <ID-OR-NAME> [--allow-secrets]     条目详情（密码 / TOTP 密钥默认遮蔽）
vault totp <ID-OR-NAME>                       当前 TOTP 验证码
gen password|passphrase|pin|ssh …             生成器（各子命令 --help 看全部选项）
watchtower scan [--json]                      8 类发现 + 总分
kdbx import <FILE> [--kdbx-password <STR>]    导入 .kdbx 条目入本地保险库
kdbx export <FILE> --account <ID>             指定账户条目导出为 .kdbx4
import <bitwarden|1password|chrome|firefox> <FILE>  多源导入（文件夹按名去重）
gpg keygen|fingerprint|sign|verify|encrypt|decrypt  纯 Rust OpenPGP 工具
browser-host install|uninstall|status         Native Messaging 清单管理
env list                                      环境变量条目列表
env export <ID-OR-NAME> [--out <FILE>]        导出 .env 文本
env run <ID-OR-NAME> -- <CMD> [ARGS…]         注入条目变量运行子进程（明文不落盘）
mcp serve [--allow-secrets]                   MCP stdio server（默认只读安全策略）
```

### keyvault-browser-host

```bash
keyvault-browser-host          # 无参数 = 代理模式（浏览器拉起本进程）
keyvault-browser-host --install | --uninstall | --status
```

### keyvaultd

```bash
keyvaultd [--vault <PATH>] [--config <PATH>] [--socket <PATH>] [--version]
```

### 数据位置

| 内容 | 路径 |
|---|---|
| 保险库 | `$XDG_DATA_HOME/keyvault/vault.kvlt`（默认 `~/.local/share/keyvault/`）+ 3 份轮换备份 |
| 配置 | `$XDG_CONFIG_HOME/keyvault/config.toml` |
| 附件 | 保险库同级 `.kvlt.attachments/` |
| keyvaultd 控制 IPC | `$XDG_RUNTIME_DIR/keyvaultd.sock`（0600 + `SO_PEERCRED`） |
| SSH Agent socket | `$XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`（0600） |

## 5. keyvaultd 低内存部署

### 实测内存锚点（Wave 5，`smaps_rollup`）

- **稳态 Pss 3.3 MB**（无界面常驻，含 `tokio` current_thread 运行时与全部托管服务）；
- 解锁 KDF 峰值约 70 MB（Argon2id 临时 arena），KDF 完成后 `drop` 临时缓冲 +
  `libc::malloc_trim(0)` **立即归还内核**，不虚高 glibc RSS。

低内存的三根支柱：`tokio::runtime::Builder::new_current_thread()`（单事件循环
线程，不开多线程工作栈）+ 不链接 CPUI / 字体引擎 + KDF 后 `malloc_trim`。

### systemd --user 启用

```bash
# ① 安装二进制（单元 ExecStart 指向 ~/.local/bin/keyvaultd）
install -Dm755 target/release/keyvaultd  ~/.local/bin/keyvaultd
install -Dm755 target/release/keyvault-app ~/.local/bin/keyvault-app   # 薄客户端 / --prompt 拉起需要

# ② 启用单元（模板：crates/daemon/systemd/keyvaultd.service）
mkdir -p ~/.config/systemd/user
install -Dm644 crates/daemon/systemd/keyvaultd.service ~/.config/systemd/user/keyvaultd.service
systemctl --user daemon-reload
systemctl --user enable --now keyvaultd
```

### GUI 薄客户端与模式切换

- **服务模式**（默认推荐）：`keyvault-app` 关窗 = UI 进程彻底退出（字体 / 渲染
  缓冲内存 100% 释放）；重新启动自动连接 `keyvaultd.sock`，服务处于解锁态时
  **秒开直进密码库，无需重输主密码**；
- **审批联动**：浏览器配对 / SSH 签名 / 同步冲突到达而 UI 未运行时，
  `keyvaultd` 发系统通知并 `keyvault-app --prompt <id>` 按需拉起审批窗；
- **单进程模式**：设置页可切回「单进程模式」（`keyvault-app` 自持一切，
  不依赖 daemon）。

## 6. LAN HTTPS 共享安全模型（五条）

1. **默认关闭**：仅在设置页显式启用并选定监听网卡 / 端口后启动，杜绝误暴露公网。
2. **强制 TLS（HTTPS）**：`rcgen` 每次启动生成自签证书，主机 UI 显示 **SHA-256
   证书指纹** 供用户比对；服务端只讲 TLS，绝无明文 HTTP 端口。
3. **设备配对 + 短期会话 Token + 防爆破限速**：新设备输入主机端一次性 6 位
   配对码换取独立会话 Token；失败指数退避限速；闲置自动过期；主机设置页可
   一键查看 / 撤销已配对设备。
4. **最小权限**：为设备勾选「只读模式」/「隐藏导出」；所有请求严格 CORS +
   `Cache-Control: no-store`。
5. **可选发现**：mDNS 广播 `_keyvault._tcp.local`（默认关闭），或直接访问
   `https://<lan-ip>:<port>`。

## 7. 全量门禁（与 CI 同源）

每波交付必跑；CI（`.github/workflows/ci.yml` 的 `gate` job）执行同一套：

```bash
# ① 行数门禁：每个 .rs 文件（含测试文件）≤ 800 行
find crates -name '*.rs' -exec wc -l {} + | grep -v ' total$' \
  | awk '$1 > 800 { print "FAIL: " $2 "（" $1 " 行）"; bad = 1 } END { if (bad) exit 1 }'

# ② 全量测试（含离屏 PNG 视觉测试——需系统 CJK 字体，如 Noto Sans CJK；
#    无头环境已验证可跑）
cargo test --workspace

# ③ clippy 零警告
cargo clippy --workspace --all-targets -- -D warnings

# ④ Release 构建
cargo build --release --workspace

# ⑤ ldd 审计：命中即失败（grep 命中退出码 0 → 触发失败分支；
#    注意方向，别写反成「未命中才失败」）
for bin in keyvault-app keyvault-cli keyvault-browser-host keyvaultd; do
  ldd "target/release/$bin" | grep -E 'webkit2gtk|libgtk|libssl|gpgme|libdbus-|libusb-' \
    && { echo "FAIL: $bin 引入禁用动态库"; exit 1; }
  echo "OK: $bin"
done
echo "ldd 审计通过：4 个二进制零 webkit2gtk / gtk / openssl / gpgme / dbus / usb"
```

审计理由：TLS 走 rustls（ring）、OpenPGP 走纯 Rust rpgp、D-Bus 走纯 Rust
zbus、UI 无 GTK——升级依赖时最易「悄悄」引入 C 绑定，ldd 是最后防线。

### 6 平台 64 位交叉编译（`cargo-zigbuild` + Zig）

单一 Linux 宿主即可交叉构建全部 6 个 64 位平台 × 4 个二进制（零额外 Linux sysroot；
macOS 需 `MacOSX14.5.sdk` 与目标作用域 `CARGO_TARGET_*_RUSTFLAGS`）：

- Linux：`x86_64-unknown-linux-gnu.2.35`、`aarch64-unknown-linux-gnu.2.35`、`loongarch64-unknown-linux-gnu.2.38`
- Windows：`x86_64-pc-windows-gnu`（无 MinGW/MSYS 运行时 DLL）
- macOS：`aarch64-apple-darwin`（内置 ad-hoc `LC_CODE_SIGNATURE`）、`x86_64-apple-darwin`

当前基线（Wave 7.5）：424 passed / 0 failed、47,772 行 `.rs`（单文件最大 797 行）、
宿主 Clippy 与 Windows 交叉编译均零警告零错误。

> 注：Windows 命名管道 / 注册表 Manifest / `rundll32` 打开链接已完成交叉编译与
> PE 静态审计，运行时行为待 Windows 实机或 CI `windows-latest` 验证；YubiKey
> 真实硬件 USB HID、Bitwarden 组织密钥写回与 LAN Web UI 写入 API 暂列为边界项。

## 8. 长期维护

- **上游基准与差距跟踪 / 依赖升级清单 / 新功能小模块接入流程**：
  [UPSTREAM_BASELINE.md](UPSTREAM_BASELINE.md)（对标锚点表 + 每月
  `cargo update --dry-run` / `cargo audit` 例行 + `cargo update -p` 小步升级
  流程 + UI 三步挂载 / core 独立模块 / 服务独立 crate 的接入模式）。
- **CI**：`.github/workflows/ci.yml`——`gate` job（push / PR 自动全量门禁）
  + `audit` job（每周一 `cargo audit`，允许失败不阻塞）。
- **波次节奏**：主代理冻结契约（根 `Cargo.toml` + 公共 trait / `lib.rs` 契约
  注释）→ 2–3 个子代理并行开发互不重叠文件 → 主代理收口接线 → 全量门禁
  全绿才算完成（各波分工矩阵见 [docs/specs/FULL_PARITY_SPEC.md](docs/specs/FULL_PARITY_SPEC.md)）。

## 许可

本仓库代码为 Clean-Room 净室实现，仅参考公开的功能矩阵与交互范式，不包含
任何 All Rights Reserved 上游代码、图标资源或商标。依赖均为 crates.io 开源库
（Apache-2.0 / MIT / BSD 等）。
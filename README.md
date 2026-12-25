# KeyVault

> 基于 **Rust（edition 2024）+ CPUI 0.4.3 纯 CPU 软件渲染**的本地优先密码管理器桌面端。
> Bitwarden / Vaultwarden 与 KeePass `.kdbx` 的跨平台开源替代品形态，零 WebKitGTK / GTK / GPU 依赖。

```
$ ldd target/release/keyvault-app
# 仅 libc / libm / libgcc_s 等系统基础库 —— 无 webkit / gtk / gdk / soup
```

---

## ✨ 已实现能力（v0.1 MVP）

### 核心引擎（`crates/core`，`keyvault-core`，零 UI 依赖，100% 可单测）

| 能力 | 说明 | 复用的成熟库 |
|---|---|---|
| 加密存储 | Argon2id KDF + XChaCha20-Poly1305 AEAD；原子写 + 3 份备份轮换 | `argon2 0.6` · `chacha20poly1305 0.11` |
| 密钥安全 | 主密码 `ZeroizeOnDrop` 擦除；常量时间比较 | `zeroize 1.9` · `constant_time_eq 0.4` |
| 多账户 | Local / Bitwarden / KeePass `.kdbx` 三类账户 + 条目级 `account_id` 合并视图 | — |
| TOTP | RFC 6238 官方测试向量校验；`otpauth://` URI 解析与生成；6/8 位 + SHA-1/256/512 | `totp-rs 6.0`（`otpauth`） |
| 生成器 | 强密码（排除易混字符）/ EFF 词表助记词 / PIN / **Ed25519 OpenSSH 密钥对**（真实可导入 `~/.ssh`）/ 邮箱别名；熵值评估 | `passwords 3.1` · `diceware-wordlists 1.2` · `ssh-key 0.7` |
| 密码强度 | zxcvbn 评分（0..=4）+ 锁定页强度条 | `zxcvbn 3.1.2` |
| 安全体检 | **8 维扫描**：弱密码 / 重复密码 / 未开 2FA / 不安全 HTTP 链接 / 即将过期 / 重复条目 / 信息不全 / HIBP 式 SHA-1 前缀已泄密检查；总分制报告 | `zxcvbn` · `sha1 0.11` · `url 2.5` |
| 搜索 | 名称/用户名/URL/标签模糊搜索 + 类型/收藏/回收站/文件夹过滤 + 相关性排序 | — |
| 导入导出 | JSON 明文导出 / CSV（登录条目）导出 / **KVBAK 加密备份**（导出与导入往返校验）；`.kdbx` **真实解析导入**（KDBX 4，ChaCha20/AES，KeePassXC 生成的文件实测兼容） | `keepass 0.18.9`（`totp`/`serialization`/`save_kdbx4`） |
| 配置 | TOML 应用配置（主题/强调色/紧凑/自动锁定/剪贴板清空/热键/外部工具/托盘驻留） | `toml 0.8` |

### 桌面端（`crates/app`，`keyvault-app`）

- **现代界面**：明 / 暗双主题（三层表面梯度 `background/surface/muted`）、六套强调色预设、紧凑密度、统一圆角与控件高度节奏；纯 CPU `ui.canvas` 矢量盾牌徽标（零外部 SVG/PNG 资源）。
- **六页工作台**：密码库（KPI 指标条 + 过滤胶囊 + 虚拟化表格 + 条目详情面板 + **TOTP 实时倒计时**）、生成器（密码 / 助记词 / PIN / SSH 密钥分段页签 + 生成历史）、安全体检（总分 KPI + 8 类风险卡下钻）、安全发送（本地加密分享草稿）、多账户管理、设置（外观 / 安全 / 热键 / 外部工具探测徽章 / 备份导出）。
- **统一弹窗**：条目编辑（6 类型切换）、添加账户（含 KDBX 导入向导）、确认删除、加密备份口令、快捷键说明——全部收口在 `views/modals.rs`。
- **桌面原生集成**：
  - `UiBus` 异步线程桥接（`mpsc` + `cpui::Waker`）——外部工具自动探测等后台任务；
  - `SingleInstance` 单实例（二次启动自动唤窗，Wayland activation token）；
  - `Tray` 系统托盘（Wayland `zbus` SNI + DBusMenu，锁定态菜单热更新）+ **close-to-tray 生命周期**（Wayland 正确姿势：`should_quit` + `reopen_main`，不用 `hide_window()`）；
  - `GlobalShortcuts` 全局热键（Wayland XDG Portal；`Ctrl+Alt+K` 唤窗 / `Ctrl+Alt+F` 快速搜索，用户可自定义，`+`/`-` 格式归一化）；
  - `cpui-notify` 系统通知；
  - `arboard`（`wayland-data-control`）剪贴板复制 + **倒计时自动清空**；
  - 自动锁定（无操作 N 分钟，用户活跃检测）。
- **浏览器桥接（KeePassXC-Browser 协议兼容，路线 A）**：
  - 官方开源扩展 **KeePassXC-Browser**（Chrome / Edge / Firefox 商店）**直连，免写免维护自研扩展**；
  - `crates/browser-bridge`：NaCl `crypto_box`（X25519 + XSalsa20-Poly1305，`crypto_box 0.9`）会话加密 + 8 动作协议状态机（change-public-keys / get-databasehash / associate / test-associate / get-logins / get-totp / generate-password / set-login / lock-database，nonce 小端加一规则）+ 域名匹配（子域 / 回收站过滤）+ 配对存储（JSON 0600）+ Native Messaging 清单（Chrome/Chromium/Edge/Brave/Firefox 一键安装）+ UDS 服务端（16 连接并发上限、1 MiB 帧上限、优雅退出）；
  - `crates/browser-host`（`keyvault-browser-host` 500KB 独立二进制）：stdin/stdout ↔ UDS 双向泵（半关闭退出语义）+ `--install / --uninstall / --status` CLI；
  - 桌面端：设置页「浏览器集成」卡片（开关即时启停 + 状态徽章 + 已关联列表撤销 + 清单一键安装）+ 配对审批弹窗；8 条端到端回环测试（真实 UDS + 真实加解密，覆盖锁定错误码 / 未配对拒绝 / 反向用例）；
  - 安全边界：host 进程永不接触 `.kvlt` 与主密码，配对逐条审批、锁定时返回错误码 1。
- **离屏视觉验收**：`visual_tests.rs` 用 `cpui::Offscreen` 1280×800 导出全部页面 × 明暗主题 + 锁定页 + 编辑弹窗的 PNG（另附 1280×1800 加长设置页确认浏览器卡完整渲染）到 `target/visual-review/`，并断言像素非空白。

## 🔨 构建与运行

```bash
# 本地构建依赖走 USTC 镜像（~/.cargo/config.toml 已配置）
cargo build --release --workspace    # 产出 keyvault-app + keyvault-browser-host

# 运行（首次运行引导创建主密码；锁定页可一键载入演示数据）
./target/release/keyvault-app

# 全量测试（含离屏 PNG 导出）
cargo test --workspace

# Lint
cargo clippy --workspace --all-targets

# 依赖审计（应只见系统基础库）
ldd target/release/keyvault-app | grep -Ei 'webkit|gtk|gdk|soup' || echo "OK: 无 WebKitGTK/GTK 依赖"
```

**Wayland 全局热键**：Portal 要求 `~/.local/share/applications/keyvault.desktop` 存在且文件名与 `APP_ID`（`keyvault`）一致，模板见 `crates/app/src/main.rs::desktop_file_content()`。

**数据位置**：
- 保险库：`$XDG_DATA_HOME/keyvault/vault.kvlt`（默认 `~/.local/share/keyvault/vault.kvlt`）+ 3 份轮换备份 `.bak`
- 配置：`$XDG_CONFIG_HOME/keyvault/config.toml`

## 🏗️ 架构

```
crates/
├── core/                      # keyvault-core：纯 Rust 核心引擎（0 UI 依赖）
│   └── model.rs crypto.rs store.rs totp.rs generator.rs watchtower.rs
│       search.rs config.rs export.rs kdbx.rs bitwarden.rs
├── browser-bridge/            # keyvault-browser-bridge：KeePassXC-Browser 协议库（0 UI 依赖）
│   └── lib.rs protocol.rs crypto.rs session.rs pairing.rs matcher.rs manifest.rs server.rs
│       tests/e2e.rs           # 端到端回环（真实 UDS + 真实 crypto_box 双端加解密）
├── browser-host/              # keyvault-browser-host：独立 Native Messaging 代理二进制
│   └── main.rs                # stdin/stdout ↔ UDS 双向泵 + --install/--uninstall/--status
└── app/                       # keyvault-app：CPUI 0.4.3 桌面端
    ├── main.rs                # 入口：单实例 + 配置加载 + run
    ├── app.rs app_run.rs      # 状态机 + App trait（主题注入/自动锁定/常驻判定）
    ├── shell.rs               # 壳层：218px 导航侧栏 + 页头 + 滚动工作区
    ├── theme.rs               # Design Tokens + 卡片/页头/KPI/空态/徽标组件
    ├── bus.rs                 # UiBus 异步线程桥接 + 浏览器桥接请求/回复类型
    ├── browser.rs             # 浏览器集成：UDS 生命周期 + SessionHandler UI 代理 + 配对审批
    ├── platform.rs            # APP_ID / 托盘 / 热键归一化 / 剪贴板 / 工具探测
    ├── edit.rs                # 弹窗表单草稿（条目 ⇄ 领域模型双向转换）
    └── views/                 # 每页一个纯渲染模块 + modals(_browser).rs 统一弹窗收口
```

- **状态机**：`KeyVaultApp` 一个结构体集中全部状态（配置 / 保险库 / 视图 / 弹窗 / 平台生命周期），视图通过它的字段与方法交互；`App::ui` 每帧注入主题，`App::update` 统一消费托盘 / 热键 / 通知 / 总线事件。
- **测试纪律**：全部持久化测试走 `tempfile` 隔离目录；密码学路径零 `unwrap()`；TOTP 用 RFC 6238 Appendix B 官方向量。

## 🗺️ 路线图（Clean-Room 边界参考）

参考同类开源密码管理器的模块职责划分（职责边界设计思想，非代码），后续按以下优先级演进：

| 模块 | 边界设计 | 状态 |
|---|---|---|
| **CLI**（`keyvault-cli`） | 复用 `keyvault-core`，TTY 密码输入 + `git credential` 集成 | 规划中 |
| **SSH Agent**（`keyvault-sshd`） | 从保险库条目内嵌签名（ed25519），stdio / socket 双协议 | 规划中 |
| **GPG Agent** | SSH 密钥与 GPG 私钥统一管理 | 远期 |
| **Browser Extension** | ~~规划~~ **已交付桥接层**（本仓库 `browser-bridge` + `browser-host`：KeePassXC-Browser 协议兼容直连官方扩展）；后续可选：自定义 TS/Svelte 扩展（独立仓库） | ✅ 桥接完成 |
| **Passkeys / WebAuthn** | CTAP2 + YubiKey HID，`keyvault-core` 的 `ItemKind` 已预留扩展点 | 远期 |
| **Bitwarden 云同步** | `bitwarden.rs` 已完成协议模型 + sync 解析框架；接入 `reqwest`（或 0.12）做真实网络层 | 下一版本 |
| **`.kdbx` 全量写回** | `keepass` crate `save_kdbx4` feature 已启用；条目 → KDBX 双向映射待补 | 下一版本 |

## ⚖️ 许可

本仓库代码为 Clean-Room 净室实现，仅参考公开的功能矩阵与交互范式，不包含任何
All Rights Reserved 上游代码、图标资源或商标。依赖均为 crates.io 开源库（Apache-2.0 / MIT / BSD 等）。
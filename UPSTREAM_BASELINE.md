# UPSTREAM_BASELINE — 上游基准锚点与长期维护基线

> **本文档定位：对标差距跟踪文档，不是复刻承诺。**
> 它记录本仓功能对标的三大上游锚点（版本 / 对标面 / Clean-Room 纪律边界）、
> 依赖升级（`cargo update` / `cargo audit`）的例行检查清单，以及新功能按小模块
> 接入的标准流程。它**不**承诺逐项复刻上游、更不承诺 UI 层面的任何像素级对齐——
> 「对标」的语义始终是：对齐上游**公开文档所描述的功能行为**，在本仓的安全模型
> 与工程红线内独立实现。差距要不要追，唯一裁判是第 4 节的三条判据。

---

## 1. 三大上游基准锚点

| # | 上游 | 锚点版本 | 对标面（公开文档描述的功能行为） | 本仓对应实现 |
|---|---|---|---|---|
| 1 | `AChep/keyguard-app` | **v3.15.0（2026-12-22）** | 桌面密码管理器全功能矩阵与交互范式：密码库 / 生成器 / Watchtower / Sends / 多账户 / URL 规则 / 批量操作 / 迁移导入 / 自动备份 / 常驻服务 / 局域网共享等。Wave 4 曾对照其公开文档站 `keyguard.dev/docs/` 侧边栏约 50 项文档目录做全量桌面功能审计 | Wave 0 → 5.6 全波次功能面 |
| 2 | **KeePassXC-Browser 协议** | **2.7.0** | Native Messaging 扩展协议：4 字节小端长度头 JSON 帧 + Unix Domain Socket + NaCl `crypto_box` 会话加密；动作 `change-public-keys` / `get-databasehash` / `associate` / `test-associate` / `get-logins` / `get-totp` / `generate-password` / `set-login` / `lock-database` 及 passkeys 系列；nonce 小端加一响应规则 | `crates/browser-bridge`（协议常量 `PROTOCOL_VERSION = "2.7.0"`）+ `keyvault-browser-host` 二进制 |
| 3 | **Bitwarden / Vaultwarden API** | 当前线上 REST API（服务滚动更新，无独立版本号，以接口实际行为为准） | `POST /api/accounts/prelogin`（KDF 类型与参数探测）、`POST /identity/connect/token`（登录 + 2FA 回调）、`GET /api/sync`（ciphers / folders / collections 解密合并）、ciphers 增删改（含软删除）、Sends 系列；`EncString` 加密形态 `0.`（AES-256-CBC）/ `2.`（AES-256-CBC + HMAC-SHA256）/ `4.`（RSA-2048-OAEP） | `crates/core/src/bitwarden/`（reqwest rustls + RustCrypto 独立实现） |

### Clean-Room 纪律（每条锚点均适用；违反任何一条即为破坏净室边界）

**对所有上游**：只对标公开文档（官方文档站 / 协议规范 / API 参考）描述的
**功能行为**；绝不复制、翻译或派生任何上游源码、专有图标 / 布局资产、商标品牌；
本仓一切实现均为 Rust + 成熟开源 crate 的独立表达。

1. **对 `AChep/keyguard-app`**：上游 LICENSE 为 **All Rights Reserved**。
   允许：读其公开功能文档，理解「它做了什么、怎么分类、怎么呈现」。
   禁止：任何形式的源码 / 反编译 / 资源文件参考。功能取舍以本仓安全模型与
   红线为准：上游不做的不盲追；上游明确排除、本仓同样排除的三类——
   商业授权（Premium / License keys）、移动端专有（Android autofill / Wear OS）、
   远端私有中继（Linked devices / Self-host a relay server）——继续排除。
2. **对 KeePassXC-Browser 协议**：锚定**协议规范文档**（消息 JSON 形状 / 动作名 /
   加密握手语义 / nonce 规则），不锚定 KeePassXC 本体或其浏览器扩展的
   C++ / TypeScript 代码。帧编解码与协议状态机按公开规范用
   `crypto_box 0.9` + `serde_json` 独立实现。
3. **对 Bitwarden / Vaultwarden API**：锚定公开 REST API 文档与公开的
   `EncString` 格式说明。HTTP 客户端用 `reqwest`（rustls 后端），加解密全部
   RustCrypto（`aes` / `cbc` / `rsa` / `pbkdf2` / `hkdf` / `hmac` / `argon2`），
   零参考任何官方 SDK 客户端实现。

### 锚点更新节奏

上游发新版（keyguard-app 新 release / 协议版本提升 / API 变更公告）时：

1. 先更新本表锚点（版本 + 日期）；
2. 对照新版公开文档做一轮差距评估：哪些新功能值得跟进、哪些明确不做
   （连同理由记入本表附注）；
3. 值得跟进的进入下一波次规划（按第 3 节小模块流程接入），不承诺时间表。

---

## 2. 依赖升级检查清单（`cargo update` / `cargo audit`）

### 2.1 何时执行

| 触发 | 动作 |
|---|---|
| **例行每月一次**（建议月初） | `cargo update --dry-run` 审阅 + `cargo audit` 全量扫描 |
| **关键上游发版**（`cpui` 0.4.x、`keepass`、`pgp`、`reqwest` / `rustls`、`axum` / `tokio`、`ssh-agent-lib` / `ssh-key`） | 立即评估是否值得升级（安全修复优先，纯功能版本缓评） |
| **RUSTSEC 通报**（`Cargo.lock` 内任一 crate 有新公告） | 立即跑 `cargo audit` 定位，按严重度排期升级 |

### 2.2 执行流程（全绿才收）

```text
① 干净树起步    git status 确认无未提交改动——这是「随时可弃改动」的前提
② 干跑审阅      cargo update --dry-run 逐条审阅 diff：
                  - workspace.dependencies 钉版本的兼容升级（版本串为 caret
                    语义，如 "1.0.230" 允许同 major 内小版本升）
                  - 传递依赖的新增 / 移除 / feature 变化
                  重点盯四个面：TLS（reqwest / rustls / ring）、OpenPGP（pgp）、
                  kdbx 兼容（keepass）、UI 框架（cpui 0.4.x）
③ 小步升级      cargo update -p <crate> 定点升级，一次一组相关依赖
                  （如 RustCrypto 全家一起动）；禁止 cargo update 全量盲升
④ 全量门禁      与 CI gate job（.github/workflows/ci.yml）同源，一项不过即停：
                  a) 行数门禁：每个 .rs 文件（含测试）≤ 800 行
                  b) cargo test --workspace
                  c) cargo clippy --workspace --all-targets -- -D warnings
                  d) cargo build --release --workspace
                  e) ldd 审计 4 二进制（禁 webkit2gtk / libgtk / libssl /
                     gpgme / libdbus- / libusb-）
                  ——升级最容易「悄悄」引入 native-tls / C 绑定（某依赖默认
                  特性漂移），ldd 是最后防线，跳过不得
⑤ 离屏 PNG 抽查 visual_tests 导出 target/visual-review/ 全套 PNG，肉眼复核
                  明 / 暗主题关键页（密码库 / 设置 / 弹窗）无截断、无重叠、无发灰
⑥ 通过才收      ④⑤ 全绿 → 改动纳入波次交付；任一步失败 → 弃改动（见 2.3）
```

### 2.3 回滚策略

- 根 `Cargo.toml` 的 `workspace.dependencies` **全部钉到具体版本号**
  （不用 `"1"` / `"1.x"` 宽范围），传递依赖由 `Cargo.lock` 锁定；
- 升级改动**只落在 `Cargo.toml` 版本串与 `Cargo.lock` 两个文件**：
  `git checkout -- Cargo.toml Cargo.lock`（或 `git restore`）一步弃掉；
- 工作树干净 = 每一刻都站在上一次全绿的构建锚点上；
- 升级中途发现破坏面过大（keepass 行为兼容变化、cpui 渲染回归等）：
  先弃改动恢复全绿，再单独开波次评估迁移路径，不在升级改动里顺手修。

---

## 3. 新功能「小模块接入流程」

**总红线**（不因新功能松动）：

- 单个 `.rs` 文件 ≤ 800 行（**含测试文件**）；
- 禁把 `app.rs` / `modals.rs` 等既有大文件撑爆——新逻辑一律独立小文件；
- 依赖红线：禁 `webkit2gtk` / `gtk` / `wry` / `tao` / `dioxus` / `rfd` /
  `notify-rust`；禁手写密码学 / 协议栈 / OpenPGP / SSH Agent 帧——一律复用
  成熟 crate；
- 新增依赖：先在根 `Cargo.toml` `workspace.dependencies` 钉精确版本并附注释
  （用途 / 镜像核实 / 对 ldd 依赖面的影响），再接入。

### 3.1 UI 层（`crates/app`）——三步挂载模式

1. **独立视图文件**：新功能写进 `crates/app/src/views/<feature>.rs`
   （密码库页子模块则 `views/vault/<feature>.rs`），单文件 ≤ 800 行；
   弹窗类 → 独立 `modals_<feature>.rs`，不进 `modals.rs`；
2. **`views/mod.rs` 注册**：`pub mod <feature>;`；
3. **页面挂载**：设置页类功能在 `views/settings.rs` 挂
   `super::<feature>::render(app, ui);`（`settings_dev` / `settings_security` /
   `settings_service` 即现有模式）；其他功能在对应页面 / `app_run.rs` 事件路由挂载。

**实例**：

- Wave 5 `crates/app/src/views/settings_service.rs`：keyvaultd 服务模式切换 +
  LAN 共享卡片（开关 / 网卡端口 / TLS 指纹 / 一次性配对码 / 已配对设备撤销），
  经 `views/mod.rs` 注册、`settings.rs` 挂载；
- Wave 5.6 `crates/app/src/views/settings_rules.rs`：Blocked URIs / URL
  Overrides / 自动备份策略的可视化管理，同一模式接入。

### 3.2 core 层（`crates/core`）——独立模块 + lib.rs 导出

1. 新建 `crates/core/src/<feature>.rs`（大功能可子目录拆分，如
   `bitwarden/` / `importers/`）；
2. `core/src/lib.rs` 模块清单处 `pub mod <feature>;`；
3. 模块头部 `//!` 冻结契约注释（公共签名 + 行为约定，供并行子代理对齐）。

**实例**：Wave 4 的 `url_match.rs` / `placeholders.rs` / `email_relay.rs` /
`search_query.rs` / `importers/`；Wave 3 的 `attachments.rs` / `passkeys.rs` /
`yubikey.rs`。

### 3.3 服务 / 协议类 —— 独立 crate

浏览器桥接 / SSH Agent / OpenPGP / LAN 服务 / 常驻守护均为独立 crate 的既有
模式：**库目标（零 UI 依赖、纯逻辑可单测）+ bin 入口分离**（如 `daemon` crate
的 `lib.rs` + `src/bin/keyvaultd.rs`）。新常驻服务类功能照此新建 crate，并入根
`Cargo.toml` workspace members。

### 3.4 开发节奏（既有波次节奏，保持不变）

1. **主代理先冻结契约**：根 `Cargo.toml`（依赖钉版本）+ 公共 trait / 类型签名 +
   `lib.rs` `//!` 冻结契约注释（各波详细分工矩阵见 `docs/specs/FULL_PARITY_SPEC.md`）；
2. **并行子代理**：每波 2–3 个子代理开发**互不重叠**的文件集（文件所有权表
   防冲突），单文件 ≤ 800 行红线内；
3. **主代理收口**：统一接线（`mod.rs` 注册 / `settings.rs` 挂载 / 事件路由）；
4. **全量门禁**：第 2.2 节 ④ 的五项 + 离屏 PNG 复核，全绿才算波次完成。

---

## 4. 定位重申

- 本文档 = 对标**差距跟踪**（锚点在哪、差多少、还追不追）+ **维护纪律**
  （升级怎么升、新功能怎么接），**不是复刻承诺**；
- 「对标」语义 = 上游公开文档描述的功能行为，在本仓安全模型与工程红线内的
  独立实现；
- 差距评估的唯一裁判 = **用户价值 + 安全模型契合 + 红线（小模块 / 成熟依赖）**，
  而不是「上游有所以我们要有」。
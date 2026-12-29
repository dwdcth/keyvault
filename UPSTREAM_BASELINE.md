# UPSTREAM_BASELINE — 协议互操作基线与独立演进治理

> **当前定位：KeyVault 已完成早期功能追赶阶段，现已转入独立产品路线与自主更新节奏。**
> 本文档明确区分两件事：
> 1. **必须保持兼容的外部协议互操作基线**（Browser Bridge、Bitwarden API、KDBX4）；
> 2. **已彻底脱钩的历史功能参考来源**（`AChep/keyguard-app`），不再做逐项功能追赶。
>
> 同时保留依赖升级检查清单、小模块架构红线与 v1 / v2 / v3 独立演进路线。

---

## 1. 互操作基线与脱钩边界

### 1.1 协议互操作基线（冻结接口，保持兼容）

| 生态 / 协议 | 兼容锚点 | 本仓实现 | 边界与维护策略 |
|---|---|---|---|
| **KeePassXC-Browser 协议** | 协议线格式（自报 `2.7.10`）：4 字节小端长度头 JSON 帧、Unix Socket / Windows Named Pipe、NaCl `crypto_box` 会话加密、`nonce+1` 与防重放窗口、passkeys `publicKey`/`response` | `crates/browser-bridge` + `crates/browser-host` | 复用官方扩展（Chrome / Edge / Firefox），不自研扩展；保留 `HOST_NAME = org.keepassxc.keepassxc_browser` 以匹配官方扩展，安装前自动备份原版清单、卸载时自动恢复 |
| **Bitwarden / Vaultwarden API** | 线上 REST API + `EncString`（`0.` AES-CBC / `2.` AES-CBC+HMAC / `4.` RSA-OAEP）+ `refresh_token` 续期 + Sends（含 Azure Blob 直传） | `crates/core/src/bitwarden/` | 作为**可选云后端**保留互操作；云端 cipher 附件与完整组织 Collection UI 明确标注为有限支持，不承诺全量追平官方桌面端 |
| **KeePass `.kdbx4`** | KDBX 4（ChaCha20 / AES）、密钥文件、历史密码、附件、自定义图标、锚点三方合并 + WebDAV / S3 同步 | `crates/core/src/kdbx/` | 作为存量用户迁移与互通桥梁保留 |

### 1.2 历史功能参考（已彻底脱钩）

- **`AChep/keyguard-app`（v3.15.0，2026-12-22 历史锚点）**：仅作为早期净室设计的历史参考来源。KeyVault 的本地加密主库、多账户管理、Watchtower 14 项检查、生成器与邮箱中继、Sends、Auto-Type、双语 i18n、CLI/MCP、`keyvaultd` 守护与 LAN 共享已形成完整闭环，**不再继续跟踪或对齐上游功能清单**。

### Clean-Room 纪律（长期不变量）

- 一切代码均为 Rust + 成熟开源 crate 的独立表达；
- 仅依据公开协议规范与 API 文档实现互操作，绝不复制、翻译或派生任何 All Rights Reserved 上游源码、专有图标资源或商标品牌。

---

## 2. 依赖升级检查清单（`cargo update` / `cargo audit`）

### 2.1 何时执行

| 触发 | 动作 |
|---|---|
| **例行每月一次** | `cargo update --dry-run` 审阅 + `cargo audit` 全量扫描 |
| **关键依赖发版**（`cpui` 0.4.x、`keepass`、`pgp`、`reqwest` / `rustls`、`axum` / `tokio`、`ssh-agent-lib` / `ssh-key`） | 评估安全修复与兼容性后小步升级 |
| **RUSTSEC 通报** | 立即跑 `cargo audit` 定位并按严重度排期升级 |

### 2.2 执行流程（全绿才收）

```text
① 干净树起步    git status 确认无未提交改动
② 干跑审阅      cargo update --dry-run 重点检查 TLS（reqwest/rustls/ring）、
                  OpenPGP（pgp）、kdbx（keepass）与 UI 框架（cpui 0.4.x）
③ 小步升级      cargo update -p <crate> 定点升级，禁止无审阅全量盲升
④ 全量门禁      固定工具链 RUSTUP_TOOLCHAIN=1.101.0（与 rust-toolchain.toml 一致）：
                  a) 行数门禁：crates/**/*.rs 单文件 ≤ 800 行（含测试）
                  b) cargo clippy --workspace --all-targets -- -D warnings
                  c) cargo test --workspace（views::modals_twofa::tests 单线程运行防并发抖动）
                  d) 非宿主平台交叉编译检查（如 aarch64-apple-darwin / x86_64-pc-windows-gnu）
                  e) Release 构建 + Linux ldd（禁 webkit2gtk/gtk/libssl/gpgme/libdbus-/libusb-）
                     或 macOS audit_binary.py（LC_CODE_SIGNATURE、零重复/泄漏 dylib）
⑤ 视觉抽查      离屏 PNG（target/visual-review/）确认中英双语、明/暗主题无裁切异常
⑥ 通过才收      任一步失败则 git checkout -- Cargo.toml Cargo.lock 回滚
```

> **CI 策略说明**：为控制 Actions 额度，[`.github/workflows/ci.yml`](.github/workflows/ci.yml) 当前按用户策略配置为**仅推送 Git tag 时触发**（`gate` 与 `audit`）。日常开发提交前务必在本地执行上述第 ④ 步。

---

## 3. 新功能小模块接入规范

**长期红线**：
- 单个 `.rs` 文件 ≤ 800 行（含测试文件）；
- 禁引入 `webkit2gtk` / `gtk` / `wry` / `tao` / `dioxus` / `rfd` / `notify-rust`；
- 禁手写密码学 / OpenPGP / SSH Agent 帧；
- 根 `Cargo.toml` 的 `workspace.dependencies` 统一钉精确版本号。

1. **UI 层（`crates/app`）**：新功能独立 `views/<feature>.rs` 或 `views/modals_<feature>.rs`，在 `views/mod.rs` 注册并挂载至对应页面（避免膨胀 `app.rs` / `modals.rs`）。
2. **Core 层（`crates/core`）**：独立 `src/<feature>.rs`（或子目录），在 `lib.rs` 导出并写明模块契约注释。
3. **服务 / 协议层**：采用「库目标 + 薄二进制入口」独立 crate 模式（参照 `browser-bridge` / `browser-host` / `daemon`）。
4. **历史波次规格文档**：早期实现阶段的波次设计文档已归档至 [`docs/specs/archive/`](docs/specs/archive/)；当前保留活跃协议与移植文档 [`docs/specs/BROWSER_BRIDGE_SPEC.md`](docs/specs/BROWSER_BRIDGE_SPEC.md) 与 [`docs/specs/PORTING_SPEC.md`](docs/specs/PORTING_SPEC.md)。

---

## 4. 独立演进决策准则与路线图

新功能与改动是否立项，**不再参考“上游有没有”**，仅按三条准则裁决：
1. **真实用户价值**：是否显著提升跨平台日常密码管理效率与可靠性；
2. **安全模型契合**：是否严格符合零明文落盘、最小权限、`0600` 隔离与端到端加密边界；
3. **工程可维护性**：是否能保持单文件 ≤ 800 行、纯 Rust 轻量依赖与跨平台可编译。

### 独立版本路线（v1 → v3）

- **v1（独立首版 / 脱离收口）**：Folder 远端同步 CAS 防并发覆盖、彻底删除清理附件与孤儿回收、Quick Search i18n 闭环、KeePassXC 原生清单备份/恢复共存、文档去追赶化完成。
- **v2（互操作加固与长期演进保障）**：实测并按需补齐 `change-inner-encryption-key` 与 `database-locked` 推送；Bitwarden 附件只读下载与 `PUT` 未知子对象透传；`.kvlt` 内层 JSON schema 小版本化与未知字段保底；收窄 `cpui` 调用封装层。
- **v3（产品化与发行体系）**：tag 驱动三平台交叉构建与 Release 上传、macOS 签名/公证与 Windows 代码签名、应用内更新引导下载、字号/UI 缩放、SSH Agent 扩展 RSA/ECDSA 签名、LAN 证书指纹固定（TOFU）。

# Wave 7.5: GUI GPG / `.env` 面板、SSH Agent 推送模式、服务模式无感接管

> **目标**：补齐用户点名排期的最后 3 项桌面端体验与互通能力（#5 / #6 / #7）：
> - **#5 GUI 图形面板版 GPG / `.env`**（复用 `keyvault-gpg-tools` 与 `core::env_export`）
> - **#6 SSH Agent 推送模式**（复用 `ssh-agent-lib 0.6.0` `Client`，对接系统 `\\.\pipe\openssh-ssh-agent`，免改 `SSH_AUTH_SOCK`）
> - **#7 服务模式无感接管主界面**（`cfg.daemon.enabled` 且 `keyvaultd` 已解锁时跳过输主密码，直进轻量服务代理主视图，零重复解密副本）

---

## 0. 工程红线（必守）

1. **Clean-room & 成熟开源库**：不复制 `AChep/keyguard-app` 源码；全部复用本仓现有依赖（`keyvault-gpg-tools`、`ssh-agent-lib 0.6.0`、`keyvault-core`、`cpui 0.4.3`）。
2. **禁止依赖**：`webkit2gtk` / `gtk` / `gdk` / `libsoup` / `wry` / `tao` / `dioxus` / `rfd` / `notify-rust` / `openssl` / `native-tls` / `gpgme` / `libdbus` / `libusb` / `libsecret`。
3. **行数红线**：**每个 `.rs` 文件（含测试）严格 `<= 800` 行**！注意 `app.rs` (797)、`bitwarden/client.rs` (797)、`kdbx/export.rs` (797)、`daemon_client.rs` (737)、`detail.rs` (723)、`session.rs` (773)——**严禁往 `app.rs` / `modals.rs` 塞大块代码**！新 UI 状态一律走 `ui.local_mut` 或模块级 `static Mutex`；`daemon_client.rs` 新增操作方法放到独立小文件 `crates/app/src/daemon_ops.rs`（`impl DaemonClient` 分片），防止突破 800 行！
4. **安全红线**：
   - SSH Agent `push` 模式：**严禁调用 `remove_all_identities`**（会误删用户自己在系统 OpenSSH Agent 里加载的其他密钥！）；必须精确记录本次推入的公钥列表，在锁定 / 停止 / 密钥删除时仅逐个调用 `remove_identity`。
   - GPG 面板：私钥口令与明文输入只驻留 `ui.local_mut` 会话内存（不写入 `config.toml`），绝不打印私钥或明文到 stderr/stdout。
   - `.env` 导入导出：所有 `ui.file_dialog_result(...)` 必须在 `render()` 顶部**每帧无条件**轮询，绝不放在按钮 `if` 内。
   - 服务代理视图：不解密本地 `.kvlt`、不在客户端长期缓存全量密码（仅选中当前条目时 `get(id)`，复制走现有 `copy_secret` 倒计时）。
5. **不执行 `git commit` / `git push`**，留待终审验收后统一提交。

---

## 1. 公共冻结层（主代理先完成并确认 `cargo check` 通过）

1. **`crates/app/Cargo.toml`**：
   - `[dependencies]` 增加 `keyvault-gpg-tools = { path = "../gpg-tools" }`（纯 Rust rPGP，零系统动态库）。
2. **`crates/core/src/config.rs`**：
   - 新增枚举（带 `#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]`、`#[serde(rename_all = "lowercase")]`）：
     ```rust
     pub enum SshAgentMode {
         /// 独立监听本机 socket/pipe（支持每次签名弹窗确认；默认）。
         #[default]
         Listen,
         /// 推送密钥到已有系统 SSH Agent（如 Windows `\\.\pipe\openssh-ssh-agent`；免设 SSH_AUTH_SOCK）。
         Push,
     }
     ```
   - `SshAgentConfig` 增加两个向后兼容字段：
     ```rust
     #[serde(default)]
     pub mode: SshAgentMode,
     #[serde(default)]
     pub push_socket: String,
     ```
   - 补一条单测：旧 TOML 缺少 `mode`/`push_socket` 反序列化正常回退默认值。
3. **`crates/ssh-agent/src/push.rs`（新建骨架或交 Track B，先冻结导出）**：
   - 主代理先核对本地缓存 `~/.cargo/registry/src/*/ssh-agent-lib-0.6.0/src/proto/` 中 `AddIdentity` / `RemoveIdentity` 精确字段，以及 `crates/ssh-agent/src/lib.rs` 导出 `pub mod push;`。

---

## 2. 三轨并行分工（零文件重叠契约）

### Track A：#5 GUI 版 GPG 面板 + `.env` 导入导出面板
独占文件：`crates/app/src/views/settings_gpg.rs`（新建）、`crates/app/src/views/settings_dev.rs`、`crates/app/src/views/vault/env_io.rs`（新建）、`crates/app/src/views/vault/detail.rs`。

1. **`crates/app/src/views/settings_gpg.rs`（新建，`<= 450` 行）**：
   - 由 `settings_dev.rs::render_gpg_tools` 直接委托渲染（保持 `settings_dev.rs` 精简）。
   - 全部跨帧草稿放 `ui.local_mut("settings_gpg_local")`（零改动 `app.rs`）。
   - 能力（全部调用 `keyvault_gpg_tools::*`）：
     - 分段标签：`密钥生成` / `签名验签` / `加解密`。
     - **密钥生成**：输入 User ID（如 `Name <email>`）+ 可选私钥口令 → 点击生成 → 展示指纹、公钥 Armor、私钥 Armor（默认遮蔽可切换显示/一键复制/保存到文件；`file_dialog_result` 顶部无条件轮询）。
     - **签名验签**：粘贴私钥 Armor（可选口令）+ 文本 → 生成 Detached 签名（可复制）；粘贴公钥 Armor + 原文 + 签名 → 验证并显示通过/失败状态徽章。
     - **加解密**：粘贴收件人公钥 Armor + 明文 → 加密生成 ASCII Armor；粘贴私钥 Armor（可选口令）+ 密文 → 解密展示（默认遮蔽或可复制）。
     - 保留简洁注脚提示命令行同样可用：`keyvault-cli gpg ...`。
2. **`crates/app/src/views/vault/env_io.rs`（新建，`<= 220` 行）+ `detail.rs`**：
   - 仅在选中条目 `kind` 为 `ItemKind::Env` 时在 `detail.rs` 末尾挂 `super::env_io::render(app, ui, &d.id)`。
   - 顶部**每帧无条件**轮询两个文件选择器：`"pick_env_import"`（`open_file`）与 `"pick_env_export"`（`save_file`）。
   - **导入 `.env`**：读取 UTF-8 → `keyvault_core::env_export::parse_env` → 合入当前 `Env` 条目的 `variables`（按 `key` 覆盖更新，新键追加）→ `save_vault()` + Toast 报告导入/更新条数。
   - **导出 `.env`**：`keyvault_core::env_export::to_env_text(&vars)` 写入用户选定路径 + Toast 确认（提示含敏感明文注意保管）。
   - 确认 `detail.rs` 最终 `<= 750` 行。

### Track B：#6 SSH Agent 推送模式（对接系统 `openssh-ssh-agent`）
独占文件：`crates/ssh-agent/src/push.rs`（新建）、`crates/ssh-agent/src/lib.rs`、`crates/ssh-agent/tests/push_loopback.rs`（新建）、`crates/app/src/ssh_agent_ui.rs`、`crates/app/src/views/settings_dev.rs`（注意协调：`settings_dev.rs` 若 Track A 也改 `render_gpg_tools`，改由 Track A 只新建 `settings_gpg.rs`，**`settings_dev.rs` 唯一归属 Track B，同时挂 `super::settings_gpg::render`！**——完全零冲突！）。

1. **`crates/ssh-agent/src/push.rs`**：
   - 核实 `ssh-agent-lib 0.6.0` 的 `Client`、`AddIdentity`、`RemoveIdentity` 精确签名后实现（不靠猜测）。
   - `pub fn default_push_socket() -> PathBuf`：
     - Windows：`PathBuf::from(r"\\.\pipe\openssh-ssh-agent")`
     - Unix：读 `SSH_AUTH_SOCK`（空则回退空 `PathBuf`，UI 提示配置）
   - `pub struct PushClient` / `pub fn push_keys(socket: &Path, entries: &[SshKeyEntry], tracked: &mut Vec<ssh_key::PublicKey>) -> Result<usize, AgentError>` 与 `pub fn remove_tracked(socket: &Path, tracked: &mut Vec<ssh_key::PublicKey>) -> Result<usize, AgentError>`：
     - Unix 经 `tokio::net::UnixStream` → `ssh_agent_lib::client::Client::new(stream)`；
     - Windows 经 `tokio::net::windows::named_pipe::ClientOptions::new().open(pipe)`（`ERROR_PIPE_BUSY` 有界重试 500ms，防挂死）→ `ssh_agent_lib::client::Client::new(stream)`；
     - 先精确移除 `tracked` 中不再存在于 `entries` 的旧公钥（`remove_identity`），再推送 `entries` 中尚未推入的新 Ed25519 密钥（`add_identity`），更新 `tracked`；
     - **严禁调用 `remove_all_identities`**！
     - 提供 `PushHandle` 或复用简洁同步 API（内部短生命周期 `current_thread` tokio runtime 执行一次 sync，不常驻后台线程——省内存！）。
2. **`crates/ssh-agent/tests/push_loopback.rs`（新建，`#[cfg(unix)]`）**：
   - 在 `tempfile` 目录启动一个内存版假 `ssh-agent`（实现 `Session` 支持 `add_identity` / `remove_identity` / `request_identities`，并预置一把外部用户钥匙 `external-key`！）；
   - 验证：推送 2 把 KeyVault 钥匙 → agent 里共 3 把（外部钥匙未被影响）→ 再推 1 把删除另 1 把 → agent 剩 2 把 → `remove_tracked` → agent 仍保留 `external-key`！
3. **`crates/app/src/ssh_agent_ui.rs`**：
   - 支持 `SshAgentMode::Listen`（既有行为不变）和 `SshAgentMode::Push`：
     - `Push` 模式下不启动本地 `serve()`，在启用 / 解锁 / `vault_rev` 变动时调用 `keyvault_ssh_agent::push::sync_keys`（后台线程执行防阻塞 UI），在锁定 / 停用 / 退出时调用 `remove_tracked`；
     - 记录状态文案（如「已推送 N 把密钥到系统 Agent」或连接失败提示，Windows 提示确保系统 `ssh-agent` 服务已启动）；
     - 提醒：推送模式下签名确认由系统 Agent 策略控制（不支持本应用弹窗确认）。
4. **`crates/app/src/views/settings_dev.rs`**：
   - 新增「工作模式」选择器（`独立监听（支持每次签名弹窗）` / `推送到系统 OpenSSH Agent（免设 SSH_AUTH_SOCK）`），切换即持久化并重启/切换模式；
   - `Push` 模式下隐藏监听 `export` 按钮，改为显示目标系统管道/Socket 输入框（留空用 `default_push_socket()`）与「立即同步」按钮；
   - `render_gpg_tools` 委托 `super::settings_gpg::render(app, ui);`（一行挂载）。

### Track C：#7 服务模式无感接管主界面
独占文件：`crates/app/src/daemon_ops.rs`（新建）、`crates/app/src/views/daemon_vault.rs`（新建）、`crates/app/src/views/lock.rs`、`crates/app/src/app_run.rs`、`crates/app/src/main.rs`（如需只读注册 `mod daemon_ops;` —— 由主代理收口注册！）。

1. **`crates/app/src/daemon_ops.rs`（新建，`<= 200` 行）**：
   - 为 `crate::daemon_client::DaemonClient` 增加 `impl` 扩展方法（严格对齐 `crates/daemon/src/proto.rs` 已冻结载荷，**不动 `daemon_client.rs` 免超 800 行**）：
     - `pub struct DaemonListItem`（`id`/`name`/`username`/`urls`/`has_totp`/`favorite`）
     - `pub struct DaemonItemDetail`（`id`/`name`/`username`/`password`/`urls`/`notes`/`totp_uri`/`tags`/`updated_at`）
     - `pub struct DaemonTotp`（`code`/`remaining_secs`）
     - `list(&mut self, query: &str, limit: usize) -> Result<Vec<DaemonListItem>, String>`
     - `get(&mut self, id: &str) -> Result<DaemonItemDetail, String>`
     - `totp(&mut self, id: &str) -> Result<DaemonTotp, String>`
     - `generate(&mut self, length: usize) -> Result<String, String>`
     - `backup_now(&mut self) -> Result<String, String>`
   - 补纯函数解析单测（JSON → 镜像结构体，Linux 宿主直接跑）。
2. **`crates/app/src/views/daemon_vault.rs`（新建，`<= 450` 行）**：
   - 轻量服务代理主视图（跨帧状态放模块级 `static Mutex<DaemonUiState>` 或 `ui.local_mut`，**零改动 `app.rs`！**）。
   - 提供 `pub fn is_active() -> bool`、`pub fn activate(status: StatusInfo)`、`pub fn deactivate()`、`pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>)`。
   - 界面内容：
     - 顶栏徽章：「服务代理模式 · `keyvaultd` 已连接（N 条条目，本窗口未解密本地库）」+「刷新」「立即备份」「锁定服务」「切换本地模式」按钮；
     - 搜索框（调 `client.list(&query, 100)`，节流/回车或输入变化时刷新）；
     - 左侧条目列表（虚拟/滚动，展示名称 / 用户名 / 收藏星标 / TOTP 徽章）；
     - 右侧选中条目详情（`client.get(&id)` 现取，密码默认遮蔽可显隐、一键复制用户名/密码/URL 走 `app.copy_secret` 倒计时、有 TOTP 时调 `client.totp(&id)` 显示实时倒计时与复制）；
     - 简洁密码生成器条（`client.generate(20)` 一键生成并复制）。
   - 若请求返回「未解锁」或连接断开，自动提示并允许一键跳回解锁页（或输入主密码直接解锁服务并继续！）。
3. **`crates/app/src/app_run.rs`**：
   - 启动首次探测到 `self.cfg.daemon.enabled` 且 `daemon_client::probe_default()` 返回 `Some(status)` **且 `!status.locked`** 时，自动调 `crate::views::daemon_vault::activate(status)` 无感跳过输主密码！
   - 在 `App::ui` 中：`if crate::views::daemon_vault::is_active()` 时直接渲染 `crate::views::daemon_vault::render(self, ui)`（不进本地 `lock::render` 或本地 `shell::render`；点击「切换本地模式」即 `deactivate()` 回到正常本地锁定/解锁流）。
4. **`crates/app/src/views/lock.rs`**：
   - 在正常锁定页卡片底部：若检测到 `keyvaultd` 正在运行（已锁定），给出简洁入口「解锁后台服务并进入（服务模式）」——输入主密码点此按钮即可 `client.unlock(&pw)` 成功后直接 `daemon_vault::activate(status)` 进入轻量代理视图，本进程零解密副本！

*(收口文件：`crates/app/src/main.rs` 加 `mod daemon_ops;`、`crates/app/src/views/mod.rs` 加 `pub mod daemon_vault; pub mod settings_gpg;`——统一由主代理收口，三轨零冲突！)*

---

## 3. 验收门禁（全部跑绿后汇报）

1. **行数检查**：`find crates -name '*.rs' -print0 | xargs -0 env LC_ALL=C wc -l | awk '$2 != "total" && $1 > 800 {print}'` 输出为空。
2. **宿主检查（零警告零错误）**：
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`（全绿，含新增 `config`、`push_loopback`、`daemon_ops` 单测）
3. **Release 构建 + `ldd` 审计**：
   - `cargo build --release --workspace`
   - 4 个二进制零 `webkit` / `gtk` / `gdk` / `soup` / `libssl` / `gpgme` / `libdbus` / `libusb`。
4. **Windows 交叉编译（零错误 + 零 warnings！）**：
   - `nice -n 10 cargo zigbuild --release --workspace --target x86_64-pc-windows-gnu -j 8`
   - 核查输出零 `warning:`。
5. **PE 审计**：`audit_binary.py windows` 对 4 个 `.exe` 全部 `OK`（零 MinGW/MSYS DLL）。
6. **禁止 `git commit` / `git push`**，汇报真实输出与修改清单。

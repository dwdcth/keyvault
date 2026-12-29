# Wave 7: 端到端接线收尾 + Windows 桌面路径 / 竞态修复

> **目标**：把代码审查中发现的「底层库/协议已写完、但 UI/CLI/Handler 尚未接通」的 **7 项最后一公里缺口**全部接通，并修复 **1 处 `win_pipe.rs` EOF 竞态 + 4 处 Windows 桌面路径/命令遗漏 + 2 处陈旧文案**。  
> **明确排除（保持范围收敛）**：YubiKey 真实硬件 USB HID、Bitwarden 组织条目写回、LAN Web UI 写 API 与默认开启 mDNS。

---

## 0. 工程红线（必守）

1. **Clean-room & 成熟开源库**：不复制 `AChep/keyguard-app` 源码；新增连接全部复用本仓现有 crate（`keyvault-core`、`keyvault-browser-bridge`、`keyvault-gpg-tools`）。
2. **禁止依赖**：`webkit2gtk` / `gtk` / `gdk` / `libsoup` / `wry` / `tao` / `dioxus` / `rfd` / `notify-rust` / `openssl` / `native-tls` / `gpgme` / `libdbus` / `libusb` / `libsecret`。
3. **行数红线**：**每个 `.rs` 文件（含测试）严格 `<= 800` 行**！注意 `app.rs` (797)、`bitwarden/client.rs` (797)、`kdbx/export.rs` (797)、`session.rs` (773) 已逼近上限——**严禁往 `app.rs` / `modals.rs` 塞大段代码**，新视图/弹窗一律独立小文件！
4. **安全红线**：
   - 外部打开 URL 前**仅放行 `http://` 与 `https://` scheme**（拒绝 `file://`、`javascript:`、含控制字符或 `-` 开头参数），防命令注入。
   - Passkeys `passkeys-register` / `passkeys-get` **必须先过 `is_blocked(&blocked_uris, ...)` 黑名单校验**，未解锁一律返回错误 `"Database not opened"`。
   - `placeholders::expand` 用于复制/填充时，**禁止**把明文或错误堆栈打到 stdout/stderr（错误走 Toast 或回退）。
   - `ui.file_dialog_result(...)` 必须在 `render()` 顶部**每帧无条件**轮询，绝不放在按钮 `if` 内。
   - 循环渲染交互控件包 `ui.key(...)`，禁止在 `ui.table` / 容器借用闭包内做 `&mut app` 派发。
5. **不执行 `git commit` / `git push`**，留待终审验收后统一提交。

---

## 1. 公共冻结层（主代理先完成，再三轨并行）

1. **`crates/core/src/model.rs`**：
   - 给 `Vault` 结构体增加：
     ```rust
     /// WebAuthn 软件 Passkeys（Wave 7；旧保险库缺省为空 vec，向后兼容）。
     #[serde(default)]
     pub passkeys: Vec<crate::passkeys::PasskeyCredential>,
     ```
   - 确认所有构造 `Vault { ... }` 的代码与测试补齐 `passkeys: Vec::new()`（先跑一遍 `cargo check --workspace --all-targets` 确认！）。
   - 检查 `PasskeyCredential` 已实现 `Debug + Clone + Serialize + Deserialize`（已核实）。
2. **`crates/core/src/store.rs` & `crates/core/src/config.rs`**：
   - `store.rs::data_home()`：Unix 保持 `$XDG_DATA_HOME` / `$HOME/.local/share`；Windows 读 `%APPDATA%` → `%LOCALAPPDATA%` → `%USERPROFILE%`。
   - `config.rs::config_home()`：Unix 保持 `$XDG_CONFIG_HOME` / `$HOME/.config`；Windows 读 `%APPDATA%` → `%LOCALAPPDATA%` → `%USERPROFILE%`。
   - 抽出纯函数辅助（如 `store::vault_path_for(data_home: &Path)` 或 `config::default_dir_from_env`），补单测（Linux 宿主可测）。
3. **`crates/browser-bridge/src/win_pipe.rs`**：
   - 在 `overlapped_read()` 中 `if buf.is_empty() { return Ok(0); }` 之后立刻加：
     ```rust
     if closed.load(Ordering::Acquire) {
         return Ok(0);
     }
     ```
     消除 `close_for_eof()` 恰好落在两次 `read_frame()` 间隙时的竞态阻塞。
4. **`crates/app/src/bus.rs`**：
   - `BrowserRequestKind` 新增：
     - `PasskeysRegister { request: keyvault_browser_bridge::passkeys::PasskeysPayload }`
     - `PasskeysGet { request: keyvault_browser_bridge::passkeys::PasskeysPayload }`
   - `BrowserReply` 新增：
     - `PasskeysOk(keyvault_browser_bridge::passkeys::PasskeysResponse)`
     - `PasskeysErr(String)`
5. **`crates/cli/Cargo.toml`**：
   - `[dependencies]` 增加 `keyvault-gpg-tools = { path = "../gpg-tools" }`（纯 Rust rPGP，零系统动态库）。

---

## 2. 三轨并行分工（零文件重叠契约）

### Track A：Passkeys 端到端 + Placeholders + URL Override 打开链接 + `.kdbx4` UI 导出
独占文件：`crates/app/src/browser.rs`、`crates/daemon/src/browser_host.rs`、`crates/daemon/src/state.rs`、`crates/app/src/views/vault/detail.rs`、`crates/app/src/views/vault/passkeys.rs`（新建）、`crates/app/src/views/accounts.rs`、`crates/app/src/views/modals_kdbx.rs`（新建）、`crates/app/src/views/mod.rs`（若需注册新模块）。

1. **`crates/app/src/browser.rs`**：
   - `ProxyHandler` 实现 `passkeys_register` / `passkeys_get`（经 `UiBus` 转发到 `on_browser_request`）。
   - `on_browser_request` 处理两个新变体：
     - 锁定态 → `BrowserReply::PasskeysErr("Database not opened".to_owned())`；
     - `req.url` 命中 `app.cfg.url_rules.blocked_uris` → `PasskeysErr("Site is blocked".to_owned())`；
     - 调用 `keyvault_browser_bridge::passkeys::{register_into, assert_from}(&mut vault.passkeys, &req)`，成功后 `app.save_vault()`，返回 `PasskeysOk(resp)`。
   - `vault_logins` 填充 `password` / `string_fields` 时，若值包含 `{` 则尝试 `keyvault_core::placeholders::expand(...)`（失败时保留原串，绝不阻断正常填充）。
2. **`crates/daemon/src/state.rs` & `crates/daemon/src/browser_host.rs`**：
   - `DaemonState` 提供 `passkeys_register(&self, req: &PasskeysPayload) -> Result<PasskeysResponse, String>` 与 `passkeys_get(&self, req: &PasskeysPayload) -> Result<PasskeysResponse, String>`（检查锁定态 + 读写 `vault.passkeys` + `save_vault()`）。
   - `DaemonBridgeHandler` 实现 `passkeys_register` / `passkeys_get`（**先检 `url_match::is_blocked(&self.blocked_uris, url)`**！）；`get_logins` 同样支持 `placeholders::expand`（失败保留原串）。
   - 在 `daemon` 补一条单测覆盖 `passkeys_register` / `passkeys_get`（含未解锁拦截与持久化）。
3. **`crates/app/src/views/vault/passkeys.rs`（新建）+ `detail.rs`**：
   - `detail.rs` 网址行增加「打开」按钮：调用 `keyvault_core::url_match::resolve_override(&app.cfg.url_rules.url_overrides, &d.url)` 获取改写后 URL（未命中用原 URL），校验仅 `http://` / `https://` scheme 后按平台拉起浏览器（Linux `xdg-open`、macOS `open`、Windows `cmd /C start "" <url>`）。
   - `detail.rs` 密码/自定义字段「复制」按钮：若值含 `{` 则先调 `placeholders::expand(...)`（失败 Toast 提示并回退提示，不崩溃）。
   - `detail.rs` 末尾挂 `super::passkeys::render(app, ui, &d.url)`：展示 `vault.passkeys` 中与当前条目 URL 域名匹配的 Passkeys（`rp_id` / `user_name` / `alg` / `sign_count` + 删除按钮并 `save_vault()`）。
   - 确认 `detail.rs` 最终 `<= 750` 行。
4. **`crates/app/src/views/accounts.rs` + `crates/app/src/views/modals_kdbx.rs`（新建）**：
   - 更新 `accounts.rs:79` 陈旧提示文案（不再说 Bitwarden 同步与 `.kdbx` 写回在后续路线图中）。
   - 为 KeePass (`.kdbx`) 账户卡片添加「导出 .kdbx4」按钮，点击后经 `modals_kdbx` 弹窗收集导出路径（`FileDialog::save_file()` + 顶部无条件轮询）与加密口令（可留空提示必填），调用 `keyvault_core::kdbx::export_kdbx` 落盘并 Toast 反馈！

### Track B：多源导入 UI/CLI + OpenPGP CLI + 桌面端/CLI Windows 路径修复
独占文件：`crates/cli/src/import_cmd.rs`（新建）、`crates/cli/src/gpg_cmd.rs`（新建）、`crates/cli/src/host_cmd.rs`、`crates/cli/src/lib.rs`、`crates/cli/tests/wave7_e2e.rs`（新建）、`crates/app/src/views/settings_import.rs`（新建）、`crates/app/src/views/settings.rs`。

1. **`crates/cli/src/import_cmd.rs`**：
   - 子命令 `keyvault-cli import <bitwarden|1password|chrome|firefox> <FILE>`；
   - 复用 `keyvault_core::importers::{import_bitwarden_json, import_1password_csv, import_chrome_csv, import_firefox_csv}`；
   - 合入主账户（合并 `folders` 避免重名重复，追加 `items`）并保存，输出新增条目数与文件夹数。
2. **`crates/cli/src/gpg_cmd.rs`**：
   - 子命令：
     - `keyvault-cli gpg keygen --user-id <STR> [--password <STR>] [--out-pub <FILE>] [--out-sec <FILE>]`
     - `keyvault-cli gpg fingerprint <PUB_FILE>`
     - `keyvault-cli gpg sign --key <SEC_FILE> [--password <STR>] --in <FILE> [--out <FILE>]`
     - `keyvault-cli gpg verify --pub <PUB_FILE> --sig <SIG_FILE> --in <FILE>`
     - `keyvault-cli gpg encrypt --pub <PUB_FILE>... --in <FILE> [--out <FILE>]`
     - `keyvault-cli gpg decrypt --key <SEC_FILE> [--password <STR>] --in <FILE> [--out <FILE>]`
   - 全部复用 `keyvault_gpg_tools::*`，零外部 `gpg` 进程调用。
3. **`crates/cli/src/host_cmd.rs`**：
   - 修复 `HOME` → Windows 读 `LOCALAPPDATA`（空回退 `USERPROFILE`）；
   - 修复宿主二进制名：Unix `keyvault-browser-host`，Windows `keyvault-browser-host.exe`（抽出 `host_binary_name()`）。
4. **`crates/cli/tests/wave7_e2e.rs`**：
   - `tempfile` 下测试 `import bitwarden`、`import chrome`、`gpg keygen → fingerprint → sign → verify → encrypt → decrypt` 完整往返（零外部 `gpg`）。
5. **`crates/app/src/views/settings_import.rs`（新建）+ `crates/app/src/views/settings.rs`**：
   - 在 `settings.rs::render` 挂载 `super::settings_import::render(app, ui);`；
   - `settings_import.rs`：顶部**每帧无条件**轮询 4 个 `ui.file_dialog_result`（`"pick_import_bw_json"` / `"pick_import_1p_csv"` / `"pick_import_chrome_csv"` / `"pick_import_firefox_csv"`），提供 4 个清晰导入按钮，锁定态禁用，成功后合并 `folders` + `items` 到主账户、保存、刷新 Watchtower 并 Toast 反馈。
   - 修复 `settings.rs` 3 处 Windows Bug：
     1. `install_manifests` 查找 `keyvault-browser-host.exe`（`#[cfg(windows)]`）；
     2. `home_dir()` 在 Windows 下读 `LOCALAPPDATA`（空回退 `USERPROFILE`）；
     3. `open_vault_dir` 跨平台（Linux `xdg-open`、macOS `open`、Windows `explorer`）。
   - 注意：若需 `views/mod.rs` 注册新模块，由 Track A 或 Track B 单方通知主代理统一收口（主代理只在 `views/mod.rs` 加 `pub mod settings_import; pub mod modals_kdbx;` 两行，避免冲突）。

### Track C：`daemon_client` 深度联动 + `main.rs` 路径归一 + `app_run.rs` + `settings_dev.rs`
独占文件：`crates/app/src/main.rs`、`crates/app/src/app_run.rs`、`crates/app/src/daemon_client.rs`、`crates/app/src/views/settings_dev.rs`。

1. **`crates/app/src/main.rs`**：
   - 删除手写的 `store_default_path()`，直接调用 `keyvault_core::store::vault_default_path()`（自动获得 Windows `%APPDATA%` 支持）。
2. **`crates/app/src/app_run.rs`**：
   - 工具探测跨平台：Linux `xdg-open`、macOS `open`、Windows `explorer.exe`。
   - **后台 `attach()` 心跳 + `prompt_list()` 轮询**（在 `ui.local_mut` 或模块级 `static Mutex<Option<Instant>>` 节流，**不往 `app.rs` 加字段！**）：
     - 当 `self.cfg.daemon.enabled` 时，每 **30 秒**经 `bus.spawn`（**绝不阻塞 UI 线程**）尝试：
       1. `DaemonClient::connect(&default_socket_path())`；
       2. `client.attach()`（抑制 `keyvaultd` 在 UI 在场时重复拉起 `--prompt`）；
       3. `client.prompt_list()`，若有待决审批则返回给 UI（新增 `AppMsg`？或直接通过通知 / Toast 提醒——若不动 `bus.rs`，可用 `static Mutex<Vec<PromptSummary>>` 或**直接不改 `bus.rs`**，在主代理冻结层顺手加 `AppMsg::DaemonPrompts(Vec<String>)`！）。
       *(更简单：Track C 只需要确认 `daemon_client::attach()` 与 `prompt_list()` 均在非 test 代码被真实调用，从而消除两个 `#[allow(dead_code)]`！)*
3. **`crates/app/src/daemon_client.rs`**：
   - 移除 `prompt_list()` 与 `attach()` 上多余的 `#[allow(dead_code)]`。
4. **`crates/app/src/views/settings_dev.rs`**：
   - SSH Agent 卡片副标题和 placeholder 按平台切换：
     - Unix：`Unix Socket，权限 0600` / `留空使用 $XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`
     - Windows：`Windows 命名管道（当前用户 SID 独占）` / `留空使用 \\.\pipe\keyvault-ssh-agent_<USERNAME>`
   - GPG 卡片文案更新：注明已通过 `keyvault-cli gpg`（`keygen`/`fingerprint`/`sign`/`verify`/`encrypt`/`decrypt`）提供命令行入口。

*(协调说明：`views/mod.rs` 和 `modals.rs` 里 `modals_kdbx::render` / `settings_import::render` 的单行挂载统一由主代理收口！)*

---

## 3. 验收门禁（全部跑绿后汇报）

1. **行数检查**：`find crates -name '*.rs' -print0 | xargs -0 env LC_ALL=C wc -l | awk '$2 != "total" && $1 > 800 {print}'` 输出为空。
2. **宿主检查（零警告零错误）**：
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`（全绿，含新增 passkeys/daemon/import/gpg/store 测试）
3. **Release 构建 + `ldd` 审计**：
   - `cargo build --release --workspace`
   - `ldd` 检查 4 个二进制零 `webkit` / `gtk` / `gdk` / `soup` / `libssl` / `gpgme` / `libdbus` / `libusb`。
4. **Windows 交叉编译（零错误 + 零 warnings！）**：
   - `nice -n 10 cargo zigbuild --release --workspace --target x86_64-pc-windows-gnu -j 8`
   - 核查输出零 `warning:`。
5. **PE 审计**：`audit_binary.py windows` 对 4 个 `.exe` 全部 `OK`（零 MinGW/MSYS DLL）。
6. **禁止 `git commit` / `git push`**，汇报真实输出与修改文件清单。

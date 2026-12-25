# Wave 6: Windows Named Pipes & Registry Native Messaging Spec

> **目标**：补齐 KeyVault 在 Windows 64 位（`x86_64-pc-windows-gnu`）上此前因 Unix Domain Socket 受限而降级的三大本地 IPC 功能，保持与 Unix 侧同等安全等级（仅当前用户可连、禁止远程 SMB、防同名管道劫持），并做到**宿主 Linux 与交叉编译 Windows 双端零警告**。  
> **参考约定**：
> - 浏览器桥接命名管道遵循 KeePassXC 公开约定：`\\.\pipe\org.keepassxc.KeePassXC.BrowserServer_<USERNAME>`（官方 KeePassXC-Browser 扩展零改动直连）；
> - Native Messaging Host Windows 注册表写入 `HKCU\Software\...\NativeMessagingHosts\org.keepassxc.keepassxc_browser`；
> - SSH Agent 独立命名管道：`\\.\pipe\keyvault-ssh-agent_<USERNAME>`（保留逐次签名审批弹窗，不抢占系统 `\\.\pipe\openssh-ssh-agent`）；
> - `keyvaultd` 控制 IPC 命名管道：`\\.\pipe\keyvaultd_<USERNAME>`。

---

## 0. 工程红线（必守）

1. **纯净实现（Clean-room）**：严禁拷贝 `AChep/keyguard-app` 任何源码。
2. **成熟开源库优先**：
   - Windows 注册表使用 `winreg = "0.56.0"`（USTC 镜像已核存在，纯 Rust，零 C 依赖），放 `[target.'cfg(windows)'.dependencies]`。
   - Windows 命名管道与安全描述符（DACL/SDDL）使用 `Cargo.lock` 已有的 `windows-sys = "0.61.2"`（纯 Rust FFI 绑定，仅链接 `kernel32.dll` / `advapi32.dll`，零 MinGW/MSYS DLL；修改前先核对本地缓存 `windows-sys-0.61.2/Cargo.toml` 中的准确 feature 名）。
   - `daemon` / `ssh-agent` 异步管道监听复用已有的 `tokio::net::windows::named_pipe`。
   - **禁止**引入 `webkit2gtk` / `gtk` / `gdk` / `libsoup` / `wry` / `tao` / `dioxus` / `rfd` / `notify-rust` / `openssl` / `native-tls` / `gpgme` / `libdbus` / `libusb` / `libsecret`。
3. **行数红线**：**每个 `.rs` 文件（含测试）严格 `<= 800` 行**。
4. **安全红线（Windows Named Pipe 三件套，缺一不可）**：
   - `PIPE_REJECT_REMOTE_CLIENTS`（`reject_remote_clients(true)`）：禁止局域网 SMB 远端连入。
   - `FILE_FLAG_FIRST_PIPE_INSTANCE`（`first_pipe_instance(true)`）：首个监听实例防同名管道劫持（pipe squatting）。
   - **当前用户 SID 独占 DACL/SDDL**：通过 `OpenProcessToken` → `GetTokenInformation(TokenUser)` → `ConvertSidToStringSidW` → `ConvertStringSecurityDescriptorToSecurityDescriptorW("D:(A;;GA;;;<USER_SID>)")`，构造 `SECURITY_ATTRIBUTES`（`bInheritHandle = 0`）传入 `CreateNamedPipeW` / `ServerOptions::create_with_security_attributes_raw`；确保 `LocalFree` 在 RAII `Drop` 中释放。
   - **严禁**对 `\\.\pipe\...` 调用 `std::fs::remove_file`。
5. **死锁规避红线（全双工关键坑）**：
   - Windows **同步**（非 overlapped）Named Pipe 句柄会串行化 `ReadFile` 与 `WriteFile`，导致 `browser-host` 上行（`stdin→pipe`）与下行（`pipe→stdout`）并发读写**直接死锁**！
   - 因此 `browser-bridge::win_pipe::PipeStream` **必须使用 `FILE_FLAG_OVERLAPPED` + 独立读/写 `OVERLAPPED` 事件**（`CreateEventW` + `GetOverlappedResult` + `CancelIoEx` 用于 `shutdown`），或使用等效真正支持并发读写的异步/重叠 IO 方案；确保 `try_clone` 或 `split` 后读写线程互不阻塞。
6. **不要执行 `git commit` / `git push`**，留待终审验收后统一提交。
7. **Linux 既有行为零回归**：所有 `#[cfg(unix)]` 路径保持语义完全不变。

---

## 1. 公共 API 冻结与三轨并行划分

主代理先在 `crates/browser-bridge` 冻结以下跨平台 / Windows 公共模块（建议 `crates/browser-bridge/src/win_pipe.rs` 与 `manifest.rs` 纯函数签名），随后可派 **3 个子代理并行**：

### 公共层（`crates/browser-bridge/src/win_pipe.rs`，`#[cfg(windows)] pub mod win_pipe;`）
- `pub fn current_username_sanitized() -> String`（纯逻辑可抽为跨平台辅助并在 `#[cfg(test)]` 单测：读取 `USERNAME` / `USER`，仅保留 `[A-Za-z0-9._-]`，空或非法回退 `"default"`，最长 64 字符）。
- `pub fn format_user_pipe_path(base: &str, username: &str) -> String`（纯函数，`#[cfg(test)]` 单测：返回 `\\.\pipe\{base}_{sanitized}`；若入参已以 `\\.\pipe\` 开头则原样返回）。
- `pub fn user_pipe_path(base: &str) -> String`（Windows 调 `format_user_pipe_path` + `current_username_sanitized`）。
- `pub struct SecurityDescriptorGuard`（`#[cfg(windows)]`，RAII `LocalFree`，暴露 `pub fn as_security_attributes(&self) -> *mut c_void` 供 `tokio::net::windows::named_pipe::ServerOptions::create_with_security_attributes_raw` 复用！）。
- `pub struct PipeListener`（`#[cfg(windows)]`）：
  - `pub fn bind(pipe_name: &str) -> io::Result<Self>`（首个实例带 `FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_REJECT_REMOTE_CLIENTS` + 当前用户 SDDL）。
  - `pub fn accept(&self) -> io::Result<PipeStream>`（轮转新实例；配合 `stop` 原子标志 + 自连唤醒客户端，实现 `< 5ms` 优雅退出不挂死）。
  - `pub fn wakeup(pipe_name: &str)`（连一下即关，用于打断 `ConnectNamedPipe`）。
- `pub struct PipeStream`（`#[cfg(windows)]`，`FILE_FLAG_OVERLAPPED` 真正全双工，实现 `Read` + `Write` + `Drop`）：
  - `pub fn connect(pipe_name: &str) -> io::Result<Self>`
  - `pub fn connect_timeout(pipe_name: &str, timeout: Duration) -> io::Result<Self>`（`WaitNamedPipeW` + 有界重试，防探测阻塞）
  - `pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>`
  - `pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>`
  - `pub fn split(self) -> io::Result<(PipeReader, PipeWriter)>`（`Arc<PipeHandle>` + 各自独立 `OVERLAPPED` manual-reset event，杜绝 `ReadFile`/`WriteFile` 同步死锁！）
  - `pub fn shutdown_write(&self)`（`FlushFileBuffers`? 仅在安全场景或直接 `CancelIoEx` / 关闭语义，避免客户端断线时卡死）。
- 注意：纯字符串函数（`sanitize_username`、`format_user_pipe_path`、`windows_manifest_path`、`windows_registry_key`）放到**不受 `#[cfg(windows)]` 限制**的子模块或函数里，确保 **Linux 宿主 `cargo test` 也能直接覆盖单测**！

*(提示：`keyvault-app`、`keyvault-daemon`、`keyvault-browser-host` 均已依赖 `keyvault-browser-bridge`，可直接复用 `win_pipe::SecurityDescriptorGuard` / `PipeStream` / `format_user_pipe_path`，零重复！)*

### Track A：`crates/browser-bridge` + `crates/browser-host`
1. `crates/browser-bridge/Cargo.toml`：增加 `[target.'cfg(windows)'.dependencies]` `winreg = "0.56.0"` 与 `windows-sys = "0.61.2"`（按需最小 features）。
2. `crates/browser-bridge/src/win_pipe.rs`（新建，`<= 500` 行）：按上述冻结 API 实现。
3. `crates/browser-bridge/src/lib.rs`：导出 `#[cfg(windows)] pub mod win_pipe;` 及纯字符串辅助（或 `pub mod ipc_path;`）。
4. `crates/browser-bridge/src/server.rs`：
   - `default_socket_path()`：Unix 保持不变；Windows 返回 `PathBuf::from(win_pipe::user_pipe_path(SOCKET_NAME))`（即 `\\.\pipe\org.keepassxc.KeePassXC.BrowserServer_<USERNAME>`）。
   - `start_server()`：Windows 分支启用 `win_pipe::PipeListener`，保留 `max_connections` 并发上限守卫、`serve_connection` 帧循环（`protocol::read_frame` / `write_frame` 复用同一套泛型实现），`ServerHandle::stop()` 置位标志后调 `win_pipe::wakeup` 并 `join`。
   - 消除 Windows `unused import: std::fs` 等警告。
5. `crates/browser-bridge/src/pairing.rs`：`PAIRING_FILE_MODE` 加 `#[cfg(unix)]`，消除 Windows `dead_code` 警告；文档注明 Windows 下保存在当前用户 `%APPDATA%` / `%LOCALAPPDATA%`。
6. `crates/browser-bridge/src/manifest.rs`：
   - 新增纯函数 `pub fn windows_registry_key(kind: BrowserKind) -> &'static str`：
     - `Chrome` → `Software\Google\Chrome\NativeMessagingHosts\org.keepassxc.keepassxc_browser`
     - `Chromium` → `Software\Chromium\NativeMessagingHosts\org.keepassxc.keepassxc_browser`
     - `Edge` → `Software\Microsoft\Edge\NativeMessagingHosts\org.keepassxc.keepassxc_browser`
     - `Brave` → `Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\org.keepassxc.keepassxc_browser`
     - `Firefox` → `Software\Mozilla\NativeMessagingHosts\org.keepassxc.keepassxc_browser`
   - 新增纯函数 `pub fn windows_manifest_path(kind: BrowserKind, local_app_data: &Path) -> PathBuf`（`{local_app_data}\KeyVault\native-messaging\{kind_slug}.json`）。
   - `manifest_path(kind, base_dir)`：Unix 保持不变；Windows 转调 `windows_manifest_path`。
   - `install_manifest(kind, base_dir, exe_path)`：Windows 写 JSON 后经 `winreg::RegKey::predef(HKEY_CURRENT_USER).create_subkey(key)` 将默认值 `""` 设为 JSON 文件绝对路径。
   - `uninstall_manifest(kind, base_dir)`：Windows 删 JSON 并删除 `HKCU` 对应子键（`NotFound` 均视为 `Ok(false)`）。
   - 补 `is_manifest_installed(kind, base_dir) -> bool`（Unix 查文件存在；Windows 查文件存在**且**注册表默认值匹配）。
   - 在 `#[cfg(test)]` 补齐 `windows_registry_key`、`windows_manifest_path` 单测（Linux 宿主直接跑）。
7. `crates/browser-host/src/main.rs`：
   - `current_home_dir()`：Unix 读 `HOME`；Windows 读 `LOCALAPPDATA`（空回退 `USERPROFILE`）。
   - `cmd_status()`：Windows 用 `win_pipe::connect_timeout(&path, 500ms)` 探测监听状态，并用 `is_manifest_installed`。
   - `run_proxy()`：Windows 用 `win_pipe::PipeStream::connect` + `.split()` 全双工（子线程 `stdin → PipeWriter`，主线程 `PipeReader → stdout`，复用现有 `pump` 函数，杜绝同步句柄死锁与 `pump` `dead_code` 警告！）。
   - 注意 Windows `stdin`/`stdout` 默认是二进制安全吗？Rust `std::io::stdin()`/`stdout()` 不做 CRLF 转换，可直接传 `read_frame`/`write_frame`；确认 `usage_text` 中不再硬编码仅 UDS。

### Track B：`crates/ssh-agent/src/service.rs`
1. **注意**：不把 `keyvault-browser-bridge` 引入 `ssh-agent` 的依赖树，保持依赖干净；如需要 SDDL 安全描述符，在 `crates/ssh-agent/src/win_sec.rs`（`#[cfg(windows)]`，~70 行）实现最小 `SecurityDescriptorGuard` + `SecureNamedPipeListener`（实现 `ssh_agent_lib::agent::ListeningSocket<Stream = NamedPipeServer>`），并在 `crates/ssh-agent/Cargo.toml` 的 `[target.'cfg(windows)'.dependencies]` 声明 `windows-sys = "0.61.2"`（最小 features）。
   - 必须同时设置：`first_pipe_instance(true)`（仅首实例）、`reject_remote_clients(true)`、当前用户 SID SDDL `D:(A;;GA;;;<USER_SID>)`（通过 `ServerOptions::create_with_security_attributes_raw`）。
   - 注：已核实 `ssh_agent_lib 0.6.0` 内置 `NamedPipeListener` 仅设了 `first_pipe_instance(true)`，**缺少** `reject_remote_clients` 和用户 DACL，因此必须自包 `SecureNamedPipeListener`！
2. `default_socket_path()`：Unix 保持不变；Windows 返回 `PathBuf::from(format!(r"\\.\pipe\keyvault-ssh-agent_{user}"))`。
3. `serve()`：Windows 分支构造 `SecureNamedPipeListener::bind(&thread_path)` → `on_status("监听中")` → `tokio::select!` + `ssh_agent_lib::agent::listen(listener, session)`；Windows 不调用 `std::fs::remove_file`（`#[cfg(unix)]`）。
4. `AgentHandle::stop()`：`std::fs::remove_file` 加 `#[cfg(unix)]`。
5. 消除 Windows 全部 4 个 `dead_code` 警告（`DENIED` / `KEY_NOT_FOUND` / `read_snapshot` / `VaultSession` 在 Windows 已真实使用！）。

### Track C：`crates/daemon` + `crates/app/src/daemon_client.rs`
1. `crates/daemon/src/lib.rs`：
   - `mod ipc;` 和 `mod supervisor;` 改为无条件编译（或 `#[cfg(any(unix, windows))]`）。
   - `default_socket_path()`：Unix 保持不变；Windows 返回 `PathBuf::from(keyvault_browser_bridge::win_pipe::user_pipe_path("keyvaultd"))`。
   - `run(cfg)`：直接调 `supervisor::run(cfg)`（移除 `#[cfg(not(unix))]` stub 错误）。
2. `crates/daemon/src/ipc_win.rs`（新建，`#[cfg(windows)]`，`<= 160` 行）：
   - 使用 `tokio::net::windows::named_pipe::ServerOptions` + `keyvault_browser_bridge::win_pipe::SecurityDescriptorGuard`（`first_pipe_instance(true)` 仅首实例 + `reject_remote_clients(true)` + `create_with_security_attributes_raw`）。
   - 轮转实例的 `serve_ipc_win(pipe_name, ctx)` 循环：每次 `server.connect().await` 后立刻创建下一个实例并 `tokio::spawn` 处理连接；连接处理直接复用 `ipc.rs` 中抽出的平台无关 `handle_stream<S: AsyncRead + AsyncWrite + Unpin>(stream: S, ctx: Arc<IpcContext>)`！
   - 监听 `wait_quit` 实现 `Op::Quit` 优雅退出。
3. `crates/daemon/src/ipc.rs`：
   - 将原 `handle_conn` 的协议循环抽为平台无关 `pub(crate) async fn handle_stream<S>(stream: S, ctx: Arc<IpcContext>)`（Unix `handle_conn` 先做 `SO_PEERCRED` 同 UID 校验后调 `handle_stream`；Windows 由 SDDL DACL 在内核 `CreateFile` 阶段保证仅同用户 SID 可连接）。
   - `bind_socket` / `from_std_listener` / `serve_ipc` 标 `#[cfg(unix)]`。
4. `crates/daemon/src/supervisor.rs`：
   - 控制 IPC 启动与运行分 `#[cfg(unix)]` 与 `#[cfg(windows)]`；
   - `shutdown_signal()`：`#[cfg(unix)]` SIGTERM/SIGINT；`#[cfg(windows)]` `tokio::signal::ctrl_c()`；
   - `std::fs::remove_file(&socket_path)` 加 `#[cfg(unix)]`。
5. `crates/app/src/daemon_client.rs`：
   - `default_socket_path()`：Unix 保持不变；Windows 返回 `PathBuf::from(keyvault_browser_bridge::win_pipe::user_pipe_path("keyvaultd"))`。
   - `DaemonClient`：Unix 用 `UnixStream`，Windows 用 `keyvault_browser_bridge::win_pipe::PipeStream`；`connect()` 设 2s 读写超时；`request()` 可抽出内部读/写共用路径（或用 `BufReader` 泛型处理，保持行为一致）；`probe()` Windows 走 `connect_timeout(500ms)` + 500ms 读写超时。
   - 测试模块：`#[cfg(all(test, unix))]` 保留 UDS 回环测试，并补无平台依赖的 `request_shapes_match_proto_anchors` / `mirror_structs_parse` 在 `#[cfg(test)]`。
   - 消除 Windows 全部 3 个 `dead_code` 警告（`WireResponse` / `encode_request` / `status` 在 Windows 已真实使用！）。

---

## 2. 验收门禁（全部跑绿后汇报）

1. **行数检查**：`find crates -name '*.rs' -print0 | xargs -0 env LC_ALL=C wc -l | awk '$2 != "total" && $1 > 800 {print}'` 输出为空。
2. **宿主检查（零警告零错误）**：
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`（全部通过，含新增纯函数单测）
3. **Windows 交叉编译（零错误 + 零 warnings！）**：
   - `nice -n 10 cargo zigbuild --release --workspace --target x86_64-pc-windows-gnu -j 8`
   - 核查输出中 **`keyvault-browser-bridge` / `keyvault-browser-host` / `keyvault-ssh-agent` / `keyvault-daemon` / `keyvault-app` 均无警告**。
4. **PE 便携性审计**：
   - `python3 /home/banshan/.agents/skills/rust-cross-compile/scripts/audit_binary.py windows target/x86_64-pc-windows-gnu/release/{keyvault-app.exe,keyvault-browser-host.exe,keyvault-cli.exe,keyvaultd.exe}` → **4/4 OK，无 MinGW/MSYS DLL**。
5. **说明验证边界**：Linux 宿主无法直接运行 Windows Named Pipe 端到端行为测试；请在最终汇报中明确列出「已在 Windows 交叉编译 + PE 审计通过，运行时 Named Pipe 端到端待 Windows 实机或 CI `windows-latest` 验证」。
6. **禁止 `git commit` / `git push`**，也不要改动 `crates/core` 或无关 UI 视图文件。

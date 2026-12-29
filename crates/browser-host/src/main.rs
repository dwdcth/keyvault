//! # keyvault-browser-host — KeyVault 的 Native Messaging 宿主二进制
//!
//! 浏览器扩展（官方开源 KeePassXC-Browser）与 KeyVault 桌面端之间的
//! 桥接进程：
//!
//! ```text
//! 浏览器扩展 ──stdin/stdout（u32 LE 长度头 + UTF-8 JSON）──▶ 本进程
//!   ──Unix Domain Socket / Windows 命名管道──▶ keyvault-app（browser-bridge::server）
//! ```
//!
//! 帧编解码全部复用 `keyvault_browser_bridge::protocol`（冻结契约，
//! 本文件不重新实现任何帧逻辑）。
//!
//! ## 模式
//! - **无参数（默认）— 代理模式**：连接 KeyVault UDS socket 后双向转发：
//!   - 子线程 `stdin → socket`，主线程 `socket → stdout`（只有主线程写
//!     stdout，两端互不交叉，无需任何同步）；
//!   - 子线程读到 stdin EOF 即 `shutdown(socket, Write)` 半关闭写半边，
//!     服务端随之结束连接，主线程读到 EOF 后 `join` 子线程整体退出；
//!   - 退出码：双向均干净 EOF → 0；连接失败 / 帧超限 / 非 UTF-8 / IO
//!     错误 → stderr 一行 + 退出码 1（不 panic）。
//! - `--install`：为全部支持浏览器安装 Native Messaging 清单（manifest
//!   的 `path` 指向本二进制，幂等覆盖），输出每个安装路径。
//! - `--uninstall`：卸载全部浏览器清单，输出删除了哪些。
//! - `--status`：列出每浏览器清单安装状态（路径 + 是否存在）、socket
//!   监听状态（`UnixStream::connect` 成功即监听中）与当前二进制路径。
//! - `--help` / `-h`：打印 usage，退出码 0；未知参数：usage + stderr，
//!   退出码 2；CLI 操作失败：stderr + 退出码 1。

use std::io::{self, ErrorKind, Read, Write};
#[cfg(unix)]
use std::net::Shutdown;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
#[cfg(windows)]
use std::time::Duration;

use keyvault_browser_bridge::manifest::{
    ALL_KINDS, BrowserKind, install_manifest, is_manifest_installed, manifest_path,
    uninstall_manifest,
};
use keyvault_browser_bridge::protocol::{FrameError, read_frame, write_frame};
use keyvault_browser_bridge::server::default_socket_path;
#[cfg(windows)]
use keyvault_browser_bridge::win_pipe::PipeStream;

mod launch;

fn main() -> ExitCode {
    // 跳过 argv[0]（用迭代器而非切片下标，杜绝空参越界路径）。
    let mut raw = std::env::args();
    let _program = raw.next();
    let args: Vec<String> = raw.collect();
    match parse_args(&args) {
        Action::Help => {
            print!("{}", usage_text());
            ExitCode::SUCCESS
        }
        Action::Proxy => run_proxy(),
        Action::Install => run_cli_cmd(cmd_install),
        Action::Uninstall => run_cli_cmd(cmd_uninstall),
        Action::Status => run_cli_cmd(cmd_status),
        Action::Unknown(arg) => {
            eprintln!("keyvault-browser-host: 未知参数 / unknown argument: {arg}");
            eprintln!();
            eprint!("{}", usage_text());
            ExitCode::from(2)
        }
    }
}

/// CLI 动作（由 [`parse_args`] 产生）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Action {
    /// 代理模式（默认）。
    Proxy,
    /// 打印 usage 后以退出码 0 退出（`--help` / `-h`）。
    Help,
    /// `--install`：为全部浏览器安装 Native Messaging 清单。
    Install,
    /// `--uninstall`：卸载全部浏览器清单。
    Uninstall,
    /// `--status`：列出安装状态。
    Status,
    /// 未知参数（携带原文）：usage + stderr，退出码 2。
    Unknown(String),
}

/// 解析命令行参数（不含 argv[0]）为动作；纯函数便于内联测试。
///
/// 规则（Wave 8 P1-2，对齐浏览器实际拉起方式）：
/// - 从左到右扫描，模式标志**后写覆盖先写**；
/// - **非 flag 位置参数直接忽略**（Chromium 以 `chrome-extension://…/`
///   作为 origin 参数拉起宿主，Firefox 传扩展 ID 等，均非本程序的输入）；
/// - 以 `-` 开头的未知 flag 仍按 [`Action::Unknown`] 报错（打错字的
///   `--instal` 不应静默降级为代理模式）。
fn parse_args(args: &[String]) -> Action {
    let mut action = Action::Proxy;
    for arg in args {
        match arg.as_str() {
            "--install" => action = Action::Install,
            "--uninstall" => action = Action::Uninstall,
            "--status" => action = Action::Status,
            "--help" | "-h" => action = Action::Help,
            // 非 flag（不以 `-` 开头）：浏览器注入的位置参数，忽略。
            positional if !positional.starts_with('-') => {}
            unknown => return Action::Unknown(unknown.to_string()),
        }
    }
    action
}

/// CLI 子命令公共出口：`Ok` → 退出码 0；`Err`（已格式化好的消息）
/// → stderr 一行 + 退出码 1。
fn run_cli_cmd(cmd: fn() -> Result<(), String>) -> ExitCode {
    match cmd() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("keyvault-browser-host: {msg}");
            ExitCode::from(1)
        }
    }
}

/// usage 全文（中文为主、辅以英文短注的双语说明）。
fn usage_text() -> String {
    let socket_line = format!("KeyVault socket: {}", default_socket_path().display());
    let mut text = String::new();
    for line in [
        "keyvault-browser-host — KeyVault 的 Native Messaging 宿主",
        "                          / Native Messaging host for KeyVault",
        "",
        "用法 / Usage: keyvault-browser-host [--install | --uninstall | --status | --help]",
        "",
        "模式 / Modes:",
        "  (无参数 / no argument)  代理模式（默认）：浏览器扩展 stdin/stdout 帧",
        "     ↔ KeyVault socket 双向转发（Unix：UDS；Windows：命名管道）；由浏览器",
        "     作为 Native Messaging 宿主启动。",
        "     Proxy mode (default): bridge browser frames to the KeyVault socket",
        "     (Unix: UDS / Windows: named pipe).",
        "  --install    为 Chrome / Chromium / Edge / Brave / Firefox 安装 Native",
        "     Messaging 清单，manifest 的 path 指向本二进制；重复执行原样覆盖（幂等）。",
        "     Install manifests for all supported browsers (path = this binary).",
        "  --uninstall  卸载全部浏览器清单。Uninstall manifests from all browsers.",
        "  --status     列出各浏览器清单安装状态、socket 监听状态与当前二进制路径。",
        "     Show per-browser manifest, socket and binary status.",
        "  --help, -h   显示本帮助并退出（退出码 0）。Show this help and exit (0).",
        "",
    ] {
        text.push_str(line);
        text.push('\n');
    }
    text.push_str(&socket_line);
    text.push('\n');
    text
}

/// 清单安装位置根目录：Unix 为 `$HOME`；Windows 为 `%LOCALAPPDATA%`
/// （空回退 `%USERPROFILE%`——manifest 存
/// `%LOCALAPPDATA%\KeyVault\native-messaging\{slug}.json`，
/// 见 `manifest::windows_manifest_path`）。
fn current_home_dir() -> Result<PathBuf, String> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "无法确定用户 home 目录（$HOME 未设置）".to_string())
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|dir| !dir.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|dir| !dir.is_empty()));
        base.map(PathBuf::from).ok_or_else(|| {
            "无法确定用户目录（%LOCALAPPDATA% / %USERPROFILE% 均未设置）".to_string()
        })
    }
}

/// 当前二进制绝对路径（清单 `path` 字段内容；非 UTF-8 路径报错而非乱码）。
fn current_exe_str() -> Result<String, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("无法定位当前二进制 / current_exe: {e}"))?;
    exe.into_os_string().into_string().map_err(|bad| {
        format!("二进制路径不是 UTF-8 / non-UTF-8 path: {}", bad.to_string_lossy())
    })
}

/// 浏览器显示名（`BrowserKind` 无 `Display` 实现，自备标签）。
fn kind_label(kind: BrowserKind) -> &'static str {
    match kind {
        BrowserKind::Chrome => "Chrome",
        BrowserKind::Chromium => "Chromium",
        BrowserKind::Edge => "Edge",
        BrowserKind::Brave => "Brave",
        BrowserKind::Firefox => "Firefox",
        BrowserKind::Vivaldi => "Vivaldi",
    }
}

/// `--install`：为全部支持浏览器安装 Native Messaging 清单（幂等覆盖），
/// 输出每个安装路径。
fn cmd_install() -> Result<(), String> {
    let home = current_home_dir()?;
    let exe = current_exe_str()?;
    for kind in ALL_KINDS {
        let path = install_manifest(kind, &home, &exe).map_err(|e| {
            format!("安装 {} 清单失败 / install failed: {e}", kind_label(kind))
        })?;
        println!("[{}] 已安装 / installed: {}", kind_label(kind), path.display());
    }
    Ok(())
}

/// `--uninstall`：卸载全部浏览器清单，输出删除了哪些（未安装的跳过）。
fn cmd_uninstall() -> Result<(), String> {
    let home = current_home_dir()?;
    for kind in ALL_KINDS {
        let removed = uninstall_manifest(kind, &home).map_err(|e| {
            format!("卸载 {} 清单失败 / uninstall failed: {e}", kind_label(kind))
        })?;
        if removed {
            println!(
                "[{}] 已删除 / removed: {}",
                kind_label(kind),
                manifest_path(kind, &home).display()
            );
        } else {
            println!("[{}] 未安装，跳过 / not installed, skipped", kind_label(kind));
        }
    }
    Ok(())
}

/// `--status`：每浏览器清单安装状态（`is_manifest_installed`：Unix 查文件；
/// Windows 查文件 **且** 注册表默认值一致）+ socket 监听探测（Unix
/// `UnixStream::connect` / Windows `PipeStream::connect_timeout(500ms)`
/// 有界防阻塞）+ 当前二进制路径。
fn cmd_status() -> Result<(), String> {
    let home = current_home_dir()?;
    let exe = current_exe_str()?;
    let prefs = launch::load_browser_prefs();
    let socket_path = resolve_status_socket(&prefs);
    // 探测连接（建立后立即关闭，不发送任何数据）。
    #[cfg(unix)]
    let listening = UnixStream::connect(&socket_path).is_ok();
    // Windows：命名管道 500ms 有界探测（无监听者 → NotFound 即刻返回）。
    #[cfg(windows)]
    let listening = PipeStream::connect_timeout(
        &socket_path.to_string_lossy(),
        Duration::from_millis(500),
    )
    .is_ok();
    for kind in ALL_KINDS {
        let path = manifest_path(kind, &home);
        let state = if is_manifest_installed(kind, &home) {
            "已安装 / installed"
        } else {
            "未安装 / not installed"
        };
        println!("[{}] {state}: {}", kind_label(kind), path.display());
    }
    let socket_state =
        if listening { "监听中 / listening" } else { "未监听 / not listening" };
    println!("socket: {socket_state} ({})", socket_path.display());
    println!("宿主二进制 / host binary: {exe}");
    Ok(())
}

/// 代理模式：连接 KeyVault UDS socket 后双向转发帧。
///
/// 线程结构：
/// - 子线程 `stdin → socket`，主线程 `socket → stdout`——只有主线程写
///   stdout，两个方向互不交叉，无需同步原语；
/// - 子线程 stdin EOF 后 `shutdown(Write)` 半关闭 socket 写半边
///   （`try_clone` 复制的句柄与主线程共享同一底层 socket，半关闭对
///   两个方向分别生效），服务端读到 EOF 结束连接，主线程随之读到
///   EOF 并退出；
/// - 主线程跑完下行后 `join` 子线程再定退出码——宿主进程的生命周期
///   归浏览器（stdin）管：即便服务端先关闭，也会等到浏览器断开 stdin
///   后自然退出（与官方 keepassxc-proxy 的存活语义一致）。
/// 代理模式（Windows）：连接 KeyVault 命名管道（`default_socket_path` 在
/// Windows 为 `win_pipe::user_pipe_path(SOCKET_NAME)` 的 `\\.\pipe\...`）
/// 后双向转发帧。与 Unix 版同构：
/// - `PipeStream::split()` 拆全双工半柄（`FILE_FLAG_OVERLAPPED` 独立事件
///   ——读写互不阻塞，**无**同步句柄串行化死锁）；
/// - 子线程 `stdin → PipeWriter`，主线程 `PipeReader → stdout`；
/// - stdin EOF 后 `close_for_eof()` 半关闭（Windows 无 `shutdown(Write)`
///   语义——`closed` 置位 + `CancelIoEx` 打断未决读，读半柄映射为干净
///   EOF），主线程随之下行 EOF 退出；**不**用 `FlushFileBuffers`
///   （对端未读时会阻塞——挂死隐患）；
/// - std 的 stdin/stdout 二进制安全（无 CRLF 转换），`read_frame`/
///   `write_frame` 直通。
#[cfg(windows)]
fn run_proxy() -> ExitCode {
    let prefs = launch::load_browser_prefs();
    let socket_path = launch::effective_socket_path(&prefs);
    let pipe_name = socket_path.to_string_lossy().into_owned();
    let stream = match launch::connect_or_launch(
        &socket_path,
        &prefs,
        || PipeStream::connect(&pipe_name),
        log_err,
    ) {
        Ok(stream) => stream,
        Err(e) => {
            log_err(&format!(
                "keyvault-browser-host: 无法连接 KeyVault 管道 {pipe_name} : {e}（请确认 KeyVault 桌面端正在运行 / is the desktop app running?）"
            ));
            return ExitCode::from(1);
        }
    };
    let (mut down_reader, mut up_writer) = match stream.split() {
        Ok(pair) => pair,
        Err(e) => {
            log_err(&format!("keyvault-browser-host: 拆分管道半柄失败: {e}"));
            return ExitCode::from(1);
        }
    };
    // 子线程：stdin → 管道写半柄；stdin EOF 后 `close_for_eof()` 半关闭，
    // 主线程读半柄随即读到干净 EOF（不挂僵尸）。
    let up = thread::spawn(move || {
        let mut stdin = io::stdin();
        let clean = pump(&mut stdin, &mut up_writer, "stdin→pipe");
        up_writer.close_for_eof();
        clean
    });
    // 主线程：管道读半柄 → stdout（`write_frame` 自带 flush，帧边界即时送达）。
    let mut stdout = io::stdout();
    let down_clean = pump(&mut down_reader, &mut stdout, "pipe→stdout");
    let up_clean = up.join().unwrap_or(false);
    if down_clean && up_clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(unix)]
fn pick_unix_socket(
    primary: PathBuf,
    flatpak: Option<PathBuf>,
    allow_fallback: bool,
    exists: impl Fn(&std::path::Path) -> bool,
) -> PathBuf {
    if allow_fallback
        && !exists(&primary)
        && let Some(fp) = flatpak
        && fp != primary
        && exists(&fp)
    {
        return fp;
    }
    primary
}

fn resolve_status_socket(prefs: &launch::BrowserPrefs) -> PathBuf {
    let primary = launch::effective_socket_path(prefs);
    #[cfg(unix)]
    {
        pick_unix_socket(
            primary,
            keyvault_browser_bridge::server::flatpak_socket_path(),
            prefs.socket_path.is_none(),
            |p| p.exists(),
        )
    }
    #[cfg(not(unix))]
    {
        primary
    }
}

#[cfg(unix)]
fn connect_unix_with_fallback(
    primary: &std::path::Path,
    allow_fallback: bool,
) -> io::Result<UnixStream> {
    let target = pick_unix_socket(
        primary.to_path_buf(),
        keyvault_browser_bridge::server::flatpak_socket_path(),
        allow_fallback,
        |p| p.exists(),
    );
    UnixStream::connect(&target)
}

#[cfg(unix)]
fn run_proxy() -> ExitCode {
    let prefs = launch::load_browser_prefs();
    let socket_path = launch::effective_socket_path(&prefs);
    let allow_fallback = prefs.socket_path.is_none();
    let mut stream = match launch::connect_or_launch(
        &socket_path,
        &prefs,
        || connect_unix_with_fallback(&socket_path, allow_fallback),
        log_err,
    ) {
        Ok(stream) => stream,
        Err(e) => {
            log_err(&format!(
                "keyvault-browser-host: 无法连接 KeyVault socket {} : {e}（请确认 KeyVault 桌面端正在运行 / is the desktop app running?）",
                socket_path.display()
            ));
            return ExitCode::from(1);
        }
    };
    // 子线程持有同一 socket 的独立句柄。
    let mut up_peer = match stream.try_clone() {
        Ok(peer) => peer,
        Err(e) => {
            log_err(&format!("keyvault-browser-host: 复制 socket 句柄失败: {e}"));
            return ExitCode::from(1);
        }
    };
    let up = thread::spawn(move || {
        let mut stdin = io::stdin();
        let clean = pump(&mut stdin, &mut up_peer, "stdin→socket");
        // 无论干净 EOF 还是错误都半关闭写半边：EOF 时通知服务端本方向
        // 结束；错误时也避免主线程无谓地等在 socket 读上。
        let _ = up_peer.shutdown(Shutdown::Write);
        clean
    });
    // 主线程：socket → stdout（`write_frame` 自带 flush，帧边界即时送达浏览器）。
    let mut stdout = io::stdout();
    let down_clean = pump(&mut stream, &mut stdout, "socket→stdout");
    let up_clean = up.join().unwrap_or(false);
    if down_clean && up_clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// 单向转发泵：`reader` 每读一帧原样写入 `writer`，直到 EOF 或错误。
///
/// 返回是否**干净结束**（对端 EOF）；错误细节已打到 stderr（不 panic）。
/// EOF 判定：`read_frame` 里 `read_exact` 的 `UnexpectedEof`——4 字节头与
/// 正文两处的截断读都会归入此路径，统一视为干净关闭。
fn pump<R: Read, W: Write>(reader: &mut R, writer: &mut W, direction: &str) -> bool {
    loop {
        match read_frame(reader) {
            Ok(frame) => {
                if let Err(e) = write_frame(writer, &frame) {
                    log_err(&format!("keyvault-browser-host: {direction} 写失败: {e}"));
                    return false;
                }
            }
            Err(FrameError::Io(e)) if e.kind() == ErrorKind::UnexpectedEof => return true,
            Err(e) => {
                log_err(&format!("keyvault-browser-host: {direction} 帧错误: {e}"));
                return false;
            }
        }
    }
}

/// 打一行到 stderr（忽略写入失败——浏览器断开时 stderr 可能也已失效，
/// 绝不因打印失败而 panic；代理模式全程用它代替 `eprintln!`）。
fn log_err(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

// ---------------------------------------------------------------------------
// 内联测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use keyvault_browser_bridge::protocol::{MAX_FRAME, encode_frame};
    use keyvault_browser_bridge::HOST_NAME;

    /// 测试辅助：把 `&str` 列表转成 `Vec<String>`（`parse_args` 的入参形态）。
    fn owned(args: &[&str]) -> Vec<String> {
        args.iter().map(|a| a.to_string()).collect()
    }

    // ---- CLI 参数解析（纯函数，可独立运行） ----

    #[test]
    fn parse_args_modes() {
        assert_eq!(parse_args(&[]), Action::Proxy);
        assert_eq!(parse_args(&owned(&["--install"])), Action::Install);
        assert_eq!(parse_args(&owned(&["--uninstall"])), Action::Uninstall);
        assert_eq!(parse_args(&owned(&["--status"])), Action::Status);
        assert_eq!(parse_args(&owned(&["--help"])), Action::Help);
        assert_eq!(parse_args(&owned(&["-h"])), Action::Help);
    }

    #[test]
    fn parse_args_last_flag_wins() {
        // 规则：模式标志后写覆盖先写（解析器行为可预测、可测试）。
        assert_eq!(parse_args(&owned(&["--install", "--status"])), Action::Status);
        assert_eq!(parse_args(&owned(&["--status", "--uninstall"])), Action::Uninstall);
    }

    #[test]
    fn parse_args_unknown_argument() {
        assert_eq!(
            parse_args(&owned(&["--bogus"])),
            Action::Unknown("--bogus".to_string())
        );
        // 单横线非 `-h` 的 flag 同样按未知处理。
        assert_eq!(
            parse_args(&owned(&["-x"])),
            Action::Unknown("-x".to_string())
        );
    }

    /// P1-2：浏览器注入的非 flag 位置参数被忽略（Chromium 传
    /// `chrome-extension://…/` origin；Firefox 传扩展 ID），
    /// 未知 `--flag` 仍报错。
    #[test]
    fn parse_args_ignores_browser_positional_arguments() {
        // Chromium 形态：chrome-extension:// origin。
        assert_eq!(
            parse_args(&owned(&[
                "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/"
            ])),
            Action::Proxy
        );
        // Firefox 形态：扩展 ID。
        assert_eq!(
            parse_args(&owned(&["keepassxc-browser@keepassxc.org"])),
            Action::Proxy
        );
        // 位置参数与模式标志混合：标志生效，位置参数不干扰。
        assert_eq!(
            parse_args(&owned(&[
                "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/",
                "--status"
            ])),
            Action::Status
        );
        assert_eq!(
            parse_args(&owned(&[
                "--install",
                "keepassxc-browser@keepassxc.org"
            ])),
            Action::Install
        );
        // 多个位置参数全部忽略。
        assert_eq!(
            parse_args(&owned(&["chrome-extension://a/", "extra-origin", "third"])),
            Action::Proxy
        );
        // 对照：未知 flag 仍然报错（不因位置参数规则而放宽）。
        assert_eq!(
            parse_args(&owned(&["chrome-extension://a/", "--bogus"])),
            Action::Unknown("--bogus".to_string())
        );
    }

    // ---- usage / 浏览器标签（可独立运行） ----

    #[test]
    fn usage_covers_all_modes() {
        let text = usage_text();
        for flag in ["--install", "--uninstall", "--status", "--help"] {
            assert!(text.contains(flag), "usage 应提到 {flag}");
        }
    }

    #[test]
    fn kind_labels_match_variants() {
        assert_eq!(kind_label(BrowserKind::Chrome), "Chrome");
        assert_eq!(kind_label(BrowserKind::Chromium), "Chromium");
        assert_eq!(kind_label(BrowserKind::Edge), "Edge");
        assert_eq!(kind_label(BrowserKind::Brave), "Brave");
        assert_eq!(kind_label(BrowserKind::Firefox), "Firefox");
        assert_eq!(kind_label(BrowserKind::Vivaldi), "Vivaldi");
        // 受支持浏览器的标签与契约的 ALL_KINDS 顺序一致。
        let labels: Vec<&str> = ALL_KINDS.iter().map(|k| kind_label(*k)).collect();
        assert_eq!(labels, ["Chrome", "Chromium", "Edge", "Brave", "Firefox", "Vivaldi"]);
    }

    // ---- 帧编解码往返（只依赖已冻结的 protocol.rs，可独立运行） ----

    #[test]
    fn frame_round_trip_plain_ascii() {
        let json = r#"{"action":"change-public-keys","nonce":""}"#;
        let mut input = Cursor::new(encode_frame(json));
        let decoded = read_frame(&mut input).expect("往返解码不应失败");
        assert_eq!(decoded, json);
    }

    #[test]
    fn frame_round_trip_multibyte_and_empty() {
        // 多字节 UTF-8 与空帧都应原样往返（帧长按字节计，不按字符）。
        for json in [r#"{"error":"数据库未打开"}"#, "", r#"{"ok":true}"#] {
            let mut input = Cursor::new(encode_frame(json));
            assert_eq!(read_frame(&mut input).expect("往返解码不应失败"), json);
        }
    }

    #[test]
    fn read_frame_oversized_header_is_too_large() {
        // 只给 4 字节头（长度 = MAX_FRAME + 1），不带正文：protocol.rs
        // **先查上限再读正文**，必须在正文缺失时即报 TooLarge。
        let bad_len = (MAX_FRAME + 1) as u32;
        let mut input = Cursor::new(bad_len.to_le_bytes().to_vec());
        match read_frame(&mut input) {
            Err(FrameError::TooLarge(len)) => assert_eq!(len, bad_len as usize),
            other => panic!("期望 TooLarge，实际 {other:?}"),
        }
    }

    #[test]
    fn read_frame_boundary_length_passes_check_then_eof() {
        // 长度恰为 MAX_FRAME：通过上限检查（闭区间）后进入正文读取，
        // 正文缺失报 UnexpectedEof——证明“先查再读”的顺序语义。
        let mut input = Cursor::new((MAX_FRAME as u32).to_le_bytes().to_vec());
        match read_frame(&mut input) {
            Err(FrameError::Io(e)) => assert_eq!(e.kind(), ErrorKind::UnexpectedEof),
            other => panic!("期望 Io(UnexpectedEof)，实际 {other:?}"),
        }
    }

    #[test]
    fn read_frame_rejects_non_utf8_body() {
        let mut bytes = 3_u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[0xFF, 0xFE, 0xFD]);
        let mut input = Cursor::new(bytes);
        match read_frame(&mut input) {
            Err(FrameError::NotUtf8(_)) => {}
            other => panic!("期望 NotUtf8，实际 {other:?}"),
        }
    }

    #[test]
    fn read_frame_empty_input_is_clean_eof() {
        // 0 字节输入：头都读不满 → Io(UnexpectedEof)（代理泵按干净 EOF 处理）。
        let mut input = Cursor::new(Vec::new());
        match read_frame(&mut input) {
            Err(FrameError::Io(e)) => assert_eq!(e.kind(), ErrorKind::UnexpectedEof),
            other => panic!("期望 Io(UnexpectedEof)，实际 {other:?}"),
        }
    }

    // ---- 单向泵（只依赖 protocol.rs，可独立运行） ----

    #[test]
    fn pump_relays_frames_until_clean_eof() {
        let a = r#"{"action":"get-logins","url":"https://example.org"}"#;
        let b = r#"{"action":"lock-database"}"#;
        let mut input = Cursor::new([encode_frame(a), encode_frame(b)].concat());
        let mut output = Vec::new();
        assert!(pump(&mut input, &mut output, "测试方向"));
        // 输出应是两帧的顺序拼接（4 字节头 + 原文，逐字节一致）。
        assert_eq!(output, [encode_frame(a), encode_frame(b)].concat());
    }

    #[test]
    fn pump_stops_on_protocol_error() {
        // 帧超限 → 泵报 stderr 后返回 false（不 panic）。
        let mut input = Cursor::new(((MAX_FRAME + 1) as u32).to_le_bytes().to_vec());
        let mut output = Vec::new();
        assert!(!pump(&mut input, &mut output, "测试方向"));
    }

    /// 写端立即失败的假流（模拟 stdout / socket 断开）。
    struct BrokenWriter;

    impl Write for BrokenWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn pump_stops_on_write_failure() {
        let mut input = Cursor::new(encode_frame(r#"{"action":"x"}"#));
        assert!(!pump(&mut input, &mut BrokenWriter, "测试方向"));
    }

    // ---- 代理协作语义（真实 UDS socket 对；只依赖 std，可独立运行） ----

    #[test]
    fn proxy_half_close_over_unix_socket_pair() {
        // 复刻代理线程结构：上行线程读两帧 → 写 socket → EOF 后
        // `shutdown(Write)` 半关闭；下行泵应先收到两帧、再读到干净 EOF，
        // 全程不卡死——证明“子线程 EOF → shutdown → 主线程 EOF → join”
        // 的退出链条成立。
        let (mut reader_end, mut writer_end) = UnixStream::pair().expect("创建 socket 对失败");

        let up = thread::spawn(move || {
            let mut input =
                Cursor::new([encode_frame(r#"{"a":1}"#), encode_frame(r#"{"b":2}"#)].concat());
            let clean = pump(&mut input, &mut writer_end, "stdin→socket");
            let _ = writer_end.shutdown(Shutdown::Write);
            clean
        });

        let mut output = Vec::new();
        let down_clean = pump(&mut reader_end, &mut output, "socket→stdout");
        assert!(down_clean, "对端半关闭后下行应干净 EOF");
        assert_eq!(output, [encode_frame(r#"{"a":1}"#), encode_frame(r#"{"b":2}"#)].concat());
        assert!(up.join().unwrap_or(false), "上行线程应干净结束");
    }

    // ---- Manifest 安装 / 卸载幂等 ----
    // 依赖并行实现的 browser-bridge::manifest 模块，集成期运行。
    // （注：manifest 的内容细节——扩展 ID 白名单等——由该模块自身的测试
    // 负责；这里只验证 CLI 侧契约：装得上、幂等、卸得掉。）

    #[test]
    fn manifest_install_and_uninstall_are_idempotent() {
        let home = tempfile::tempdir().expect("创建临时 home 目录失败");
        let home_dir = home.path();
        let exe = "/usr/local/bin/keyvault-browser-host"; // 假路径：manifest 只把它写进清单。

        // 安装：首次写入文件；重复安装幂等覆盖且路径不变。
        for kind in ALL_KINDS {
            let path = install_manifest(kind, home_dir, exe).expect("首次安装失败");
            assert!(path.exists(), "安装后清单文件应存在: {}", path.display());
            let again = install_manifest(kind, home_dir, exe).expect("重复安装失败");
            assert_eq!(again, path, "重复安装应返回同一清单路径");
            let body = std::fs::read_to_string(&path).expect("读取清单失败");
            // 清单内容含本二进制路径（path 字段）与宿主名（name 字段）。
            assert!(body.contains(exe), "清单应包含二进制路径");
            assert!(body.contains(HOST_NAME), "清单应包含宿主名 {HOST_NAME}");
        }

        // 卸载：首次返回 true 且文件消失；重复卸载幂等返回 false。
        for kind in ALL_KINDS {
            let removed = uninstall_manifest(kind, home_dir).expect("卸载失败");
            assert!(removed, "已安装的清单应被删除");
            assert!(!manifest_path(kind, home_dir).exists(), "卸载后文件应消失");
            let again = uninstall_manifest(kind, home_dir).expect("重复卸载失败");
            assert!(!again, "重复卸载应返回 false");
        }
    }

    #[cfg(unix)]
    #[test]
    fn pick_unix_socket_falls_back_to_flatpak_when_primary_missing() {
        let primary = PathBuf::from("/run/user/1000/org.keepassxc.KeePassXC.BrowserServer");
        let fp = PathBuf::from("/run/user/1000/app/org.keepassxc.KeePassXC/org.keepassxc.KeePassXC.BrowserServer");
        assert_eq!(
            pick_unix_socket(primary.clone(), Some(fp.clone()), true, |p| p == fp.as_path()),
            fp
        );
        assert_eq!(
            pick_unix_socket(primary.clone(), Some(fp.clone()), true, |_| true),
            primary
        );
        assert_eq!(
            pick_unix_socket(primary.clone(), Some(fp.clone()), false, |p| p == fp.as_path()),
            primary
        );
    }
}
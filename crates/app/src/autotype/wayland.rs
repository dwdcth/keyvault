//! Linux Wayland 原生 Auto-Type 后端：
//! - 按键注入：纯 Rust `zbus` 调用 XDG Desktop Portal `org.freedesktop.portal.RemoteDesktop`
//!   （`CreateSession` → `SelectDevices(KEYBOARD, persist_mode=2, restore_token)` → `Start` →
//!   `NotifyKeyboardKeysym`），支持持久化 `restore_token` 免重复弹窗、零 root、零外部工具、零 `libdbus`；
//! - 窗口捕获与切回：零依赖 Unix Socket IPC 适配 Hyprland / Sway / Niri（GNOME / KDE 受协议
//!   限制返回 `None`，保留 `ydotool` / `wtype` 自动回退）；
//! - 修饰键护栏说明：Wayland 协议不暴露全局物理修饰键状态，因此在目标切回并确认聚焦后
//!   **无条件**执行可中断的 `SETTLE_DELAY_MS` 延时，降低热键残留误触快捷键风险。

use std::collections::HashMap;
use std::io::{BufRead as _, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::Value;
use zbus::MatchRule;
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::{ObjectPath, OwnedObjectPath, OwnedValue, Value as ZValue};

use super::sequence::TypeStep;
use super::window::WindowTarget;
use super::{FOCUS_WAIT_TIMEOUT_MS, SETTLE_DELAY_MS, is_cancelled, sleep_interruptible};

const PORTAL_BUS: &str = "org.freedesktop.portal.Desktop";
const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
const RD_IFACE: &str = "org.freedesktop.portal.RemoteDesktop";
const REQ_IFACE: &str = "org.freedesktop.portal.Request";
const SESSION_IFACE: &str = "org.freedesktop.portal.Session";
/// Portal `Request::Response` 信号最长等待时间（防无人点击授权窗永久挂死线程）。
const PORTAL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
/// 合成器 IPC 读写超时（放宽以容忍大型 Sway 布局树 GET_TREE）。
const COMPOSITOR_IPC_TIMEOUT: Duration = Duration::from_millis(400);

/// 错误前缀：用于区分「用户主动取消授权」与「Portal 不可用（可回退 ydotool/wtype）」。
pub(super) const ERR_USER_CANCELLED: &str = "USER_CANCELLED:";

static PORTAL_TOKEN: Mutex<String> = Mutex::new(String::new());
static PORTAL_TOKEN_DIRTY: AtomicBool = AtomicBool::new(false);
static PORTAL_AUTH_RESULT: Mutex<Option<Result<bool, String>>> = Mutex::new(None);
static PORTAL_AVAIL: OnceLock<bool> = OnceLock::new();
static TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

fn lock_token() -> std::sync::MutexGuard<'static, String> {
    PORTAL_TOKEN.lock().unwrap_or_else(|e| e.into_inner())
}

/// 启动时注入配置文件中保存的 `restore_token`。
pub fn seed_portal_token(token: &str) {
    let mut guard = lock_token();
    *guard = token.trim().to_owned();
    PORTAL_TOKEN_DIRTY.store(false, Ordering::SeqCst);
}

/// 读取当前保存的 `restore_token`（空串 → `None`）。
pub fn current_portal_token() -> Option<String> {
    let guard = lock_token();
    (!guard.is_empty()).then(|| guard.clone())
}

/// 是否已持有 Wayland RemoteDesktop 持久授权令牌。
pub fn has_portal_token() -> bool {
    !lock_token().is_empty()
}

/// 清除授权令牌并标记脏位（供 `app_run` 写回配置）。
pub fn clear_portal_token() {
    let mut guard = lock_token();
    if !guard.is_empty() {
        guard.clear();
        PORTAL_TOKEN_DIRTY.store(true, Ordering::SeqCst);
    }
}

fn set_portal_token(token: &str) {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut guard = lock_token();
    if guard.as_str() != trimmed {
        *guard = trimmed.to_owned();
        PORTAL_TOKEN_DIRTY.store(true, Ordering::SeqCst);
    }
}

/// 若令牌在后台线程更新，返回新值供 UI 线程持久化进 `config.toml`。
pub fn take_updated_portal_token() -> Option<String> {
    if PORTAL_TOKEN_DIRTY.swap(false, Ordering::SeqCst) {
        Some(lock_token().clone())
    } else {
        None
    }
}

/// 写入后台交互式授权结果（供 `app_run` 弹出 Toast 提示）。
pub fn store_auth_result(result: Result<bool, String>) {
    *PORTAL_AUTH_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = Some(result);
}

/// 取出并清空后台交互式授权结果。
pub fn take_auth_result() -> Option<Result<bool, String>> {
    PORTAL_AUTH_RESULT.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// 在 UI 帧内轮询后台 Portal 授权令牌更新与授权结果 Toast。
pub fn poll_ui(app: &mut crate::app::KeyVaultApp) {
    if let Some(tok) = take_updated_portal_token() {
        app.cfg.wayland_portal_token = tok;
        app.save_cfg();
    }
    if let Some(res) = take_auth_result() {
        match res {
            Ok(true) => app.toast_ok(
                crate::i18n::tr("Wayland 输入已授权（持久有效）"),
                crate::i18n::tr("已保存 Portal 授权令牌"),
            ),
            Ok(false) => app.toast_ok(
                crate::i18n::tr("Wayland 会话已确认"),
                crate::i18n::tr("桌面环境未返回持久令牌，后续仍可能提示授权"),
            ),
            Err(e) => app.toast_err(crate::i18n::tr("Wayland 授权失败"), e),
        }
    }
}

/// 探测系统是否提供 `org.freedesktop.portal.RemoteDesktop` 接口（进程级缓存）。
pub fn portal_available() -> bool {
    *PORTAL_AVAIL.get_or_init(probe_portal_remote_desktop)
}

fn probe_portal_remote_desktop() -> bool {
    let Ok(conn) = Connection::session() else {
        return false;
    };
    let reply = conn.call_method(
        Some(PORTAL_BUS),
        PORTAL_PATH,
        Some("org.freedesktop.DBus.Properties"),
        "Get",
        &(RD_IFACE, "version"),
    );
    reply.is_ok()
}

fn next_token(prefix: &str) -> String {
    let n = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("kv_{prefix}_{}_{n}", std::process::id())
}

fn sender_name_sanitized(conn: &Connection) -> Result<String, String> {
    let unique = conn
        .unique_name()
        .ok_or_else(|| "D-Bus 连接缺少唯一名称".to_owned())?;
    Ok(unique.as_str().trim_start_matches(':').replace('.', "_"))
}

fn call_portal_request<B: serde::Serialize + zbus::zvariant::DynamicType>(
    conn: &Connection,
    method: &str,
    body: &B,
    handle_token: &str,
    epoch: Option<u64>,
    timeout: Duration,
) -> Result<(u32, HashMap<String, OwnedValue>), String> {
    let sender = sender_name_sanitized(conn)?;
    let req_path = format!("/org/freedesktop/portal/desktop/request/{sender}/{handle_token}");
    let rule = MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(PORTAL_BUS)
        .map_err(|e| format!("构造 D-Bus 规则失败：{e}"))?
        .interface(REQ_IFACE)
        .map_err(|e| format!("构造 D-Bus 规则失败：{e}"))?
        .member("Response")
        .map_err(|e| format!("构造 D-Bus 规则失败：{e}"))?
        .path(req_path.as_str())
        .map_err(|e| format!("构造 D-Bus 规则失败：{e}"))?
        .build();
    let mut iter = MessageIterator::for_match_rule(rule, conn, Some(1))
        .map_err(|e| format!("订阅 Portal 响应失败：{e}"))?;
    conn.call_method(Some(PORTAL_BUS), PORTAL_PATH, Some(RD_IFACE), method, body)
        .map_err(|e| format!("调用 Portal {method} 失败：{e}"))?;

    // 在轻量线程中等待 Response，主线程轮询取消纪元与超时，超时/取消立即关闭连接解除阻塞。
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = tx.send(iter.next());
    });
    let deadline = Instant::now() + timeout;
    let raw_msg = loop {
        if epoch.is_some_and(is_cancelled) {
            let _ = conn.call_method(Some(PORTAL_BUS), req_path.as_str(), Some(REQ_IFACE), "Close", &());
            let _ = conn.clone().close();
            return Err("已取消".to_owned());
        }
        let now = Instant::now();
        if now >= deadline {
            let _ = conn.call_method(Some(PORTAL_BUS), req_path.as_str(), Some(REQ_IFACE), "Close", &());
            let _ = conn.clone().close();
            return Err("Wayland 授权等待超时（60 秒无响应）".to_owned());
        }
        let wait = (deadline - now).min(Duration::from_millis(50));
        match rx.recv_timeout(wait) {
            Ok(item) => break item,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!("Portal {method} 响应通道提前关闭"));
            }
        }
    };
    let msg = raw_msg
        .ok_or_else(|| format!("Portal {method} 连接提前关闭"))?
        .map_err(|e| format!("接收 Portal {method} 响应失败：{e}"))?;
    let (code, results): (u32, HashMap<String, OwnedValue>) = msg
        .body()
        .deserialize()
        .map_err(|e| format!("解析 Portal {method} 响应失败：{e}"))?;
    Ok((code, results))
}

struct SessionGuard<'a>(&'a Connection, Option<OwnedObjectPath>);
impl Drop for SessionGuard<'_> {
    fn drop(&mut self) {
        if let Some(session) = self.1.take() {
            close_session(self.0, &session);
        }
    }
}

fn close_session(conn: &Connection, session: &OwnedObjectPath) {
    let _ = conn.call_method(
        Some(PORTAL_BUS),
        session.as_ref(),
        Some(SESSION_IFACE),
        "Close",
        &(),
    );
}

fn open_portal_session(
    restore_token: Option<&str>,
    epoch: Option<u64>,
) -> Result<(Connection, OwnedObjectPath, bool), String> {
    let conn = Connection::session().map_err(|e| format!("无法连接会话 D-Bus：{e}"))?;

    // 1. CreateSession
    let h1 = next_token("cs");
    let sess_tok = next_token("sess");
    let mut cs_opts: HashMap<&str, ZValue<'_>> = HashMap::new();
    cs_opts.insert("handle_token", ZValue::from(h1.as_str()));
    cs_opts.insert("session_handle_token", ZValue::from(sess_tok.as_str()));
    let (code, res) = call_portal_request(&conn, "CreateSession", &(cs_opts,), &h1, epoch, PORTAL_RESPONSE_TIMEOUT)?;
    if code != 0 {
        return Err(if code == 1 {
            format!("{ERR_USER_CANCELLED}用户取消了 Wayland 输入会话创建")
        } else {
            format!("Portal CreateSession 失败（code={code}）")
        });
    }
    let session_str = res
        .get("session_handle")
        .and_then(|v| String::try_from(v.clone()).ok())
        .ok_or_else(|| "Portal CreateSession 未返回 session_handle".to_owned())?;
    let session: OwnedObjectPath = ObjectPath::try_from(session_str)
        .map_err(|e| format!("无效 session_handle：{e}"))?
        .into();
    let mut guard = SessionGuard(&conn, Some(session.clone()));

    // 2. SelectDevices (KEYBOARD = 1, persist_mode = 2)
    let h2 = next_token("sd");
    let mut sd_opts: HashMap<&str, ZValue<'_>> = HashMap::new();
    sd_opts.insert("handle_token", ZValue::from(h2.as_str()));
    sd_opts.insert("types", ZValue::from(1_u32));
    sd_opts.insert("persist_mode", ZValue::from(2_u32));
    if let Some(tok) = restore_token.filter(|t| !t.is_empty()) {
        sd_opts.insert("restore_token", ZValue::from(tok));
    }
    let (code, _) =
        call_portal_request(&conn, "SelectDevices", &(session.as_ref(), sd_opts), &h2, epoch, PORTAL_RESPONSE_TIMEOUT)?;
    if code != 0 {
        return Err(if code == 1 {
            format!("{ERR_USER_CANCELLED}用户取消了 Wayland 键盘设备授权")
        } else {
            format!("Portal SelectDevices 失败（code={code}）")
        });
    }

    // 3. Start
    let h3 = next_token("st");
    let mut st_opts: HashMap<&str, ZValue<'_>> = HashMap::new();
    st_opts.insert("handle_token", ZValue::from(h3.as_str()));
    let (code, res) =
        call_portal_request(&conn, "Start", &(session.as_ref(), "", st_opts), &h3, epoch, PORTAL_RESPONSE_TIMEOUT)?;
    if code != 0 {
        return Err(if code == 1 {
            format!("{ERR_USER_CANCELLED}用户取消了 Wayland 输入授权")
        } else {
            format!("Portal Start 失败（code={code}）")
        });
    }
    let got_token = res
        .get("restore_token")
        .and_then(|v| String::try_from(v.clone()).ok())
        .filter(|s| !s.is_empty());
    if let Some(ref tok) = got_token {
        set_portal_token(tok);
    }
    let owned = guard.1.take().expect("session alive");
    drop(guard);
    Ok((conn, owned, got_token.is_some()))
}

/// 交互式请求并持久化 Wayland RemoteDesktop 授权令牌（供设置页调用）。
pub fn authorize_interactive() -> Result<bool, String> {
    if !portal_available() {
        return Err("当前桌面环境不支持 org.freedesktop.portal.RemoteDesktop".to_owned());
    }
    let existing = current_portal_token();
    let (conn, session, got_token) = open_portal_session(existing.as_deref(), None)?;
    close_session(&conn, &session);
    Ok(got_token || has_portal_token())
}

/// 将字符转换为 X11 keysym（兼容 ASCII、换行、Tab 及任意 Unicode）。
pub(super) fn char_to_keysym(ch: char) -> i32 {
    match ch {
        '\n' | '\r' => 0xFF0D,
        '\t' => 0xFF09,
        c if (c as u32) >= 0x20 && (c as u32) <= 0x7E => c as i32,
        c => (0x0100_0000_u32 | c as u32) as i32,
    }
}

fn send_keysym_tap(conn: &Connection, session: &OwnedObjectPath, sym: i32) -> Result<(), String> {
    let empty: HashMap<&str, ZValue<'_>> = HashMap::new();
    for state in [1_u32, 0_u32] {
        conn.call_method(
            Some(PORTAL_BUS),
            PORTAL_PATH,
            Some(RD_IFACE),
            "NotifyKeyboardKeysym",
            &(session.as_ref(), &empty, sym, state),
        )
        .map_err(|e| format!("Portal 按键注入失败：{e}"))?;
    }
    Ok(())
}

/// 通过 XDG Desktop Portal `RemoteDesktop` 执行自动输入。
pub fn execute_portal(
    steps: &[TypeStep],
    target: Option<&WindowTarget>,
    epoch: u64,
) -> Result<(), String> {
    if let Some(t) = target
        && refocus_compositor(t)
    {
        let deadline = Instant::now() + Duration::from_millis(FOCUS_WAIT_TIMEOUT_MS);
        while !compositor_still_focused(t) {
            if is_cancelled(epoch) || Instant::now() >= deadline {
                return Err("无法恢复目标窗口焦点".to_owned());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let still_focused = || target.is_none_or(compositor_still_focused);
    // 无条件可中断 settle 延时：Wayland 无法查询全局物理修饰键状态，防止热键松手前残留 Ctrl/Alt。
    if !sleep_interruptible(SETTLE_DELAY_MS, epoch, still_focused) {
        return Err("目标窗口切换或已取消，已中止输入".to_owned());
    }

    let saved = current_portal_token();
    let (conn, session, _) = match open_portal_session(saved.as_deref(), Some(epoch)) {
        Ok(ok) => ok,
        Err(e) if saved.is_some() && !e.starts_with(ERR_USER_CANCELLED) && !is_cancelled(epoch) => {
            clear_portal_token();
            open_portal_session(None, Some(epoch))?
        }
        Err(e) => return Err(e),
    };

    let result = (|| -> Result<(), String> {
        for step in steps {
            if is_cancelled(epoch) || !still_focused() {
                return Err("目标窗口切换或已取消，已中止输入".to_owned());
            }
            match step {
                TypeStep::Text(text) => {
                    for ch in text.chars() {
                        if is_cancelled(epoch) || !still_focused() {
                            return Err("目标窗口切换或已取消，已中止输入".to_owned());
                        }
                        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
                            continue;
                        }
                        send_keysym_tap(&conn, &session, char_to_keysym(ch))?;
                    }
                }
                TypeStep::ClearField => {
                    let empty: HashMap<&str, ZValue<'_>> = HashMap::new();
                    for (sym, state) in [(0xFFE3_i32, 1_u32), (0x0061, 1), (0x0061, 0), (0xFFE3, 0)] {
                        conn.call_method(
                            Some(PORTAL_BUS),
                            PORTAL_PATH,
                            Some(RD_IFACE),
                            "NotifyKeyboardKeysym",
                            &(session.as_ref(), &empty, sym, state),
                        )
                        .map_err(|e| format!("Portal 清空字段失败：{e}"))?;
                    }
                    send_keysym_tap(&conn, &session, 0xFF08)?;
                }
                TypeStep::DelayMs(ms) => {
                    if !sleep_interruptible(*ms, epoch, still_focused) {
                        return Err("延时期间已取消或焦点丢失".to_owned());
                    }
                }
                key => {
                    let sym = match key {
                        TypeStep::Tab => 0xFF09,
                        TypeStep::Enter => 0xFF0D,
                        TypeStep::Space => 0x0020,
                        TypeStep::Backspace => 0xFF08,
                        TypeStep::Delete => 0xFFFF,
                        TypeStep::Escape => 0xFF1B,
                        TypeStep::Up => 0xFF52,
                        TypeStep::Down => 0xFF54,
                        TypeStep::Left => 0xFF51,
                        TypeStep::Right => 0xFF53,
                        TypeStep::Home => 0xFF50,
                        TypeStep::End => 0xFF57,
                        _ => continue,
                    };
                    send_keysym_tap(&conn, &session, sym)?;
                }
            }
        }
        Ok(())
    })();
    close_session(&conn, &session);
    result
}

// ============================ 合成器 IPC 窗口适配（Hyprland / Sway / Niri） ============================

fn hyprland_socket() -> Option<PathBuf> {
    let sig = std::env::var("HYPRLAND_INSTANCE_SIGNATURE").ok().filter(|s| !s.is_empty())?;
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let cand1 = PathBuf::from(runtime).join("hypr").join(&sig).join(".socket.sock");
    if cand1.exists() {
        return Some(cand1);
    }
    let cand2 = PathBuf::from("/tmp/hypr").join(&sig).join(".socket.sock");
    cand2.exists().then_some(cand2)
}

fn unix_roundtrip(path: &std::path::Path, req: &[u8]) -> Option<Vec<u8>> {
    let mut stream = UnixStream::connect(path).ok()?;
    let _ = stream.set_read_timeout(Some(COMPOSITOR_IPC_TIMEOUT));
    let _ = stream.set_write_timeout(Some(COMPOSITOR_IPC_TIMEOUT));
    stream.write_all(req).ok()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut buf = Vec::new();
    stream.take(256 * 1024).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn sway_ipc(sock: &std::path::Path, msg_type: u32, payload: &[u8]) -> Option<Vec<u8>> {
    let mut stream = UnixStream::connect(sock).ok()?;
    let _ = stream.set_read_timeout(Some(COMPOSITOR_IPC_TIMEOUT));
    let _ = stream.set_write_timeout(Some(COMPOSITOR_IPC_TIMEOUT));
    let mut hdr = Vec::with_capacity(14 + payload.len());
    hdr.extend_from_slice(b"i3-ipc");
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    hdr.extend_from_slice(&msg_type.to_le_bytes());
    hdr.extend_from_slice(payload);
    stream.write_all(&hdr).ok()?;
    let mut resp_hdr = [0_u8; 14];
    stream.read_exact(&mut resp_hdr).ok()?;
    if &resp_hdr[..6] != b"i3-ipc" {
        return None;
    }
    let len = u32::from_le_bytes([resp_hdr[6], resp_hdr[7], resp_hdr[8], resp_hdr[9]]) as usize;
    if len > 2 * 1024 * 1024 {
        return None;
    }
    let mut body = vec![0_u8; len];
    stream.read_exact(&mut body).ok()?;
    Some(body)
}

/// 捕获 Hyprland / Sway / Niri 当前前台窗口（GNOME / KDE 无 IPC 返回 `None`）。
pub fn capture_foreground() -> Option<WindowTarget> {
    let self_pid = std::process::id();
    if let Some(sock) = hyprland_socket() {
        let resp = unix_roundtrip(&sock, b"j/activewindow")?;
        return parse_hyprland_window(std::str::from_utf8(&resp).ok()?, self_pid);
    }
    if let Ok(sock) = std::env::var("SWAYSOCK")
        && !sock.is_empty()
    {
        let resp = sway_ipc(std::path::Path::new(&sock), 4, b"")?;
        return parse_sway_focused(std::str::from_utf8(&resp).ok()?, self_pid);
    }
    if let Ok(sock) = std::env::var("NIRI_SOCKET")
        && !sock.is_empty()
    {
        let mut stream = UnixStream::connect(&sock).ok()?;
        let _ = stream.set_read_timeout(Some(COMPOSITOR_IPC_TIMEOUT));
        stream.write_all(b"\"FocusedWindow\"\n").ok()?;
        let mut line = String::new();
        std::io::BufReader::new(stream).read_line_lossy(&mut line);
        return parse_niri_window(&line, self_pid);
    }
    None
}

trait ReadLineLossy {
    fn read_line_lossy(&mut self, out: &mut String);
}
impl<R: std::io::BufRead> ReadLineLossy for R {
    fn read_line_lossy(&mut self, out: &mut String) {
        let mut buf = Vec::new();
        let _ = self.take(64 * 1024).read_until(b'\n', &mut buf);
        *out = String::from_utf8_lossy(&buf).into_owned();
    }
}

pub(super) fn is_valid_hypr_addr(addr: &str) -> bool {
    let Some(hex) = addr.strip_prefix("0x").or_else(|| addr.strip_prefix("0X")) else {
        return false;
    };
    !hex.is_empty() && hex.len() <= 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn has_compositor_id(target: &WindowTarget) -> bool {
    target.native_id.starts_with("hypr:")
        || target.native_id.starts_with("sway:")
        || target.native_id.starts_with("niri:")
}

fn compositor_still_focused(target: &WindowTarget) -> bool {
    if !has_compositor_id(target) {
        return true;
    }
    if let Some(cur) = capture_foreground() {
        return cur.native_id == target.native_id;
    }
    // 已知合成器 IPC 首次失败时短暂重试一次，仍无法确认则 fail-closed 中止输入。
    std::thread::sleep(Duration::from_millis(15));
    capture_foreground().is_some_and(|cur| cur.native_id == target.native_id)
}

fn refocus_compositor(target: &WindowTarget) -> bool {
    if let Some(addr) = target.native_id.strip_prefix("hypr:")
        && is_valid_hypr_addr(addr)
        && let Some(sock) = hyprland_socket()
    {
        let cmd = format!("dispatch focuswindow address:{addr}");
        let _ = unix_roundtrip(&sock, cmd.as_bytes());
        return true;
    }
    if let Some(id) = target.native_id.strip_prefix("sway:")
        && let Ok(sock) = std::env::var("SWAYSOCK")
        && id.bytes().all(|b| b.is_ascii_digit())
    {
        let cmd = format!("[con_id={id}] focus");
        let _ = sway_ipc(std::path::Path::new(&sock), 0, cmd.as_bytes());
        return true;
    }
    if let Some(id) = target.native_id.strip_prefix("niri:")
        && let Ok(sock) = std::env::var("NIRI_SOCKET")
        && let Ok(id_num) = id.parse::<u64>()
    {
        let cmd = format!("{{\"Action\":{{\"FocusWindow\":{{\"id\":{id_num}}}}}}}\n");
        if let Ok(mut stream) = UnixStream::connect(&sock) {
            let _ = stream.write_all(cmd.as_bytes());
            return true;
        }
    }
    false
}

pub(super) fn parse_hyprland_window(raw: &str, self_pid: u32) -> Option<WindowTarget> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let pid = v.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
    if pid == 0 || pid == self_pid {
        return None;
    }
    let addr = v.get("address").and_then(Value::as_str).unwrap_or("");
    let class = v.get("class").and_then(Value::as_str).unwrap_or("").to_owned();
    Some(WindowTarget {
        title: v.get("title").and_then(Value::as_str).unwrap_or("").to_owned(),
        app_id: class.clone(),
        app_name: class,
        native_id: if is_valid_hypr_addr(addr) { format!("hypr:{addr}") } else { String::new() },
        ..Default::default()
    })
}

fn find_sway_focused_node(node: &Value) -> Option<&Value> {
    if node.get("focused").and_then(Value::as_bool) == Some(true) {
        return Some(node);
    }
    for key in ["nodes", "floating_nodes"] {
        if let Some(arr) = node.get(key).and_then(Value::as_array) {
            for child in arr {
                if let Some(hit) = find_sway_focused_node(child) {
                    return Some(hit);
                }
            }
        }
    }
    None
}

pub(super) fn parse_sway_focused(raw: &str, self_pid: u32) -> Option<WindowTarget> {
    let root: Value = serde_json::from_str(raw).ok()?;
    let node = find_sway_focused_node(&root)?;
    let pid = node.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
    if pid == 0 || pid == self_pid {
        return None;
    }
    let id = node.get("id").and_then(Value::as_u64)?;
    let app_id = node
        .get("app_id")
        .and_then(Value::as_str)
        .or_else(|| node.pointer("/window_properties/class").and_then(Value::as_str))
        .unwrap_or("")
        .to_owned();
    Some(WindowTarget {
        title: node.get("name").and_then(Value::as_str).unwrap_or("").to_owned(),
        app_id: app_id.clone(),
        app_name: app_id,
        native_id: format!("sway:{id}"),
        ..Default::default()
    })
}

pub(super) fn parse_niri_window(raw: &str, self_pid: u32) -> Option<WindowTarget> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let win = v.pointer("/Ok/FocusedWindow")?;
    if win.is_null() {
        return None;
    }
    let pid = win.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
    if pid == 0 || pid == self_pid {
        return None;
    }
    let id = win.get("id").and_then(Value::as_u64)?;
    let app_id = win.get("app_id").and_then(Value::as_str).unwrap_or("").to_owned();
    Some(WindowTarget {
        title: win.get("title").and_then(Value::as_str).unwrap_or("").to_owned(),
        app_id: app_id.clone(),
        app_name: app_id,
        native_id: format!("niri:{id}"),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysym_maps_ascii_control_and_unicode() {
        assert_eq!(char_to_keysym('a'), b'a' as i32);
        assert_eq!(char_to_keysym('\n'), 0xFF0D);
        assert_eq!(char_to_keysym('\t'), 0xFF09);
        assert_eq!(char_to_keysym('中'), (0x0100_0000_u32 | '中' as u32) as i32);
        assert_eq!(char_to_keysym('😀'), (0x0100_0000_u32 | '😀' as u32) as i32);
    }

    #[test]
    fn parses_hyprland_sway_and_niri_windows() {
        let h = r#"{"address":"0xabc","title":"GitHub","class":"firefox","pid":42}"#;
        let ht = parse_hyprland_window(h, 99).unwrap();
        assert_eq!(ht.title, "GitHub");
        assert_eq!(ht.native_id, "hypr:0xabc");
        assert!(parse_hyprland_window(h, 42).is_none());

        let s = r#"{"nodes":[{"nodes":[{"id":7,"pid":42,"focused":true,"name":"Docs","app_id":"chromium"}]}]}"#;
        let st = parse_sway_focused(s, 99).unwrap();
        assert_eq!(st.native_id, "sway:7");
        assert_eq!(st.app_id, "chromium");

        let n = r#"{"Ok":{"FocusedWindow":{"id":12,"title":"Mail","app_id":"chrome","pid":42}}}"#;
        let nt = parse_niri_window(n, 99).unwrap();
        assert_eq!(nt.native_id, "niri:12");
        assert_eq!(nt.title, "Mail");
    }

    #[test]
    fn validates_hypr_addr_and_compositor_prefix() {
        assert!(is_valid_hypr_addr("0xabc123"));
        assert!(is_valid_hypr_addr("0XDEADbeef"));
        assert!(!is_valid_hypr_addr("abc123"));
        assert!(!is_valid_hypr_addr("0x"));
        assert!(!is_valid_hypr_addr("0x123;exec sh"));
        let evil = r#"{"address":"0x1;dispatch exec x","title":"X","class":"x","pid":42}"#;
        assert_eq!(parse_hyprland_window(evil, 99).unwrap().native_id, "");

        let hy = WindowTarget { native_id: "hypr:0x1".into(), ..Default::default() };
        let empty = WindowTarget::default();
        assert!(has_compositor_id(&hy));
        assert!(!has_compositor_id(&empty));
    }
}

//! Linux 原生 Auto-Type 后端：
//! - X11：运行时 `libc::dlopen("libX11.so.6")` + `dlopen("libXtst.so.6")`（零编译期/链接期依赖，
//!   `ldd` 保持纯净），支持 `_NET_ACTIVE_WINDOW`/`_NET_WM_NAME`/`WM_CLASS` 捕获、修饰键释放等待、
//!   逐键焦点核验与 `XTestFakeKeyEvent`（不可用时自动回退 `xdotool -` stdin）。
//! - Wayland：保留 `ydotool` / `wtype` stdin 回退并支持新增导航键与取消检查。

use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::sequence::TypeStep;
use super::window::WindowTarget;
use super::{
    FOCUS_WAIT_TIMEOUT_MS, MAX_DELAY_MS, MODIFIER_WAIT_TIMEOUT_MS, is_cancelled,
    sleep_interruptible,
};

fn is_wayland_session() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

pub fn probe_backend() -> &'static str {
    if is_wayland_session() {
        if super::wayland::portal_available() {
            "Wayland Portal"
        } else if crate::platform::probe_tool(&["ydotool"]).is_some() {
            "ydotool"
        } else if crate::platform::probe_tool(&["wtype"]).is_some() {
            "wtype"
        } else {
            "wayland-unavailable"
        }
    } else if x11::can_load() {
        "X11 XTest"
    } else if crate::platform::probe_tool(&["xdotool"]).is_some() {
        "xdotool"
    } else {
        "x11-unavailable"
    }
}

pub fn preflight() -> Result<(), String> {
    match probe_backend() {
        "wayland-unavailable" => {
            Err("检测到 Wayland 会话且未提供 RemoteDesktop Portal，请安装 ydotool（并启动 ydotoold）或 wtype 后重试".to_owned())
        }
        "x11-unavailable" => Err("未检测到 libX11/libXtst 或 xdotool，请安装后重试".to_owned()),
        _ => Ok(()),
    }
}

pub fn capture_foreground() -> Option<WindowTarget> {
    if is_wayland_session() {
        return super::wayland::capture_foreground();
    }
    if let Some(target) = x11::capture_foreground() {
        return Some(target);
    }
    capture_xdotool_fallback()
}

pub fn execute_with_guards(
    steps: &[TypeStep],
    target: Option<&WindowTarget>,
    epoch: u64,
) -> Result<(), String> {
    if is_wayland_session() {
        if super::wayland::portal_available() {
            match super::wayland::execute_portal(steps, target, epoch) {
                Ok(()) => return Ok(()),
                Err(e) if e.starts_with(super::wayland::ERR_USER_CANCELLED) => return Err(e),
                Err(portal_err) => {
                    if crate::platform::probe_tool(&["ydotool"]).is_some() {
                        return execute_wayland("ydotool", steps, true, epoch);
                    }
                    if crate::platform::probe_tool(&["wtype"]).is_some() {
                        return execute_wayland("wtype", steps, false, epoch);
                    }
                    return Err(portal_err);
                }
            }
        }
        return if crate::platform::probe_tool(&["ydotool"]).is_some() {
            execute_wayland("ydotool", steps, true, epoch)
        } else if crate::platform::probe_tool(&["wtype"]).is_some() {
            execute_wayland("wtype", steps, false, epoch)
        } else {
            preflight()
        };
    }
    if x11::can_load() {
        return x11::execute_with_guards(steps, target, epoch);
    }
    let bin = crate::platform::probe_tool(&["xdotool"])
        .ok_or_else(|| "未找到 xdotool".to_owned())?;
    if let Some(t) = target
        && t.native_id.bytes().all(|b| b.is_ascii_digit())
    {
        let _ = run_with_stdin(&bin, &["windowactivate", "--sync", &t.native_id], &[]);
    }
    std::thread::sleep(Duration::from_millis(80));
    if is_cancelled(epoch) {
        return Err("已取消".to_owned());
    }
    run_with_stdin(&bin, &["-"], build_xdotool_script(steps).as_bytes())
}

fn run_with_stdin(program: &str, args: &[&str], payload: &[u8]) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动输入工具失败：{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload)
            .map_err(|e| format!("写入输入数据失败：{e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("等待输入工具退出失败：{e}"))?;
    if !output.status.success() {
        return Err("输入工具返回非零状态".to_owned());
    }
    Ok(())
}

fn capture_xdotool_fallback() -> Option<WindowTarget> {
    let bin = crate::platform::probe_tool(&["xdotool"])?;
    let id_out = Command::new(&bin).arg("getactivewindow").output().ok()?;
    if !id_out.status.success() {
        return None;
    }
    let id = String::from_utf8_lossy(&id_out.stdout).trim().to_owned();
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let title = Command::new(&bin)
        .args(["getwindowname", &id])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim_end_matches(['\r', '\n']).to_owned())
        .unwrap_or_default();
    Some(WindowTarget {
        title,
        native_id: id,
        ..Default::default()
    })
}

pub(super) fn build_xdotool_script(steps: &[TypeStep]) -> Zeroizing<String> {
    let mut script = Zeroizing::new(String::new());
    for step in steps {
        match step {
            TypeStep::Text(text) => push_xdotool_text(&mut script, text),
            TypeStep::Tab => script.push_str("key --clearmodifiers Tab\n"),
            TypeStep::Enter => script.push_str("key --clearmodifiers Return\n"),
            TypeStep::Space => script.push_str("key --clearmodifiers space\n"),
            TypeStep::Backspace => script.push_str("key --clearmodifiers BackSpace\n"),
            TypeStep::Delete => script.push_str("key --clearmodifiers Delete\n"),
            TypeStep::Escape => script.push_str("key --clearmodifiers Escape\n"),
            TypeStep::Up => script.push_str("key --clearmodifiers Up\n"),
            TypeStep::Down => script.push_str("key --clearmodifiers Down\n"),
            TypeStep::Left => script.push_str("key --clearmodifiers Left\n"),
            TypeStep::Right => script.push_str("key --clearmodifiers Right\n"),
            TypeStep::Home => script.push_str("key --clearmodifiers Home\n"),
            TypeStep::End => script.push_str("key --clearmodifiers End\n"),
            TypeStep::ClearField => script.push_str("key --clearmodifiers ctrl+a BackSpace\n"),
            TypeStep::DelayMs(ms) => {
                script.push_str(&format!("sleep {:.3}\n", (*ms).min(MAX_DELAY_MS) as f64 / 1000.0));
            }
        }
    }
    script
}

fn push_xdotool_text(out: &mut String, text: &str) {
    let mut chunk = Zeroizing::new(String::new());
    let mut chars = text.chars().peekable();
    let flush = |out: &mut String, buf: &mut Zeroizing<String>| {
        if !buf.is_empty() {
            out.push_str("type --clearmodifiers -- '");
            out.push_str(buf);
            out.push_str("'\n");
            buf.clear();
        }
    };
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers apostrophe\n"); }
            '\\' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers backslash\n"); }
            '\r' => {
                if chars.peek() == Some(&'\n') { chars.next(); }
                flush(out, &mut chunk);
                out.push_str("key --clearmodifiers Return\n");
            }
            '\n' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers Return\n"); }
            '\t' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers Tab\n"); }
            c if c.is_control() => {}
            other => chunk.push(other),
        }
    }
    flush(out, &mut chunk);
}

fn execute_wayland(tool: &str, steps: &[TypeStep], use_ydotool: bool, epoch: u64) -> Result<(), String> {
    let bin = crate::platform::probe_tool(&[tool]).ok_or_else(|| format!("未找到 {tool}"))?;
    if !sleep_interruptible(super::SETTLE_DELAY_MS, epoch, || true) {
        return Err("已取消".to_owned());
    }
    for step in steps {
        if is_cancelled(epoch) {
            return Err("已取消".to_owned());
        }
        match step {
            TypeStep::Text(text) => {
                let args: &[&str] = if use_ydotool { &["type", "--file", "-"] } else { &["-"] };
                run_with_stdin(&bin, args, text.as_bytes())?;
            }
            TypeStep::DelayMs(ms) => {
                if !sleep_interruptible(*ms, epoch, || true) {
                    return Err("已取消".to_owned());
                }
            }
            key => {
                let args: &[&str] = if use_ydotool {
                    match key {
                        TypeStep::Tab => &["key", "15:1", "15:0"],
                        TypeStep::Enter => &["key", "28:1", "28:0"],
                        TypeStep::Space => &["key", "57:1", "57:0"],
                        TypeStep::Backspace => &["key", "14:1", "14:0"],
                        TypeStep::Delete => &["key", "111:1", "111:0"],
                        TypeStep::Escape => &["key", "1:1", "1:0"],
                        TypeStep::Up => &["key", "103:1", "103:0"],
                        TypeStep::Down => &["key", "108:1", "108:0"],
                        TypeStep::Left => &["key", "105:1", "105:0"],
                        TypeStep::Right => &["key", "106:1", "106:0"],
                        TypeStep::Home => &["key", "102:1", "102:0"],
                        TypeStep::End => &["key", "107:1", "107:0"],
                        TypeStep::ClearField => &["key", "29:1", "30:1", "30:0", "29:0", "14:1", "14:0"],
                        _ => continue,
                    }
                } else {
                    match key {
                        TypeStep::Tab => &["-k", "Tab"],
                        TypeStep::Enter => &["-k", "Return"],
                        TypeStep::Space => &["-k", "space"],
                        TypeStep::Backspace => &["-k", "BackSpace"],
                        TypeStep::Delete => &["-k", "Delete"],
                        TypeStep::Escape => &["-k", "Escape"],
                        TypeStep::Up => &["-k", "Up"],
                        TypeStep::Down => &["-k", "Down"],
                        TypeStep::Left => &["-k", "Left"],
                        TypeStep::Right => &["-k", "Right"],
                        TypeStep::Home => &["-k", "Home"],
                        TypeStep::End => &["-k", "End"],
                        TypeStep::ClearField => &["-M", "ctrl", "-k", "a", "-m", "ctrl", "-k", "BackSpace"],
                        _ => continue,
                    }
                };
                run_with_stdin(&bin, args, &[])?;
            }
        }
    }
    Ok(())
}

mod x11 {
    use super::*;

    type XDisplay = c_void;
    type XWindow = c_ulong;
    type XAtom = c_ulong;
    type XKeySym = c_ulong;
    type XKeyCode = c_uchar;

    const XA_STRING: XAtom = 31;
    const XA_CARDINAL: XAtom = 6;
    const XA_WINDOW: XAtom = 33;
    const LOCK_MASK: c_uint = 1 << 1;

    #[repr(C)]
    struct XClientMessageEvent {
        event_type: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut XDisplay,
        window: XWindow,
        message_type: XAtom,
        format: c_int,
        data: [c_long; 5],
        pad: [c_long; 12],
    }

    struct X11Api {
        x11: *mut c_void,
        xtst: *mut c_void,
        open_display: unsafe extern "C" fn(*const c_char) -> *mut XDisplay,
        close_display: unsafe extern "C" fn(*mut XDisplay) -> c_int,
        default_root_window: unsafe extern "C" fn(*mut XDisplay) -> XWindow,
        intern_atom: unsafe extern "C" fn(*mut XDisplay, *const c_char, c_int) -> XAtom,
        get_window_property: unsafe extern "C" fn(
            *mut XDisplay, XWindow, XAtom, c_long, c_long, c_int, XAtom,
            *mut XAtom, *mut c_int, *mut c_ulong, *mut c_ulong, *mut *mut c_uchar,
        ) -> c_int,
        xfree: unsafe extern "C" fn(*mut c_void) -> c_int,
        keysym_to_keycode: unsafe extern "C" fn(*mut XDisplay, XKeySym) -> XKeyCode,
        display_keycodes: unsafe extern "C" fn(*mut XDisplay, *mut c_int, *mut c_int) -> c_int,
        get_keyboard_mapping: unsafe extern "C" fn(*mut XDisplay, XKeyCode, c_int, *mut c_int) -> *mut XKeySym,
        change_keyboard_mapping: unsafe extern "C" fn(*mut XDisplay, c_int, c_int, *mut XKeySym, c_int) -> c_int,
        query_keymap: unsafe extern "C" fn(*mut XDisplay, *mut c_char) -> c_int,
        query_pointer: unsafe extern "C" fn(
            *mut XDisplay, XWindow, *mut XWindow, *mut XWindow,
            *mut c_int, *mut c_int, *mut c_int, *mut c_int, *mut c_uint,
        ) -> c_int,
        send_event: unsafe extern "C" fn(*mut XDisplay, XWindow, c_int, c_long, *mut XClientMessageEvent) -> c_int,
        sync: unsafe extern "C" fn(*mut XDisplay, c_int) -> c_int,
        flush: unsafe extern "C" fn(*mut XDisplay) -> c_int,
        fake_key_event: unsafe extern "C" fn(*mut XDisplay, c_uint, c_int, c_ulong) -> c_int,
    }

    impl Drop for X11Api {
        fn drop(&mut self) {
            unsafe {
                if !self.xtst.is_null() { libc::dlclose(self.xtst); }
                if !self.x11.is_null() { libc::dlclose(self.x11); }
            }
        }
    }

    unsafe fn sym<T: Copy>(handle: *mut c_void, name: &std::ffi::CStr) -> Option<T> {
        let p = unsafe { libc::dlsym(handle, name.as_ptr()) };
        if p.is_null() { None } else { Some(unsafe { std::mem::transmute_copy(&p) }) }
    }

    impl X11Api {
        fn load() -> Option<Self> {
            unsafe {
                let x11 = libc::dlopen(c"libX11.so.6".as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
                let xtst = libc::dlopen(c"libXtst.so.6".as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL);
                if x11.is_null() || xtst.is_null() {
                    if !xtst.is_null() { libc::dlclose(xtst); }
                    if !x11.is_null() { libc::dlclose(x11); }
                    return None;
                }
                let api = Self {
                    x11,
                    xtst,
                    open_display: sym(x11, c"XOpenDisplay")?,
                    close_display: sym(x11, c"XCloseDisplay")?,
                    default_root_window: sym(x11, c"XDefaultRootWindow")?,
                    intern_atom: sym(x11, c"XInternAtom")?,
                    get_window_property: sym(x11, c"XGetWindowProperty")?,
                    xfree: sym(x11, c"XFree")?,
                    keysym_to_keycode: sym(x11, c"XKeysymToKeycode")?,
                    display_keycodes: sym(x11, c"XDisplayKeycodes")?,
                    get_keyboard_mapping: sym(x11, c"XGetKeyboardMapping")?,
                    change_keyboard_mapping: sym(x11, c"XChangeKeyboardMapping")?,
                    query_keymap: sym(x11, c"XQueryKeymap")?,
                    query_pointer: sym(x11, c"XQueryPointer")?,
                    send_event: sym(x11, c"XSendEvent")?,
                    sync: sym(x11, c"XSync")?,
                    flush: sym(x11, c"XFlush")?,
                    fake_key_event: sym(xtst, c"XTestFakeKeyEvent")?,
                };
                Some(api)
            }
        }
    }

    pub fn can_load() -> bool {
        X11Api::load().is_some()
    }

    struct DisplayGuard<'a>(&'a X11Api, *mut XDisplay);
    impl Drop for DisplayGuard<'_> {
        fn drop(&mut self) {
            if !self.1.is_null() {
                unsafe { (self.0.close_display)(self.1) };
            }
        }
    }

    unsafe fn active_window(api: &X11Api, dpy: *mut XDisplay, root: XWindow) -> Option<XWindow> {
        let atom = unsafe { (api.intern_atom)(dpy, c"_NET_ACTIVE_WINDOW".as_ptr(), 1) };
        if atom == 0 { return None; }
        let (mut ty, mut fmt, mut n, mut after, mut data) = (0, 0, 0, 0, std::ptr::null_mut());
        let rc = unsafe { (api.get_window_property)(dpy, root, atom, 0, 1, 0, XA_WINDOW, &mut ty, &mut fmt, &mut n, &mut after, &mut data) };
        if rc != 0 || data.is_null() { return None; }
        let out = if ty == XA_WINDOW && fmt == 32 && n >= 1 {
            let win = unsafe { *(data as *const XWindow) };
            (win != 0).then_some(win)
        } else { None };
        unsafe { (api.xfree)(data.cast()) };
        out
    }

    unsafe fn prop_string(api: &X11Api, dpy: *mut XDisplay, win: XWindow, name: &std::ffi::CStr, req_ty: XAtom) -> String {
        let atom = unsafe { (api.intern_atom)(dpy, name.as_ptr(), 1) };
        if atom == 0 { return String::new(); }
        let (mut ty, mut fmt, mut n, mut after, mut data) = (0, 0, 0, 0, std::ptr::null_mut());
        let rc = unsafe { (api.get_window_property)(dpy, win, atom, 0, 1024, 0, req_ty, &mut ty, &mut fmt, &mut n, &mut after, &mut data) };
        if rc != 0 || data.is_null() { return String::new(); }
        let bytes = unsafe { std::slice::from_raw_parts(data, n as usize) };
        let out = String::from_utf8_lossy(bytes).into_owned();
        unsafe { (api.xfree)(data.cast()) };
        out
    }

    unsafe fn window_pid(api: &X11Api, dpy: *mut XDisplay, win: XWindow) -> Option<u32> {
        let atom = unsafe { (api.intern_atom)(dpy, c"_NET_WM_PID".as_ptr(), 1) };
        if atom == 0 { return None; }
        let (mut ty, mut fmt, mut n, mut after, mut data) = (0, 0, 0, 0, std::ptr::null_mut());
        let rc = unsafe { (api.get_window_property)(dpy, win, atom, 0, 1, 0, XA_CARDINAL, &mut ty, &mut fmt, &mut n, &mut after, &mut data) };
        if rc != 0 || data.is_null() { return None; }
        let pid = if ty == XA_CARDINAL && fmt == 32 && n >= 1 {
            Some(unsafe { *(data as *const c_ulong) } as u32)
        } else { None };
        unsafe { (api.xfree)(data.cast()) };
        pid
    }

    pub fn capture_foreground() -> Option<WindowTarget> {
        let api = X11Api::load()?;
        let dpy = unsafe { (api.open_display)(std::ptr::null()) };
        if dpy.is_null() { return None; }
        let _g = DisplayGuard(&api, dpy);
        let root = unsafe { (api.default_root_window)(dpy) };
        let win = unsafe { active_window(&api, dpy, root)? };
        if unsafe { window_pid(&api, dpy, win) } == Some(std::process::id()) {
            return None;
        }
        let utf8 = unsafe { (api.intern_atom)(dpy, c"UTF8_STRING".as_ptr(), 1) };
        let mut title = if utf8 != 0 {
            unsafe { prop_string(&api, dpy, win, c"_NET_WM_NAME", utf8) }
        } else { String::new() };
        if title.is_empty() {
            title = unsafe { prop_string(&api, dpy, win, c"WM_NAME", XA_STRING) };
        }
        let wm_class = unsafe { prop_string(&api, dpy, win, c"WM_CLASS", XA_STRING) };
        let parts: Vec<&str> = wm_class.split('\0').filter(|s| !s.is_empty()).collect();
        let app_id = parts.first().copied().unwrap_or("").to_owned();
        let app_name = parts.get(1).copied().or_else(|| parts.first().copied()).unwrap_or("").to_owned();
        Some(WindowTarget {
            title,
            app_id,
            app_name,
            native_id: win.to_string(),
            binding_token: 0,
            captured_at_ms: 0,
            lock_epoch: 0,
        })
    }

    unsafe fn any_mod_down(api: &X11Api, dpy: *mut XDisplay) -> bool {
        let mut keys = [0_u8; 32];
        unsafe { (api.query_keymap)(dpy, keys.as_mut_ptr().cast()) };
        const MOD_SYMS: &[XKeySym] = &[0xFFE1, 0xFFE2, 0xFFE3, 0xFFE4, 0xFFE9, 0xFFEA, 0xFFEB, 0xFFEC, 0xFE03];
        MOD_SYMS.iter().any(|&s| {
            let kc = unsafe { (api.keysym_to_keycode)(dpy, s) } as usize;
            kc < 256 && (keys[kc / 8] & (1 << (kc % 8))) != 0
        })
    }

    unsafe fn tap(api: &X11Api, dpy: *mut XDisplay, kc: XKeyCode, shift_kc: XKeyCode, with_shift: bool) {
        if kc == 0 { return; }
        unsafe {
            if with_shift && shift_kc != 0 { (api.fake_key_event)(dpy, shift_kc as c_uint, 1, 0); }
            (api.fake_key_event)(dpy, kc as c_uint, 1, 0);
            (api.fake_key_event)(dpy, kc as c_uint, 0, 0);
            if with_shift && shift_kc != 0 { (api.fake_key_event)(dpy, shift_kc as c_uint, 0, 0); }
            (api.flush)(dpy);
        }
    }

    unsafe fn caps_active(api: &X11Api, dpy: *mut XDisplay, root: XWindow) -> bool {
        let (mut r, mut c, mut rx, mut ry, mut wx, mut wy, mut mask) = (0, 0, 0, 0, 0, 0, 0);
        if unsafe { (api.query_pointer)(dpy, root, &mut r, &mut c, &mut rx, &mut ry, &mut wx, &mut wy, &mut mask) } == 0 {
            return false;
        }
        (mask & LOCK_MASK) != 0
    }

    struct TempKeymapGuard<'a> {
        api: &'a X11Api,
        dpy: *mut XDisplay,
        kc: c_int,
        syms_per_kc: c_int,
        orig: Vec<XKeySym>,
    }

    impl Drop for TempKeymapGuard<'_> {
        fn drop(&mut self) {
            unsafe {
                (self.api.change_keyboard_mapping)(self.dpy, self.kc, self.syms_per_kc, self.orig.as_mut_ptr(), 1);
                (self.api.sync)(self.dpy, 0);
            }
        }
    }

    struct KeymapCtx<'a> {
        api: &'a X11Api,
        dpy: *mut XDisplay,
        min_kc: c_int,
        syms_per_kc: c_int,
        table: &'a [XKeySym],
        free_kc: Option<c_int>,
        shift_kc: XKeyCode,
        caps: bool,
    }

    impl<'a> KeymapCtx<'a> {
        unsafe fn send_char(&self, ch: char) -> Result<(), String> {
            let sym: XKeySym = match ch {
                '\n' | '\r' => 0xFF0D,
                '\t' => 0xFF09,
                c if (c as u32) >= 0x20 && (c as u32) <= 0x7E => c as XKeySym,
                c => 0x0100_0000 | (c as XKeySym),
            };
            let count = self.table.len() / self.syms_per_kc as usize;
            for idx in 0..count {
                let base = idx * self.syms_per_kc as usize;
                let kc = (self.min_kc + idx as c_int) as XKeyCode;
                if self.table[base] == sym {
                    let shift = self.caps && ch.is_ascii_alphabetic();
                    unsafe { tap(self.api, self.dpy, kc, self.shift_kc, shift) };
                    return Ok(());
                }
                if self.syms_per_kc >= 2 && self.table[base + 1] == sym {
                    let shift = !(self.caps && ch.is_ascii_alphabetic());
                    unsafe { tap(self.api, self.dpy, kc, self.shift_kc, shift) };
                    return Ok(());
                }
            }
            // 未映射字符：借用空闲 keycode 临时映射，Drop 时恢复；无空闲键位时 fail-closed 中止（不含字符本身）。
            let Some(kc) = self.free_kc else {
                return Err("X11 键盘映射无可用空键位，无法安全输入部分字符，已中止".to_owned());
            };
            let idx = (kc - self.min_kc) as usize * self.syms_per_kc as usize;
            let orig = self.table[idx..idx + self.syms_per_kc as usize].to_vec();
            let mut mapped = orig.clone();
            mapped[0] = sym;
            unsafe {
                (self.api.change_keyboard_mapping)(
                    self.dpy,
                    kc,
                    self.syms_per_kc,
                    mapped.as_mut_ptr(),
                    1,
                );
                (self.api.sync)(self.dpy, 0);
            }
            let _restore = TempKeymapGuard {
                api: self.api,
                dpy: self.dpy,
                kc,
                syms_per_kc: self.syms_per_kc,
                orig,
            };
            unsafe {
                tap(self.api, self.dpy, kc as XKeyCode, self.shift_kc, false);
                (self.api.sync)(self.dpy, 0);
            }
            Ok(())
        }
    }

    pub fn execute_with_guards(
        steps: &[TypeStep],
        target: Option<&WindowTarget>,
        epoch: u64,
    ) -> Result<(), String> {
        let api = X11Api::load().ok_or_else(|| "无法加载 libX11 / libXtst".to_owned())?;
        let dpy = unsafe { (api.open_display)(std::ptr::null()) };
        if dpy.is_null() {
            return Err("无法连接 X11 Display".to_owned());
        }
        let _g = DisplayGuard(&api, dpy);
        let root = unsafe { (api.default_root_window)(dpy) };
        let target_win = target.and_then(|t| t.native_id.trim().parse::<XWindow>().ok());

        let mod_deadline = Instant::now() + Duration::from_millis(MODIFIER_WAIT_TIMEOUT_MS);
        while unsafe { any_mod_down(&api, dpy) } {
            if is_cancelled(epoch) || Instant::now() >= mod_deadline {
                return Err("已取消或修饰键未松开".to_owned());
            }
            std::thread::sleep(Duration::from_millis(15));
        }

        if let Some(win) = target_win {
            let net_active = unsafe { (api.intern_atom)(dpy, c"_NET_ACTIVE_WINDOW".as_ptr(), 0) };
            if net_active != 0 {
                let mut ev = XClientMessageEvent {
                    event_type: 33, serial: 0, send_event: 1, display: dpy, window: win,
                    message_type: net_active, format: 32, data: [1, 0, 0, 0, 0], pad: [0; 12],
                };
                unsafe {
                    (api.send_event)(dpy, root, 0, (1 << 20) | (1 << 19), &mut ev);
                    (api.flush)(dpy);
                }
            }
            let deadline = Instant::now() + Duration::from_millis(FOCUS_WAIT_TIMEOUT_MS);
            while unsafe { active_window(&api, dpy, root) } != Some(win) {
                if is_cancelled(epoch) || Instant::now() >= deadline {
                    return Err("无法恢复目标窗口焦点".to_owned());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        } else {
            std::thread::sleep(Duration::from_millis(crate::autotype::SETTLE_DELAY_MS));
        }

        let (mut min_kc, mut max_kc, mut syms_per_kc) = (0, 0, 0);
        unsafe { (api.display_keycodes)(dpy, &mut min_kc, &mut max_kc) };
        let count = (max_kc - min_kc + 1).max(0);
        let raw = unsafe { (api.get_keyboard_mapping)(dpy, min_kc as XKeyCode, count, &mut syms_per_kc) };
        if raw.is_null() || syms_per_kc <= 0 {
            if !raw.is_null() { unsafe { (api.xfree)(raw.cast()) }; }
            return Err("读取 X11 键盘映射失败".to_owned());
        }
        let table = unsafe { std::slice::from_raw_parts(raw, (count * syms_per_kc) as usize) }.to_vec();
        unsafe { (api.xfree)(raw.cast()) };
        let free_kc = (0..count).find_map(|i| {
            let base = (i * syms_per_kc) as usize;
            table[base..base + syms_per_kc as usize].iter().all(|&s| s == 0).then_some(min_kc + i)
        });
        let shift_kc = unsafe { (api.keysym_to_keycode)(dpy, 0xFFE1) };
        let ctrl_kc = unsafe { (api.keysym_to_keycode)(dpy, 0xFFE3) };
        let caps = unsafe { caps_active(&api, dpy, root) };
        let km = KeymapCtx {
            api: &api,
            dpy,
            min_kc,
            syms_per_kc,
            table: &table,
            free_kc,
            shift_kc,
            caps,
        };
        let still_focused = || target_win.is_none_or(|w| unsafe { active_window(&api, dpy, root) } == Some(w));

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
                        unsafe {
                            km.send_char(ch)?;
                        }
                    }
                }
                TypeStep::ClearField => unsafe {
                    let a_kc = (api.keysym_to_keycode)(dpy, b'a' as XKeySym);
                    let bs_kc = (api.keysym_to_keycode)(dpy, 0xFF08);
                    if ctrl_kc != 0 && a_kc != 0 {
                        (api.fake_key_event)(dpy, ctrl_kc as c_uint, 1, 0);
                        (api.fake_key_event)(dpy, a_kc as c_uint, 1, 0);
                        (api.fake_key_event)(dpy, a_kc as c_uint, 0, 0);
                        (api.fake_key_event)(dpy, ctrl_kc as c_uint, 0, 0);
                    }
                    tap(&api, dpy, bs_kc, shift_kc, false);
                },
                TypeStep::DelayMs(ms) => {
                    if !sleep_interruptible(*ms, epoch, still_focused) {
                        return Err("延时期间已取消或焦点丢失".to_owned());
                    }
                }
                key => {
                    let sym: XKeySym = match key {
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
                    unsafe {
                        let kc = (api.keysym_to_keycode)(dpy, sym);
                        tap(&api, dpy, kc, shift_kc, false);
                    }
                }
            }
        }
        Ok(())
    }
}

//! macOS 原生 Auto-Type 后端：CoreGraphics `CGEvent` Unicode 注入 + `AXUIElement` 窗口绑定。
//!
//! 相比 `osascript`：
//! - `.privateState` 事件源不继承物理修饰键状态；
//! - `CGEventKeyboardSetUnicodeString` 分块投递 UTF-16，无视输入法布局且零子进程；
//! - `AXUIElement` 读取真实前台子窗口标题 `kAXTitleAttribute` 并用 `CFEqual` 实时防切窗。

use std::ffi::c_void;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use objc2::msg_send;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2_foundation::NSString;

use super::sequence::{TypeStep, utf16_chunks};
use super::window::WindowTarget;
use super::{FOCUS_WAIT_TIMEOUT_MS, MODIFIER_WAIT_TIMEOUT_MS, is_cancelled, sleep_interruptible};

// CoreGraphics enum 值（已对照 MacOSX14.5.sdk CGEventTypes.h 核实）。
const CG_EVENT_SOURCE_STATE_PRIVATE: i32 = -1;
const CG_EVENT_SOURCE_STATE_COMBINED_SESSION: i32 = 0;
const CG_HID_EVENT_TAP: u32 = 0;
const CG_EVENT_FLAG_COMMAND: u64 = 0x0010_0000;

const MODIFIER_KEYCODES: &[u16] = &[55, 54, 56, 60, 58, 61, 59, 62];
const MAX_BINDINGS: usize = 8;
const AX_TIMEOUT_SECS: f32 = 0.25;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
    fn CFRetain(cf: *const c_void) -> *const c_void;
    fn CFEqual(a: *const c_void, b: *const c_void) -> u8;
    fn CFGetTypeID(cf: *const c_void) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFStringCreateWithBytes(
        alloc: *const c_void,
        bytes: *const u8,
        num_bytes: isize,
        encoding: u32,
        is_external_representation: u8,
    ) -> *const c_void;
    fn CFStringGetLength(the_string: *const c_void) -> isize;
    fn CFStringGetMaximumSizeForEncoding(length: isize, encoding: u32) -> isize;
    fn CFStringGetCString(
        the_string: *const c_void,
        buffer: *mut u8,
        buffer_size: isize,
        encoding: u32,
    ) -> u8;
    fn CFDictionaryCreate(
        allocator: *const c_void,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *const c_void;
    static kCFBooleanTrue: *const c_void;
    static kCFTypeDictionaryKeyCallBacks: u8;
    static kCFTypeDictionaryValueCallBacks: u8;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceCreate(state_id: i32) -> *mut c_void;
    fn CGEventSourceKeyState(state_id: i32, key: u16) -> u8;
    fn CGEventCreateKeyboardEvent(source: *const c_void, vk: u16, key_down: u8) -> *mut c_void;
    fn CGEventKeyboardSetUnicodeString(ev: *mut c_void, string_length: usize, unicode: *const u16);
    fn CGEventSetFlags(ev: *mut c_void, flags: u64);
    fn CGEventPost(tap: u32, ev: *mut c_void);
}

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn AXIsProcessTrusted() -> u8;
    fn AXIsProcessTrustedWithOptions(options: *const c_void) -> u8;
    fn AXUIElementGetTypeID() -> usize;
    fn AXUIElementCreateApplication(pid: i32) -> *const c_void;
    fn AXUIElementSetMessagingTimeout(element: *const c_void, timeout: f32) -> i32;
    fn AXUIElementCopyAttributeValue(
        element: *const c_void,
        attribute: *const c_void,
        value: *mut *const c_void,
    ) -> i32;
    fn AXUIElementPerformAction(element: *const c_void, action: *const c_void) -> i32;
    static kAXTrustedCheckOptionPrompt: *const c_void;
}

const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

struct AxRef(*const c_void);
// SAFETY: CoreFoundation AXUIElementRef 是引用计数的线程安全句柄。
unsafe impl Send for AxRef {}
unsafe impl Sync for AxRef {}

impl AxRef {
    unsafe fn retain_raw(ptr: *const c_void) -> Self {
        Self(unsafe { CFRetain(ptr) })
    }
}

impl Drop for AxRef {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

struct BindingEntry {
    token: u64,
    pid: i32,
    window: AxRef,
}

static BINDINGS: Mutex<(u64, Vec<BindingEntry>)> = Mutex::new((0, Vec::new()));

fn lock_bindings() -> std::sync::MutexGuard<'static, (u64, Vec<BindingEntry>)> {
    BINDINGS.lock().unwrap_or_else(|e| e.into_inner())
}

fn insert_binding(pid: i32, window_ptr: *const c_void) -> u64 {
    let mut guard = lock_bindings();
    guard.0 = guard.0.wrapping_add(1).max(1);
    let token = guard.0;
    let retained = unsafe { AxRef::retain_raw(window_ptr) };
    guard.1.push(BindingEntry {
        token,
        pid,
        window: retained,
    });
    if guard.1.len() > MAX_BINDINGS {
        guard.1.remove(0);
    }
    token
}

fn lookup_binding(token: u64, pid: i32) -> Option<AxRef> {
    let guard = lock_bindings();
    guard
        .1
        .iter()
        .find(|e| e.token == token && e.pid == pid)
        .map(|e| unsafe { AxRef::retain_raw(e.window.0) })
}

pub fn clear_window_bindings() {
    lock_bindings().1.clear();
}

pub fn probe_backend() -> &'static str {
    if is_accessibility_trusted() {
        "macOS CGEvent"
    } else {
        "macOS CGEvent（需辅助功能权限）"
    }
}

pub fn preflight() -> Result<(), String> {
    if is_accessibility_trusted() {
        Ok(())
    } else {
        Err("请在「系统设置 → 隐私与安全性 → 辅助功能」中授予 KeyVault 权限后重试".to_owned())
    }
}

pub fn is_accessibility_trusted() -> bool {
    unsafe { AXIsProcessTrusted() != 0 }
}

pub fn request_accessibility_permission() -> Result<bool, String> {
    let trusted = unsafe {
        let keys = [kAXTrustedCheckOptionPrompt];
        let vals = [kCFBooleanTrue];
        let dict = CFDictionaryCreate(
            std::ptr::null(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            (&raw const kCFTypeDictionaryKeyCallBacks).cast(),
            (&raw const kCFTypeDictionaryValueCallBacks).cast(),
        );
        if !dict.is_null() {
            let ok = AXIsProcessTrustedWithOptions(dict) != 0;
            CFRelease(dict);
            ok
        } else {
            AXIsProcessTrusted() != 0
        }
    };
    if !trusted {
        open_accessibility_settings()?;
    }
    Ok(trusted)
}

fn open_accessibility_settings() -> Result<(), String> {
    use std::process::{Command, Stdio};
    Command::new("/usr/bin/open")
        .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("无法打开系统设置：{e}"))
}

unsafe fn cf_str(s: &str) -> *const c_void {
    unsafe {
        CFStringCreateWithBytes(
            std::ptr::null(),
            s.as_ptr(),
            s.len() as isize,
            CF_STRING_ENCODING_UTF8,
            0,
        )
    }
}

unsafe fn read_cf_string(ptr: *const c_void) -> Option<String> {
    if ptr.is_null() || unsafe { CFGetTypeID(ptr) != CFStringGetTypeID() } {
        return None;
    }
    let len = unsafe { CFStringGetLength(ptr) };
    let cap = unsafe { CFStringGetMaximumSizeForEncoding(len, CF_STRING_ENCODING_UTF8) } + 1;
    let mut buf = vec![0_u8; cap.max(1) as usize];
    if unsafe { CFStringGetCString(ptr, buf.as_mut_ptr(), cap, CF_STRING_ENCODING_UTF8) } == 0 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8(buf[..end].to_vec()).ok()
}

unsafe fn copy_focused_window(pid: i32) -> Option<AxRef> {
    if !is_accessibility_trusted() {
        return None;
    }
    let app_el = unsafe { AXUIElementCreateApplication(pid) };
    if app_el.is_null() {
        return None;
    }
    let _app_guard = AxRef(app_el);
    unsafe { AXUIElementSetMessagingTimeout(app_el, AX_TIMEOUT_SECS) };
    let attr = unsafe { cf_str("AXFocusedWindow") };
    if attr.is_null() {
        return None;
    }
    let mut value: *const c_void = std::ptr::null();
    let err = unsafe { AXUIElementCopyAttributeValue(app_el, attr, &mut value) };
    unsafe { CFRelease(attr) };
    if err != 0 || value.is_null() {
        return None;
    }
    if unsafe { CFGetTypeID(value) != AXUIElementGetTypeID() } {
        unsafe { CFRelease(value) };
        return None;
    }
    Some(AxRef(value))
}

unsafe fn read_window_title(win: *const c_void) -> String {
    unsafe { AXUIElementSetMessagingTimeout(win, AX_TIMEOUT_SECS) };
    let attr = unsafe { cf_str("AXTitle") };
    if attr.is_null() {
        return String::new();
    }
    let mut value: *const c_void = std::ptr::null();
    let err = unsafe { AXUIElementCopyAttributeValue(win, attr, &mut value) };
    unsafe { CFRelease(attr) };
    if err != 0 || value.is_null() {
        return String::new();
    }
    let out = unsafe { read_cf_string(value) }.unwrap_or_default();
    unsafe { CFRelease(value) };
    out
}

fn frontmost_pid() -> Option<i32> {
    autoreleasepool(|_| unsafe {
        let ws_cls = AnyClass::get(c"NSWorkspace")?;
        let ws: Option<Retained<AnyObject>> = msg_send![ws_cls, sharedWorkspace];
        let app: Option<Retained<AnyObject>> = msg_send![&*ws?, frontmostApplication];
        let pid: i32 = msg_send![&*app?, processIdentifier];
        (pid > 0).then_some(pid)
    })
}

pub fn capture_foreground() -> Option<WindowTarget> {
    autoreleasepool(|_| unsafe {
        let ws_cls = AnyClass::get(c"NSWorkspace")?;
        let ws: Option<Retained<AnyObject>> = msg_send![ws_cls, sharedWorkspace];
        let app: Option<Retained<AnyObject>> = msg_send![&*ws?, frontmostApplication];
        let app = app?;
        let pid: i32 = msg_send![&*app, processIdentifier];
        if pid <= 0 || pid == std::process::id() as i32 {
            return None;
        }
        let app_name: Option<Retained<NSString>> = msg_send![&*app, localizedName];
        let bundle_id: Option<Retained<NSString>> = msg_send![&*app, bundleIdentifier];
        let (title, binding_token) = match copy_focused_window(pid) {
            Some(ax_win) => {
                let t = read_window_title(ax_win.0);
                let tok = insert_binding(pid, ax_win.0);
                (t, tok)
            }
            None => (String::new(), 0),
        };
        Some(WindowTarget {
            title,
            app_id: bundle_id.map(|s| s.to_string()).unwrap_or_default(),
            app_name: app_name.map(|s| s.to_string()).unwrap_or_default(),
            native_id: pid.to_string(),
            binding_token,
            captured_at_ms: 0,
            lock_epoch: 0,
        })
    })
}

fn is_target_focused(target: &WindowTarget, bound_win: Option<&AxRef>) -> bool {
    let Ok(pid) = target.native_id.trim().parse::<i32>() else {
        return false;
    };
    if frontmost_pid() != Some(pid) {
        return false;
    }
    if let Some(expected) = bound_win {
        let Some(current) = (unsafe { copy_focused_window(pid) }) else {
            return false;
        };
        return unsafe { CFEqual(current.0, expected.0) != 0 };
    }
    true
}

fn wait_for_modifiers_released(epoch: u64) -> bool {
    let deadline = Instant::now() + Duration::from_millis(MODIFIER_WAIT_TIMEOUT_MS);
    while MODIFIER_KEYCODES
        .iter()
        .any(|&kc| unsafe { CGEventSourceKeyState(CG_EVENT_SOURCE_STATE_COMBINED_SESSION, kc) != 0 })
    {
        if is_cancelled(epoch) || Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    !is_cancelled(epoch)
}

fn refocus(target: &WindowTarget, bound_win: Option<&AxRef>, epoch: u64) -> bool {
    let Ok(pid) = target.native_id.trim().parse::<i32>() else {
        return false;
    };
    if is_target_focused(target, bound_win) {
        return true;
    }
    let activated = autoreleasepool(|_| unsafe {
        let Some(cls) = AnyClass::get(c"NSRunningApplication") else {
            return false;
        };
        let app: Option<Retained<AnyObject>> =
            msg_send![cls, runningApplicationWithProcessIdentifier: pid];
        let Some(app) = app else { return false };
        let ok: Bool = msg_send![&*app, activateWithOptions: 3_usize];
        ok.as_bool()
    });
    if !activated {
        return false;
    }
    if let Some(win) = bound_win {
        let raise = unsafe { cf_str("AXRaise") };
        if !raise.is_null() {
            unsafe {
                AXUIElementSetMessagingTimeout(win.0, AX_TIMEOUT_SECS);
                let _ = AXUIElementPerformAction(win.0, raise);
                CFRelease(raise);
            }
        }
    }
    let deadline = Instant::now() + Duration::from_millis(FOCUS_WAIT_TIMEOUT_MS);
    while !is_target_focused(target, bound_win) {
        if is_cancelled(epoch) || Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !is_cancelled(epoch)
}

fn post_key(source: *const c_void, vk: u16, flags: u64) {
    unsafe {
        let down = CGEventCreateKeyboardEvent(source, vk, 1);
        let up = CGEventCreateKeyboardEvent(source, vk, 0);
        if !down.is_null() && !up.is_null() {
            CGEventSetFlags(down, flags);
            CGEventSetFlags(up, flags);
            CGEventPost(CG_HID_EVENT_TAP, down);
            CGEventPost(CG_HID_EVENT_TAP, up);
        }
        if !down.is_null() {
            CFRelease(down);
        }
        if !up.is_null() {
            CFRelease(up);
        }
    }
}

fn post_unicode_chunk(source: *const c_void, chunk: &[u16]) {
    unsafe {
        let down = CGEventCreateKeyboardEvent(source, 0, 1);
        let up = CGEventCreateKeyboardEvent(source, 0, 0);
        if !down.is_null() && !up.is_null() {
            CGEventKeyboardSetUnicodeString(down, chunk.len(), chunk.as_ptr());
            CGEventKeyboardSetUnicodeString(up, chunk.len(), chunk.as_ptr());
            CGEventPost(CG_HID_EVENT_TAP, down);
            CGEventPost(CG_HID_EVENT_TAP, up);
        }
        if !down.is_null() {
            CFRelease(down);
        }
        if !up.is_null() {
            CFRelease(up);
        }
    }
}

pub fn execute_with_guards(
    steps: &[TypeStep],
    target: Option<&WindowTarget>,
    epoch: u64,
) -> Result<(), String> {
    if !is_accessibility_trusted() {
        return Err("缺少 macOS 辅助功能权限".to_owned());
    }
    if !wait_for_modifiers_released(epoch) {
        return Err("已取消或修饰键未松开".to_owned());
    }
    let bound = target.and_then(|t| {
        if t.binding_token == 0 {
            return None;
        }
        let pid = t.native_id.trim().parse::<i32>().ok()?;
        lookup_binding(t.binding_token, pid)
    });
    if let Some(t) = target {
        if !refocus(t, bound.as_ref(), epoch) {
            return Err("无法恢复目标窗口焦点".to_owned());
        }
    } else {
        std::thread::sleep(Duration::from_millis(super::SETTLE_DELAY_MS));
    }

    let source = unsafe { CGEventSourceCreate(CG_EVENT_SOURCE_STATE_PRIVATE) };
    if source.is_null() {
        return Err("创建 CGEventSource 失败".to_owned());
    }
    let _src_guard = AxRef(source);
    let still_focused = || target.is_none_or(|t| is_target_focused(t, bound.as_ref()));

    for step in steps {
        if is_cancelled(epoch) {
            return Err("已取消".to_owned());
        }
        if !still_focused() {
            return Err("目标窗口焦点已改变，已中止输入".to_owned());
        }
        match step {
            TypeStep::Text(text) => {
                for mut chunk in utf16_chunks(text.as_str(), 16) {
                    if is_cancelled(epoch) || !still_focused() {
                        chunk.fill(0);
                        return Err("窗口切换或已取消，已中止输入".to_owned());
                    }
                    post_unicode_chunk(source, &chunk);
                    chunk.fill(0);
                    std::thread::sleep(Duration::from_millis(4));
                }
            }
            TypeStep::Tab => post_key(source, 48, 0),
            TypeStep::Enter => post_key(source, 36, 0),
            TypeStep::Space => post_key(source, 49, 0),
            TypeStep::Backspace => post_key(source, 51, 0),
            TypeStep::Delete => post_key(source, 117, 0),
            TypeStep::Escape => post_key(source, 53, 0),
            TypeStep::Up => post_key(source, 126, 0),
            TypeStep::Down => post_key(source, 125, 0),
            TypeStep::Left => post_key(source, 123, 0),
            TypeStep::Right => post_key(source, 124, 0),
            TypeStep::Home => post_key(source, 115, 0),
            TypeStep::End => post_key(source, 119, 0),
            TypeStep::ClearField => {
                post_key(source, 0, CG_EVENT_FLAG_COMMAND); // Cmd+A
                post_key(source, 51, 0); // Delete
            }
            TypeStep::DelayMs(ms) => {
                if !sleep_interruptible(*ms, epoch, still_focused) {
                    return Err("延时期间已取消或焦点丢失".to_owned());
                }
            }
        }
    }
    Ok(())
}

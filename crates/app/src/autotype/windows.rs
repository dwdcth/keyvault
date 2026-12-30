//! Windows 原生 Auto-Type 后端：Win32 `SendInput` + UIPI 提权检测 + UTF-16 代理对原子发送。

use std::ffi::c_void;
use std::path::Path;
use std::time::{Duration, Instant};

use super::sequence::TypeStep;
use super::window::WindowTarget;
use super::{FOCUS_WAIT_TIMEOUT_MS, MODIFIER_WAIT_TIMEOUT_MS, is_cancelled, sleep_interruptible};

const INPUT_KEYBOARD: u32 = 1;
const KEYEVENTF_EXTENDEDKEY: u32 = 0x0001;
const KEYEVENTF_KEYUP: u32 = 0x0002;
const KEYEVENTF_UNICODE: u32 = 0x0004;

const VK_BACK: u16 = 0x08;
const VK_TAB: u16 = 0x09;
const VK_RETURN: u16 = 0x0D;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: u16 = 0x11;
const VK_MENU: i32 = 0x12;
const VK_ESCAPE: u16 = 0x1B;
const VK_SPACE: u16 = 0x20;
const VK_END: u16 = 0x23;
const VK_HOME: u16 = 0x24;
const VK_LEFT: u16 = 0x25;
const VK_UP: u16 = 0x26;
const VK_RIGHT: u16 = 0x27;
const VK_DOWN: u16 = 0x28;
const VK_DELETE: u16 = 0x2E;
const VK_A: u16 = 0x41;
const VK_LWIN: i32 = 0x5B;
const VK_RWIN: i32 = 0x5C;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_INTEGRITY_LEVEL: u32 = 25;
const TOKEN_UI_ACCESS: u32 = 26;

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct MouseInput {
    dx: i32,
    dy: i32,
    mouse_data: u32,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KeybdInput {
    w_vk: u16,
    w_scan: u16,
    dw_flags: u32,
    time: u32,
    dw_extra_info: usize,
}

#[repr(C)]
union InputUnion {
    mi: MouseInput,
    ki: KeybdInput,
}

#[repr(C)]
struct Input {
    input_type: u32,
    union: InputUnion,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct TokenMandatoryLabel {
    label: SidAndAttributes,
}

#[link(name = "user32")]
unsafe extern "system" {
    fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
    fn GetForegroundWindow() -> *mut c_void;
    fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    fn IsWindow(hwnd: *mut c_void) -> i32;
    fn GetWindowTextLengthW(hwnd: *mut c_void) -> i32;
    fn GetWindowTextW(hwnd: *mut c_void, buf: *mut u16, max_count: i32) -> i32;
    fn GetWindowThreadProcessId(hwnd: *mut c_void, pid: *mut u32) -> u32;
    fn GetAsyncKeyState(vkey: i32) -> i16;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> *mut c_void;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        exe_name: *mut u16,
        size: *mut u32,
    ) -> i32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret_len: *mut u32,
    ) -> i32;
    fn GetSidSubAuthorityCount(sid: *mut c_void) -> *mut u8;
    fn GetSidSubAuthority(sid: *mut c_void, sub_auth: u32) -> *mut u32;
}

struct HandleGuard(*mut c_void);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
        }
    }
}

fn process_image_name(pid: u32) -> (String, String) {
    let proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc.is_null() {
        return (String::new(), String::new());
    }
    let _g = HandleGuard(proc);
    let mut buf = vec![0_u16; 512];
    let mut size = buf.len() as u32;
    if unsafe { QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut size) } == 0 {
        return (String::new(), String::new());
    }
    let full = String::from_utf16_lossy(&buf[..size as usize]);
    let path = Path::new(&full);
    let file = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    (file, stem)
}

unsafe fn token_integrity_rid(token: *mut c_void) -> Option<u32> {
    let mut needed = 0_u32;
    let _ = unsafe { GetTokenInformation(token, TOKEN_INTEGRITY_LEVEL, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return None;
    }
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buf = vec![0_usize; words];
    if unsafe { GetTokenInformation(token, TOKEN_INTEGRITY_LEVEL, buf.as_mut_ptr().cast(), needed, &mut needed) } == 0 {
        return None;
    }
    let label = unsafe { &*(buf.as_ptr().cast::<TokenMandatoryLabel>()) };
    let count = unsafe { *GetSidSubAuthorityCount(label.label.sid) } as u32;
    if count == 0 {
        return None;
    }
    Some(unsafe { *GetSidSubAuthority(label.label.sid, count - 1) })
}

unsafe fn token_ui_access(token: *mut c_void) -> bool {
    let mut val = 0_u32;
    let mut ret = 0_u32;
    unsafe {
        GetTokenInformation(
            token,
            TOKEN_UI_ACCESS,
            (&mut val as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            &mut ret,
        ) != 0
            && val != 0
    }
}

fn check_uipi_allowed(hwnd: *mut c_void) -> Result<(), String> {
    let mut target_pid = 0_u32;
    unsafe { GetWindowThreadProcessId(hwnd, &mut target_pid) };
    if target_pid == 0 {
        return Ok(());
    }
    let mut self_tok: *mut c_void = std::ptr::null_mut();
    let self_ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut self_tok) != 0 };
    if !self_ok {
        return Ok(());
    }
    let _self_tok_g = HandleGuard(self_tok);
    if unsafe { token_ui_access(self_tok) } {
        return Ok(());
    }
    let self_il = unsafe { token_integrity_rid(self_tok) }.unwrap_or(0);
    let target_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, target_pid) };
    if target_proc.is_null() {
        return Err("目标窗口为高权限进程，受 Windows UIPI 限制无法自动输入".to_owned());
    }
    let _tp_g = HandleGuard(target_proc);
    let mut tgt_tok: *mut c_void = std::ptr::null_mut();
    if unsafe { OpenProcessToken(target_proc, TOKEN_QUERY, &mut tgt_tok) != 0 } {
        let _tt_g = HandleGuard(tgt_tok);
        let tgt_il = unsafe { token_integrity_rid(tgt_tok) }.unwrap_or(0);
        if tgt_il > self_il {
            return Err("目标窗口运行在更高完整性级别（管理员），请以管理员权限运行 KeyVault 或改用复制".to_owned());
        }
    }
    Ok(())
}

pub fn capture_foreground() -> Option<WindowTarget> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0_u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == std::process::id() {
            return None;
        }
        let len = GetWindowTextLengthW(hwnd);
        let title = if len > 0 {
            let mut buf = vec![0_u16; len as usize + 1];
            let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if copied > 0 {
                String::from_utf16_lossy(&buf[..copied as usize])
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        let (app_id, app_name) = process_image_name(pid);
        Some(WindowTarget {
            title,
            app_id,
            app_name,
            native_id: (hwnd as isize).to_string(),
            binding_token: 0,
            captured_at_ms: 0,
            lock_epoch: 0,
        })
    }
}

fn vk_input(vk: u16, flags: u32) -> Input {
    Input {
        input_type: INPUT_KEYBOARD,
        union: InputUnion {
            ki: KeybdInput {
                w_vk: vk,
                w_scan: 0,
                dw_flags: flags,
                time: 0,
                dw_extra_info: 0,
            },
        },
    }
}

fn unicode_input(unit: u16, up: bool) -> Input {
    Input {
        input_type: INPUT_KEYBOARD,
        union: InputUnion {
            ki: KeybdInput {
                w_vk: 0,
                w_scan: unit,
                dw_flags: KEYEVENTF_UNICODE | if up { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dw_extra_info: 0,
            },
        },
    }
}

fn send_checked(inputs: &[Input]) -> Result<(), String> {
    let sent = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<Input>() as i32,
        )
    };
    if sent != inputs.len() as u32 {
        return Err(format!("SendInput 仅发送 {sent}/{} 个事件（可能被 UIPI 拦截）", inputs.len()));
    }
    Ok(())
}

fn tap_vk(vk: u16, extended: bool) -> Result<(), String> {
    let ext = if extended { KEYEVENTF_EXTENDEDKEY } else { 0 };
    send_checked(&[vk_input(vk, ext), vk_input(vk, ext | KEYEVENTF_KEYUP)])
}

fn wait_for_modifiers_released(epoch: u64) -> bool {
    let mods = [VK_CONTROL as i32, VK_MENU as i32, VK_SHIFT, VK_LWIN, VK_RWIN];
    let deadline = Instant::now() + Duration::from_millis(MODIFIER_WAIT_TIMEOUT_MS);
    while mods.iter().any(|&vk| unsafe { GetAsyncKeyState(vk) & (0x8000_u16 as i16) != 0 }) {
        if is_cancelled(epoch) || Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    !is_cancelled(epoch)
}

fn refocus(hwnd: *mut c_void, epoch: u64) -> bool {
    if unsafe { IsWindow(hwnd) } == 0 {
        return false;
    }
    if unsafe { GetForegroundWindow() } == hwnd {
        return true;
    }
    let _ = unsafe { SetForegroundWindow(hwnd) };
    let deadline = Instant::now() + Duration::from_millis(FOCUS_WAIT_TIMEOUT_MS);
    while unsafe { GetForegroundWindow() } != hwnd {
        if is_cancelled(epoch) || Instant::now() >= deadline || unsafe { IsWindow(hwnd) } == 0 {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !is_cancelled(epoch)
}

pub fn execute_with_guards(
    steps: &[TypeStep],
    target: Option<&WindowTarget>,
    epoch: u64,
) -> Result<(), String> {
    let target_hwnd = target
        .and_then(|t| t.native_id.trim().parse::<isize>().ok())
        .filter(|&raw| raw != 0)
        .map(|raw| raw as *mut c_void);
    if let Some(hwnd) = target_hwnd {
        check_uipi_allowed(hwnd)?;
    }
    if !wait_for_modifiers_released(epoch) {
        return Err("已取消或修饰键未松开".to_owned());
    }
    if let Some(hwnd) = target_hwnd {
        if !refocus(hwnd, epoch) {
            return Err("无法恢复目标窗口焦点".to_owned());
        }
    } else {
        std::thread::sleep(Duration::from_millis(super::SETTLE_DELAY_MS));
    }

    let still_focused = || match target_hwnd {
        Some(hwnd) => unsafe { IsWindow(hwnd) != 0 && GetForegroundWindow() == hwnd },
        None => true,
    };

    for step in steps {
        if is_cancelled(epoch) || !still_focused() {
            return Err("目标窗口切换或已取消，已中止输入".to_owned());
        }
        match step {
            TypeStep::Text(text) => {
                // 逐字符发送 UTF-16：BMP 为 2 个 INPUT，代理对为 4 个 INPUT 原子批发送（避免双 BMP 字符交错）。
                for ch in text.chars() {
                    if is_cancelled(epoch) || !still_focused() {
                        return Err("目标窗口切换或已取消，已中止输入".to_owned());
                    }
                    let mut buf = [0_u16; 2];
                    let units = ch.encode_utf16(&mut buf);
                    let res = if units.len() == 1 {
                        send_checked(&[unicode_input(units[0], false), unicode_input(units[0], true)])
                    } else {
                        send_checked(&[
                            unicode_input(units[0], false),
                            unicode_input(units[1], false),
                            unicode_input(units[0], true),
                            unicode_input(units[1], true),
                        ])
                    };
                    buf.fill(0);
                    res?;
                }
            }
            TypeStep::Tab => tap_vk(VK_TAB, false)?,
            TypeStep::Enter => tap_vk(VK_RETURN, false)?,
            TypeStep::Space => tap_vk(VK_SPACE, false)?,
            TypeStep::Backspace => tap_vk(VK_BACK, false)?,
            TypeStep::Delete => tap_vk(VK_DELETE, true)?,
            TypeStep::Escape => tap_vk(VK_ESCAPE, false)?,
            TypeStep::Up => tap_vk(VK_UP, true)?,
            TypeStep::Down => tap_vk(VK_DOWN, true)?,
            TypeStep::Left => tap_vk(VK_LEFT, true)?,
            TypeStep::Right => tap_vk(VK_RIGHT, true)?,
            TypeStep::Home => tap_vk(VK_HOME, true)?,
            TypeStep::End => tap_vk(VK_END, true)?,
            TypeStep::ClearField => send_checked(&[
                vk_input(VK_CONTROL, 0),
                vk_input(VK_A, 0),
                vk_input(VK_A, KEYEVENTF_KEYUP),
                vk_input(VK_CONTROL, KEYEVENTF_KEYUP),
                vk_input(VK_BACK, 0),
                vk_input(VK_BACK, KEYEVENTF_KEYUP),
            ])?,
            TypeStep::DelayMs(ms) => {
                if !sleep_interruptible(*ms, epoch, still_focused) {
                    return Err("延时期间已取消或焦点丢失".to_owned());
                }
            }
        }
    }
    Ok(())
}

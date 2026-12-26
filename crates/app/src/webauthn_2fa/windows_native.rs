//! Windows 原生 `webauthn.dll` 动态探测适配器（零额外 `.lib` 链接依赖）。
//!
//! 使用 `LoadLibraryW("webauthn.dll")` + `GetProcAddress("WebAuthNGetApiVersionNumber")`
//! 动态探测系统 API 版本，避免 `x86_64-pc-windows-gnu` 链接器缺少导入库；
//! 为规避 Windows 10/11 不同 SDK 结构体 ABI 差异，当前探测后统一返回
//! [`WebAuthn2faError::FallbackNeeded`] 由跨平台浏览器连接器完成断言（支持 Hello、
//! USB 安全密钥及手机 caBLEv2）。

use std::sync::atomic::AtomicBool;

use super::{WebAuthn2faError, WebAuthn2faProvider, WebAuthn2faRequest};

/// Windows 原生 WebAuthn 提供者。
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub struct WindowsNativeProvider;

impl WebAuthn2faProvider for WindowsNativeProvider {
    fn name(&self) -> &'static str {
        "windows-webauthn-dll"
    }

    fn obtain_assertion(
        &self,
        _req: &WebAuthn2faRequest,
        _cancel: &AtomicBool,
    ) -> Result<String, WebAuthn2faError> {
        #[cfg(target_os = "windows")]
        {
            match probe_webauthn_api_version() {
                Some(ver) => Err(WebAuthn2faError::FallbackNeeded(format!(
                    "已检测到 webauthn.dll API v{ver}，为确保跨版本兼容改由浏览器连接器执行"
                ))),
                None => Err(WebAuthn2faError::FallbackNeeded(
                    "系统未提供 webauthn.dll，改由浏览器连接器执行".to_owned(),
                )),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Err(WebAuthn2faError::FallbackNeeded("非 Windows 平台".to_owned()))
        }
    }
}

#[cfg(target_os = "windows")]
fn probe_webauthn_api_version() -> Option<u32> {
    use std::ffi::c_void;

    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    unsafe extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    let wide: Vec<u16> = "webauthn.dll\0".encode_utf16().collect();
    // SAFETY: 使用 LOAD_LIBRARY_SEARCH_SYSTEM32 仅从 System32 加载，防应用目录 DLL 劫持；判空后配对 FreeLibrary。
    unsafe {
        let module = LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
        if module.is_null() {
            return None;
        }
        let proc = GetProcAddress(module, b"WebAuthNGetApiVersionNumber\0".as_ptr());
        let version = if !proc.is_null() {
            let func: extern "system" fn() -> u32 = std::mem::transmute(proc);
            Some(func())
        } else {
            None
        };
        let _ = FreeLibrary(module);
        version
    }
}

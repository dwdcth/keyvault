//! Linux 可选原生 CTAP2 适配器边界（`feature = "ctap2-native"`，默认关闭）。
//!
//! 默认构建不引入 `libfido2` / `hidapi` / `nusb` / `libusb` 依赖，直接回退至
//! 浏览器连接器（支持 USB FIDO2 与 Android/iPhone 扫码 `caBLEv2`）。

use std::sync::atomic::AtomicBool;

use super::{WebAuthn2faError, WebAuthn2faProvider, WebAuthn2faRequest};

/// Linux 原生 CTAP2 提供者。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct LinuxCtap2Provider;

impl WebAuthn2faProvider for LinuxCtap2Provider {
    fn name(&self) -> &'static str {
        "linux-ctap2"
    }

    fn obtain_assertion(
        &self,
        _req: &WebAuthn2faRequest,
        _cancel: &AtomicBool,
    ) -> Result<String, WebAuthn2faError> {
        #[cfg(all(target_os = "linux", feature = "ctap2-native"))]
        {
            Err(WebAuthn2faError::FallbackNeeded(
                "已启用 ctap2-native 边界，原生 CTAP2 设备通信尚未接入，改由浏览器连接器执行"
                    .to_owned(),
            ))
        }
        #[cfg(not(all(target_os = "linux", feature = "ctap2-native")))]
        {
            Err(WebAuthn2faError::FallbackNeeded(
                "默认未启用 ctap2-native，改由浏览器连接器执行".to_owned(),
            ))
        }
    }
}

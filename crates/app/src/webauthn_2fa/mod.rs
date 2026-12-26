//! Phase 4：FIDO2 / WebAuthn 2FA 三平台抽象层。
//!
//! 默认走跨平台 `browser_connector`（本地回环 `127.0.0.1:0` + 32B `state` CSRF +
//! Bitwarden `webauthn-connector.html`），零新增重型依赖即可同时支持：
//! - USB / NFC FIDO2 安全密钥（如 YubiKey 5）；
//! - 本机生物识别（Touch ID / Windows Hello）；
//! - iPhone / Android 跨设备扫码通行密钥（`caBLEv2`）。
//!
//! 各平台原生适配器保留清晰的 trait 边界，不可用或无签名授权时返回
//! [`WebAuthn2faError::FallbackNeeded`] 自动回退至浏览器连接器。

use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub mod browser_connector;
pub mod linux_ctap2;
pub mod macos_native;
pub mod windows_native;

/// WebAuthn 2FA 断言获取失败原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebAuthn2faError {
    /// 用户取消或锁定中断。
    Cancelled,
    /// 当前原生适配器不可用或需回退到浏览器连接器。
    FallbackNeeded(String),
    /// 实际执行失败（超时、协议错误等）。
    Failed(String),
}

impl std::fmt::Display for WebAuthn2faError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => write!(f, "已取消 WebAuthn 验证"),
            Self::FallbackNeeded(msg) => write!(f, "需回退至浏览器验证：{msg}"),
            Self::Failed(msg) => write!(f, "WebAuthn 验证失败：{msg}"),
        }
    }
}

/// WebAuthn 断言请求参数。
#[derive(Debug, Clone)]
pub struct WebAuthn2faRequest {
    /// Bitwarden 服务器基准地址（如 `https://api.bitwarden.com` 或自建地址）。
    pub base_url: String,
    /// 服务端下发的 `TwoFactorProviders2["7"]` 挑战 JSON。
    pub challenge: serde_json::Value,
    /// 超时上限。
    pub timeout: Duration,
}

/// WebAuthn 2FA 后端提供者接口。
pub trait WebAuthn2faProvider {
    /// 提供者名称（供诊断与日志展示）。
    #[allow(dead_code)]
    fn name(&self) -> &'static str;

    /// 获取 WebAuthn 断言 JSON 字符串（供 `twoFactorToken` 随 `twoFactorProvider=7` 提交）。
    fn obtain_assertion(
        &self,
        req: &WebAuthn2faRequest,
        cancel: &AtomicBool,
    ) -> Result<String, WebAuthn2faError>;
}

/// 获取 WebAuthn 断言：优先探测平台原生后端，遇 [`WebAuthn2faError::FallbackNeeded`]
/// 自动降级至跨平台浏览器连接器。
pub fn obtain_assertion(
    req: &WebAuthn2faRequest,
    cancel: &AtomicBool,
) -> Result<String, WebAuthn2faError> {
    let native_res = try_native(req, cancel);
    match native_res {
        Ok(token) => Ok(token),
        Err(WebAuthn2faError::FallbackNeeded(_reason)) => {
            browser_connector::BrowserConnectorProvider.obtain_assertion(req, cancel)
        }
        Err(other) => Err(other),
    }
}

fn try_native(
    req: &WebAuthn2faRequest,
    cancel: &AtomicBool,
) -> Result<String, WebAuthn2faError> {
    #[cfg(target_os = "windows")]
    {
        windows_native::WindowsNativeProvider.obtain_assertion(req, cancel)
    }
    #[cfg(target_os = "macos")]
    {
        macos_native::MacosNativeProvider.obtain_assertion(req, cancel)
    }
    #[cfg(target_os = "linux")]
    {
        linux_ctap2::LinuxCtap2Provider.obtain_assertion(req, cancel)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = (req, cancel);
        Err(WebAuthn2faError::FallbackNeeded("当前平台未实现原生 WebAuthn".to_owned()))
    }
}

/// 供设置页展示的平台能力说明。
#[allow(dead_code)]
pub fn platform_capability_summary() -> &'static str {
    "三平台已支持 YubiKey OTP（USB HID 键盘直出）与 FIDO2/WebAuthn（浏览器连接器：支持 USB 安全密钥、本机生物识别及手机扫码 caBLEv2）。"
}

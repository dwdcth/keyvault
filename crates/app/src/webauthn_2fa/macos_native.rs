//! macOS 原生 `AuthenticationServices` 边界适配器。
//!
//! ad-hoc 签名的 macOS 应用包缺少 Apple 付费开发者账号颁发的
//! `com.apple.developer.associated-domains` 授权，系统会拒绝
//! `ASAuthorizationPlatformPublicKeyCredentialProvider` 断言请求；
//! 因此当前统一返回 [`WebAuthn2faError::FallbackNeeded`]，交由系统浏览器
//! 连接器完成 Touch ID、USB 安全密钥及 iPhone `caBLEv2` 验证。

use std::sync::atomic::AtomicBool;

use super::{WebAuthn2faError, WebAuthn2faProvider, WebAuthn2faRequest};

/// macOS 原生 WebAuthn 提供者。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub struct MacosNativeProvider;

impl WebAuthn2faProvider for MacosNativeProvider {
    fn name(&self) -> &'static str {
        "macos-authentication-services"
    }

    fn obtain_assertion(
        &self,
        _req: &WebAuthn2faRequest,
        _cancel: &AtomicBool,
    ) -> Result<String, WebAuthn2faError> {
        #[cfg(target_os = "macos")]
        {
            Err(WebAuthn2faError::FallbackNeeded(
                "未签名/ad-hoc 包缺少 Associated Domains 授权，改由浏览器连接器执行".to_owned(),
            ))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(WebAuthn2faError::FallbackNeeded("非 macOS 平台".to_owned()))
        }
    }
}

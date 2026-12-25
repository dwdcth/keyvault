//! Native Messaging Host 清单：Chrome / Chromium / Edge / Brave / Firefox
//! 五种浏览器的 JSON manifest 生成与安装 / 卸载。
//!
//! Chromium 系清单的 `allowed_origins` 同时包含官方 KeePassXC-Browser
//! 扩展的 Chrome 与 Edge 商店 ID（与官方 KeePassXC 一致：一张清单通吃
//! Chrome / Edge）；Firefox 用 `allowed_extensions`。

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::{BridgeError, HOST_NAME};

/// 官方 KeePassXC-Browser 扩展 origin：Chrome 商店 ID。
pub const CHROME_EXTENSION_ORIGIN: &str = "chrome-extension://oboonakemofpalcgghocfoadofidjkkk/";
/// 官方 KeePassXC-Browser 扩展 origin：Edge 商店 ID。
pub const EDGE_EXTENSION_ORIGIN: &str = "chrome-extension://pdffhmdngciaglkoonimfcmckehcpafo/";
/// 官方 KeePassXC-Browser 的 Firefox 扩展 ID。
pub const FIREFOX_EXTENSION_ID: &str = "keepassxc-browser@keepassxc.org";

/// 清单 description 字段。
const DESCRIPTION: &str = "KeyVault browser bridge (KeePassXC-Browser compatible)";

/// 浏览器种类（`Copy`，可穷举匹配）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserKind {
    /// Google Chrome（官方稳定版）。
    Chrome,
    /// Chromium（开源基础版）。
    Chromium,
    /// Microsoft Edge。
    Edge,
    /// Brave（`BraveSoftware/Brave-Browser` 目录约定）。
    Brave,
    /// Firefox（`~/.mozilla/native-messaging-hosts/` 约定）。
    Firefox,
}

/// 全部支持的浏览器（顺序即 manifest 安装面板的展示顺序）。
pub const ALL_KINDS: [BrowserKind; 5] = [
    BrowserKind::Chrome,
    BrowserKind::Chromium,
    BrowserKind::Edge,
    BrowserKind::Brave,
    BrowserKind::Firefox,
];

/// Chromium 系清单结构（serde 保持字段名与 Native Messaging 规范一致）。
#[derive(Serialize)]
struct ChromiumManifest {
    name: &'static str,
    description: &'static str,
    path: String,
    #[serde(rename = "type")]
    manifest_type: &'static str,
    allowed_origins: [&'static str; 2],
}

/// Firefox 清单结构。
#[derive(Serialize)]
struct FirefoxManifest {
    name: &'static str,
    description: &'static str,
    path: String,
    #[serde(rename = "type")]
    manifest_type: &'static str,
    allowed_extensions: [&'static str; 1],
}

/// 清单文件路径（`home_dir` 相对；文件名统一 `{HOST_NAME}.json`）。
///
/// - Chrome：`~/.config/google-chrome/NativeMessagingHosts/`
/// - Chromium：`~/.config/chromium/NativeMessagingHosts/`
/// - Edge：`~/.config/microsoft-edge/NativeMessagingHosts/`
/// - Brave：`~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/`
/// - Firefox：`~/.mozilla/native-messaging-hosts/`
pub fn manifest_path(kind: BrowserKind, home_dir: &Path) -> PathBuf {
    let relative = match kind {
        BrowserKind::Chrome => ".config/google-chrome/NativeMessagingHosts",
        BrowserKind::Chromium => ".config/chromium/NativeMessagingHosts",
        BrowserKind::Edge => ".config/microsoft-edge/NativeMessagingHosts",
        BrowserKind::Brave => ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        BrowserKind::Firefox => ".mozilla/native-messaging-hosts",
    };
    home_dir.join(relative).join(format!("{HOST_NAME}.json"))
}

/// 清单 JSON 内容（pretty 格式；`exe_path` 为宿主二进制绝对路径）。
pub fn manifest_json(kind: BrowserKind, exe_path: &str) -> String {
    match kind {
        BrowserKind::Firefox => {
            let manifest = FirefoxManifest {
                name: HOST_NAME,
                description: DESCRIPTION,
                path: exe_path.to_owned(),
                manifest_type: "stdio",
                allowed_extensions: [FIREFOX_EXTENSION_ID],
            };
            serialize_pretty(&manifest)
        }
        _ => {
            let manifest = ChromiumManifest {
                name: HOST_NAME,
                description: DESCRIPTION,
                path: exe_path.to_owned(),
                manifest_type: "stdio",
                allowed_origins: [CHROME_EXTENSION_ORIGIN, EDGE_EXTENSION_ORIGIN],
            };
            serialize_pretty(&manifest)
        }
    }
}

/// 序列化为 pretty JSON（清单结构只含字符串字段，序列化实际不会失败）。
fn serialize_pretty<T: Serialize>(manifest: &T) -> String {
    serde_json::to_string_pretty(manifest).unwrap_or_default()
}

/// 安装清单（幂等：父目录自动创建、已存在则**覆盖**写），返回清单路径。
pub fn install_manifest(
    kind: BrowserKind,
    home_dir: &Path,
    exe_path: &str,
) -> Result<PathBuf, BridgeError> {
    let path = manifest_path(kind, home_dir);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&path, manifest_json(kind, exe_path).as_bytes())?;
    Ok(path)
}

/// 卸载清单：返回是否删除了文件（不存在 → `Ok(false)`；
/// `Err` 仅在真实 IO 错误时）。
pub fn uninstall_manifest(kind: BrowserKind, home_dir: &Path) -> Result<bool, BridgeError> {
    let path = manifest_path(kind, home_dir);
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use tempfile::TempDir;

    /// 校验 Chromium 系清单 JSON 结构。
    #[test]
    fn chromium_manifest_structure() {
        for kind in [
            BrowserKind::Chrome,
            BrowserKind::Chromium,
            BrowserKind::Edge,
            BrowserKind::Brave,
        ] {
            let json = manifest_json(kind, "/usr/bin/keyvault-browser-host");
            let v: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(v["name"], HOST_NAME);
            assert_eq!(
                v["description"],
                "KeyVault browser bridge (KeePassXC-Browser compatible)"
            );
            assert_eq!(v["path"], "/usr/bin/keyvault-browser-host");
            assert_eq!(v["type"], "stdio");
            let origins = v["allowed_origins"].as_array().unwrap();
            assert!(origins.contains(&serde_json::json!(CHROME_EXTENSION_ORIGIN)));
            assert!(origins.contains(&serde_json::json!(EDGE_EXTENSION_ORIGIN)));
            assert_eq!(origins.len(), 2);
            // Firefox 字段不应出现。
            assert!(v.get("allowed_extensions").is_none());
        }
    }

    /// Firefox 清单结构。
    #[test]
    fn firefox_manifest_structure() {
        let json = manifest_json(BrowserKind::Firefox, "/opt/keyvault-browser-host");
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["name"], HOST_NAME);
        assert_eq!(v["path"], "/opt/keyvault-browser-host");
        assert_eq!(v["type"], "stdio");
        let exts = v["allowed_extensions"].as_array().unwrap();
        assert_eq!(exts[0], FIREFOX_EXTENSION_ID);
        assert_eq!(exts.len(), 1);
        // Chromium 字段不应出现。
        assert!(v.get("allowed_origins").is_none());
    }

    /// 五种浏览器的清单路径。
    #[test]
    fn manifest_paths_per_browser() {
        let home = Path::new("/home/tester");
        assert_eq!(
            manifest_path(BrowserKind::Chrome, home),
            PathBuf::from("/home/tester/.config/google-chrome/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json")
        );
        assert_eq!(
            manifest_path(BrowserKind::Chromium, home),
            PathBuf::from("/home/tester/.config/chromium/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json")
        );
        assert_eq!(
            manifest_path(BrowserKind::Edge, home),
            PathBuf::from("/home/tester/.config/microsoft-edge/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json")
        );
        assert_eq!(
            manifest_path(BrowserKind::Brave, home),
            PathBuf::from("/home/tester/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json")
        );
        assert_eq!(
            manifest_path(BrowserKind::Firefox, home),
            PathBuf::from("/home/tester/.mozilla/native-messaging-hosts/org.keepassxc.keepassxc_browser.json")
        );
    }

    /// 安装幂等：装两次内容一致；路径返回正确；父目录自动创建。
    #[test]
    fn install_is_idempotent() {
        let dir = TempDir::new().unwrap();
        for kind in ALL_KINDS {
            let path = install_manifest(kind, dir.path(), "/bin/keyvault-browser-host").unwrap();
            assert_eq!(path, manifest_path(kind, dir.path()));
            assert!(path.is_file());
            let first = fs::read_to_string(&path).unwrap();
            // 再装一次：覆盖写，内容一致。
            install_manifest(kind, dir.path(), "/bin/keyvault-browser-host").unwrap();
            let second = fs::read_to_string(&path).unwrap();
            assert_eq!(first, second);
        }
    }

    /// 卸载后文件不存在；再卸载返回 false；未知浏览器卸载不报错。
    #[test]
    fn uninstall_removes_and_reports() {
        let dir = TempDir::new().unwrap();
        let kind = BrowserKind::Chrome;
        install_manifest(kind, dir.path(), "/bin/x").unwrap();
        assert!(uninstall_manifest(kind, dir.path()).unwrap());
        let path = manifest_path(kind, dir.path());
        assert!(!path.exists());
        // 不存在 → Ok(false)。
        assert!(!uninstall_manifest(kind, dir.path()).unwrap());
        assert!(!uninstall_manifest(BrowserKind::Firefox, dir.path()).unwrap());
    }
}
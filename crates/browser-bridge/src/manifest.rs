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
    /// Vivaldi（Chromium 系；Wave 8 P1-3 目录清单第 6 厂牌，
    /// 官方 KeePassXC 的 macOS 安装面同样覆盖）。
    Vivaldi,
}

/// 全部支持的浏览器（顺序即 manifest 安装面板的展示顺序）。
pub const ALL_KINDS: [BrowserKind; 6] = [
    BrowserKind::Chrome,
    BrowserKind::Chromium,
    BrowserKind::Edge,
    BrowserKind::Brave,
    BrowserKind::Firefox,
    BrowserKind::Vivaldi,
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

/// 清单文件路径（文件名 Unix 统一 `{HOST_NAME}.json`）。
///
/// Unix（`home_dir` = `$HOME`）：
/// - Linux：`~/.config/{google-chrome, chromium, microsoft-edge,
///   BraveSoftware/Brave-Browser}/NativeMessagingHosts/` 与
///   `~/.mozilla/native-messaging-hosts/`；
/// - macOS（`#[cfg(target_os = "macos")]`，Wave 8 P1-3）：
///   `~/Library/Application Support/{Google/Chrome, Chromium, Mozilla,
///   BraveSoftware/Brave-Browser, Microsoft Edge}/NativeMessagingHosts/`
///   （目录表见 [`macos_native_hosts_dir`]，纯函数任意平台可测）。
///
/// Windows（`home_dir` = `%LOCALAPPDATA%`，见 `browser-host::current_home_dir`）：
/// 转调 [`windows_manifest_path`]（`KeyVault\native-messaging\{slug}.json`）。
pub fn manifest_path(kind: BrowserKind, home_dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        windows_manifest_path(kind, home_dir)
    }
    #[cfg(target_os = "macos")]
    {
        home_dir
            .join(macos_native_hosts_dir(kind))
            .join(format!("{HOST_NAME}.json"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let relative = match kind {
            BrowserKind::Chrome => ".config/google-chrome/NativeMessagingHosts",
            BrowserKind::Chromium => ".config/chromium/NativeMessagingHosts",
            BrowserKind::Edge => ".config/microsoft-edge/NativeMessagingHosts",
            BrowserKind::Brave => ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            BrowserKind::Firefox => ".mozilla/native-messaging-hosts",
            BrowserKind::Vivaldi => ".config/vivaldi/NativeMessagingHosts",
        };
        home_dir.join(relative).join(format!("{HOST_NAME}.json"))
    }
}

/// macOS 各浏览器的 NativeMessagingHosts 相对目录（Wave 8 P1-3；
/// 纯字符串函数，Linux 宿主也能跑单测）。
///
/// 与官方 KeePassXC 的 macOS 安装面一致（`~/Library/Application Support/`
/// 下各浏览器厂牌目录，含 Vivaldi）。
pub fn macos_native_hosts_dir(kind: BrowserKind) -> &'static str {
    match kind {
        BrowserKind::Chrome => "Library/Application Support/Google/Chrome/NativeMessagingHosts",
        BrowserKind::Chromium => "Library/Application Support/Chromium/NativeMessagingHosts",
        BrowserKind::Edge => "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
        BrowserKind::Brave => {
            "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        }
        BrowserKind::Firefox => "Library/Application Support/Mozilla/NativeMessagingHosts",
        BrowserKind::Vivaldi => "Library/Application Support/Vivaldi/NativeMessagingHosts",
    }
}

/// Windows 注册表键路径（`HKCU` 相对；Native Messaging 官方约定，Wave 6）。
///
/// 浏览器据此键的默认值（清单 JSON 绝对路径）加载 Host；
/// 纯字符串函数——Windows 实际写入在 [`install_manifest`]（`winreg`）。
pub fn windows_registry_key(kind: BrowserKind) -> &'static str {
    match kind {
        BrowserKind::Chrome => r"Software\Google\Chrome\NativeMessagingHosts\org.keepassxc.keepassxc_browser",
        BrowserKind::Chromium => r"Software\Chromium\NativeMessagingHosts\org.keepassxc.keepassxc_browser",
        BrowserKind::Edge => r"Software\Microsoft\Edge\NativeMessagingHosts\org.keepassxc.keepassxc_browser",
        BrowserKind::Brave => r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\org.keepassxc.keepassxc_browser",
        BrowserKind::Firefox => r"Software\Mozilla\NativeMessagingHosts\org.keepassxc.keepassxc_browser",
        BrowserKind::Vivaldi => r"Software\Vivaldi\NativeMessagingHosts\org.keepassxc.keepassxc_browser",
    }
}

/// Windows 浏览器短名（清单元数据与注册表备份文件共用）。
fn windows_slug(kind: BrowserKind) -> &'static str {
    match kind {
        BrowserKind::Chrome => "chrome",
        BrowserKind::Chromium => "chromium",
        BrowserKind::Edge => "edge",
        BrowserKind::Brave => "brave",
        BrowserKind::Firefox => "firefox",
        BrowserKind::Vivaldi => "vivaldi",
    }
}

/// Windows 清单文件路径：`{local_app_data}\KeyVault\native-messaging\{kind_slug}.json`
///（`kind_slug`：chrome / chromium / edge / brave / firefox / vivaldi；Wave 6；
/// 注册表默认值指向该文件）。
pub fn windows_manifest_path(kind: BrowserKind, local_app_data: &Path) -> PathBuf {
    local_app_data
        .join("KeyVault")
        .join("native-messaging")
        .join(format!("{}.json", windows_slug(kind)))
}

/// 备份既有 KeePassXC 原生清单的路径（避免安装覆盖或卸载误删官方桥接）。
///
/// - Unix：同目录 `<manifest_path>.keyvault-backup`（非 `.json` 后缀，浏览器自动忽略）；
/// - Windows：`{local_app_data}\KeyVault\native-messaging\{slug}.reg-backup.txt`（存旧注册表路径）。
pub fn manifest_backup_path(kind: BrowserKind, home_dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        home_dir
            .join("KeyVault")
            .join("native-messaging")
            .join(format!("{}.reg-backup.txt", windows_slug(kind)))
    }
    #[cfg(not(windows))]
    {
        let p = manifest_path(kind, home_dir);
        let mut name = p.file_name().unwrap_or_default().to_os_string();
        name.push(".keyvault-backup");
        p.with_file_name(name)
    }
}

#[cfg(any(not(windows), test))]
fn is_keyvault_manifest_content(content: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(content)
        .ok()
        .and_then(|v| v.get("description")?.as_str().map(|d| d == DESCRIPTION))
        .unwrap_or(false)
}

#[cfg(any(not(windows), test))]
fn is_keyvault_manifest_file(path: &Path) -> bool {
    fs::read_to_string(path)
        .ok()
        .is_some_and(|c| is_keyvault_manifest_content(&c))
}

/// 剥离 Windows `\\?\` verbatim 前缀（`fs::canonicalize` 会加上它；
/// Chrome / Edge / Firefox 解析 Native Messaging 注册表默认值时可能
/// 不识别 verbatim 路径——写入与比较前一律归一）。
#[cfg(windows)]
fn strip_verbatim_prefix(p: String) -> String {
    p.strip_prefix(r"\\?\").unwrap_or(p.as_str()).to_owned()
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

/// 安装清单（幂等：父目录自动创建、覆盖写），返回清单路径。
///
/// 共存保护：由于官方 `keepassxc-browser` 扩展固定连接 `org.keepassxc.keepassxc_browser`，
/// 安装前若检测到既有**非 KeyVault**清单（如原版 KeePassXC），先保存至
/// [`manifest_backup_path`]，重复安装不会冲掉备份；卸载时自动恢复。
///
/// Windows 额外写注册表：`HKCU\{windows_registry_key}` 默认值 =
/// 清单 JSON 绝对路径（`winreg`，HKCU 无需管理员），并备份原有注册表值。
pub fn install_manifest(
    kind: BrowserKind,
    home_dir: &Path,
    exe_path: &str,
) -> Result<PathBuf, BridgeError> {
    let path = manifest_path(kind, home_dir);
    let backup = manifest_backup_path(kind, home_dir);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if path.is_file() && !is_keyvault_manifest_file(&path) && !backup.exists() {
            fs::copy(&path, &backup)?;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o644))?;
        }
    }
    fs::write(&path, manifest_json(kind, exe_path).as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    }
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let abs = fs::canonicalize(&path).unwrap_or_else(|_| path.to_path_buf());
        let reg_val = strip_verbatim_prefix(abs.to_string_lossy().into_owned());
        let norm = |s: &str| strip_verbatim_prefix(s.to_lowercase());
        if let Ok(existing_key) =
            RegKey::predef(HKEY_CURRENT_USER).open_subkey(windows_registry_key(kind))
            && let Ok(prev) = existing_key.get_value::<String, _>("")
            && norm(&prev) != norm(&reg_val)
            && !backup.exists()
        {
            if let Some(parent) = backup.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&backup, prev.as_bytes())?;
        }
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(windows_registry_key(kind))?;
        key.set_value("", &reg_val)?;
    }
    Ok(path)
}

/// 卸载清单：返回是否删除或恢复了内容（不存在 → `Ok(false)`）。
///
/// 共存保护：
/// - Unix 若目标文件已由其他程序（如 KeePassXC）接管，则不删原文件，仅清理陈旧备份并返回 `Ok(false)`；
///   若存在 [`manifest_backup_path`]，删除我方清单后自动还原原版清单并返回 `Ok(true)`。
/// - Windows 仅在注册表指向我方清单或存在备份时修改 `HKCU`，存在备份时还原旧默认值。
pub fn uninstall_manifest(kind: BrowserKind, home_dir: &Path) -> Result<bool, BridgeError> {
    let path = manifest_path(kind, home_dir);
    let backup = manifest_backup_path(kind, home_dir);
    #[cfg(not(windows))]
    {
        if path.is_file() && !is_keyvault_manifest_file(&path) {
            if backup.exists() {
                let _ = fs::remove_file(&backup);
            }
            return Ok(false);
        }
        let file_removed = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let restored = if backup.is_file() {
            fs::rename(&backup, &path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
            }
            true
        } else {
            false
        };
        Ok(file_removed || restored)
    }
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let norm = |s: String| strip_verbatim_prefix(s.to_lowercase());
        let want = fs::canonicalize(&path)
            .ok()
            .map(|c| norm(c.to_string_lossy().into_owned()));
        let current_reg = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(windows_registry_key(kind))
            .ok()
            .and_then(|k| k.get_value::<String, _>("").ok());
        let points_to_ours = want.is_some() && current_reg.as_ref().map(|r| norm(r.clone())) == want;

        let file_removed = match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e.into()),
        };
        let reg_changed = if backup.is_file() {
            let prev = fs::read_to_string(&backup)?;
            let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(windows_registry_key(kind))?;
            key.set_value("", &prev)?;
            let _ = fs::remove_file(&backup);
            true
        } else if points_to_ours {
            match RegKey::predef(HKEY_CURRENT_USER).delete_subkey(windows_registry_key(kind)) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(e.into()),
            }
        } else {
            false
        };
        Ok(file_removed || reg_changed)
    }
}

/// 清单是否已安装（Wave 6）：Unix 校验清单存在且确属 KeyVault（忽略原版 KeePassXC 清单）；
/// Windows 查文件存在**且** `HKCU` 注册表默认值指向同一文件。
pub fn is_manifest_installed(kind: BrowserKind, home_dir: &Path) -> bool {
    let path = manifest_path(kind, home_dir);
    #[cfg(not(windows))]
    {
        is_keyvault_manifest_file(&path)
    }
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(windows_registry_key(kind))
        else {
            return false;
        };
        let Ok(registered) = key.get_value::<String, _>("") else {
            return false;
        };
        // 注册表默认值与清单文件指向同一文件：小写归一 + 剥离 `\\?\`
        // verbatim 前缀后比较（两侧同步剥——注册表值可能带也可能不带）。
        let norm = |s: String| strip_verbatim_prefix(s.to_lowercase());
        let want = fs::canonicalize(&path)
            .ok()
            .map(|c| norm(c.to_string_lossy().into_owned()));
        let got = Some(norm(registered));
        want == got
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
            BrowserKind::Vivaldi,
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
        assert_eq!(
            manifest_path(BrowserKind::Vivaldi, home),
            PathBuf::from("/home/tester/.config/vivaldi/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json")
        );
    }

    /// macOS 目录表（Wave 8 P1-3）：纯函数形式，Linux 宿主直接跑；
    /// `manifest_path` 在 macOS 上以 `home + 相对目录 + HOST_NAME.json` 组装。
    #[test]
    fn macos_native_hosts_dir_table() {
        let expected = [
            (BrowserKind::Chrome, "Library/Application Support/Google/Chrome/NativeMessagingHosts"),
            (BrowserKind::Chromium, "Library/Application Support/Chromium/NativeMessagingHosts"),
            (BrowserKind::Edge, "Library/Application Support/Microsoft Edge/NativeMessagingHosts"),
            (
                BrowserKind::Brave,
                "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
            ),
            (BrowserKind::Firefox, "Library/Application Support/Mozilla/NativeMessagingHosts"),
            (BrowserKind::Vivaldi, "Library/Application Support/Vivaldi/NativeMessagingHosts"),
        ];
        // 目录表与 ALL_KINDS 一一对应（无遗漏变体）。
        assert_eq!(expected.len(), ALL_KINDS.len());
        for (kind, dir) in expected {
            assert_eq!(macos_native_hosts_dir(kind), dir);
            assert!(
                dir.starts_with("Library/Application Support/"),
                "macOS 目录应在 Application Support 下: {dir}"
            );
            assert!(
                dir.ends_with("/NativeMessagingHosts"),
                "macOS 目录应以 NativeMessagingHosts 结尾: {dir}"
            );
        }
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

    /// Windows 注册表键路径（官方约定；纯字符串，Linux 宿主直接跑）。
    #[test]
    fn windows_registry_keys_match_conventions() {
        assert_eq!(
            windows_registry_key(BrowserKind::Chrome),
            r"Software\Google\Chrome\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        );
        assert_eq!(
            windows_registry_key(BrowserKind::Chromium),
            r"Software\Chromium\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        );
        assert_eq!(
            windows_registry_key(BrowserKind::Edge),
            r"Software\Microsoft\Edge\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        );
        assert_eq!(
            windows_registry_key(BrowserKind::Brave),
            r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        );
        assert_eq!(
            windows_registry_key(BrowserKind::Firefox),
            r"Software\Mozilla\NativeMessagingHosts\org.keepassxc.keepassxc_browser"
        );
    }

    /// Windows 清单路径（`KeyVault\native-messaging\{slug}.json`；纯字符串。
    /// 断言用尾部三组件——Linux 宿主 `join` 用 `/`、Windows 用 `\`，完整
    /// 路径字符串比较会因分隔符不等而误报）。
    #[test]
    fn windows_manifest_paths_in_local_app_data() {
        let lad = Path::new(r"C:\Users\t\AppData\Local");
        for (kind, slug) in [
            (BrowserKind::Chrome, "chrome"),
            (BrowserKind::Firefox, "firefox"),
        ] {
            let p = windows_manifest_path(kind, lad);
            assert!(p.starts_with(lad), "应以 LOCALAPPDATA 为前缀: {p:?}");
            let tail: Vec<String> = p
                .components()
                .rev()
                .take(3)
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            assert_eq!(
                tail,
                vec![format!("{slug}.json"), "native-messaging".to_owned(), "KeyVault".to_owned()]
            );
        }
    }

    /// 安装状态查询（Unix：文件存在性 + 0o644 权限；与安装 / 卸载状态一致）。
    #[test]
    fn is_manifest_installed_reflects_install_state() {
        let dir = TempDir::new().unwrap();
        let kind = BrowserKind::Chromium;
        assert!(!is_manifest_installed(kind, dir.path()));
        install_manifest(kind, dir.path(), "/bin/x").unwrap();
        assert!(is_manifest_installed(kind, dir.path()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(manifest_path(kind, dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644, "manifest 权限应固定为 0o644");
        }
        uninstall_manifest(kind, dir.path()).unwrap();
        assert!(!is_manifest_installed(kind, dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn install_backs_up_existing_keepassxc_manifest_and_uninstall_restores() {
        let dir = TempDir::new().unwrap();
        let kind = BrowserKind::Chrome;
        let path = manifest_path(kind, dir.path());
        let backup = manifest_backup_path(kind, dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = r#"{"name":"org.keepassxc.keepassxc_browser","description":"KeePassXC integration","path":"/usr/bin/keepassxc-proxy","type":"stdio","allowed_origins":["chrome-extension://oboonakemofpalcgghocfoadofidjkkk/"]}"#;
        fs::write(&path, original).unwrap();
        assert!(!is_manifest_installed(kind, dir.path()));

        install_manifest(kind, dir.path(), "/opt/keyvault-browser-host").unwrap();
        assert!(is_manifest_installed(kind, dir.path()));
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);

        // 二次幂等安装不得冲掉原版备份。
        install_manifest(kind, dir.path(), "/opt/keyvault-browser-host-v2").unwrap();
        assert_eq!(fs::read_to_string(&backup).unwrap(), original);

        assert!(uninstall_manifest(kind, dir.path()).unwrap());
        assert!(!backup.exists(), "恢复后应移除备份文件");
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!is_manifest_installed(kind, dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_does_not_delete_externally_replaced_manifest() {
        let dir = TempDir::new().unwrap();
        let kind = BrowserKind::Firefox;
        let path = manifest_path(kind, dir.path());
        let backup = manifest_backup_path(kind, dir.path());
        install_manifest(kind, dir.path(), "/opt/keyvault-browser-host").unwrap();
        let other = r#"{"name":"org.keepassxc.keepassxc_browser","description":"Official KeePassXC","path":"/usr/bin/keepassxc-proxy"}"#;
        fs::write(&path, other).unwrap();
        fs::write(&backup, "stale-backup").unwrap();

        assert!(!uninstall_manifest(kind, dir.path()).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), other);
        assert!(!backup.exists(), "陈旧备份应被清理");
    }
}
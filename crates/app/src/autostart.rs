//! 开机自启（Wave 10 P1-28a）：纯文件 / 注册表操作，三平台实现。
//!
//! - Linux：`~/.config/autostart/keyvault.desktop`（XDG Autostart）；
//! - macOS：`~/Library/LaunchAgents/io.keyvault.app.plist`（LaunchAgent）；
//! - Windows：`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` 注册表值
//!   （经 `reg.exe` 显式调用——app 的 `windows` crate feature 集未含
//!   `Win32_System_Registry`，且禁改 Cargo.toml；参数走数组不拼 shell，
//!   无注入面）。
//!
//! 红线：仅 HKCU（用户级）；自启文件权限 `0o644`（用户可读改删）；
//! 全部函数幂等（重复启用 / 禁用不报错）；测试经 `*_at(root)` 参数化
//! 假家目录 + `tempfile`，绝不触碰真实 `~/.config`。

use std::path::PathBuf;
// P0-2：Windows 测试构建（`cargo test --target windows`）会编译
// `autostart_path_at` 等 `cfg(test)` 函数——它们引用 `Path`，故导入条件
// 必须放宽为「非 Windows **或** 测试」，否则 Windows 测试编译失败。
#[cfg(any(not(windows), test))]
use std::path::Path;

/// Linux XDG Autostart 条目文件名（与 `platform::APP_ID` 对齐）。
#[cfg(any(target_os = "linux", test))]
const DESKTOP_FILE: &str = "keyvault.desktop";
/// macOS LaunchAgent 标签 / 文件名。
#[cfg(any(not(windows), test))]
const LAUNCH_AGENT_ID: &str = "io.keyvault.app";
/// Windows HKCU Run 值名。
#[cfg(windows)]
const WIN_RUN_VALUE: &str = "KeyVault";
/// Windows HKCU Run 键路径。
#[cfg(windows)]
const WIN_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// 家目录（Windows 优先 `%USERPROFILE%`，Unix 用 `$HOME`；与
/// `platform.rs` 探测目录的家目录解析一致）。
///
/// P0-4：两者皆缺失时返回 `Err`——绝不回退空路径（那会把自启条目写进
/// 当前工作目录）。
#[cfg(not(windows))]
fn home() -> Result<PathBuf, String> {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| "无法定位家目录（$HOME 与 %USERPROFILE% 均未设置）".to_owned())
}

/// 自启条目路径（`root` = 家目录；参数化供测试注入 tempdir）。
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub fn autostart_path_at(root: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        root.join("Library/LaunchAgents").join(format!("{LAUNCH_AGENT_ID}.plist"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        root.join(".config/autostart").join(DESKTOP_FILE)
    }
}

/// Linux `.desktop` 自启条目内容（P0-4 加固：Exec 一律双引号包裹并按
/// Desktop Entry 规范转义——`\` `"` `` ` `` `$` 反斜杠转义、`%` → `%%`
/// 字段代码转义；路径含 CR/LF 直接 `Err` 拒绝写入，防 Exec 头注入。
/// 纯函数可单测）。cfg 覆盖 linux+macOS：`set_enabled_at` 经 `cfg!` 运行时
/// 分支引用两平台内容函数，两边都必须可编译。
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub fn desktop_entry_content(exe: &str) -> Result<String, String> {
    if exe.chars().any(|c| c == '\r' || c == '\n') {
        return Err(format!("可执行路径含换行符，拒绝写入自启条目：{exe:?}"));
    }
    let mut exec = String::with_capacity(exe.len() + 2);
    exec.push('"');
    for ch in exe.chars() {
        match ch {
            '\\' | '"' | '`' | '$' => {
                exec.push('\\');
                exec.push(ch);
            }
            '%' => exec.push_str("%%"),
            _ => exec.push(ch),
        }
    }
    exec.push('"');
    Ok(format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=KeyVault\n\
         Exec={exec}\n\
         Icon=keyvault\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n\
         Categories=Utility;Security;\n\
         StartupWMClass=keyvault\n"
    ))
}

/// macOS LaunchAgent plist 内容（`exe` 做 XML 转义；纯函数可单测；cfg
/// 说明同 [`desktop_entry_content`]）。
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub fn launch_agent_plist(exe: &str) -> String {
    let escaped = exe
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
         \t<key>Label</key>\n\
         \t<string>{LAUNCH_AGENT_ID}</string>\n\
         \t<key>ProgramArguments</key>\n\
         \t<array>\n\
         \t\t<string>{escaped}</string>\n\
         \t</array>\n\
         \t<key>RunAtLoad</key>\n\
         \t<true/>\n\
         </dict>\n\
         </plist>\n"
    )
}

/// 在指定家目录下启用 / 禁用自启（Linux / macOS 文件实现；幂等）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn set_enabled_at(root: &Path, enabled: bool) -> Result<(), String> {
    let path = autostart_path_at(root);
    if enabled {
        let exe = std::env::current_exe()
            .map_err(|e| format!("无法定位当前可执行文件：{e}"))?;
        let content = if cfg!(target_os = "macos") {
            launch_agent_plist(&exe.to_string_lossy())
        } else {
            desktop_entry_content(&exe.to_string_lossy())?
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建自启目录失败：{e}"))?;
        }
        std::fs::write(&path, content).map_err(|e| format!("写入自启条目失败：{e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                .map_err(|e| format!("设置自启条目权限失败：{e}"))?;
        }
    } else if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("移除自启条目失败：{e}"))?;
    }
    Ok(())
}

/// 查询自启是否已启用（Linux / macOS：自启文件存在）。
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(dead_code)] // 测试与设置页回显用
pub fn is_enabled_at(root: &Path) -> bool {
    autostart_path_at(root).is_file()
}

/// 启用 / 禁用开机自启（真实家目录 / 注册表；设置开关调用，即时生效）。
#[cfg(windows)]
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    win_reg_set(enabled)
}

#[cfg(not(windows))]
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    let home = home()?;
    set_enabled_at(&home, enabled)
}

/// 查询开机自启当前状态。
#[cfg(windows)]
#[allow(dead_code)] // 设置页回显预留
#[allow(dead_code)] // 同上：跨平台回显预留
pub fn is_enabled() -> bool {
    win_reg_enabled()
}

#[cfg(not(windows))]
#[allow(dead_code)] // 同上：跨平台回显预留
pub fn is_enabled() -> bool {
    home().map(|home| is_enabled_at(&home)).unwrap_or(false)
}

// ===== Windows：HKCU Run 注册表（显式 `reg.exe`，不引新 crate）=====

#[cfg(windows)]
fn reg_exe() -> std::path::PathBuf {
    std::env::var_os("WINDIR")
        .map(|windir| PathBuf::from(windir).join("System32").join("reg.exe"))
        .unwrap_or_else(|| PathBuf::from("reg.exe"))
}

#[cfg(windows)]
fn win_reg_set(enabled: bool) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let status = if enabled {
        let exe = std::env::current_exe()
            .map_err(|e| format!("无法定位当前可执行文件：{e}"))?;
        // P0-4：Run 键值必须带引号——含空格的安装路径（如
        // `C:\Program Files\...`）不带引号时被 shell 按首个空格截断，
        // 自启失效。参数走数组不拼 shell，引号是 reg.exe 的数据语义。
        let quoted_value = format!("\"{}\"", exe.display());
        Command::new(reg_exe())
            .args(["add", WIN_RUN_KEY, "/v", WIN_RUN_VALUE, "/t", "REG_SZ"])
            .arg("/d")
            .arg(&quoted_value)
            .arg("/f")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    } else {
        // 幂等：值本就不存在时跳过删除。
        if !win_reg_enabled() {
            return Ok(());
        }
        Command::new(reg_exe())
            .args(["delete", WIN_RUN_KEY, "/v", WIN_RUN_VALUE, "/f"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    match status {
        Ok(st) if st.success() => Ok(()),
        Ok(st) => Err(format!("reg.exe 返回非零状态：{}", st.code().unwrap_or(-1))),
        Err(e) => Err(format!("启动 reg.exe 失败：{e}")),
    }
}

#[cfg(windows)]
fn win_reg_enabled() -> bool {
    use std::process::{Command, Stdio};
    Command::new(reg_exe())
        .args(["query", WIN_RUN_KEY, "/v", WIN_RUN_VALUE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|st| st.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `.desktop` 内容：必需字段齐全；Exec 一律引号包裹（P0-4）。
    #[test]
    fn desktop_entry_fields_and_quoting() {
        let plain = desktop_entry_content("/usr/bin/keyvault-app").expect("普通路径");
        assert!(plain.contains("Type=Application\n"));
        assert!(plain.contains("Name=KeyVault\n"));
        assert!(plain.contains("Exec=\"/usr/bin/keyvault-app\"\n"));
        assert!(plain.contains("X-GNOME-Autostart-enabled=true\n"));
        let spaced = desktop_entry_content("/opt/My Apps/keyvault app").expect("空格路径");
        assert!(spaced.contains("Exec=\"/opt/My Apps/keyvault app\"\n"), "空格路径需引号：{spaced}");
    }

    /// P0-4：Exec 规范转义（`\` `"` `` ` `` `$` 加反斜杠、`%` → `%%`）与
    /// CR/LF 注入拒绝。
    #[test]
    fn desktop_entry_escapes_spec_characters_and_rejects_newlines() {
        let evil = desktop_entry_content("/opt/a\\b\"c`d$e%f").expect("可转义");
        let exec_line = evil.lines().find(|l| l.starts_with("Exec=")).expect("Exec 行");
        assert_eq!(
            exec_line,
            "Exec=\"/opt/a\\\\b\\\"c\\`d\\$e%%f\"",
            "反斜杠/引号/反引号/美元转义、百分号加倍：{evil}"
        );
        // CR / LF 一律拒绝（防追加伪造条目行）。
        assert!(desktop_entry_content("/bin/x\nName=Evil").is_err());
        assert!(desktop_entry_content("/bin/x\r").is_err());
        assert!(desktop_entry_content("/bin/\nkeyvault").is_err());
    }

    /// plist 内容：Label / RunAtLoad / XML 转义。
    #[test]
    fn plist_fields_and_escaping() {
        let xml = launch_agent_plist("/Applications/Key Vault.app/Contents/MacOS/keyvault-app");
        assert!(xml.contains("<string>io.keyvault.app</string>"));
        assert!(xml.contains("<true/>"));
        assert!(
            xml.contains("<string>/Applications/Key Vault.app/Contents/MacOS/keyvault-app</string>"),
            "普通路径不应误转义：{xml}"
        );
        let evil = launch_agent_plist("/a&<>\"'");
        assert!(evil.contains("&amp;&lt;&gt;&quot;&apos;"), "特殊字符必须转义：{evil}");
    }

    /// 文件型启停往返（tempdir 假家目录；真实 ~/.config 绝不触碰）：
    /// 启用 → 文件存在且 0o644；禁用 → 文件消失；重复禁用幂等。
    #[test]
    #[cfg(unix)]
    fn enable_disable_roundtrip_in_temp_home() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        assert!(!is_enabled_at(root), "初始应未启用");
        set_enabled_at(root, true).expect("启用");
        let path = autostart_path_at(root);
        assert!(path.is_file(), "启用后自启文件必须存在：{}", path.display());
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "自启文件权限必须 0o644（用户可编辑）");
        // 再次启用幂等。
        set_enabled_at(root, true).expect("重复启用");
        assert!(path.is_file());
        set_enabled_at(root, false).expect("禁用");
        assert!(!path.exists(), "禁用后自启文件必须移除");
        set_enabled_at(root, false).expect("重复禁用幂等");
    }
}

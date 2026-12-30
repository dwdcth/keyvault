//! Linux 与 Windows 桌面快捷方式管理（macOS 不编译此模块）。
//!
//! - Linux：解析 `XDG_DESKTOP_DIR`（`user-dirs.dirs` → `~/Desktop` / `~/桌面`），
//!   同步安装 `~/.local/share/icons/hicolor/512x512/apps/keyvault.png`、
//!   `~/.local/share/applications/keyvault.desktop`（满足 Wayland Portal 热键要求）
//!   及桌面可执行副本 `<Desktop>/keyvault.desktop`（`0o755`）；关闭仅移除桌面副本。
//! - Windows：经 `powershell.exe`（`CREATE_NO_WINDOW` + 环境变量传参防注入）
//!   在用户桌面创建或移除 `玄钥.lnk` / `KeyVault.lnk`。

#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
const ICON_512_PNG: &[u8] = include_bytes!("../../../assets/icons/keyvault-512.png");
#[cfg(target_os = "linux")]
const DESKTOP_FILE: &str = "keyvault.desktop";

/// 平台相关的快捷方式位置提示（供设置页展示）。
pub fn target_hint() -> &'static str {
    #[cfg(windows)]
    {
        if crate::i18n::is_en() {
            r"%USERPROFILE%\Desktop\KeyVault.lnk"
        } else {
            r"%USERPROFILE%\Desktop\玄钥.lnk"
        }
    }
    #[cfg(not(windows))]
    {
        "~/Desktop/keyvault.desktop"
    }
}

/// 启动时按配置自动补建缺失的桌面快捷方式（Windows 放后台线程避免阻塞启动）。
pub fn ensure_installed_async() {
    #[cfg(target_os = "linux")]
    {
        if !is_enabled() {
            let _ = set_enabled(true);
        }
    }
    #[cfg(windows)]
    {
        std::thread::spawn(|| {
            let _ = set_enabled(true);
        });
    }
}

/// 查询桌面快捷方式是否存在（仅 Linux 供 UI 首帧同步；Windows 严禁在 UI 帧调外部进程）。
#[cfg(target_os = "linux")]
pub fn is_enabled() -> bool {
    let Ok(home) = linux_home() else {
        return false;
    };
    desktop_dir_at(&home).join(DESKTOP_FILE).is_file()
}

/// 创建或移除桌面快捷方式（幂等）。
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let home = linux_home()?;
        let desktop = desktop_dir_at(&home);
        let exe = std::env::current_exe()
            .map_err(|e| format!("无法定位当前可执行文件：{e}"))?;
        set_enabled_at(&home, &desktop, &exe.to_string_lossy(), enabled)
    }
    #[cfg(windows)]
    {
        win_set_shortcut(enabled)
    }
}

#[cfg(target_os = "linux")]
fn linux_home() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "无法定位家目录（$HOME 未设置）".to_owned())
}

#[cfg(target_os = "linux")]
fn desktop_dir_at(home: &Path) -> PathBuf {
    let cfg_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    let user_dirs = cfg_home.join("user-dirs.dirs");
    if let Ok(content) = std::fs::read_to_string(user_dirs)
        && let Some(dir) = parse_xdg_desktop_dir(&content, home)
    {
        return dir;
    }
    for cand in ["Desktop", "桌面"] {
        let path = home.join(cand);
        if path.is_dir() {
            return path;
        }
    }
    home.join("Desktop")
}

#[cfg(target_os = "linux")]
fn parse_xdg_desktop_dir(content: &str, home: &Path) -> Option<PathBuf> {
    for raw in content.lines() {
        let line = raw.trim();
        let Some(rest) = line.strip_prefix("XDG_DESKTOP_DIR=") else {
            continue;
        };
        let unquoted = rest.trim().strip_prefix('"').and_then(|s| s.strip_suffix('"'))
            .unwrap_or(rest.trim())
            .trim();
        if unquoted.is_empty() {
            return None;
        }
        let home_s = home.to_string_lossy();
        let expanded = if unquoted == "$HOME" {
            home_s.into_owned()
        } else if let Some(tail) = unquoted.strip_prefix("$HOME/") {
            return Some(home.join(tail));
        } else if let Some(tail) = unquoted.strip_prefix("${HOME}/") {
            return Some(home.join(tail));
        } else {
            unquoted.to_owned()
        };
        let path = PathBuf::from(expanded);
        return if path.is_absolute() { Some(path) } else { None };
    }
    None
}

#[cfg(target_os = "linux")]
fn desktop_shortcut_content(exe: &str) -> Result<String, String> {
    if exe.chars().any(|c| c == '\r' || c == '\n') {
        return Err("可执行路径含换行符，拒绝写入桌面快捷方式".to_owned());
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
         Name[zh_CN]=玄钥\n\
         Name[zh]=玄钥\n\
         Comment=Local encrypted password vault\n\
         Comment[zh_CN]=本地加密密码保险库\n\
         Exec={exec}\n\
         Icon=keyvault\n\
         Terminal=false\n\
         Categories=Utility;Security;\n\
         StartupWMClass=keyvault\n"
    ))
}

#[cfg(target_os = "linux")]
fn set_enabled_at(home: &Path, desktop_dir: &Path, exe: &str, enabled: bool) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let desktop_file = desktop_dir.join(DESKTOP_FILE);
    if !enabled {
        // 仅移除桌面文件，保留 ~/.local/share/applications/keyvault.desktop 以免破坏 Wayland Portal 热键。
        if desktop_file.exists() {
            std::fs::remove_file(&desktop_file)
                .map_err(|e| format!("移除桌面快捷方式失败：{e}"))?;
        }
        return Ok(());
    }

    let content = desktop_shortcut_content(exe)?;
    let icon_path = home.join(".local/share/icons/hicolor/512x512/apps/keyvault.png");
    if let Some(parent) = icon_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建图标目录失败：{e}"))?;
    }
    std::fs::write(&icon_path, ICON_512_PNG).map_err(|e| format!("写入应用图标失败：{e}"))?;
    std::fs::set_permissions(&icon_path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("设置图标权限失败：{e}"))?;

    let app_file = home.join(".local/share/applications").join(DESKTOP_FILE);
    if let Some(parent) = app_file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建应用菜单目录失败：{e}"))?;
    }
    std::fs::write(&app_file, &content).map_err(|e| format!("写入菜单快捷方式失败：{e}"))?;
    std::fs::set_permissions(&app_file, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("设置菜单快捷方式权限失败：{e}"))?;

    std::fs::create_dir_all(desktop_dir).map_err(|e| format!("创建桌面目录失败：{e}"))?;
    std::fs::write(&desktop_file, &content).map_err(|e| format!("写入桌面快捷方式失败：{e}"))?;
    std::fs::set_permissions(&desktop_file, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置桌面快捷方式权限失败：{e}"))?;
    Ok(())
}

#[cfg(windows)]
fn win_set_shortcut(enabled: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let ps = std::env::var_os("WINDIR")
        .map(|w| std::path::PathBuf::from(w).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .unwrap_or_else(|| std::path::PathBuf::from("powershell.exe"));

    if !enabled {
        let script = "\
            $d=[Environment]::GetFolderPath('Desktop'); \
            foreach($n in '玄钥.lnk','KeyVault.lnk'){ \
              $p=Join-Path $d $n; \
              if(Test-Path -LiteralPath $p){Remove-Item -LiteralPath $p -Force} \
            }";
        let st = Command::new(ps)
            .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("启动 powershell.exe 失败：{e}"))?;
        return if st.success() { Ok(()) } else { Err("移除桌面快捷方式失败".to_owned()) };
    }

    let exe = std::env::current_exe().map_err(|e| format!("无法定位当前可执行文件：{e}"))?;
    let name = if crate::i18n::is_en() { "KeyVault.lnk" } else { "玄钥.lnk" };
    let script = "\
        $d=[Environment]::GetFolderPath('Desktop'); \
        foreach($n in '玄钥.lnk','KeyVault.lnk'){ \
          $old=Join-Path $d $n; \
          if($n -ne $env:KV_LNK_NAME -and (Test-Path -LiteralPath $old)){Remove-Item -LiteralPath $old -Force} \
        }; \
        $w=New-Object -ComObject WScript.Shell; \
        $s=$w.CreateShortcut((Join-Path $d $env:KV_LNK_NAME)); \
        $s.TargetPath=$env:KV_LNK_EXE; \
        $s.WorkingDirectory=(Split-Path -Parent $env:KV_LNK_EXE); \
        $s.IconLocation=($env:KV_LNK_EXE + ',0'); \
        $s.Save()";
    let st = Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
        .env("KV_LNK_EXE", exe)
        .env("KV_LNK_NAME", name)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("启动 powershell.exe 失败：{e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err("创建桌面快捷方式失败".to_owned())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn parses_xdg_desktop_dir_variants() {
        let home = Path::new("/home/demo");
        assert_eq!(
            parse_xdg_desktop_dir("XDG_DESKTOP_DIR=\"$HOME/桌面\"\n", home),
            Some(PathBuf::from("/home/demo/桌面"))
        );
        assert_eq!(
            parse_xdg_desktop_dir("XDG_DESKTOP_DIR=\"${HOME}/My Desktop\"", home),
            Some(PathBuf::from("/home/demo/My Desktop"))
        );
        assert_eq!(
            parse_xdg_desktop_dir("XDG_DOWNLOAD_DIR=\"$HOME/Downloads\"", home),
            None
        );
    }

    #[test]
    fn linux_shortcut_roundtrip_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path();
        let desktop = home.join("桌面");

        assert!(desktop_shortcut_content("/bin/x\nName=Evil").is_err());
        set_enabled_at(home, &desktop, "/opt/My Apps/keyvault-app", true).expect("create");
        let dfile = desktop.join(DESKTOP_FILE);
        let afile = home.join(".local/share/applications").join(DESKTOP_FILE);
        let ifile = home.join(".local/share/icons/hicolor/512x512/apps/keyvault.png");
        assert_eq!(std::fs::metadata(&dfile).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(std::fs::metadata(&afile).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(ifile.is_file());
        let txt = std::fs::read_to_string(&dfile).unwrap();
        assert!(txt.contains("Name[zh_CN]=玄钥\n"));
        assert!(txt.contains("Exec=\"/opt/My Apps/keyvault-app\"\n"));

        set_enabled_at(home, &desktop, "/opt/My Apps/keyvault-app", false).expect("remove");
        assert!(!dfile.exists());
        assert!(afile.is_file(), "关闭桌面快捷方式应保留 applications 条目以保护 Portal 热键");
    }
}

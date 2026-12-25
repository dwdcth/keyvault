//! `browser-host` 子命令：Native Messaging 清单 install / uninstall / status。
//!
//! 直接复用 `keyvault-browser-bridge::manifest`；host 二进制定位 = 当前可执行
//! 文件同目录的 `keyvault-browser-host`（与 app 设置页一致）。HOME 用真实环境
//! （命令语义就是装到用户目录；测试把 home 目录作为参数注入 tempdir）。

use std::path::{Path, PathBuf};

use keyvault_browser_bridge::manifest::{self, ALL_KINDS, BrowserKind};

use crate::ctx::CliError;
use crate::HostCmd;

/// dispatch `browser-host` 子命令，返回待打印文本。
pub fn dispatch(cmd: &HostCmd) -> Result<String, CliError> {
    let home = home_dir();
    match cmd {
        HostCmd::Install => install(&home),
        HostCmd::Uninstall => uninstall(&home),
        HostCmd::Status => Ok(status(&home)),
    }
}

/// 用户主目录（浏览器清单目录的基）。
fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// 逐浏览器报告清单安装状态。
pub fn status(home: &Path) -> String {
    let mut out = String::new();
    for kind in ALL_KINDS {
        let path = manifest::manifest_path(kind, home);
        out.push_str(&format!(
            "{}：{}（{}）\n",
            kind_name(kind),
            if path.exists() { "已安装" } else { "未安装" },
            path.display()
        ));
    }
    out
}

/// 安装全部浏览器清单（host 二进制 = 本命令同目录的 keyvault-browser-host）。
fn install(home: &Path) -> Result<String, CliError> {
    let exe = host_exe_path().ok_or_else(|| {
        CliError::Message("找不到宿主二进制：keyvault-browser-host 需与本命令同目录".into())
    })?;
    install_at(home, &exe)
}

/// host 二进制路径（不存在 → None）。
fn host_exe_path() -> Option<PathBuf> {
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let exe = dir.join("keyvault-browser-host");
    exe.is_file().then_some(exe)
}

/// 在指定 home 目录安装全部清单（exe 显式注入，供测试）。
pub fn install_at(home: &Path, exe: &Path) -> Result<String, CliError> {
    let mut out = String::new();
    let mut installed = 0_usize;
    let mut failed = 0_usize;
    for kind in ALL_KINDS {
        match manifest::install_manifest(kind, home, &exe.to_string_lossy()) {
            Ok(path) => {
                installed += 1;
                out.push_str(&format!("{}：已安装 → {}\n", kind_name(kind), path.display()));
            }
            Err(e) => {
                failed += 1;
                out.push_str(&format!("{}：安装失败（{e}）\n", kind_name(kind)));
            }
        }
    }
    if installed == 0 {
        return Err(CliError::Message(format!(
            "所有浏览器的清单安装均失败（{failed} 处），请检查主目录权限"
        )));
    }
    Ok(out)
}

/// 卸载全部清单（无清单可删时如实报错，不报成功）。
pub fn uninstall(home: &Path) -> Result<String, CliError> {
    let mut out = String::new();
    let mut removed = 0_usize;
    for kind in ALL_KINDS {
        match manifest::uninstall_manifest(kind, home) {
            Ok(true) => {
                removed += 1;
                out.push_str(&format!("{}：已卸载\n", kind_name(kind)));
            }
            Ok(false) => out.push_str(&format!("{}：未安装（无清单）\n", kind_name(kind))),
            Err(e) => out.push_str(&format!("{}：卸载失败（{e}）\n", kind_name(kind))),
        }
    }
    if removed == 0 {
        return Err(CliError::Message(
            "没有任何清单被卸载（均未安装或全部失败）".into(),
        ));
    }
    Ok(out)
}

/// 浏览器中文名。
const fn kind_name(kind: BrowserKind) -> &'static str {
    match kind {
        BrowserKind::Chrome => "Chrome",
        BrowserKind::Chromium => "Chromium",
        BrowserKind::Edge => "Edge",
        BrowserKind::Brave => "Brave",
        BrowserKind::Firefox => "Firefox",
    }
}

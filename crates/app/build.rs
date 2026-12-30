//! Windows 资源嵌入脚本（零额外 crate）：仅在目标 OS 为 `windows` 时将
//! `assets/icons/keyvault.ico` 编译并链接进 `keyvault-app.exe` 的 `.rsrc` 段。
//!
//! 编译器选择遵循 Zig-First：`zig rc` → `x86_64-w64-mingw32-windres` → `windres` → `rc.exe`。

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let icon_path = manifest_dir
        .join("../../assets/icons/keyvault.ico")
        .canonicalize()
        .expect("未找到 Windows 应用图标 assets/icons/keyvault.ico");
    println!("cargo:rerun-if-changed={}", icon_path.display());

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("keyvault.rc");
    let res_path = out_dir.join("keyvault.res");

    // Windows rc 语法统一用正斜杠，并去除 verbatim `\\?\` 前缀。
    let icon_rc = icon_path
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/");
    fs::write(&rc_path, format!("1 ICON \"{icon_rc}\"\n")).expect("写入 keyvault.rc 失败");

    let compiled = try_zig_rc(&rc_path, &res_path)
        || try_windres("x86_64-w64-mingw32-windres", &rc_path, &res_path)
        || try_windres("windres", &rc_path, &res_path)
        || try_msvc_rc(&rc_path, &res_path);

    if !compiled {
        panic!("未找到可用的 Windows 资源编译器（zig rc / windres / rc.exe），无法嵌入 keyvault.ico");
    }

    println!("cargo:rustc-link-arg-bin=keyvault-app={}", res_path.display());
}

fn try_zig_rc(rc_path: &PathBuf, res_path: &PathBuf) -> bool {
    Command::new("zig")
        .arg("rc")
        .arg("/fo")
        .arg(res_path)
        .arg("--")
        .arg(rc_path)
        .status()
        .is_ok_and(|s| s.success())
}

fn try_windres(bin: &str, rc_path: &PathBuf, res_path: &PathBuf) -> bool {
    Command::new(bin)
        .arg("-i")
        .arg(rc_path)
        .arg("-O")
        .arg("coff")
        .arg("-o")
        .arg(res_path)
        .status()
        .is_ok_and(|s| s.success())
}

fn try_msvc_rc(rc_path: &PathBuf, res_path: &PathBuf) -> bool {
    Command::new("rc.exe")
        .arg("/fo")
        .arg(res_path)
        .arg(rc_path)
        .status()
        .is_ok_and(|s| s.success())
}

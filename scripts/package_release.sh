#!/usr/bin/env bash
# KeyVault 统一跨平台发布审计与打包脚本
# 用法：bash scripts/package_release.sh <target_id> <tag_or_version>
#   target_id: linux-x86_64 | windows-x86_64 | macos-arm64 | macos-x86_64
#   tag_or_version: 例如 v1.0.0（用于归档命名与 macOS Info.plist 版本号）

set -euo pipefail

if [ $# -ne 2 ]; then
  echo "用法：bash $0 <linux-x86_64|windows-x86_64|macos-arm64|macos-x86_64> <tag_or_version>" >&2
  exit 1
fi

TARGET_ID="$1"
REF_TAG="$2"
PLAIN_VER="${REF_TAG#v}"
if [[ ! "$PLAIN_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*$ ]]; then
  echo "错误：版本号格式非法：$REF_TAG" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
AUDITOR="$REPO_ROOT/scripts/cross/audit_binary.py"
MAX_GLIBC="${LINUX_GLIBC:-2.35}"
MACOS_MIN="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

mkdir -p "$DIST_DIR"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

BINS=(keyvault-app keyvault-browser-host keyvaultd keyvault-cli)
PKG_NAME="keyvault-${REF_TAG}-${TARGET_ID}"

audit_mac_local_auth() {
  local app_bin="$1"
  python3 - "$app_bin" <<'PY'
import struct, sys

path = sys.argv[1]
with open(path, "rb") as f:
    data = f.read()
magic = struct.unpack_from("<I", data, 0)[0]
if magic != 0xFEEDFACF:
    raise SystemExit(f"错误：{path} 不是 64 位小端 Mach-O（magic=0x{magic:x}）")
_cpu, _sub, _ft, ncmds, _sz, _flags, _res = struct.unpack_from("<IIIIIII", data, 4)
off = 32
dylib_cmds = {0xC, 0x80000018, 0x8000001F, 0x80000023}
found = False
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack_from("<II", data, off)
    if cmd in dylib_cmds:
        name_off = struct.unpack_from("<I", data, off + 8)[0]
        end = data.find(b"\x00", off + name_off, off + cmdsize)
        if end == -1:
            end = off + cmdsize
        name = data[off + name_off:end].decode("utf-8", errors="replace")
        if "LocalAuthentication.framework" in name:
            found = True
            break
    off += cmdsize
if not found:
    raise SystemExit(f"错误：{path} 未链接 LocalAuthentication.framework")
print("OK [macos]: LocalAuthentication.framework linked")
PY
}

package_linux() {
  local bin_dir="$REPO_ROOT/target/x86_64-unknown-linux-gnu/release"
  local pkg_dir="$STAGE/$PKG_NAME"
  local forbidden='webkit2gtk|libgtk|libssl|gpgme|libdbus-|libusb-'
  mkdir -p "$pkg_dir"

  echo "=== [linux-x86_64] 便携性与动态库审计 ==="
  for bin in "${BINS[@]}"; do
    local src="$bin_dir/$bin"
    if [ ! -x "$src" ]; then
      echo "错误：缺少构建产物 $src" >&2
      exit 1
    fi
    python3 "$AUDITOR" linux "$src" --max-glibc "$MAX_GLIBC" --arch x86_64
    ldd "$src" > "$STAGE/ldd-${bin}.txt" 2>&1
    if grep -E "$forbidden" "$STAGE/ldd-${bin}.txt"; then
      echo "错误：$bin 命中禁用动态库（$forbidden）" >&2
      exit 1
    fi
    cp "$src" "$pkg_dir/$bin"
    chmod 755 "$pkg_dir/$bin"
  done

  cp "$REPO_ROOT/assets/icons/keyvault-512.png" "$pkg_dir/keyvault-512.png"
  cat > "$pkg_dir/keyvault.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=KeyVault
Name[zh_CN]=玄钥
Name[zh]=玄钥
Comment=Local encrypted password vault
Comment[zh_CN]=本地加密密码保险库
Exec=keyvault-app
Icon=keyvault
Terminal=false
Categories=Utility;Security;
StartupWMClass=keyvault
EOF
  cat > "$pkg_dir/README-Linux.txt" <<EOF
玄钥 KeyVault ${REF_TAG} (Linux x86_64, GLIBC >= ${MAX_GLIBC})

包含 4 个可执行文件：
  - keyvault-app          桌面主程序（纯 CPU 渲染，零 WebKitGTK / GTK / OpenSSL）
  - keyvault-browser-host 浏览器 Native Messaging 宿主
  - keyvaultd             后台常驻守护服务
  - keyvault-cli          命令行与 MCP Server

可选桌面集成：
  1. 将 4 个可执行文件放到 ~/.local/bin 或 /usr/local/bin；
  2. 将 keyvault-512.png 复制为 ~/.local/share/icons/hicolor/512x512/apps/keyvault.png；
  3. 将 keyvault.desktop 复制到 ~/.local/share/applications/keyvault.desktop（Wayland 全局热键 Portal 依赖）。
EOF

  local out="$DIST_DIR/${PKG_NAME}.tar.gz"
  rm -f "$out"
  tar -C "$STAGE" -czf "$out" "$PKG_NAME"
  echo "=== 完成：$out ==="
}

package_windows() {
  local bin_dir="$REPO_ROOT/target/x86_64-pc-windows-gnu/release"
  local pkg_dir="$STAGE/$PKG_NAME"
  mkdir -p "$pkg_dir"

  echo "=== [windows-x86_64] PE 便携性与图标资源审计 ==="
  for bin in "${BINS[@]}"; do
    local src="$bin_dir/${bin}.exe"
    if [ ! -f "$src" ]; then
      echo "错误：缺少构建产物 $src" >&2
      exit 1
    fi
    python3 "$AUDITOR" windows "$src"
    cp "$src" "$pkg_dir/${bin}.exe"
  done

  if ! objdump -h "$bin_dir/keyvault-app.exe" | grep -q '\.rsrc'; then
    echo "错误：keyvault-app.exe 缺少嵌入图标 .rsrc 资源段" >&2
    exit 1
  fi
  echo "OK [windows]: keyvault-app.exe contains .rsrc icon section"

  cat > "$pkg_dir/README-Windows.txt" <<EOF
玄钥 KeyVault ${REF_TAG} (Windows x86_64)

解压后直接运行 keyvault-app.exe 即可（零额外 MinGW / MSVC 运行时 DLL 依赖）。
包含 4 个可执行文件：
  - keyvault-app.exe          桌面主程序
  - keyvault-browser-host.exe 浏览器 Native Messaging 宿主
  - keyvaultd.exe             后台常驻守护服务
  - keyvault-cli.exe          命令行与 MCP Server
EOF

  local out="$DIST_DIR/${PKG_NAME}.zip"
  rm -f "$out"
  if command -v zip >/dev/null 2>&1; then
    (cd "$STAGE" && zip -q -r "$out" "$PKG_NAME")
  else
    python3 - "$STAGE" "$PKG_NAME" "$out" <<'PY'
import os, sys, zipfile
stage, pkg_name, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
root = os.path.join(stage, pkg_name)
with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, stage)
            zf.write(full, rel)
PY
  fi
  echo "=== 完成：$out ==="
}

package_macos() {
  local triple="$1"
  local mac_arch="$2"
  local bin_dir="$REPO_ROOT/target/${triple}/release"
  local pkg_dir="$STAGE/$PKG_NAME"
  local app_dir="$pkg_dir/KeyVault.app"
  local macos_dir="$app_dir/Contents/MacOS"
  local res_dir="$app_dir/Contents/Resources"
  local icon_src="$REPO_ROOT/assets/icons/AppIcon.icns"
  mkdir -p "$macos_dir" "$res_dir" \
    "$res_dir/zh-Hans.lproj" "$res_dir/zh_CN.lproj" "$res_dir/en.lproj"

  echo "=== [${TARGET_ID}] Mach-O 便携性审计 ==="
  for bin in "${BINS[@]}"; do
    local src="$bin_dir/$bin"
    if [ ! -x "$src" ]; then
      echo "错误：缺少构建产物 $src" >&2
      exit 1
    fi
    python3 "$AUDITOR" macos "$src" --arch "$mac_arch"
    cp "$src" "$macos_dir/$bin"
    chmod 755 "$macos_dir/$bin"
  done
  audit_mac_local_auth "$macos_dir/keyvault-app"

  if [ ! -f "$icon_src" ]; then
    echo "错误：未找到应用图标 $icon_src" >&2
    exit 1
  fi
  cp "$icon_src" "$res_dir/AppIcon.icns"
  printf 'APPL????' > "$app_dir/Contents/PkgInfo"

  cat > "$app_dir/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>KeyVault</string>
    <key>CFBundleDisplayName</key>
    <string>KeyVault</string>
    <key>LSHasLocalizedDisplayName</key>
    <true/>
    <key>CFBundleLocalizations</key>
    <array>
        <string>zh_CN</string>
        <string>zh-Hans</string>
        <string>en</string>
    </array>
    <key>CFBundleIdentifier</key>
    <string>io.github.dwdcth.keyvault</string>
    <key>CFBundleVersion</key>
    <string>${PLAIN_VER}</string>
    <key>CFBundleShortVersionString</key>
    <string>${PLAIN_VER}</string>
    <key>CFBundleExecutable</key>
    <string>keyvault-app</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MACOS_MIN}</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSFaceIDUsageDescription</key>
    <string>玄钥（KeyVault）使用生物识别（Touch ID）安全解锁本地密码库。</string>
</dict>
</plist>
EOF

  for lproj in zh-Hans.lproj zh_CN.lproj; do
    cat > "$res_dir/$lproj/InfoPlist.strings" <<'EOF'
"CFBundleDisplayName" = "玄钥";
"CFBundleName" = "玄钥";
EOF
  done
  cat > "$res_dir/en.lproj/InfoPlist.strings" <<'EOF'
"CFBundleDisplayName" = "KeyVault";
"CFBundleName" = "KeyVault";
EOF

  cat > "$pkg_dir/README-macOS.txt" <<EOF
玄钥 KeyVault ${REF_TAG} (macOS ${mac_arch})

1. 将 KeyVault.app 拖入「应用程序」目录（中文系统下自动显示为「玄钥」）；
2. 本包未做 Apple Developer 公证，首次启动如遇 Gatekeeper 提示可执行：
   xattr -dr com.apple.quarantine /Applications/KeyVault.app
3. 全部 4 个可执行文件均位于 KeyVault.app/Contents/MacOS/：
   - keyvault-app          桌面主程序
   - keyvault-browser-host 浏览器 Native Messaging 宿主（扩展清单路径指向此处）
   - keyvaultd             后台常驻守护服务
   - keyvault-cli          命令行与 MCP Server
EOF

  local out="$DIST_DIR/${PKG_NAME}.tar.gz"
  rm -f "$out"
  tar -C "$STAGE" -czf "$out" "$PKG_NAME"
  echo "=== 完成：$out ==="
}

case "$TARGET_ID" in
  linux-x86_64)   package_linux ;;
  windows-x86_64) package_windows ;;
  macos-arm64)    package_macos "aarch64-apple-darwin" "arm64" ;;
  macos-x86_64)   package_macos "x86_64-apple-darwin" "x86_64" ;;
  *)
    echo "错误：不支持的目标标识 $TARGET_ID" >&2
    exit 1
    ;;
esac

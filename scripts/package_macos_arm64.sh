#!/usr/bin/env bash
# KeyVault macOS ARM64 四合一打包脚本（仅构建并组装 App Bundle，不默认自动执行）。
# 产出：dist/keyvault-<version>-aarch64-apple-darwin/KeyVault.app
# 内置全部 4 个二进制于 Contents/MacOS/：
#   keyvault-app, keyvault-browser-host, keyvaultd, keyvault-cli

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_VERSION="$(sed -n '/^\[workspace\.package\]/,/^\[/{s/^version = "\([^"]*\)".*/\1/p;}' "$REPO_ROOT/Cargo.toml" | head -n 1)"
VERSION="${KEYVAULT_VERSION:-${DEFAULT_VERSION:-1.0.0}}"
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+-]*$ ]]; then
  echo "错误：KEYVAULT_VERSION 格式非法：$VERSION" >&2
  exit 1
fi
TARGET="aarch64-apple-darwin"
TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.101.0}"
SDK="${SDKROOT:-/home/banshan/.cache/jiyi-cross/MacOSX14.5.sdk}"
DEFAULT_JOBS=$(( $(nproc) / 2 ))
if [ "$DEFAULT_JOBS" -lt 1 ]; then
  DEFAULT_JOBS=1
fi
JOBS="${BUILD_JOBS:-$DEFAULT_JOBS}"
if [[ ! "$JOBS" =~ ^[0-9]+$ ]] || [ "$JOBS" -lt 1 ]; then
  echo "错误：BUILD_JOBS 必须是正整数：$JOBS" >&2
  exit 1
fi

OUT_ROOT="${OUT_DIR:-$REPO_ROOT/dist/keyvault-${VERSION}-${TARGET}}"
APP_DIR="$OUT_ROOT/KeyVault.app"
MACOS_DIR="$APP_DIR/Contents/MacOS"
RES_DIR="$APP_DIR/Contents/Resources"
ICON_SRC="$REPO_ROOT/assets/icons/AppIcon.icns"

if [ ! -d "$SDK/System/Library/Frameworks" ]; then
  echo "错误：未找到 macOS SDK：$SDK（可通过 SDKROOT 环境变量指定）" >&2
  exit 1
fi
if [ ! -f "$ICON_SRC" ]; then
  echo "错误：未找到应用图标：$ICON_SRC" >&2
  exit 1
fi

export RUSTUP_TOOLCHAIN="$TOOLCHAIN"
export SDKROOT="$SDK"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"
export CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS="-C link-arg=-F${SDK}/System/Library/Frameworks -C link-arg=-L${SDK}/usr/lib -C link-arg=-Wl,-dead_strip_dylibs"

echo "=== 构建 ${TARGET} (release, Rust ${TOOLCHAIN}, -j ${JOBS}) ==="
cd "$REPO_ROOT"
nice -n 10 cargo zigbuild --release --workspace --target "$TARGET" -j "$JOBS" \
  --bin keyvault-app \
  --bin keyvault-browser-host \
  --bin keyvaultd \
  --bin keyvault-cli

echo "=== 组装 KeyVault.app ==="
rm -rf "$APP_DIR"
trap 'rm -rf "$APP_DIR"' ERR
mkdir -p "$MACOS_DIR" "$RES_DIR"

BINS=(keyvault-app keyvault-browser-host keyvaultd keyvault-cli)
for bin in "${BINS[@]}"; do
  src="$REPO_ROOT/target/${TARGET}/release/${bin}"
  if [ ! -x "$src" ]; then
    echo "错误：缺少构建产物 $src" >&2
    exit 1
  fi
  cp "$src" "$MACOS_DIR/$bin"
  chmod 755 "$MACOS_DIR/$bin"
done

cp "$ICON_SRC" "$RES_DIR/AppIcon.icns"

cat > "$APP_DIR/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>KeyVault</string>
    <key>CFBundleDisplayName</key>
    <string>KeyVault</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.dwdcth.keyvault</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleExecutable</key>
    <string>keyvault-app</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MACOSX_DEPLOYMENT_TARGET}</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSFaceIDUsageDescription</key>
    <string>KeyVault 使用生物识别（Touch ID）安全解锁本地密码库。</string>
</dict>
</plist>
EOF

cat > "$OUT_ROOT/README-macOS.txt" <<EOF
KeyVault ${VERSION} (macOS ARM64)

1. 将 KeyVault.app 拖入「应用程序」目录；
2. 本包未做 Apple Developer 公证，首次启动如遇 Gatekeeper 提示可执行：
   xattr -dr com.apple.quarantine /Applications/KeyVault.app
3. 全部 4 个可执行文件均位于 KeyVault.app/Contents/MacOS/：
   - keyvault-app          桌面主程序
   - keyvault-browser-host 浏览器 Native Messaging 宿主页（扩展清单路径指向此处）
   - keyvaultd             后台常驻守护服务
   - keyvault-cli          命令行与 MCP Server
EOF

echo "=== Mach-O 可移植性审计 ==="
python3 - "$MACOS_DIR" <<'PY'
import os, struct, sys
from collections import Counter

macos_dir = sys.argv[1]
bins = ["keyvault-app", "keyvault-browser-host", "keyvaultd", "keyvault-cli"]
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023

def read_dylibs(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0xFEEDFACF:
        raise SystemExit(f"错误：{path} 不是 64 位小端 Mach-O（magic=0x{magic:x}）")
    _cputype, _cpusub, _filetype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<IIIIIII", data, 4)
    off = 32
    dylibs = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB):
            name_off = struct.unpack_from("<I", data, off + 8)[0]
            end = data.find(b"\x00", off + name_off, off + cmdsize)
            if end == -1:
                end = off + cmdsize
            dylibs.append(data[off + name_off:end].decode("utf-8", errors="replace"))
        off += cmdsize
    return dylibs

errors = 0
for name in bins:
    path = os.path.join(macos_dir, name)
    dylibs = read_dylibs(path)
    dups = [d for d, c in Counter(dylibs).items() if c > 1]
    bad = [d for d in dylibs if d.startswith("/usr/local/") or d.startswith("/opt/homebrew/")]
    print(f"[{name}] dylibs={len(dylibs)} dups={len(dups)} leaks={len(bad)}")
    if dups:
        print(f"  重复动态库: {dups}", file=sys.stderr)
        errors += 1
    if bad:
        print(f"  非便携路径泄漏: {bad}", file=sys.stderr)
        errors += 1
    if name == "keyvault-app":
        has_la = any("LocalAuthentication.framework" in d for d in dylibs)
        print(f"  LocalAuthentication.framework linked: {has_la}")
        if not has_la:
            print("  错误：keyvault-app 未链接 LocalAuthentication.framework", file=sys.stderr)
            errors += 1

if errors:
    raise SystemExit(1)
print("OK：全部 4 个 Mach-O 二进制通过可移植性审计。")
PY

trap - ERR
echo "=== 完成：$APP_DIR ==="

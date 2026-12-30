# 玄钥（KeyVault）

> **独立 Clean-Rust 跨平台密码管理器**：纯 CPU 软件渲染桌面端 + 三端原生自动输入（Auto-Type，含 Wayland Portal）与 KeePassXC-Browser 浏览器自动填充 / Passkeys + 低内存无头常驻守护 + CLI / MCP Server + 局域网 HTTPS 共享。
> Rust（edition 2024，工具链 `1.101.0`）· `cpui 0.4.3` 纯软件渲染 · `rustls` TLS · 纯 Rust `rPGP`——**零 WebKitGTK / GTK / OpenSSL / gpgme / libdbus / libusb 动态依赖**。
>
> **中文显示名**：简体中文界面、macOS `.app`（`.lproj/InfoPlist.strings` 本地化）、Linux `.desktop`（`Name[zh_CN]`）与 Windows 桌面快捷方式统一显示为 **玄钥**；英文模式以及内部 `APP_ID`、可执行文件名、`.kvlt` / `.kvres` 文件后缀与 `KeyVault.app` 目录名均保持 `KeyVault` / `keyvault` 不变。
>
> **预编译下载**：前往 [GitHub Releases](https://github.com/dwdcth/keyvault/releases) 获取最新 4 平台安装包（`linux-x86_64` / `windows-x86_64` / `macos-arm64` / `macos-x86_64`）与 `SHA256SUMS.txt`。

## 1. 项目定位

一个 **9-crate Cargo workspace**，产出 **4 个二进制**：

| 二进制 | 形态 | 用途 |
|---|---|---|
| `keyvault-app` | 桌面 GUI（`cpui 0.4.3`，纯 CPU 软件渲染） | 主工作台；亦可作 `keyvaultd` 薄客户端与 `--prompt` 审批窗 |
| `keyvaultd` | 无 UI 低内存常驻守护（实测稳态 Pss 3.3 MB） | 关闭 GUI 后持续提供浏览器桥接、SSH Agent、定时备份、云同步与 LAN 共享 |
| `keyvault-cli` | 命令行 + MCP stdio server | 脚本化与 Agent 化访问（默认只读脱敏策略） |
| `keyvault-browser-host` | 独立 Native Messaging 宿主 | 浏览器扩展 ↔ 桥接服务的双向帧转发进程 |

> 玄钥（KeyVault）已完成早期互操作与核心能力构建，现采用**独立产品路线与自主版本节奏**（见 [UPSTREAM_BASELINE.md](UPSTREAM_BASELINE.md)）。代码为 Clean-Room 净室实现，仅参考公开协议规范与 API 文档。

## 2. 自动填充与原生自动输入（Auto-Type）

### 浏览器自动填充（KeePassXC-Browser `2.7.10`）
- **多浏览器直连**：兼容 Chrome / Chromium / Edge / Brave / Firefox / Vivaldi 官方扩展，`crypto_box` 会话加密、nonce 防重放、Flatpak Socket 回退与 Windows 命名管道。
- **完整交互能力**：登录凭据自动填充与更新、TOTP 填充、生成密码、分组查询与创建、浏览器侧锁定/重新打开数据库唤窗、Passkeys（ES256 / EdDSA 软件凭据与桌面审批弹窗）。
- **共存保护**：安装 Native Messaging 清单前自动备份既有非 KeyVault 清单（如原版 KeePassXC），重复安装不冲掉备份，卸载时自动恢复原版清单且绝不误删外部接管的清单。

### 跨平台原生自动输入（Auto-Type）
- **macOS**：`CGEvent` Unicode 原生键入（`.privateState`）+ `AXUIElement` 窗口捕获与聚焦回切 + 辅助功能权限检测引导。
- **Windows**：Win32 `SendInput` + UIPI 提权检查 + UTF-16 代理对原子发送 + 扩展键支持。
- **Linux**：
  - **Wayland 原生**：纯 Rust `zbus` 调用 XDG Desktop Portal `org.freedesktop.portal.RemoteDesktop`（零 `libdbus`），支持持久 `restore_token` 免重复弹窗（设置页可一键授权/重置）+ Hyprland / Sway / Niri Unix Socket IPC 窗口捕获、回切与焦点校验，附 `ydotool` / `wtype` 自动回退；
  - **X11 原生**：运行时 `dlopen` `libX11.so.6` / `libXtst.so.6`（零链接期依赖），支持 RAII 临时键位恢复（无可用空键位时 fail-closed 中止），附 `xdotool` 自动回退。
- **安全护栏**：
  - 物理修饰键松开等待（X11/macOS/Windows 轮询 1.5s 上限；Wayland 协议无全局修饰键查询，改用无条件可中断 settle 延时）；
  - 逐键 / 逐块实时校验前台窗口焦点（切窗或已知合成器 IPC 失败重试后 fail-closed 立即中止）；
  - 原子 `CANCEL_EPOCH` 可中断取消（含 `{DELAY}` 分段睡眠与锁库立即中断）；
  - Portal `Request::Response` 信号 60s 超时 + 取消轮询 + RAII `SessionGuard` 关闭会话；
  - 未展开占位符模板确认弹窗（仅展示模板不展示明文密码，60s TTL 到期自动关闭）。
- **占位符与窗口规则**：支持 `{USERNAME}` / `{PASSWORD}` / `{TOTP}` / `{S:<字段>}` / `{TITLE}` / `{URL}` / `{NOTES}` / `{CLEARFIELD}` / `{DELAY=<ms>}` 与导航键，支持窗口标题通配符关联规则并与 KDBX4 `<AutoType>` 双向往返。

## 3. 其余核心能力总览

### 保险库与加密（`.kvlt` + `.kvres`）
- **文件格式与耐久写盘**：`KVLT` v2 文件头（兼容读 v1），Argon2id 派生密钥（档位可调并支持重加密）+ XChaCha20-Poly1305 / AES-256-GCM 整体 AEAD 加密；强刷盘（macOS `F_FULLFSYNC` / Linux 父目录 `fsync`）+ 最多 3 份滚动备份；`disk_sha256` 外部修改冲突检测（`0o600` 冲突备份并自动保留最新 5 份）；`config.toml`（含 Wayland Portal 授权令牌）全程 `0o600` 原子落盘并自动收紧旧文件权限；主密码 `ZeroizeOnDrop` 擦除。
- **数据模型**：多账户合并视图（Local / Bitwarden / KeePass `.kdbx`）、回收站（软删/恢复/彻底删除）、收藏、归档、文件夹树、标签胶囊、自定义字段（含全部 27 种 Bitwarden `LinkedIdType` 与旧版别名）、密码历史、二次验证（Reprompt）、过期日期、10 类条目类型（登录 / 支付卡 / 身份 / 笔记 / SSH 密钥 / 环境变量 / 银行账户 / 驾照 / 护照 / GPG 密钥）。
- **附件与图标（单文件加密资源库 `.kvres`）**：网站 Favicon、自定义/KDBX 图标与加密附件统一加密存放在与主库同级的单个 `<vault>.kvres` 虚拟文件系统文件中（由 `Vault.resource_key` 域分离密钥保护，改主密码无需重写大文件；支持追加写、崩溃回扫恢复与原子压缩；启动时自动无损迁移旧 `.kvlt.attachments/`、`custom_icons/`、`favicons/` 目录）。彻底删除条目/账户落盘后立即原子压缩物理抹除附件密文；网站图标优先顺序为：自定义/KDBX 图标 → `.kvres` 缓存 Favicon（兼容 Fake-IP 与显式代理，14 天 TTL）→ 32 品牌内置徽章 → 默认图标。
- **本地解锁与安全防护**：PIN 解锁、系统生物识别（Touch ID / Windows Hello）、系统密钥环快捷解锁、休眠/锁屏自动锁定、详情明文自动重新遮蔽（默认 30s 可配置）、剪贴板自动清空与保活、防截图（平台能力范围内）、冷启动 `.kvbak`/JSON 备份恢复、500 条脱敏日志缓冲与导出。

### 多后端同步与互操作
- **自有远端 `.kvlt` + `.kvres` 同步**：WebDAV（RFC 4918）、S3（AWS SigV4）与本地/云盘同步文件夹三后端均支持主库条目级 3-way 合并与冲突解决弹窗，并同步旁侧单文件加密资源库 `.kvres`（附件与图标：ETag 0 字节 `HEAD` 快路径、条目级无损合并、跨设备 `resource_key` 自动收敛与孤儿密文清理）；**Folder 后端已内置 CAS 防并发覆盖**（首次原子独占创建 + 写入前后双重 SHA-256 校验），WebDAV/S3 使用 `If-Match` / `412`。
- **Bitwarden / Vaultwarden（可选云后端）**：`prelogin` KDF 探测、2FA（4 种 provider）、`refresh_token` 自动续期与 401 重试、双向同步与冲突裁决、软删除/恢复/硬删、文件夹增删改、ES256 Passkey 写回、Sends（Text/File v2 与 Azure Blob SAS 直传）。
- **KeePass `.kdbx4` 双向同步**：支持密钥文件与仅密钥文件认证、历史密码/附件/自定义图标/Auto-Type 规则导入导出、锚点三方合并（`KdbxConflict`）以及 WebDAV/S3 远端同步。
- **多源导入与迁移**：1Password 8 `.1pux`（ZIP 含附件直写 `.kvres`，含 Zip Slip 与三级炸弹上限防护）、1Password（`.1pif` / CSV）、Bitwarden JSON、Chrome / Firefox CSV、Pass GPG 目录、CSV / JSON / `.kdbx` 与 `.kvbak` 加密备份。

### TOTP、搜索、体检、生成器与效率工具
- **专属二次验证码（TOTP）视图**：收藏置顶、宽屏分栏详情、可设解锁默认页；矢量环形倒计时预警（≤10s 橙 / ≤5s 红）；密码库表格内联验证码列；侧栏 2×2 快捷分类磁贴（全部 / 收藏 / 验证码 / 通行密钥）；纯 Rust 图片与剪贴板二维码识别导入（`rqrr` + `image`，含多码容错与深色截图反色二次识别）；`reprompt` 条目在卡片、表格、快速搜索与详情面板全表面严格遮蔽为 `••• •••`。
- **快速搜索与中文离线拼音检索**：`Ctrl+Alt+F` 悬浮快速搜索（支持 `user:` / `site:` / `password:` / `card:` / `-` 取反 / BM25 排序 / 匹配高亮），纯 Rust 中文离线拼音索引（全拼 / 简拼 / 多音字 / 中英混搜与长查询熔断）；全量 `zh-CN` / `en-US` 双语 i18n（1,829 条词典）。
- **撤销/重做**：有界 32 步单条目 Undo/Redo（聚焦输入框自动避让、锁库清空、撤销已同步新建条目自动标脏传播远端删除）。
- **Watchtower 安全体检**：14 项检查（弱密码 / 重复 / 未开 2FA / HTTP / 过期 / 重复条目 / 信息不全 / HIBP k-匿名在线泄露与 API Key 支持 / 2FA 与 Passkey 目录快照 / SSH 证书检查等）、量化健康分、忽略名单、未读徽标与持久化状态。
- **生成器与邮箱别名**：强密码 / 助记词（支持自定义词表导入）/ PIN / Ed25519 SSH 密钥对 / 邮箱别名（SimpleLogin、Addy.io、Firefox Relay、DuckDuckGo、Stalwart JMAP），加密持久化生成历史。
- **开发者工具箱**：纯 Rust SSH Agent（listen / Windows OpenSSH push 模式与签名审批）、纯 Rust OpenPGP 工具（`rPGP`）、PQC 工具箱、环境变量条目与 `.env` 导入导出及 `env run` 内存注入。
- **低内存守护与 LAN HTTPS**：`keyvaultd`（稳态 Pss 3.3 MB）托管桥接/SSH/自动备份/自动锁定/同步；LAN 共享采用 `axum` + `tokio-rustls` + 自签 TLS + 一次性配对码 + 短期 Token + 只读/隐藏导出权限控制。
- **桌面原生体验**：Wayland SNI 托盘、关闭窗口进托盘释放渲染缓存（macOS 同步隐藏 Dock 图标）、`⌘W` / `Alt+F4` 关窗进托盘快捷键、独立「开机自动启动」「静默启动（手动与自启均生效，默认关闭、`--show` 强制显窗、单实例二次点击唤窗）」「Linux / Windows 桌面快捷方式（macOS 自动隐藏）」开关、字号与字体族选择、明/暗双主题 + 6 套强调色 + 紧凑密度、表格双击打开编辑。

## 4. 协议互操作与已知边界

| 项目 | 当前边界说明 |
|---|---|
| **Bitwarden 云端附件** | 当前不支持 cipher 云端附件上传/下载（同步仅涵盖条目字段、自定义字段、历史密码、Passkey 与 Sends 附件）。 |
| **Bitwarden Collection UI / 未知字段** | 未建完整组织 Collection 管理 UI；未知未来子对象在 PUT 全量更新时需后续版本补齐整 DTO 透传。 |
| **KeePassXC-Browser 扩展** | 复用官方扩展，不自研扩展；暂未实现 `change-inner-encryption-key` 与 `database-locked` 主动推送，顶层 `errorCode` 仍为字符串回传（后续版本按实测兼容性加固）。 |
| **Safari WebExtension** | 暂不计划支持。 |
| **LAN HTTPS 共享** | 自签证书每次启动生成，无 mTLS 与证书指纹固定（TOFU）。 |
| **跨平台运行时验证** | Linux 宿主完成全量单测、集成测试与离屏视觉验收；macOS ARM64/x86_64 已完成 `cargo zigbuild` 交叉编译与 Mach-O `LC_CODE_SIGNATURE` 审计（ad-hoc 签名，未公证）；Windows 命名管道 / 注册表 / 生物识别 / `SendInput` 与 Wayland 真机授权弹窗需在实机环境进一步端到端验证。 |
| **硬件 YubiKey** | 保留抽象 trait 与 mock 测试，尚无真实 USB HID 硬件驱动链。 |

## 5. Workspace 结构（9 crates）

| crate（包名） | 类型 | 职责 |
|---|---|---|
| `crates/core`（`keyvault-core`） | 核心库 | 加密存储（`.kvlt`/`.kvres`/冲突备份）、数据模型、TOTP、生成器、Watchtower、搜索与拼音、导入导出（含 `.1pux`）、KDBX4、Bitwarden、远端同步（WebDAV/S3/Folder CAS）、附件、Passkeys、URL 规则、占位符、邮箱别名、词表 |
| `crates/app`（`keyvault-app`） | GUI bin | `cpui 0.4.3` 桌面工作台、三端原生 Auto-Type（含 Wayland Portal）、TOTP 视图与二维码导入、Undo/Redo、托盘/热键/休眠锁/自启/桌面快捷方式/生物识别、Favicon 缓存、日志缓冲、`keyvaultd` 薄客户端与 `--prompt` 审批窗 |
| `crates/browser-bridge`（`keyvault-browser-bridge`） | 协议库 | KeePassXC-Browser `2.7.10` 状态机、`crypto_box`、配对存储、Native Messaging 清单备份/恢复、Unix/Flatpak Socket 与 Windows 命名管道 |
| `crates/browser-host`（`keyvault-browser-host`） | 宿主 bin | Native Messaging stdin/stdout ↔ Socket/Pipe 双向转发与清单 CLI |
| `crates/ssh-agent`（`keyvault-ssh-agent`） | 协议库 | SSH Agent 监听/推送与可插拔签名审批 |
| `crates/gpg-tools`（`keyvault-gpg-tools`） | 工具库 | 纯 Rust OpenPGP（`rPGP`） |
| `crates/cli`（`keyvault-cli`） | CLI bin | 命令行接口 + MCP stdio server |
| `crates/lan-server`（`keyvault-lan-server`） | 服务库 | LAN HTTPS 自签 TLS + 内嵌 Web UI |
| `crates/daemon`（`keyvault-daemon` → `keyvaultd`） | 守护 bin/库 | 无头常驻服务与控制 IPC（`0600` + `SO_PEERCRED`） |

## 6. 构建、打包与验证门禁

仓库通过 `rust-toolchain.toml` 固定 Rust **`1.101.0`**。

```bash
# 本地发布构建（产出 target/release/{keyvault-app,keyvault-cli,keyvault-browser-host,keyvaultd}）
RUSTUP_TOOLCHAIN=1.101.0 cargo build --release --workspace

# macOS ARM64 四合一 KeyVault.app 原子打包（换新 inode 防 SMB/AMFI 旧缓存 + 本地化「玄钥」）与 Mach-O 审计
bash scripts/package_macos_arm64.sh
```

本地提交前推荐门禁（`.github/workflows/ci.yml` 按节省额度策略配置为**仅推送 `v*` Git tag 时触发**，全部 4 平台交叉编译均在 Linux Runner 上完成，生成 `SHA256SUMS.txt` 并发布 GitHub Release）：

```bash
# ① 单文件 ≤ 800 行（含测试）
find crates -name '*.rs' -exec wc -l {} + | grep -v ' total$' \
  | awk '$1 > 800 { print "FAIL: " $2 " (" $1 " lines)"; bad = 1 } END { if (bad) exit 1 }'

# ② 零警告静态检查
RUSTUP_TOOLCHAIN=1.101.0 cargo clippy --workspace --all-targets --locked -- -D warnings

# ③ 全量测试（modals_twofa::tests 单线程避免并发抖动）
RUSTUP_TOOLCHAIN=1.101.0 cargo test --workspace --exclude keyvault-app
RUSTUP_TOOLCHAIN=1.101.0 cargo test -p keyvault-app views::modals_twofa::tests -- --test-threads=1
RUSTUP_TOOLCHAIN=1.101.0 cargo test -p keyvault-app -- --skip views::modals_twofa::tests

# ④ Linux 动态库审计（命中禁链库即失败）
for bin in keyvault-app keyvault-cli keyvault-browser-host keyvaultd; do
  ldd "target/release/$bin" | grep -E 'webkit2gtk|libgtk|libssl|gpgme|libdbus-|libusb-' \
    && { echo "FAIL: $bin 引入禁用动态库"; exit 1; }
  echo "OK: $bin"
done
```

### 常用运行与数据位置

```bash
./target/release/keyvault-app                     # 桌面主程序（启用静默启动时可用 --show 强制显窗）
./target/release/keyvault-app --background        # 静默驻留托盘启动
./target/release/keyvault-app --prompt <id>       # keyvaultd 审批弹窗
./target/release/keyvault-browser-host --status   # 查看 Native Messaging 清单状态
./target/release/keyvault-cli --help              # CLI / MCP 子命令帮助
./target/release/keyvaultd --version              # 守护服务
```

- 保险库与资源库（双文件结构）：`${XDG_DATA_HOME:-~/.local/share}/keyvault/vault.kvlt`（Windows：`%APPDATA%\keyvault\vault.kvlt`）+ 3 份轮换备份 + 冲突备份（最多 5 份），以及同级加密资源库 `vault.kvres`（旧散落目录打开时自动无损迁移）
- 配置：`${XDG_CONFIG_HOME:-~/.config}/keyvault/config.toml`（`0o600`）
- 守护与 SSH Socket：`$XDG_RUNTIME_DIR/keyvaultd.sock` / `$XDG_RUNTIME_DIR/keyvault-ssh-agent.sock`（`0600`）

## 7. 文档索引

- 协议互操作基线、依赖升级纪律与 v1–v3 独立演进路线：[UPSTREAM_BASELINE.md](UPSTREAM_BASELINE.md)
- 活跃协议 / 移植文档：[docs/specs/BROWSER_BRIDGE_SPEC.md](docs/specs/BROWSER_BRIDGE_SPEC.md)、[docs/specs/PORTING_SPEC.md](docs/specs/PORTING_SPEC.md)
- 历史阶段归档规格：[`docs/specs/archive/`](docs/specs/archive/)

## 许可

本仓库代码为 Clean-Room 净室实现，依赖均为 crates.io 开源库（Apache-2.0 / MIT / BSD 等）。

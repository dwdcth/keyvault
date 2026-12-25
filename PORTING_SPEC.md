# KeyVault — 基于 Rust + CPUI 0.4.3 的 Keyguard 桌面端净室移植规格书

> **参考产品**：[AChep/keyguard-app](https://github.com/AChep/keyguard-app)（Bitwarden / Vaultwarden 与 KeePass `.kdbx` 跨平台密码管理器）  
> **许可边界（铁律）**：`AChep/keyguard-app` 的 `LICENSE` 为 `All Rights Reserved`。本项目为 **Clean-Room（净室）Rust + CPUI 原生桌面实现**（建议应用名 `KeyVault`，`APP_ID = "keyvault"`），仅借鉴产品功能矩阵与交互范式，**严禁**复制上游 Kotlin/Java 源码、专有图标资源或商标品牌。  
> **技术栈**：Rust（edition 2024，当前工具链 `rustc 1.99.1`）+ `cpui 0.4.3` / `cpui-desktop 0.4.3` / `cpui-notify 0.4.3`（纯 CPU 软件渲染，零 WebKitGTK / GTK / GPU 依赖）。本地 USTC 镜像缓存中已存在 `cpui-0.4.3`、`cpui-desktop-0.4.3`、`cpui-notify-0.4.3`、`cpui-icons-0.4.3`、`cpui-render-0.4.3`。

---

## 1. 目标与非目标

### 本次交付目标（MVP -> 可用桌面端）
1. **完整的 Cargo Workspace 架构**，将纯业务/密码学核心与 CPUI 桌面 UI 严格解耦，便于后续扩展 CLI、SSH/GPG Agent 与浏览器 Native Messaging Host。
2. **现代、高颜值、可离屏验收的多页面 CPUI 桌面 UI**：明/暗双主题、强调色预设、紧凑密度、锁定/解锁门禁、密码库（Unified Vault）、生成器（Generator）、安全体检（Watchtower）、安全发送（Sends / 本地草稿）、SSH 密钥与环境变量视图、设置页（Settings）与统一弹窗收口。
3. **真实的本地加密存储与密码学能力**：Argon2id 密钥派生 + XChaCha20-Poly1305（或 AES-256-GCM）加密本地保险库文件，支持多账户/多保险库抽象、离线完整增删改查、回收站、收藏夹、文件夹/标签、TOTP 动态验证码、强密码/助记词/PIN/SSH 密钥生成、模糊搜索、Watchtower 风险扫描、JSON 导出/备份。
4. **桌面原生集成**：`UiBus` 异步线程桥接、`SingleInstance`、`Tray`（Wayland `zbus` SNI + close-to-tray）、`GlobalShortcuts`（快捷唤窗/快速搜索）、`cpui-notify` 系统通知、`arboard` 剪贴板复制与**倒计时自动清空**。
5. **自动化验证与离屏视觉验收**：单元测试（全走 `tempfile` 隔离目录）、`cpui::Offscreen` 1280×800 PNG 离屏截图（覆盖所有主页面 × 明/暗主题 + 锁定页 + 关键弹窗）、`ldd` 零 WebKitGTK/GTK 审计。

### 本次非目标（仅在 README 架构图中预留扩展点）
- 暂不实现浏览器扩展（TypeScript/Svelte）本体、Android/iOS/Wear OS 端。
- 暂不实现 WebAuthn/Passkeys 硬件 CTAP2 协议栈与 YubiKey HID 驱动。
- 暂不执行 `git commit` / `git push` / 交叉编译发布（留待协调者终审验收后统一处理）。

---

## 2. Workspace 目录与模块划分

```text
/mnt/s790/project/key/
├── Cargo.toml                     # Workspace 根配置 (resolver = "2", edition = "2024")
├── README.md                      # 架构说明、构建运行、已实现能力与路线图
├── PORTING_SPEC.md                # 本规格书
├── crates/
│   ├── core/                      # 纯 Rust 核心库（零 UI 依赖，100% 可单测）
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs
│   │       ├── model.rs           # Account, VaultItem(Login/Card/Identity/Note/SshKey/Env), Totp, Folder, Tag, AttachmentMeta, SendItem
│   │       ├── crypto.rs          # Argon2id KDF, XChaCha20-Poly1305 加解密, zeroize 包装, 常量时间比对
│   │       ├── store.rs           # 本地加密保险库持久化 (atomic write + backup rotation), 多账户合并视图
│   │       ├── kdbx.rs            # KeePass (.kdbx) 导入/适配接口（优先真实解析或清晰边界错误）
│   │       ├── bitwarden.rs       # Bitwarden/Vaultwarden API 模型与同步客户端框架（prelogin/login/sync 协议层）
│   │       ├── totp.rs            # RFC 6238 TOTP/HOTP 码与剩余秒数计算（纯函数 + 单测）
│   │       ├── generator.rs       # 密码 / 助记词(Passphrase) / PIN / SSH Ed25519 密钥 / 邮箱别名模板生成器 + 熵值评估
│   │       ├── watchtower.rs      # 安全体检引擎：弱密码、重复密码、未开2FA、HTTP不安全链接、即将过期、重复项、信息不全、已泄露哈希检查接口
│   │       ├── search.rs          # 快速搜索与过滤（支持名称/用户名/URL/标签/文件夹/账户/类型/收藏/回收站）
│   │       ├── config.rs          # TOML 应用配置（主题、强调色、紧凑模式、自动锁定分钟数、剪贴板清空秒数、热键、close_to_tray、外部工具路径）
│   │       └── export.rs          # JSON/CSV 导入导出与加密备份
│   └── app/                       # CPUI 0.4.3 原生桌面应用
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs            # SingleInstance + 启动入口
│           ├── bus.rs             # UiBus (mpsc::Sender<AppMsg> + cpui::Waker) 与异步消息枚举
│           ├── platform.rs        # APP_ID, Tray, GlobalShortcuts(+→-归一化), Notifications, arboard 剪贴板与倒计时自动清空
│           ├── theme.rs           # Design System Tokens (明/暗3层表面、6套强调色、圆角/控件高度)、card_style/page_header/stat_card/empty_state/brand_logo
│           ├── app.rs             # KeyVaultApp 状态机、Tab/SubTab、Shell 壳层(Sidebar+StickyHeader+ScrollBody)、Toast队列、close-to-tray 生命周期
│           ├── views/
│           │   ├── mod.rs
│           │   ├── lock.rs        # 锁定/首次创建主密码页（居中卡片、密码强度条、快速选择保险库文件）
│           │   ├── vault.rs       # 密码库主页（KPI/过滤胶囊 + 虚拟化列表/表格 + 右侧详情抽屉或编辑视图 + TOTP实时倒计时）
│           │   ├── generator.rs   # 生成器页（分段标签：密码 / 助记词 / PIN / SSH 密钥 + 历史记录 + 一键复制）
│           │   ├── watchtower.rs  # Watchtower 安全体检页（总分 KPI + 分类风险卡片 + 受影响条目下钻）
│           │   ├── sends.rs       # Sends / 加密临时分享草稿视图
│           │   ├── accounts.rs    # 多账户管理（本地 KeyVault / Bitwarden / KeePass .kdbx 卡片列表、添加/同步/锁定）
│           │   ├── settings.rs    # 设置页（外观明暗+强调色+紧凑模式、安全自动锁定+剪贴板清空、热键、外部工具路径+状态徽章+防抢输入自动回填+文件选择器、备份导出）
│           │   └── modals.rs      # 统一收口所有 ui.dialog（新建/编辑条目、添加账户、确认删除、导出备份、快捷键说明）
│           └── visual_tests.rs    # #[cfg(test)] Offscreen 1280×800 PNG 离屏视觉回归测试
```

---

## 3. 依赖选型与安全规范

### `crates/core`
- `serde`, `serde_json`, `toml`
- `uuid`（`v4`, `serde`）, `chrono`（`serde`）
- `argon2`, `chacha20poly1305`（或 `aes-gcm`）, `rand` / `getrandom`, `sha2`, `hmac`, `base64`, `hex`
- `zeroize`（含 `derive`）：主密码草稿、派生密钥、解密后明文凭证容器必须支持 `Zeroize` / `ZeroizeOnDrop`
- `thiserror`（库错误类型，禁止在用户数据/IO/加解密路径上 `unwrap()`）
- `tempfile`（`[dev-dependencies]`，所有持久化测试必须使用临时目录）
- 可选：`data-encoding`（Base32 for TOTP）、`ed25519-dalek`（或纯 `rand` + 标准 OpenSSH 格式编码生成 Ed25519 SSH 密钥）、`kdbx` 或 `keepass`（若离线镜像有可用版本则真实接入 `.kdbx` 只读/导入；若无则先提供规范的 trait 与明确错误边界并在汇报中说明）

### `crates/app`
- `cpui = "0.4.3"`
- `cpui-desktop = "0.4.3"`
- `cpui-notify = "0.4.3"`
- `arboard = { version = "3", features = ["wayland-data-control"] }`（纯 Wayland 剪贴板写入与自动清空）
- `png`（`[dev-dependencies]`，用于 `Offscreen` PNG 视觉验收导出）
- `keyvault-core = { path = "../core" }`

### 严禁引入
- `webkit2gtk` / `gtk` / `gdk` / `libsoup` / `wry` / `tao` / `dioxus` / `rfd` / `notify-rust`。

---

## 4. 界面设计系统与 CPUI 0.4.3 工程红线

严格遵循 `cpui-ui-design` 与 `cpui-desktop-dev` 技能规范：

1. **三层表面对比度（`src/theme.rs`）**：
   - 浅色：`background = 0xF4F6FB`、`surface = 0xFFFFFF`、`muted = 0xECEFF6`、`border = 0xDCE1EC`、`border_strong = 0xC2CBDC`、`foreground = 0x141A26`、`muted_foreground = 0x5B667A`
   - 深色：`background = 0x0E1117`、`surface = 0x161B24`、`muted = 0x1E2532`、`border = 0x283142`、`border_strong = 0x3B475E`、`foreground = 0xE8ECF4`、`muted_foreground = 0x94A3B8`
   - 几何节奏：`radius_sm: 6.0`、`radius: 9.0`、`radius_lg: 13.0`、`control_height_sm: 28.0`、`control_height: 34.0`、`control_height_lg: 40.0`、`row_height: 38.0`，支持 `compact()`。
   - 6 套精选强调色种子（经典蓝 `0x3B63D6`、翡翠绿 `0x0D9488`、星云紫 `0x7C3AED`、珊瑚红 `0xE11D48`、琥珀橙 `0xD97706`、石墨灰 `0x475569`）；高亮/徽章底色统一用 `.alpha(0.10..0.14)`。
2. **排版纪律**：密码、TOTP 码、哈希、路径、时间、字节数、熵值统一 `.mono()`；动态标题、用户名、URL 统一 `.truncate()` 防溢出。
3. **壳层结构（解锁后）**：
   - 左侧固定 `218px` 导航栏 + 1px 竖分割线：顶部 `brand_logo`（纯 CPU `ui.canvas` 绘制钥匙/盾牌几何图标）+ 应用名与版本；中部导航项（每项包 `ui.key(label, ...)`，选中项左侧 `3×16` 强调色竖条 + `accent.alpha(0.12)` 浅底 + 可选计数胶囊）；底部 `ui.spacer()` + 迷你状态卡（锁定状态指示灯、剪贴板自动清空倒计时、明暗切换、快速锁定按钮）。
   - 右侧主工作区：`page_header`（白/深色 `surface` 背景 + 左右两端对齐 + 1px 底分割线）+ `ui.scroll().w_fill().h_fill().p(24).gap(14)` 滚动卡片区。
4. **CPUI 0.4.x 必避陷阱清单**：
   - `ui.row().wrap()` 不存在 → 多标签/筛选胶囊横向换行用 `ui.flow().gap(6)`。
   - `Color::rgba` 不存在 → 用 `Color::hex(0xRRGGBB).alpha(0.12)`。
   - `Shortcut::parse` 用连字符 `-` 而非 `+` → 归一化 `ctrl/super/alt/shift` 并转 `-`。
   - `ui.file_dialog_result("key")` 仅关闭那一帧返回 `Some` → 必须在页面 `render()` 顶部**每帧无条件轮询**。
   - `ui.table(...).show(|row, idx| ...)` 内**严禁直接修改列表或调用 `&mut app`** → 闭包外声明 `pending_*` 延迟收集，退出 `.show()` 后统一执行。
   - `ui.dialog` 打开用**一次性 bool 触发器**（置 `false` 后调 `ui.open_dialog(...)`），切忌每帧重开。
   - 所有循环渲染出的交互控件必须包 `ui.key(stable_id, |ui| ...)`。
   - 避免 `E0502` / `E0499`：先提取 `let t = ui.theme(); let accent = t.accent;` 再调 `ui.text(...)` / `ui.container(...)`。
   - 1px 分割线：`ui.container(Style::row().w_fill().h(1).bg(border)).children(|_| {})`。
   - 设置页外部工具路径输入框左侧固定宽容纳「标签 + 已识别/未找到徽章」，自动探测路径配合 `*_autofilled: bool` 守卫防止周期轮询覆盖用户清空编辑。
   - Wayland `APP_ID` 对齐（`Tray::new(APP_ID, ...)`、`GlobalShortcuts::new(APP_ID)`、`Options::app_id(APP_ID)`、`SingleInstance::acquire(APP_ID)`）；close-to-tray 在 `close_requested` 里**不能**用 `hide_window()`，按 `cpui-desktop-dev` 模板用 `should_quit` + `reopen_main` + `app.open_window(Window::MAIN, ...)` 管理。
   - `Offscreen` PNG 导出时注意 `snapshot.pixels` 为 `0xAARRGGBB` 打包格式：`r = (px >> 16) & 0xff, g = (px >> 8) & 0xff, b = px & 0xff, a = 255`。
   - 弹窗离屏截图前 `sleep(350ms)` 再跑 2 帧 `ctx.frame` 以跳过淡入透明帧。

---

## 5. 分阶段执行计划

### Phase 1：Workspace 骨架 + `crates/core` 核心引擎
1. 创建根 `Cargo.toml`、`crates/core` 与 `crates/app` 骨架。
2. 实现 `crates/core` 全部模块：模型、Argon2id + XChaCha20-Poly1305 加密库、原子写入/备份轮换存储、TOTP、密码/助记词/PIN/SSH-Ed25519 生成器、Watchtower 8 维扫描、搜索过滤、TOML 配置、JSON/CSV 导入导出。
3. 为 `core` 编写完整单元测试（全走 `tempfile`）：加解密往返、错误密码拒绝、原子保存与重新打开、TOTP RFC 6238 测试向量、生成器约束与熵值、Watchtower 检出率、搜索过滤、配置序列化。

### Phase 2：`crates/app` 桌面 UI 与系统集成
1. 实现 `bus.rs`（`UiBus`）、`platform.rs`（`Tray` / `GlobalShortcuts` / `Notifications` / `SingleInstance` / `arboard` 剪贴板自动清空）、`theme.rs`（Design System + `brand_logo`）。
2. 实现 `app.rs` 壳层与全部视图：`lock.rs`、`vault.rs`、`generator.rs`、`watchtower.rs`、`sends.rs`、`accounts.rs`、`settings.rs`、`modals.rs`。
3. 保证解锁态内置一组可选的“创建演示数据”入口（仅用户点击触发，或用于测试的 `make_demo_app`），方便首次体验与离屏验收。

### Phase 3：离屏 PNG 视觉验收、审计与文档
1. 在 `crates/app/src/visual_tests.rs` 实现 `cpui::Offscreen` 1280×800 PNG 导出（输出到 `target/visual-review/`）：
   - `lock_light.png` / `lock_dark.png`
   - `vault_light.png` / `vault_dark.png`
   - `generator_light.png` / `generator_dark.png`
   - `watchtower_light.png` / `watchtower_dark.png`
   - `accounts_light.png` / `settings_light.png` / `settings_dark.png`
   - `modal_edit_light.png`
2. 运行全量测试与检查：
   - `cargo test --workspace`
   - `cargo clippy --workspace --all-targets`（清零 error，尽量消除 warning）
   - `cargo build --release -p keyvault-app`
   - `ldd target/release/keyvault-app`（确认零 `webkit` / `gtk` / `gdk` / `soup`）
3. 编写清晰的 `README.md`（功能清单、构建命令、架构说明、后续 Browser Extension / SSH Agent / GPG Agent / Passkeys 路线图）。

---

## 6. 交付与汇报要求

完成后请保持工作区整洁（不提交 git、不推送远端），在最终回复中清晰汇报：
1. 已创建的 Crate / 文件结构与核心功能完成度；
2. 各项测试与检查的实际输出（`cargo test --workspace`、`cargo clippy`、`ldd`）；
3. 导出的离屏 PNG 截图路径清单；
4. 已知限制或留待下一阶段的事项（如 `.kdbx` 完整写回、Bitwarden 真实云端同步联调等）。

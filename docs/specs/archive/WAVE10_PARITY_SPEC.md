# Wave 10 — KeyVault vs keyguard-app 全量功能差距收敛规格

- **基准提交**：`07c6b73`（`origin/main`，已含 PIN 解锁 + 指纹按钮修复 + 双向 BW/WebDAV/S3 同步 + 冲突中心）
- **需求来源**：[功能差距.md](../../功能差距.md)（P0 × 3、P1 × 28、P2 择要）
- **执行方式**：Claude Code 主控先完成 **Phase 0（公共模型冻结）** → 并行派发子代理完成 **Phase 1（P0 + 高优 P1）** → 编绿验证 → 并行派发子代理完成 **Phase 2（KDBX / 导入器 / Auto-Type / 系统集成 / i18n 底座）** → **Phase 3（全局收口审查与测试矩阵）**。

---

## 全局工程红线（所有子代理必须遵守）

1. **单文件 ≤ 800 行硬上限**（`LC_ALL=C wc -l`）。以下文件已接近上限（680–793 行），**严禁直接堆大代码**，新增功能必须拆到独立子模块（仅在原文件留 1–15 行接线）：
   - `crates/app/src/autotype.rs` (793)、`app.rs` (793)、`daemon_client.rs` (789)、`app_run.rs` (788)、`views/vault/mod.rs` (787)
   - `crates/daemon/src/state.rs` (770)、`crates/app/src/views/accounts.rs` (768)、`biometric.rs` (764)、`views/lock.rs` (763)、`views/modals.rs` (755)
   - `crates/core/src/bitwarden/enc.rs` (751)、`client.rs` (691)、`sync_tests.rs` (691)、`crates/app/src/views/settings_rules.rs` (686)
2. **严禁引入黑名单依赖**：`webkit2gtk`, `gtk`, `gdk`, `libsoup`, `wry`, `tao`, `dioxus`, `rfd`, `notify-rust`, `openssl`, `native-tls`, `gpgme`, `libdbus`, `libusb`, `libsecret`, `aws-lc-rs`。本轮**优先零新增外部 crate**（`nusb` / USB HID 暂不引入；YubiKey OTP 与 FIDO2 2FA 明确延期并记录）。
3. **CPUI 0.4.3 `ui.local` / `ui.local_mut` 作用域铁律**：同一个 key 的读取、修改、回写、清空**必须处于完全相同的 `ui.parent` 层级**（严禁外层读、对话框/容器闭包内写，否则每帧清零输入）。
4. **CPUI 文件对话框铁律**：`ui.file_dialog_result("key")` 必须在视图 `render()` 顶部、任何 `if` 之外每帧无条件轮询。
5. **CPUI `ui.dialog` 宽度**：`ui.dialog` 硬编码 512px；宽双栏弹窗请使用 `ui.sheet(id).side(Side::Right).size(...)`，并在 flex row/column 放 `.min_w(0.0)` 防溢出。
6. **Rust 2024 关键字与安全卫生**：`gen` 是保留关键字；敏感口令统一 `SecretString` / `Zeroizing`；明文 `export_json` 不泄漏凭据；所有旧 `.kvlt` / `.kvbak` / `config.toml` 必须 `#[serde(default)]` 向后兼容。
7. **测试隔离**：所有测试必须使用 `tempfile::tempdir()` 或 `thread_local!` 重定向，**严禁读写真实 `~/.local/share/keyvault` 或 `~/.config/keyvault`**。
8. **边界禁止**：**不要**执行 `git commit`、`git push`、交叉编译打包（macOS / `dist/`）。完成全部开发与测试后停留在工作区等待主审验收。
9. **不得并发抢构建锁**：同一批子代理按互不重叠的文件归属写码；统一由主控在各 Phase 收口时运行 `cargo clippy` / `cargo test`（或各子代理仅在主控错峰时运行单 crate 检查）。
10. **绝不伪造数据**：`2fa.directory` / `passkeys.directory` 严禁凭印象手写编造域名列表；无已验证目录数据时不得对普通登录条目产生误报（改为可联网拉取并本地缓存真实 JSON，同时提供手动更新按钮）。

---

## Phase 0：公共数据模型与接口冻结（主控串行，先跑通 `cargo check --workspace`）

目标：一次到位冻结所有跨 Track 共享类型，避免 Phase 1 并行修改 `model.rs` / `config.rs` / `bitwarden/models.rs` 冲突。

1. **`crates/core/src/model.rs`（全部 `#[serde(default)]` 兼容旧库）**：
   - `FieldKind`：`Text`（默认）、`Hidden`、`Boolean`、`Linked(u32)`；`CustomField` 新增 `kind: FieldKind`（保持 `hidden: bool` 兼容或通过反序列化自动推导：`hidden == true && kind == Text` 时按 `Hidden` 处理）。
   - **保留 `urls: Vec<String>` 不动**（避免波及 35 个文件），在 `VaultItem` 新增 `#[serde(default)] pub uri_match_modes: BTreeMap<String, u8>`（key 为 `url.trim()`，value 对齐 Bitwarden `UriMatchType`：`0=Domain, 1=Host, 2=StartsWith, 3=Exact, 4=Regex, 5=Never`）。提供 helper `uri_match_mode(&self, url: &str) -> Option<u8>`。
   - `PasswordHistoryEntry { password: SecretString, changed_at: DateTime<Utc> }`，`VaultItem.password_history: Vec<PasswordHistoryEntry>`（辅助函数 `push_password_history` 封顶 20 条，跳过重复与空串）。
   - `VaultItem.reprompt: bool`、`VaultItem.archived_at: Option<DateTime<Utc>>`。
   - 扩充 `CardData`：`from_month: String`、`from_year: String`（`#[serde(default)]`）。
   - 扩充 `IdentityData`：补齐 Bitwarden 18 字段缺失部分（`title`、`middle_name`、`last_name`、`company`、`ssn`、`username`、`passport_number`、`license_number`、`address1`、`address2`、`address3`、`city`、`state`、`postal_code`、`country` 等，均 `#[serde(default)]` 并保留既有字段名兼容）。
   - 扩充 `SshKeyData`：`certificate: String`（`#[serde(default)]`）。
   - 新增 4 个 `ItemKind` 变体（或对应 `ItemPayload`）：`BankAccount`、`DriversLicense`、`Passport`、`GpgKey`（PEM 元数据），补齐全仓 `match` 臂确保编译通过。
   - `SyncState` 新增 `#[serde(default)] pub equivalent_domains: Vec<Vec<String>>`。
2. **`crates/core/src/config.rs`（全部 `#[serde(default)]`）**：
   - `WatchtowerOptions`（逐检查项 bool 开关、PIN 数字豁免、ignored_item_ids: `BTreeSet<String>`、hibp_api_key 可选备注或空串）。
   - `GeneratorOptions`（上次生成参数持久化）。
   - `AppConfig`：`allow_screenshots: bool`（默认 `false`）、`lock_after_reboot: bool`（默认 `false`）、`launch_at_login: bool`（默认 `false`）、`attachment_max_mb: u32`（默认 `16`）、`language: String`（默认 `"zh-CN"`）、`auto_type_hotkey: String`（默认 `"ctrl-alt-t"`）。
3. **`crates/core/src/bitwarden/models.rs` + 新文件 `crates/core/src/bitwarden/dto_extra.rs`**：
   - 补齐 `CardDto`、`IdentityDto`、`SshKeyDto`、`FieldDto`（`name`, `value`, `type`, `linkedId`）、`PasswordHistoryDto`、`UriDto.match_type`（`#[serde(rename = "match")]`）、`CipherDto.{card, identity, ssh_key, fields, password_history, reprompt, archived_date}`、`SyncResponse.domains`（`equivalentDomains` + `globalEquivalentDomains`）。
4. **`crates/core/src/store.rs`**：
   - 冻结并实现 **`change_password(path, old_pw, new_pw)`**（验旧口令 → 生成新盐新钥 → 保持当前 cipher/KDF 档位原子重封落盘，失败绝不破坏原文件；供 P1-18 调用）。
5. 跑 `cargo check --workspace` 确认绿灯后再进入 Phase 1。

---

## Phase 1：P0 核心缺口 + 高优 P1（3 子代理并行，文件归属严格隔离）

### Track A — Bitwarden 2FA、全字段双向同步、Sends & Passkey 回写
**文件归属**：`crates/core/src/bitwarden/**`（新建 `dto_extra.rs` / `sync_extra.rs` / `client_extra.rs` 控制 `client.rs` & `sync_tests.rs` 不超 800 行）、`crates/app/src/views/modals_twofa.rs`（新建）、`crates/app/src/views/modals_sync.rs`、`crates/app/src/views/accounts.rs`（仅轻量接线 ≤ 15 行）、`crates/app/src/views/sends.rs`、`crates/app/src/views/sends_cloud.rs`、`crates/app/src/bw_auto_sync.rs`。

- **P0-1**：Bitwarden 2FA 登录 UI 弹窗（`modals_twofa.rs`）：支持 **TOTP** 与 **Email** 验证码，新增 `send-email-login` 端点调用，接通既有 `TwoFactorCallback`（绝不再硬传 `None`！）；支持 `refresh_token`（`grant_type=refresh_token`）自动续期免整账户重登。YubiKey OTP HID / FIDO2 2FA 明确注记延期（不引 `nusb`）。
- **P0-2**：完整解码与回传 `CardDto` / `IdentityDto` / `SshKeyDto` / `FieldDto`（含 `FieldKind` & `LinkedId`）/ `UriDto.match_type` / `passwordHistory` / `reprompt` / `archivedDate` / `SyncResponse.domains`；**在 `create_cipher` 侧补齐守卫**，拒绝未建模类型（如 `Env`、新本地类型或未知 cipher 类型）以及组织条目写回（防误覆盖远端）。
- **P1-21**：Sends 支持透传 `hideEmail`、编辑已有 Send（PUT）、`removePassword`、以及文件 Send（`POST /api/sends/file/v2` multipart）。
- **P1-22**：Passkey `fido2Credentials` 反向编码回传 `CipherRequest`（ES256 完整双向；非 ES256 / 不可编码凭证保留跳过守卫并记录日志）。
- **P1-7（远端部分）**：在 `client_extra.rs` 提供 `create_folder` / `rename_folder` / `delete_folder` / `restore_cipher` / `purge_cipher` 函数与测试，供 Track B 或主控在收口时接线。
- **测试**：用回环 mock 或单元测试覆盖 2FA TOTP/Email + `send-email-login` + `refresh_token`、Card/Identity/SshKey/Field/Match/History/Reprompt/Archived 往返不丢字段、`create_cipher` 守卫、Passkey 回写编解码、Sends 文件与 `hideEmail`。

### Track B — 自定义字段编辑、编辑弹窗扩容、历史/Reprompt/归档、文件夹、搜索/排序/过滤
**文件归属**：`crates/core/src/search.rs`、`search_query.rs`、`url_match.rs`、`crates/app/src/edit.rs`、`crates/app/src/views/modals_fields.rs`（新建）、`modals_reprompt.rs`（新建）、`modals_folders.rs`（新建）、`modals_presets.rs`（新建，如需）、`crates/app/src/views/modals.rs`（仅轻量接线保持 ≤ 800 行）、`crates/app/src/views/vault/detail.rs`、`detail_fields.rs`、`search_ac.rs`、`views/vault/mod.rs`（保持 ≤ 800 行，必要时拆出 `vault_toolbar.rs` / `vault_sort.rs`）、`crates/app/src/bulk.rs`。

- **P0-3**：编辑弹窗增加可重复自定义字段行（`modals_fields.rs`：增删/排序/类型下拉 `Text | Hidden | Boolean | Linked` + Linked 目标下拉）；`search_query.rs` 新增 `field:` 限定词；普通关键词搜索覆盖自定义字段名与值。
- **P1-1**：编辑弹窗支持多 URL 增删改 + 逐 URL `match_mode` 下拉（默认/域名/主机/前缀/完全/正则/从不）；`url_match.rs` 接入 `equivalent_domains` 等价域名判断。
- **P1-2**：`edit.rs` 改密时自动把旧密码压入 `password_history`（封顶 20 条）；详情页展示密码历史列表与一键复制。
- **P1-3**：编辑弹窗增加 `reprompt`（操作前二次验证主密码）开关；详情显隐/复制密码/TOTP 时弹出 `modals_reprompt.rs` 验证（复用 Argon2 校验）；搜索支持 `is:reprompt`。
- **P1-4**：支持归档/取消归档（`archived_at`）、列表过滤与批量操作；与回收站互斥清晰。
- **P1-5**：编辑与详情支持新增字段（`CardData.from_month/year`、完整 `IdentityData`、`SshKeyData.certificate`）与 4 个新条目类型（`BankAccount`、`DriversLicense`、`Passport`、`GpgKey`）。
- **P1-6**：编辑弹窗补齐 `folder` 下拉、`expires_at`（YYYY-MM-DD 输入与校验）编辑。
- **P1-7（本地 UI）**：新建 `modals_folders.rs` 实现文件夹树形管理弹窗（新建/重命名/合并/删除，调整父级防成环），对接 Track A `client_extra.rs` 或留清晰回调口。
- **P1-8**：`search_query.rs` 支持 `-` 否定前缀与 `email:`、`field:`、`attachment:` 限定；关键词扩展覆盖自定义字段、附件名、邮箱字段；更新 `search_ac.rs` 自动补全。
- **P1-9**：新增 `SortKey`（名称/更新时间/创建时间/用户名/网址/密码强度）+ 升/降序切换（强度复用 `zxcvbn_score`）。
- **P1-10**：支持将 Watchtower 检查结果作为列表过滤维度 + 自定义过滤方案保存到配置或本地 JSON。
- **P2-21**：标签输入提示/建议芯片（复用已有标签集，不超行限）。

### Track C — Watchtower 真实检测、生成器增强、安全隐私与灾备恢复 UI
**文件归属**：`crates/core/src/watchtower.rs` + 新建 `watchtower_extra.rs`、`crates/core/src/hibp.rs`、`crates/core/src/generator.rs`、`crates/core/src/email_relay.rs` + 新建 `email_relay_extra.rs`、`crates/core/src/placeholders.rs`、`crates/core/src/attachments.rs`、`crates/app/src/window_privacy.rs`（新建）、`crates/app/src/views/watchtower.rs`、`generator.rs`、`generator_relay.rs`、`generator_state.rs`、`settings_security.rs`、`settings_import.rs`、`settings_privacy.rs`（新建，如需要）。

- **P1-11 & P1-12**：消除 `watchtower.rs:179-190` 对全部无 TOTP 登录条目盲目报「支持 2FA」的误报！实现可联网下载并本地缓存的 `2fa.directory` / `passkeys.directory` 域名索引（`reqwest` + `watchtower_extra.rs`；无缓存时明确提示「未拉取目录数据，跳过 2FA/Passkey 站点检查」，提供「更新目录」按钮；**严禁编造假域名清单**）。
- **P1-13**：`hibp.rs` 增加可选网站级 Breaches JSON 缓存拉取与域名匹配（支持可选 HIBP API Key，不硬编码 Key）。
- **P1-14**：支付卡过期检查（解析 `CardData.expiry_month/year` 与当前年月对比，兼容 2 位/4 位年份）。
- **P1-15**：用户名生成器（复用 `diceware_wordlists`，支持词组/随机字符/邮箱前缀），并在生成器页签及编辑弹窗加「生成」填充按钮。
- **P1-16**：`email_relay_extra.rs` 补齐 Fastmail（JMAP JSON-RPC）、Forward Email（REST `/v1/aliases`）、Cloudflare Email Routing、ImprovMX（及其余 3 家如有公开简洁 REST API：Mailcow / Migadu / Stalwart），并在 `generator_relay.rs` 暴露下拉与字段配置。
- **P1-17**：`window_privacy.rs` 防截图保护（Windows `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`、macOS `NSWindow.sharingType = NSWindowSharingNone`、Linux 明确提示窗口协议限制不支持）+ 设置页开关（`cfg.allow_screenshots`）。
- **P1-18**：设置页「修改主密码」UI 对接 `store::change_password`；成功后提示并自动清除旧 PIN 条目与刷新/提示重存系统密钥环凭据（防止旧 PIN/旧密钥环残留失效口令！）。
- **P1-19**：设置页与锁定页补齐「从 `.kvbak` 备份恢复」和「导入 KeyVault JSON」入口（调用既有 `export::import_backup` / `import_json`）。
- **P2-1 / P2-2 / P2-3 / P2-4 / P2-5 / P2-6**：同条目重复 URI 与过宽 URI 检测、TOTP 密钥不可用检测、弱 SSH 密钥算法/位长检测、持久化忽略名单（`AppConfig.watchtower_opts.ignored_item_ids`）、逐项检查开关面板、PIN 纯数字短码豁免。
- **P2-7 / P2-8 / P2-9 / P2-11**：生成器补 plus-addressing UI、历史「立即清空」按钮、参数持久化到 `AppConfig.generator_opts`、SSH 密钥多算法下拉（Ed25519 / ECDSA / RSA，复用 `ssh-key`）。
- **P2-12**：`lock_after_reboot` 设置项（开启时跳过启动静默密钥环自动解锁）。
- **P2-14**：设置页导出区补齐「导出登录 CSV」入口（调用既有 `export::export_csv_logins`，二次警告明文风险）。
- **P2-16**：`placeholders.rs` 扩展 `{url:host}` / `{url:port}` / `{url:query}` / `{dt:date}` / `{dt:time}` / `{dt:iso}`。
- **P2-19**：`attachments.rs` 强校验上传大小上限（读取配置，默认 16 MiB，避免 OOM）。

> **Phase 1 收口门禁**：主控在 Phase 1 全部子代理完成后统一跑 `cargo check --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace -- --quiet`，确认全绿并把文件夹 CRUD 远端函数接通后，再启动 Phase 2。

---

## Phase 2：KDBX 双向同步、导入器扩容、Auto-Type 与桌面集成（2 子代理并行）

### Track D — KDBX 同步闭环 + 额外 7 家密码管理器导入器
**文件归属**：`crates/core/src/kdbx/**`、`crates/app/src/views/modals_kdbx.rs`、`crates/app/src/views/accounts.rs`（轻量接线 ≤ 15 行）、`crates/core/src/importers/**`（新建 `extra_sources.rs`）、`crates/app/src/views/settings_import.rs`。

- **P1-23**：把既有 `write_back_kdbx` 接进账户页 KDBX 账户同步按钮；保存上次 `mtime + size` 实现外部变更检测（变更时先拉取合并再写回，防止盲覆盖）。
- **P1-24**：KDBX 导入/打开/导出支持密钥文件（`keepass::DatabaseKey::with_keyfile`），`modals_kdbx.rs` 补齐文件选择器（遵守顶部无条件轮询铁律）。
- **P1-25**：KDBX 导入导出迁移分组层级（映射到 `Folder.parent_id`）、附件（进 `.kvlt.attachments`）、条目密码历史。
- **P1-20**：在 `crates/core/src/importers/extra_sources.rs` 实现 7 种主流格式导入器（复用 `csv` + `serde_json`）：**LastPass CSV**、**Dashlane CSV/JSON**、**Enpass JSON**、**Keeper CSV/JSON**、**NordPass CSV**、**ProtonPass CSV/JSON**、**Safari CSV**；并在 `settings_import.rs` 下拉注册。每种格式至少 1 个单测。

### Track E — Auto-Type 直达热键、开机自启、更新检查、快搜增强与 i18n 底座
**文件归属**：`crates/app/src/autotype_ui.rs`（新建）、`crates/app/src/autotype.rs`（尽量 ≤ 798 行或拆子模块）、`crates/app/src/autostart.rs`（新建）、`crates/app/src/update_check.rs`（新建）、`crates/app/src/i18n.rs`（新建）、`crates/app/src/views/settings_desktop.rs`（新建，挂载到 `settings.rs`）、`crates/app/src/views/quick_search.rs`、`crates/app/src/app.rs`（仅 ≤ 10 行接线）。

- **P1-26**：增加第 3 个全局热键动作「Auto-Type」（默认 `ctrl-alt-t`，与现有 `GlobalShortcuts` 绑定）；编辑弹窗/详情支持通过自定义字段 `auto-type-sequence` 配置每条目序列（提供下拉模板）；在 `settings_desktop.rs` 增加 Auto-Type 说明与热键配置。
- **P1-28**：
  - `autostart.rs`：纯文件操作三平台开机自启（Linux `~/.config/autostart/keyvault.desktop`、macOS `~/Library/LaunchAgents/io.keyvault.app.plist`、Windows `HKCU\...\Run` 或显式 `reg` 调用 / 降级提示），不引新 crate。
  - `update_check.rs`：按需异步拉取 GitHub Releases API `latest` JSON（默认不静默高频联网，设置页「检查更新」按钮 + 可选提醒），比较 semver 展示版本与下载页链接。
- **P1-27（底座）**：新建 `crates/app/src/i18n.rs`（`zh-CN` / `en-US` 语言包映射 + `tr(key)` / `set_lang()`），在 `settings_desktop.rs` 加语言切换下拉，覆盖导航栏、锁定页、顶部按钮、常用提示与设置分组标题（不强行一次性重写全部 30 个视图文案，预留可扩展字典接口供后续增量翻译）。
- **P2-22**：`quick_search.rs` 增加「打开网址」（复用 `detail.rs` 安全 scheme/host 校验）及按条目类型复制主字段（登录→密码、银行卡→卡号、笔记→内容等）。

---

## Phase 3：全局终审与验收门禁（主控自检）

全部完成后，主控执行以下检查并产出简洁汇总（不 commit / 不 push / 不打包）：
1. **行数门禁**：`OVER=$(find crates -name '*.rs' -print0 | LC_ALL=C xargs -0 wc -l | awk '$1 > 800 && $2 != "total" {print}') && test -z "$OVER"`
2. **依赖与卫生审查**：检查 `Cargo.toml` / `Cargo.lock` 无黑名单依赖；`rg 'todo!\(|unimplemented!\(|dbg!\(|println!\(' crates/` 无遗留调试或占位代码。
3. **编译与全量测试**：
   - `cargo clippy --workspace --all-targets -- -D warnings`（零警告）
   - `cargo test --workspace -- --quiet`（全绿，并说明新增测试数与是否复跑验证零抖动）
4. **明确汇报清单**：逐项列出 `[已完成]`、`[部分完成]`、`[明确延期及原因]`（如 YubiKey OTP `nusb` / FIDO2 2FA / Safari 扩展 / Pass GPG / Favicon 拉取 / 剩余视图全量 i18n 词条 / AuthRequests），以及全部新建/修改的关键文件。

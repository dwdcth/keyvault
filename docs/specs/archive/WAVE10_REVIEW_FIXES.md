# Wave 10 深度审查修复清单（含 Wave 10.1 浏览器 `nonce mismatch` & UI 排版修复）

> 来源：3 个独立只读子代理（Reviewer A / B / C）逐行审查 + 离屏 PNG 视觉复核 + macOS 真机浏览器插件报错定位。
> 要求：**严守单文件 ≤ 800 行、零黑名单依赖、零 `git commit / push / 打包`、并行轨道文件归属严格隔离、收口统一跑 `clippy -D warnings` + `cargo test --workspace` 全绿**。

---

## Track 1 — Core 协议 / 加密 / 同步 / KDBX / 导入器（Reviewer A 全部 P0/P1 + 核心 P2 + `nonce mismatch`）

**文件归属**：`crates/browser-bridge/src/session.rs`（及测试）、`crates/core/src/bitwarden/**`、`crates/core/src/kdbx/**`、`crates/core/src/store.rs`（及 `store_tests.rs`）、`crates/core/src/attachments.rs`、`crates/core/src/importers/**`。

### P0（必修复）
1. **浏览器桥接 `nonce mismatch`**：`crates/browser-bridge/src/session.rs:107` 改为 `if !inner.nonce.is_empty() && inner.nonce != envelope.nonce`，当插件加密内层 JSON 省略 `nonce` 时放行（外层 `nonce` 已由 `SalsaBox` AEAD 校验），传错值仍拒收；补内层缺省 `nonce` 的往返测试。
2. **File Send 加密 + 口令 + 线协议对齐**：`crates/core/src/bitwarden/send_extra.rs`（及 `sends.rs` 调用契约）：
   - 文件内容上传前**必须**用 `send_key` 按 Bitwarden 二进制 EncBuffer 格式（`0x02 || iv(16) || mac(32) || aes256_cbc_pkcs7(ct)`）做 E2EE 加密，严禁明文上传字节！若 `_password` 暂无法完整加密，在 `create_remote_file_send` 对非空口令返回 `Err` 或对齐顶层 `password`（绝不静默丢弃！）。
   - 修复 Send 线协议：`"deactivated"` → **`"disabled"`**；补必填 **`deletionDate`**（ISO-8601，默认 `now+7d` 且 `>= expirationDate`）；密码移至顶层 **`password`**（清空密码调 `PUT /api/sends/{id}/remove-password`）；`GET /api/sends` 解析 `{"object":"list","data":[...]}` 信封并 RSA 解封 `key`；`POST /api/sends/file/v2` 按 `{fileUploadType, url, sendResponse: {id, accessId, file: {id}}}` 解析并使用服务端返回的 `file.id`。
   - Multipart `filename` 剥离 `\r`/`\n` 并转义 `\` / `"`（防 CRLF/引号头注入，`send_extra.rs:79-85`）。
3. **`DomainsDto` 打挂全部真实 Bitwarden/Vaultwarden 同步**：`crates/core/src/bitwarden/dto_extra.rs:158-167`（及 `models.rs:288`、`sync.rs:102-113`）：`globalEquivalentDomains` 实际线格式是 `[{"type": 2, "domains": [...], "excluded": false}]` 对象数组（非 `Vec<Vec<String>>`）！改为 `GlobalEquivalentDomainDto`（跳过 `excluded == true`），并对 `fields`（`field_type: Option<u8>`）、`passwordHistory`、`domains` 使用 lossy 反序列化，单元素异常不得打挂整份 sync。
4. **`trash_cipher` 误用永久删除**：`crates/core/src/bitwarden/client.rs:460-470` 改为 `PUT /api/ciphers/{id}/delete`（软删除）；`DELETE /api/ciphers/{id}` 仅保留在 `purge_cipher`。
5. **`request_email_2fa_code` 端点错误**：`crates/core/src/bitwarden/client_extra.rs:443-464` & `models.rs:403-405` 改为 `POST /api/two-factor/send-email-login` 并携带 `deviceIdentifier`（复用 `client.rs::device_identifier`）。
6. **`store::change_password` 损坏全部附件 + `.tmp` 误删 + 原始密钥未擦除**：`crates/core/src/store.rs:113-139`：
   - 改密前派生 `crypto::MasterKey::derive`（自动擦除）；
   - **修复附件变砖**：在提交新 `.kvlt` 前，若存在 `<vault>.kvlt.attachments/`，用旧钥解密并新钥重加密所有附件 blob（通过 `.tmp` + 失败回滚保证原子安全）；
   - `rotate_backups()` 不得在 `rename(tmp, path)` 前把唯一在线主文件移走后在失败时删掉 `.tmp`（改为先复制备份保留原 `path`，最后再原子 `rename(tmp, path)`）。

### P1（必修复）
7. **Passkey 写回保护**：`client_extra.rs:132, 334-335, 393-394` & `sync.rs:134-142`：保留 `cipher_id`/所属条目关联（或无损保存原始 `Fido2CredentialDto`），避免 `update_cipher` 清空远端 Passkeys；`encode_fido2_credentials`（`:291-302`）保留 UUID 格式 `credentialId` 与 `rp_name`（不要把 UUID 改成 `"b64."` 导致重复/失效墓碑！）；显式向上回报 `skipped` 数量。
8. **组织条目创建/更新协议**：`client_extra.rs:361-416` 使用 `POST /api/ciphers/create` 包装 `{"cipher": ..., "collectionIds": [...]}`；`CipherDto` 解析 `collectionIds` 并随映射保存，避免更新组织条目时丢 collection 或无 sync 上下文时错用 `user_key`。
9. **部分解密失败不得用空串覆盖本地有效值**：`sync.rs:285-295, 325-329`、`sync_extra.rs:17-34, 152-154`：核心凭据字段解密失败时跳过该条目（不覆盖本地、不推进 `revision_date`），允许 `name == None` 但 `value` 非空的自定义字段保留。
10. **KDBX 同步与导出全部数据安全修复**：
    - `kdbx/sync.rs:260-266`：把 `deleted` 透传给 `import::item_from_entry`（禁止复活回收站条目！）。
    - `kdbx/sync.rs:265-268` + `kdbx/import.rs:374-396`：先做 `is_duplicate_of_local` 再迁移附件（防每次变更泄漏重复孤儿附件！）。
    - `kdbx/export.rs:189-192` + `private_io.rs:15-29`：改为同目录 `.tmp`（`0o600` + `sync_all`）+ 原子 `rename`。
    - `kdbx/export.rs:220`：改用 `matches!(field.effective_kind(), FieldKind::Hidden)`，防 `FieldKind::Hidden` 明文写入 KDBX XML。
    - `kdbx/sync.rs:163-173`：三元去重命中无锚点条目时**原地补写 `kv:id` 锚点**而非重复插入副本；`export.rs` 避免同名 `"回收站"` 文件夹落进回收站组；`kdbx/import.rs:117` 导出侧改判 `!pw.is_empty()`（保留纯空格口令语义）。
    - `kdbx/export.rs:155-158, 198-231`：写回时保留未映射字段（次要 URL / 历史 / 收藏 / reprompt / archived_at 等尽量保留或不盲 `clear()` 抹掉远端非映射属性）。
    - `kdbx/sync.rs:163-175, 209-214`：锚点条目写回前比较 `entry.times.last_modification` 与本地 `updated_at`，避免盲覆盖外部更新。
11. **导入器 4 处丢数据 + BOM 修复**：
    - `importers/extra_sources.rs:291-294`：`import_keeper_csv` `.map_while(Result::ok)` → `.filter_map(Result::ok)`；
    - `importers/extra_sources_json.rs:32-38`：`import_dashlane_json` 按来源数组标记 `is_note` 而非 `entry.get("content").is_some()`；
    - `importers/extra_sources.rs:499-515`：`import_protonpass_csv` `autofillUrls` 为空 `[]` 时回退 `url` 列；
    - `importers/extra_sources_json.rs:321-330`：`import_protonpass_json` 回退读 `content.username` 并跳过 `type == "alias"`；
    - 统一剥离 UTF-8 BOM (`\u{feff}`)、`split_folder_path` 按来源分隔符拆分、Dashlane CSV 回退 `username2`/`username3`、Keeper JSON 保留多值字段、无法解析的 TOTP 原值保留为隐藏自定义字段。

### P2（顺手清理）
- `sync.rs:316-319`：`uri_match_modes` key `.trim()`。
- `sync.rs:510-512`：`equivalent_domains` 同步仅覆盖远端部分（不抹掉用户自定义组，远端清空时同步清空）。
- `client.rs:406-416` / `client_extra.rs:469-504`：`refresh_login` 拒绝空 `access_token`、保留旧 `refresh_token` 若新值为空、上报 refresh 失败原因。
- `client_extra.rs` / `sync.rs:541-555`：`overwrite_fields` 保留本地专属子字段、`encode_password_history` 跳过空项、`strip_name_suffix` 兼容无空格中文名、去掉非标 `startMonth`/`startYear` 覆盖问题。
- `sync.rs:395-406, 424-444`：`by_cipher` 仅索引当前 `account_id`；远端软删撞上本地 `dirty` 时留冲突提示。

---

## Track 2 — App UI / `ui.local` / 安全门控 / 排版修复（Reviewer B 全部 P0/P1/P2 + 2 处 PNG 修复）

**文件归属**：`crates/app/src/views/modals_{reprompt,presets,twofa,folders,kdbx}.rs`、`crates/app/src/views/modals.rs`、`crates/app/src/views/sends.rs`、`crates/app/src/views/sends_cloud.rs`、`crates/app/src/views/settings_security.rs`、`crates/app/src/views/vault/{mod,vault_toolbar,detail,detail_fields,bulk,attachments}.rs`、`crates/app/src/views/accounts.rs`、`crates/app/src/app_security.rs`、`crates/app/src/shell.rs`。

### P0（必修复）
1. **`modals_reprompt.rs:128-184`**：补 `ui.local_mut("reprompt_pw", String::new, |s| *s = pw);` 回写，取消/dismiss 清空 `reprompt_pw` 与 `reprompt_err`（并在 `lock_now()` 清理 `GATE.pending`）。
2. **`modals_presets.rs:248-274`**：把 `new_name` 回写与 `.clear()` 都移出 `ui.row()` 到外层 `ui.dialog` 作用域（与读取处完全同层）。
3. **File Send 口令（UI 对接 Track 1）**：`sends.rs:593-599` / `sends_cloud.rs:508-514` 若后端已支持则端到端传递；否则在 UI 禁用/报错提示，绝不静默丢弃口令。
4. **全路径补齐 `reprompt` 门控**：`detail_fields.rs:228-278`（`secret_row` 显隐与复制，勿直接翻转全局 `vault_reveal_pw`）、`detail.rs:195`（编辑按钮）、`detail_fields.rs:35`（Auto-Type）、`detail_fields.rs:201-224, 281`（`labeled_copy_row`/`copy_expanding` 含敏感占位符）、`quick_search.rs:455-488, 504-510`（`CopyMainField`/`CopyTotp`/`AutoType`）、`bulk.rs:383-401`（批量导出含 `reprompt` 条目时）。
5. **`settings_security.rs:279-287, 299-306` `change_password` 加固**：无条件调用 `keyring_unlock::clear(&app.vault_path)`（去掉 `has_stored_cached` 门控）；`reopen` 失败时仍清理 PIN/密钥环/指纹并立即 `app.lock_now()`（防旧句柄保存回滚口令！）；推进 `lock_epoch`（让 5 分钟 reprompt 宽限立即失效）并回报 `pin_unlock::clear` 错误；草稿口令改 `Zeroizing<String>`。

### P1（必修复）
6. **`sends.rs:197 vs 454` `sends_hide_map` 作用域错位**：统一提升到 `sends::render` 外层作用域（否则 `hideEmail` 恒 `false` 泄漏邮箱！）；顺带修 `shell.rs:105` vs `sends.rs:366` `sends_focus_new` 作用域。
7. **`vault/mod.rs:301-306, 341, 385` vs `bulk.rs:86, 428` `vault_bulk_sel` 作用域错位**：提升到 `vault::render` 外层作用域，修复宽屏分栏（≥1367px）批量勾选失灵。
8. **`modals_twofa.rs:65, 135, 165` + `app_security.rs:74, 110-116`**：为 `PENDING` 加单调请求 ID（只清理自身 id）；加 `modals_twofa::clear_on_lock()` 在 `lock_now()` 中发送 `Cancel` 并清空 `PENDING`/`STATUS`/`WAKER`。
9. **`sends_cloud.rs:329, 447`**：编辑云端 Send 时保留原 `expires_at`（绝不硬传 `None` 清空过期时间！）；校验非空 `max_accesses` 非法输入报错（勿 `.ok()` 变无限制）。
10. **`modals_folders.rs:292-307, 427-449`**：远端文件夹 CRUD 卸载到 `UiBus` 异步线程（禁止 UI 线程阻塞 HTTP！），并用返回的远端 UUID 更新本地文件夹 id；拆分 `new_name` 与 `rename_buf` 输入框状态。
11. **PNG 视觉 Bug ①：`modals.rs:86-99` 顶部 10 类 `ui.segmented` 裁切 `GPG`**：改为可换行 `ui.flow().gap(4)` 芯片条或 `ui.select` 下拉（不再在 512px `ui.dialog` 内溢出！）；顺带在切换离开 `Login` 类型时清理隐藏的登录凭据草稿。
12. **PNG 视觉 Bug ②：`vault_toolbar.rs:232-329` 单行溢出**：拆为两行工具栏（第 1 行：充分拉伸的搜索框 + 排序 + 降序 + 语法帮助；第 2 行：`ui.flow` 包裹体检/方案/文件夹管理/标签/账户/文件夹筛选）；顺带把 `bulk.rs:150-225` 改为 `ui.flow()` 防 1000px 窄窗溢出。
13. **`modals_kdbx.rs:96-99, 739-743` + `app_run.rs:668, 677-713`**：拆开 `EXPORT_BUSY`/`SYNC_BUSY` 完成标签并带 `epoch`；`KdbxImportDone` 携带并合并 `pulled.folders`（接通 Track D 留下的文件夹合并接线点！）；草稿口令改 `Zeroizing<String>`。
14. **`vault/attachments.rs:369`**：调用 `attachments::upload_with_limit(..., max_attachment_bytes(app.cfg.attachment_max_mb))`，让用户配置生效。
15. **`accounts.rs:389-391`**：同步更新过期警示文案，与 `collect_push_batch` 实际跳过类型一致。

---

## Track 3 — Watchtower / 邮件转发 / 搜索 / 跨平台编译修复（Reviewer C 全部 P0/P1 + 核心 P2）

**文件归属**：`crates/app/src/window_privacy.rs`、`crates/app/src/autostart.rs`、`crates/app/src/autotype_ui.rs`、`crates/app/src/update_check.rs`、`crates/app/src/app.rs`（仅 `refresh_watchtower`）、`crates/app/src/views/{generator_relay,settings_import,watchtower,quick_search}.rs`、`crates/core/src/{email_relay_extra,watchtower,watchtower_extra,url_match,search,search_query,generator}.rs`、`crates/browser-bridge/src/matcher.rs`。

### P0（必修复）
1. **Windows & macOS 编译错误**：`crates/app/src/window_privacy.rs:84` 参数 `_allow` → `allow`（Linux 分支内 `let _ = allow;`）；同时 `LAST_APPLIED` 缓存 `(handle_id, target)`，修复最小化到托盘重开新窗口防截图失效及旧版 Win10 逐帧重试。
2. **Windows 测试编译错误**：`crates/app/src/autostart.rs:16` `use std::path::Path;` 放宽为 `#[cfg(any(not(windows), test))]`。
3. **Fastmail JMAP SSRF & Bearer 泄漏**：`crates/core/src/email_relay_extra.rs:130-165` 用 `url::Url` 校验 `apiUrl` 与 `base` 同源（或仅允许 https 且同源；回环 http 仅在 `base` 为回环 http 时放行）。
4. **Windows Run 注册表路径未加引号**：`crates/app/src/autostart.rs:173-184` 改为 `format!("\"{}\"", exe.display())`；同时修 XDG `.desktop`（`:56-72`）拒 CR/LF 并按规范转义 `\`, `"`, `` ` ``, `$`, `%` -> `%%`；Unix `home()`（`:32-36`）在 `HOME` 缺失时返回 `Err`（勿写 CWD）。

### P1（必修复）
5. **Email relay 安全与状态修复**：
   - `email_relay_extra.rs:211, 254, 288, 314, 331`：校验 `domain`/`zone_id` 拒 `/`, `\`, `?`, `#`, 空白, `..`；禁用跨域重定向（`redirect::Policy::none()`）；非回环强制 `https://`；`create_mailcow` 解析 JSON 数组识别 `"error"`/`"danger"`。
   - `views/generator_relay.rs:27, 173-200, 411, 433-456`（+ `app_run.rs:664`）：`Err` 时必须解除 `busy` 锁；先检查 `epoch == app.lock_epoch` 再入历史/写剪贴板（并在 `lock_now()` 清 `RELAY_RESULT`）；`api_key` 用 `Zeroizing`。
6. **灾备恢复与 CSV 导出安全**：`views/settings_import.rs:308-337, 410, 579-592, 703-715`：`RestoreDraft` 绑定 `lock_epoch`（锁定即清）、口令用 `Zeroizing`、避免每帧深拷贝整座 `Vault`；覆盖恢复加确认弹窗与保存失败回滚/清理旧选中态；`export_csv_to` 在 Unix 强制 `mode(0o600)`。
7. **`autotype_ui.rs:175-190, 210-221, 296`**：在 UI 局部状态显式保存选中的 `SequenceTemplate`（按条目/打开初始化），修复 `Custom` 选不中回弹。
8. **HIBP 鉴权与响应体 OOM 防护**：`watchtower_extra.rs:22, 296-300` 改用 `.header("hibp-api-key", ...)` + `User-Agent`；`watchtower_extra.rs:311-319` 与 `update_check.rs:112-118` 改用 `response.take(max_bytes + 1).read_to_end(...)` 防止 chunked 绕过上限。
9. **Watchtower 检测逻辑与刷新修复**：
   - `watchtower.rs:314-316`：`ExpiringSoon` 包含已过期 `expires_at < now_dt`；
   - `watchtower.rs:484`（及 `browser-bridge/src/matcher.rs:32`）：兼顾 `uri_match_modes` 与 `equivalent_domains`；
   - `watchtower.rs:269, 543`：检查全部 URL（勿只 `find_map` 第一条）；
   - `watchtower.rs:547` + `views/watchtower.rs:155, 478`：RP ID 归一小写并用 `host_in_index` 匹配子域；
   - `watchtower.rs:289`：按解析后 `parsed.scheme() == "http"` 判断（防前导空白绕过）；
   - `app.rs:589`：`refresh_watchtower()` 复用 `extras_from_cfg` + `scan_with`（不再丢弃配置开关与目录缓存！）。
10. **`url_match.rs:146-161, 293-315`**：归一化剥离 FQDN 尾点 `.` 并 `.trim()`（修复 `https://evil.com.` 绕过 `is_blocked`！）；等价域名 `BaseDomain` 保留 scheme/port 校验与子域匹配；`Exact`/`StartsWith` 不再套用等价域名放宽。
11. **快搜与搜索修复**：
    - `views/quick_search.rs:231, 257`：先过滤 `can_autotype` 再 `.take(8)`；`:477` `.max(0)`；`:523-531` 勿对原始秘密值做 `{...}` 占位符二次展开；
    - `search.rs:162-194`：`word_rank` 补 `identity_email`；
    - `search_query.rs:237-266`：支持 `-type:` / `-kind:` 否定过滤，矛盾布尔限定（如 `is:archived -is:archived`）产出空集而非后写覆盖。

### P2（顺手清理）
- `update_check.rs:21, 129, 142`：`KEYVAULT_REPO` 改为 **`"dwdcth/keyvault"`**、用 `url::Url` 校验 host 为 `github.com`、`parse_semver` 剥离 `+build` 后缀。
- `watchtower_extra.rs:229-245, 276`：原子写临时文件改用 UUID/原子计数器后缀，`update_meta` 加 `Mutex`。
- `views/watchtower.rs:46-47, 161, 173-174, 405, 490`：锁定时重置 `wt_scanning` 与 `DIR_UPDATE_RESULT`、`load_meta` 缓存避免每帧读盘、`hibp_api_key` 改 `Zeroizing`。
- `generator.rs:187, 313, 387`：`RandomChars` 长度校验 `4..=64`、`username_entropy_bits` 下限 `0.0`、`SshKeyPair.private_key` 改 `SecretString`。
- `watchtower.rs:700`：SSH 模数解析用 `checked_add(4)`。
- `views/vault/detail.rs:263`：归档/取消归档同步更新 `it.updated_at = chrono::Utc::now()`。

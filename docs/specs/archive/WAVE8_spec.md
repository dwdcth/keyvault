# Wave 8 Specification — Browser 2.7.10 Fixes + Full Audit Remediation

> Baseline: local checkpoint on top of `8328af8` (includes account edit, Chinese horizontal brass padlock icon, `lock_on_close`, `biometric` baseline, `431 passed / 0 failed`).
> Inputs:
> 1. Real Chromium 156 + PyNaCl + KeePassXC 2.7.10 wire-protocol audit (`wG:p2`).
> 2. Read-only Functionality / Performance / Usability audit (`Code Quality Reviewer`).
> 3. User decisions: merge `lock_on_close` into 「自动锁定」 dropdown; keep `LocalAuthentication.framework` linked under `-Wl,-dead_strip_dylibs`; schedule **Auto-Type (3-platform)** + **Linux `org.freedesktop.secrets`** for **Wave 9**.

## Hard Rules
- Zero forbidden deps (`webkit2gtk`, `gtk`, `gdk`, `libsoup`, `wry`, `tao`, `dioxus`, `rfd`, `notify-rust`, `openssl`, `native-tls`, `gpgme`, `libdbus`, `libusb`, `libsecret`).
- Strictly `<= 800` lines per `.rs` file (`LC_ALL=C wc -l`). Watch ceiling files:
  - `crates/app/src/app.rs` (797L), `crates/core/src/bitwarden/client.rs` (797L), `crates/core/src/kdbx/export.rs` (797L) — extract helper modules before adding lines!
  - `session.rs` (773L), `bitwarden/sync.rs` (761L), `win_pipe.rs` (748L), `daemon_client.rs` (737L), `detail.rs` (727L), `enc.rs` (726L), `config.rs` (707L), `daemon/state.rs` (700L).
- No `git commit`, `git push`, `git reset`, or cross-compile publishing inside worker tracks (leave to coordinator after acceptance).
- Preserve all existing passing tests and add targeted unit/integration tests for every P0/P1 fix.

## Frozen Cross-Track Contracts
1. `keyvault_core::crypto::ciphertext_with_nonce` -> `Result<Vec<u8>, CoreError>` (no `.unwrap_or_default()`).
2. `keyvault_core::store::VaultFile::relock_with_key(&self, vault: &Vault, key: &MasterKey) -> Result<(), CoreError>` (encrypt + write `0o600` `.tmp` + `sync_all`, *then* rotate backups, *then* rename). Keep `relock(&self, password, vault)` delegating through it so callers remain clean.
3. `keyvault_core::generator::generate_password` validates length cap (`1..=1024`; `lan-server` caps `1..=128`).
4. `keyvault_core::export::export_items_json(items: &[&VaultItem]) -> Result<String, CoreError>` (slice-based, avoids cloning entire `Vault`).
5. `keyvault_browser_bridge::PROTOCOL_VERSION = "2.7.10"`.
6. `keyvault_browser_bridge::protocol::LoginEntry` adds `#[serde(skip_serializing_if = "Option::is_none")] pub expired: Option<String>`.
7. `keyvault_app::views::vault::attachments::clear_preview()` (clears static plaintext preview buffer; called from `lock_now()`).
8. `keyvault_app::biometric::has_stored_cached(&Path)` remains the cached query (add non-blocking background refresh on cache miss).
9. `keyvault_app::bus::AppMsg` stays owned by Track B (add any needed async completion variants once upfront if shared: `DaemonProbed(Option<StatusInfo>)`, `RelayCreated(Result<String, String>)`, `KdbxOpDone(Result<String, String>)`, `BackupListReady(Vec<BackupEntry>)`, `GpgOpDone(...)`, `WatchtowerDone(WatchtowerReport)` — Track C uses clean `UiBus` / helper hooks).

## Track A — Browser Protocol 2.7.10 + Core / Daemon / SSH / LAN (Backend)
Owned files:
- `crates/browser-bridge/**` (including `tests/e2e.rs`, `tests/passkeys_e2e.rs`)
- `crates/browser-host/src/main.rs`
- `crates/core/src/{crypto,store,generator,passkeys,hibp,export}.rs`
- `crates/core/src/bitwarden/{sync,client}.rs`
- `crates/core/src/kdbx/export.rs` (extract small helper file if needed to stay `<= 800`)
- `crates/daemon/src/{ipc,state}.rs`
- `crates/ssh-agent/src/service.rs`
- `crates/lan-server/src/http.rs`

Tasks:
1. **Browser P0-1 (`session.rs`)**: `change-public-keys` must validate `envelope.nonce` (24-byte base64; empty/invalid -> `errorCode "3"`) and return `nonce = B64(increment_nonce(&n))`.
2. **Browser P0-2 (`protocol.rs`, `passkeys.rs`, `session.rs`)**: Match official KeePassXC-Browser 2.7.10 wire format for `passkeys-register` and `passkeys-get`: accept top-level `publicKey` JSON object + `origin` / `relatedOrigins` / `groupName` / `keys`, return top-level `response` containing nested `PublicKeyCredential` (`id`, `rawId`, `response`, `type`). Update `passkeys_e2e.rs` to test the official wire shape!
3. **Browser P0-3 (`browser-bridge/src/lib.rs`)**: Set `PROTOCOL_VERSION = "2.7.10"`.
4. **Browser P1-1 (`session.rs`)**: Populate `resp.version = Some(PROTOCOL_VERSION)` on every encrypted response.
5. **Browser P1-2 (`browser-host/src/main.rs`)**: Ignore non-flag positional arguments (Chromium passes `chrome-extension://.../`, Firefox passes extension ID). Add unit tests verifying both are ignored and unknown `--flags` still error.
6. **Browser P1-3 (`manifest.rs`)**: Add `#[cfg(target_os = "macos")]` returning `~/Library/Application Support/{Google/Chrome, Chromium, Mozilla, Vivaldi, BraveSoftware/Brave-Browser, Microsoft Edge}/NativeMessagingHosts` (add unit test for path builder).
7. **Browser P2-2 (`protocol.rs`)**: Add optional `expired: Option<String>` on `LoginEntry`.
8. **Core P0-8 (`crypto.rs`, `store.rs`, `kdbx/export.rs`, `export.rs`)**: `ciphertext_with_nonce` returns `Result`; `relock` / `relock_with_key` encrypts & writes `.tmp` (`0o600` Unix + `sync_all`) *before* rotating backups & renaming; zeroize temporary plaintext JSON buffers with `zeroize::Zeroizing`; add `export_items_json`; enforce `0o600` on `kdbx/export.rs`.
9. **Core P0-11 (`bitwarden/sync.rs`, `bitwarden/client.rs`)**: `overwrite_fields` preserves local `attachments`, `tags`, `fields`, `expires_at`, `password_changed_at` when remote lacks them; import secondary URIs; replace O(N*M) mapping scan with `HashMap<&str, _>`; in `client.rs` (minimal swap, `<= 800`), wrap tokens in `SecretString` and only require RSA `private_key` when org keys exist.
10. **Core P0-12 (`generator.rs`, `lan-server/src/http.rs`)**: Bound password length (`1..=1024` in core; `1..=128` in `lan-server`). Add CSP / `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY` headers in `lan-server/src/http.rs` and add batch `export_all` method on `VaultBackend` to remove N+1 in `GET /api/export`.
11. **Core Perf (`hibp.rs`, `passkeys.rs`)**: Single SHA-1 per password + `Add-Padding: true` + bounded parallel prefix fetches (4–8 threads); wrap Ed25519 `seed` in `Zeroizing`.
12. **Daemon P0-6 & P0-7 (`daemon/src/ipc.rs`, `daemon/src/state.rs`)**: Only call `ctx.hub.touch()` on `Op::Attach`; only call `refresh_activity()` on user vault ops (`Unlock`, `List`, `Get`, `Totp`, `BackupNow`), not `Status`/`Attach`/`Prompt::List`. Fix `set_login` to preserve existing notes/secondary URLs, upsert URL, default new `name` to parsed host, set `password_changed_at` + `mark_dirty`. Cache `MasterKey` in `Inner` and use `relock_with_key`.
13. **SSH Agent P0-4 (`ssh-agent/src/service.rs`)**: Clone needed `SshKeyEntry` fields and `drop(entries)` *before* calling `self.approval.approve(&info)` (fixes 30s UI deadlock). Tighten Unix socket directory/umask permissions before bind.

## Track B — App Security, Biometric Fixes, Runtime State & Modals
Owned files:
- `crates/app/src/app.rs` (extract `app_security.rs` if >800!)
- `crates/app/src/{app_run,biometric,bus,edit,daemon_client,platform,ssh_agent_ui,browser}.rs`
- `crates/app/src/views/{lock,accounts,modals,modals_sync,modals_kdbx}.rs`

Tasks:
1. **macOS `LocalAuthentication` link fix + `biometric.rs` P2/P3**: Reference `OBJC_CLASS_$_LAContext` directly inside `#[link(name = "LocalAuthentication", kind = "framework")]` so `-Wl,-dead_strip_dylibs` retains `LocalAuthentication.framework` in `LC_LOAD_DYLIB`. Force `LC_ALL=C` on `fprintd-list` / `fprintd-verify` subprocesses. On `stored_cache` miss, return `false` immediately and refresh asynchronously via `UiBus` (no UI-thread D-Bus stall). Wrap password copy in `Zeroizing`.
2. **Lock screen P0-1 & UX (`lock.rs`)**: Only show `demo_button` when `app.first_run` is true (never silently overwrite existing `vault.kvlt`). Wire `Enter` key submission on unlock/create password fields.
3. **Edit modal P0-2 & UX (`edit.rs`, `app.rs`, `modals.rs`)**: Preserve `fields`, `attachments`, `folder_id`, `expires_at`, `password_changed_at`, secondary URLs, and existing `TotpConfig` params when updating an item. Tailor visible base fields to `kind_tag`. Use `ui.textarea` for SSH private keys. Warn/confirm before `kind_tag` wipe. Validate `pw_mismatch` properly. Use `FileDialog::save_file` in encrypted backup modal.
4. **Daemon prompt P0-3 (`daemon_client.rs`)**: `run_prompt_dialog` error fallback MUST reject (`prompt_respond(id, false)`) instead of auto-approving! Cap `read_line` at 1 MiB. Extract helper if approaching 800L.
5. **Secret wipe on `lock_now()` P0-9 & `MasterKey` cache (`app.rs`/`app_security.rs`, `app_run.rs`)**: Clear `gen_ssh`, `gen_result`, `gen_history`, `edit_draft`, `modal_export_password`, `wt_report`, `wt_hibp_items`, `cloud_sends`, `send_draft`, call `attachments::clear_preview()`, bump a lock-epoch counter (so UI-local secrets in `settings_gpg`/`generator_relay`/`lock_daemon_pw` clear on next render), drop cached `MasterKey`. Ignore stale `AppMsg::BitwardenSyncDone` arriving while `self.locked || self.vault.is_none()`.
6. **Auto-lock & heartbeat (`app_run.rs`)**: Verify CPUI `ui.input().pointer` semantics so idle hover + 1s TOTP repaint never resets `auto_lock_deadline` forever; skip `attach()` heartbeat while `self.locked`.
7. **SSH Agent Push P0-5 (`ssh_agent_ui.rs`)**: Recompute `key_fp` (returning `0` when locked) inside `poll_push()` so unlocking pushes, editing syncs, and locking removes pushed keys.
8. **Browser P0-7 & P2-2 (`browser.rs`)**: Preserve notes & secondary URLs on `set-login`, upsert URL, default new `name` to parsed host, set `password_changed_at` + `mark_dirty`; populate `expired: Some("true")` when expired.
9. **Accounts, Sync & Errors (`accounts.rs`, `modals_sync.rs`, `modals.rs`)**: Route account delete through confirmation dialog, prune `sync_state.mappings` & matching `bw_session`; persist partial Bitwarden push acks on error; propagate `save_vault()`/`config::save()` errors (return `Err` if `vault_file` is `None`); gate Sync/Push on `cloud_busy`; reset `conflict_reveal` on advance/dismiss.
10. **Platform (`platform.rs`)**: Cross-platform `probe_tool` (`std::env::split_paths`, `USERPROFILE`, Unix exec bit `0o111`); persistent singleton `Mutex<Option<arboard::Clipboard>>`.
11. **Async offload (`bus.rs`, `app_run.rs`, `modals_kdbx.rs`, `modals.rs`)**: Offload `daemon_client::probe_default`, `kdbx::import_kdbx`, `kdbx::export_kdbx`, and `export_encrypted_backup` onto `UiBus`.

## Track C — Settings Dropdown + Reorganization, Views Perf & UX Polish
Owned files:
- `crates/app/src/shell.rs`
- `crates/app/src/views/vault/{mod,detail,bulk,attachments,passkeys}.rs`
- `crates/app/src/views/{quick_search,watchtower,generator,generator_relay,sends,sends_cloud,daemon_vault}.rs`
- `crates/app/src/views/settings*.rs`

Tasks:
1. **Merge 「关闭窗口时」 into 「自动锁定」 dropdown (`settings.rs`)**: Remove the separate `关闭即锁` switch row! Options: `永不 (0)` / `5 分钟` / `10 分钟` / `15 分钟` / `30 分钟` / `60 分钟` / `关闭窗口时 ("close")`. Selecting `"close"` sets `cfg.lock_on_close = true`, `cfg.auto_lock_minutes = 0`, `set_auto_lock = 0`, saves & stops timer immediately; selecting any numeric option sets `cfg.lock_on_close = false`, updates both `set_auto_lock` & `cfg.auto_lock_minutes`, saves & calls `touch_auto_lock()` immediately.
2. **Settings sub-nav & fixes (`settings*.rs`)**: Add segmented sub-nav tabs (`常规` / `安全与解锁` / `集成与服务` / `规则与备份` / `开发者` / `导入`) — place `settings_security` right inside `安全与解锁`! Reuse `biometric::has_stored_cached()` in `settings_security.rs` (stop per-frame D-Bus IPC!). On backup restore (`settings_rules.rs`), call `app.lock_now()` immediately; stop per-keystroke `save_cfg()`/`list_backups()` on `backup.dir` and refresh asynchronously. Persist `cfg.lan.enabled = true` only after `lan_enable` succeeds (`settings_service.rs`). Show feedback if hotkey parse/bind fails (`settings.rs`); show unsaved-changes badge for draft fields. Short error badges + use `copy_text` for `export SSH_AUTH_SOCK=...` (`settings_dev.rs`). Fixed label width (`settings_import.rs`). Offload `settings_gpg.rs` ops & clear secrets on lock epoch.
3. **Vault perf & UX (`vault/*`)**: Master-detail horizontal split when wide (`>= 1100px`) so detail opens above the fold. Snapshot `vault_bulk_sel` once into `HashSet<String>` (fix O(N²)); cache tag/account filter; unify sort tie-breaker; remove unlocked `pick_vault_file` poller from `vault/mod.rs`. Route `BulkAction::Purge` & passkey delete through confirm dialogs; `MoveToFolder` by folder `id`; slice-based `ExportJson`. `attachments.rs`: expose `clear_preview()`, cache derived key inside unlocked session (cleared on lock), atomic upload rollback & safe delete order, `0o600` decrypted export. `detail.rs`: colored active favorite star, scrollable monospace revealed SSH private key, display secondary `urls`/`updated_at`/`expires_at`/account label, honor `cfg.tools.browser_path`, unique `(idx, label)` keys on custom fields; match secondary URLs in `passkeys.rs`.
4. **Shell / Quick Search / Generator / Sends / Watchtower / Daemon Vault**:
   - `shell.rs`: wire `Ctrl+F` (`Shortcut::command('f')`) + header search icon to open Quick Search; fix Sends header button; persist sidebar theme toggle; clickable whole nav row.
   - `quick_search.rs`: clickable rows, `{placeholder}` expansion on copy, cache hits by `(vault_rev, query)`.
   - `generator.rs`: stable history `ui.key`, "保存为条目" on `ssh_result`, passphrase slider shows word count, scrollable revealed private key.
   - `generator_relay.rs`: async HTTP via `UiBus`, `Zeroizing` `api_key` cleared on lock epoch, drop duplicate copy toast.
   - `sends.rs` / `sends_cloud.rs`: delete confirmation, `notes` input, remove dead `send_last_copied`, left-group heading+badge, gate actions on `cloud_busy`.
   - `watchtower.rs`: clickable whole card, keep grid/clear stale `wt_focus` when `findings_total == 0`, async `zxcvbn` / HIBP passes only `(id, password)`.
   - `daemon_vault.rs`: drop global `Mutex` before render/IPC, offload IPC, don't let `Enter` hijack `unlock_pw`.

## Acceptance Criteria
1. `LC_ALL=C wc -l` confirms every `.rs` file `<= 800` lines.
2. `cargo clippy --workspace --all-targets -- -D warnings` -> 0 errors / 0 warnings.
3. `cargo test --workspace` -> 100% pass (re-run once to confirm zero flake).
4. Coordinator independently verifies:
   - Real `keyvault-browser-host` subprocess with positional `chrome-extension://.../` arg + `change-public-keys` `nonce+1` + `version "2.7.10"` + official `passkeys` payload shape.
   - Updated offscreen PNGs (`settings_light.png`, `settings_dark.png`, `vault_light.png`, `lock_light.png`).
   - macOS `aarch64-apple-darwin` build: `audit_binary.py macos --arch arm64` 4/4 OK **AND** `LocalAuthentication.framework` explicitly present in `LC_LOAD_DYLIB`! Repackage `KeyVault.app` with `AppIcon.icns` + `NSFaceIDUsageDescription`.
   - Windows `x86_64-pc-windows-gnu` build: 0 errors / 0 warnings, `audit_binary.py windows` OK.
   - Linux release `ldd` audit: zero forbidden libs.

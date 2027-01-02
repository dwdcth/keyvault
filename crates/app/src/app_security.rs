//! 锁定与剪贴板安全生命周期（Wave 8 自 `app.rs` 抽出，控其行数红线）。
//!
//! - `lock_now`：擦除主密码 / 明文保险库 / 云端会话 / 生成器与弹窗内的
//!   驻留明文，并递增 `lock_epoch`（供设置页等 UI 局部明文按纪元失效）；
//! - 剪贴板三件套：复制即启动自动清空倒计时；
//! - `touch_auto_lock`：用户活跃时推迟自动锁定截止时刻。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::app::KeyVaultApp;
use crate::platform;

/// 剪贴板保活重申周期（秒）。
const CLIPBOARD_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// 剪贴板保活记录（仅在启用 `clipboard_keep_alive` 时驻留，Drop 自动擦除）。
struct ClipKeepAlive {
    secret: Zeroizing<String>,
    hash: [u8; 32],
    last_refresh: Instant,
}

static CLIP_KEEP_ALIVE: Mutex<Option<ClipKeepAlive>> = Mutex::new(None);

fn lock_keep_alive() -> std::sync::MutexGuard<'static, Option<ClipKeepAlive>> {
    CLIP_KEEP_ALIVE.lock().unwrap_or_else(|e| e.into_inner())
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn should_refresh_keep_alive(
    enabled: bool,
    deadline: Option<Instant>,
    last_refresh: Instant,
    now: Instant,
) -> bool {
    enabled
        && deadline.is_some_and(|dl| now < dl)
        && now.saturating_duration_since(last_refresh) >= CLIPBOARD_KEEP_ALIVE_INTERVAL
}

fn clipboard_matches_secret(current: &str, expected_hash: &[u8; 32]) -> bool {
    let actual = sha256_bytes(current.as_bytes());
    keyvault_core::crypto::constant_time_eq(&actual, expected_hash)
}

impl KeyVaultApp {
    /// 剪贴板清空秒数（设置草稿优先）。
    pub fn clipboard_secs(&self) -> u64 {
        self.set_clip_clear.max(1) as u64
    }

    /// 复制文本到剪贴板并启动自动清空倒计时。
    pub fn copy_secret(&mut self, text: &str, label: &str) {
        if platform::copy_text(text) {
            let now = Instant::now();
            self.clipboard_deadline =
                Some(now + Duration::from_secs(self.clipboard_secs()));
            self.clipboard_label = label.to_owned();
            if self.cfg.clipboard_keep_alive {
                *lock_keep_alive() = Some(ClipKeepAlive {
                    secret: Zeroizing::new(text.to_owned()),
                    hash: sha256_bytes(text.as_bytes()),
                    last_refresh: now,
                });
            } else {
                self.drop_clipboard_keep_alive();
            }
            self.toast_ok(
                "已复制",
                format!("{label} 已进入剪贴板，{} 秒后自动清空", self.clipboard_secs()),
            );
        } else {
            self.toast_err("复制失败", "剪贴板不可用");
        }
    }

    /// 丢弃剪贴板保活驻留副本（Drop 自动擦除内存）。
    pub(crate) fn drop_clipboard_keep_alive(&self) {
        *lock_keep_alive() = None;
    }

    /// 剪贴板保活轮询（P2-13）：到期前每 10 秒核验 SHA-256 哈希；
    /// 仍为本应用复制的秘密则重申所有权，一旦内容变化或读取失败立即丢弃。
    pub fn poll_clipboard_keep_alive(&mut self) {
        let now = Instant::now();
        if !self.cfg.clipboard_keep_alive
            || self.clipboard_deadline.is_none_or(|dl| now >= dl)
        {
            self.drop_clipboard_keep_alive();
            return;
        }
        let candidate = {
            let guard = lock_keep_alive();
            let Some(entry) = guard.as_ref() else {
                return;
            };
            if !should_refresh_keep_alive(
                self.cfg.clipboard_keep_alive,
                self.clipboard_deadline,
                entry.last_refresh,
                now,
            ) {
                return;
            }
            (entry.secret.clone(), entry.hash)
        };
        let (secret, expected_hash) = candidate;
        let refreshed = arboard::Clipboard::new().ok().and_then(|mut cb| {
            let current = Zeroizing::new(cb.get_text().ok()?);
            if !clipboard_matches_secret(&current, &expected_hash) {
                return None;
            }
            cb.set_text(secret.as_str().to_owned()).ok()?;
            Some(())
        });
        let mut guard = lock_keep_alive();
        if let Some(entry) = guard.as_mut()
            && entry.hash == expected_hash
        {
            if refreshed.is_some() {
                entry.last_refresh = now;
            } else {
                *guard = None;
            }
        }
    }

    /// 立即清空剪贴板。
    pub fn clear_clipboard_now(&mut self) {
        self.drop_clipboard_keep_alive();
        platform::clear_clipboard();
        self.clipboard_deadline = None;
        self.clipboard_label.clear();
    }

    /// 触碰自动锁定计时（用户活跃时调用）。
    pub fn touch_auto_lock(&mut self) {
        if self.set_auto_lock > 0 {
            self.auto_lock_deadline = Some(
                Instant::now() + std::time::Duration::from_secs(self.set_auto_lock as u64 * 60),
            );
        } else {
            self.auto_lock_deadline = None;
        }
    }

    /// 解锁成功后的统一收尾：刷新托盘、重置自动锁定并唤醒等待中的浏览器请求。
    pub(crate) fn on_vault_unlocked(&mut self) {
        crate::generator_state::load_history_from_vault(self);
        self.refresh_tray();
        self.touch_auto_lock();
        crate::browser::notify_unlocked(self);
    }

    /// 立即锁定：擦除主密码、明文保险库与 Bitwarden 云端会话。
    ///
    /// Wave 8 P0-9：同步清空生成器 / 编辑弹窗 / 体检 / 云端缓存的全部
    /// 驻留明文，附件明文预览缓存一并清空；`lock_epoch` 递增使各视图的
    /// 模块级明文（GPG 口令、中继密钥等）在下一帧按纪元失效；缓存的
    /// `MasterKey` 与主密码同时丢弃。
    pub fn lock_now(&mut self) {
        self.locked = true;
        self.unlock_busy = false;
        self.master_password = None;
        self.cached_master_key = None;
        self.vault = None;
        self.vault_selected = None;
        self.vault_reveal_pw = false;
        self.reveal_deadline = None;
        self.vault_folder = None;
        self.vault_search.clear();
        self.vault_filter_kind = keyvault_core::model::ItemKindTag::All;
        self.vault_favorites_only = false;
        self.vault_show_trash = false;
        // 云端会话随锁定一并丢弃（Bearer + 用户密钥不再驻留内存）。
        self.bw_session = None;
        self.bw_session_account = None;
        self.bw_sync_target = None;
        self.sync_busy = false;
        self.hibp_busy = false;
        self.sends_busy = false;
        self.sync_conflicts.clear();
        // 待审批的浏览器配对、解锁等待与 SSH 签名请求：先回传拒绝 / 锁定避免对端悬挂。
        crate::browser::cancel_pending(self);
        if let Some(pending) = self.ssh_agent.pending_sign.take() {
            let _ = pending.reply.send(false);
        }
        self.lock_password.clear();
        self.lock_confirm.clear();
        // 生成器驻留明文（当前结果 / SSH 密钥对 / 历史记录）。
        self.gen_ssh = None;
        self.gen_result.clear();
        self.gen_history.clear();
        // 编辑弹窗草稿（保留 kind_tag 供下次新建沿用类型偏好，其余清空）。
        self.edit_draft =
            crate::edit::EditDraft::blank_with(String::new(), self.edit_draft.kind_tag);
        self.modal_edit_open = false;
        self.modal_export_open = false;
        self.modal_export_password.clear();
        self.modal_add_account = None;
        self.modal_confirm_delete = None;
        self.modal_confirm_delete_account = None;
        // 体检报告（含弱密码命中明细）与 HIBP 命中集。
        self.wt_report = None;
        self.wt_hibp_items.clear();
        // 云端 Sends 缓存与新建 Send 草稿。
        self.cloud_sends.clear();
        self.send_draft = Default::default();
        // 附件明文预览缓存、列表行缓存与各模块级草稿 / 会话状态清空。
        crate::views::vault::clear_preview();
        crate::views::vault::clear_rows_cache();
        crate::views::modals_kdbx::clear_on_lock();
        crate::views::settings_gpg::clear_on_lock();
        crate::views::settings_pass_import::clear_on_lock();
        crate::views::settings_crypto::clear_on_lock();
        crate::views::modals_account_edit::clear_on_lock();
        crate::views::modals_auth_request::clear_on_lock();
        crate::views::accounts_sync::clear_att_on_lock();
        crate::favicons::clear_on_lock();
        crate::brand_icons::clear_on_lock();
        crate::respack_store::clear_on_lock();
        crate::views::daemon_vault::clear_on_lock();
        crate::remote_sync_ui::clear_on_lock();
        // Wave10 审查修复：reprompt 门 / 2FA 待决 / 体检 busy / relay 在途。
        crate::views::modals_reprompt::clear_on_lock();
        crate::views::modals_twofa::clear_on_lock();
        crate::views::modals::modals_edit_extra::clear_on_lock();
        crate::views::watchtower::clear_on_lock();
        crate::autotype::cancel_active();
        crate::autotype_confirm::clear();
        crate::autotype::window::clear_last_target();
        self.undo.clear();
        crate::views::generator_relay::clear_pending();
        crate::views::lock::clear_on_lock();
        // 锁定纪元 +1：模块级 / 视图局部明文据此在下一次渲染时自我清空。
        self.lock_epoch += 1;
        self.clear_clipboard_now();
        self.refresh_tray();
        keyvault_core::crypto::trim_heap();
    }

    /// 释放纯 UI 派生缓存（不清空加密库数据；关窗驻留时调用，下次开窗自动重建）。
    pub(crate) fn clear_ui_caches(&self) {
        self.clear_filtered_cache();
        crate::views::vault::clear_preview();
        crate::views::vault::clear_rows_cache();
        crate::favicons::clear_on_lock();
        crate::brand_icons::clear_on_lock();
    }

    /// 主窗关闭收尾：按需锁定、释放 UI 缓存、保存配置并登记待触发堆回收。
    pub(crate) fn on_main_window_closed(&mut self) {
        if self.cfg.lock_on_close && !self.locked && !crate::views::daemon_vault::is_active() {
            self.lock_now();
        }
        self.clear_ui_caches();
        self.save_cfg();
        if !self.set_close_tray {
            self.should_quit = true;
            self.trim_heap_pending = false;
        } else {
            self.trim_heap_pending = true;
        }
    }

    /// 同步托盘驻留态：无窗驻留时隐藏 macOS Dock 图标并执行待处理的堆回收；
    /// 有窗时恢复 Dock 图标并清除待回收标志。
    pub(crate) fn sync_tray_residence(&mut self, windows_empty: bool, quit_now: bool) {
        if !windows_empty {
            self.trim_heap_pending = false;
            platform::set_dock_visible(true);
        } else if !quit_now {
            platform::set_dock_visible(false);
            if self.trim_heap_pending {
                self.trim_heap_pending = false;
                keyvault_core::crypto::trim_heap();
            }
        }
    }

    /// 驱动后台启动驻留、主窗重开、Dock 图标显隐、堆回收及退出判定。
    pub(crate) fn drive_tray_window_lifecycle(&mut self, app: &mut cpui::AppControl<'_>) -> bool {
        let mut opened_this_tick = false;
        if self.background_hold {
            if !app.windows().is_empty() {
                self.background_hold = false;
            } else if self.tray_tried && self.tray.is_none() {
                self.background_hold = false;
                self.reopen_main = true;
            }
        }
        if self.reopen_main && !self.should_quit {
            self.reopen_main = false;
            opened_this_tick = true;
            let token = self.reopen_main_token.take();
            platform::set_dock_visible(true);
            app.open_window(cpui::Window::MAIN, self.main_window_options());
            app.focus_window_with_token(cpui::Window::MAIN, token.as_deref());
            platform::activate_app_foreground();
        }
        // `AppControl::open_window` 为队列请求，当前 tick 内 `app.windows()` 仍为空。
        let windows_empty = app.windows().is_empty() && !opened_this_tick;
        let quit_now = self.should_quit
            || windows_empty
                && ((!self.set_close_tray && !self.background_hold) || self.tray.is_none());
        self.sync_tray_residence(windows_empty, quit_now);
        quit_now
    }

    /// 迟到的云端完成消息是否应被忽略（Wave 8 P0-9）。
    ///
    /// 后台同步 / 推送线程完成时锁定纪元可能已推进或保险库已被锁定——此时到达的
    /// `BitwardenSyncDone` 等回报若照常处理会把数据写回已清空或新解锁的内存库
    /// （或凭空重建会话），必须静默丢弃。
    pub fn stale_cloud_report_ignored(&self, epoch: u64) -> bool {
        epoch != self.lock_epoch || self.locked || self.vault.is_none()
    }
}

#[cfg(test)]
mod tests {
    use crate::app::{KeyVaultApp, Tab};
    use crate::visual_tests::make_demo_app;
    use keyvault_core::config::AppConfig;
    use keyvault_core::model::SecretString;

    /// 不落盘的内存态应用（tempdir 隔离路径；`AppConfig::default` 同生产默认）。
    fn fresh_app(vault_path: std::path::PathBuf) -> KeyVaultApp {
        KeyVaultApp::new(None, AppConfig::default(), vault_path.with_file_name("config.toml"), vault_path)
    }

    /// P0-9 核心：lock_now 后全部驻留明文清空 + 纪元递增 + MasterKey 丢弃。
    #[test]
    fn lock_now_wipes_resident_secrets_and_bumps_epoch() {
        let mut app = make_demo_app(Tab::Vault, false);
        let epoch_before = app.lock_epoch;
        assert!(app.wt_report.is_some(), "演示应用应已有体检报告");
        // 预置各处秘密。
        app.master_password = Some(SecretString::new("主密码明文"));
        app.cached_master_key = Some(keyvault_core::crypto::MasterKey::derive(
            "主密码明文",
            &[1_u8; 16],
            &keyvault_core::crypto::ARGON2_DEFAULT,
        )
        .expect("派生"));
        app.gen_result = "生成密码明文".to_owned();
        app.gen_ssh = Some(keyvault_core::generator::SshKeyPair {
            public_key: "ssh-ed25519 AAA".to_owned(),
            private_key: SecretString::new("-----BEGIN OPENSSH PRIVATE KEY-----"),
            fingerprint: "SHA256:abc".to_owned(),
            key_type: "ssh-ed25519",
        });
        app.gen_history.push(crate::generator_state::GenHistoryEntry {
            tab: crate::generator_state::GenTab::Password,
            value: "历史秘密".to_owned(),
            at: chrono::Utc::now(),
        });
        app.edit_draft.password = "草稿密码".to_owned();
        app.modal_export_password = "备份口令".to_owned();
        app.wt_hibp_items.insert("hit-1".to_owned());
        // 云端 Sends 缓存借用演示库中的本地 Send 条目。
        app.cloud_sends = app.vault.as_ref().map(|v| v.sends.clone()).unwrap_or_default();
        assert!(!app.cloud_sends.is_empty());
        app.send_draft.password = "发送口令".to_owned();
        app.vault_folder = Some("f-1".to_owned());
        app.vault_search = "secret".to_owned();
        app.vault_filter_kind = keyvault_core::model::ItemKindTag::Login;
        app.vault_favorites_only = true;
        app.vault_show_trash = true;
        let (pair_tx, pair_rx) = std::sync::mpsc::channel();
        app.browser.pending_pairing = Some(crate::browser::PendingPairing {
            id_key: "id".to_owned(),
            key: "k".to_owned(),
            reply: Some(pair_tx),
        });
        app.browser.modal_pair = true;
        let (sign_tx, sign_rx) = std::sync::mpsc::channel();
        app.ssh_agent.pending_sign = Some(crate::ssh_agent_ui::PendingSignApproval {
            fingerprint: "SHA256:x".to_owned(),
            comment: "c".to_owned(),
            reply: sign_tx,
        });
        app.lock_now();
        // 主密码 / 密钥 / 保险库。
        assert!(app.locked);
        assert!(app.master_password.is_none());
        assert!(app.cached_master_key.is_none());
        assert!(app.vault.is_none());
        assert!(app.vault_folder.is_none());
        assert!(app.vault_search.is_empty());
        assert_eq!(app.vault_filter_kind, keyvault_core::model::ItemKindTag::All);
        assert!(!app.vault_favorites_only);
        assert!(!app.vault_show_trash);
        assert!(!app.browser.modal_pair && app.browser.pending_pairing.is_none());
        assert!(matches!(pair_rx.try_recv(), Ok(crate::bus::BrowserReply::PairRejected)));
        assert!(app.ssh_agent.pending_sign.is_none());
        assert_eq!(sign_rx.try_recv(), Ok(false));
        // 生成器 / 弹窗 / 体检 / 云端驻留明文。
        assert!(app.gen_ssh.is_none());
        assert!(app.gen_result.is_empty());
        assert!(app.gen_history.is_empty());
        assert!(app.edit_draft.password.is_empty());
        assert!(app.modal_export_password.is_empty());
        assert!(app.wt_report.is_none());
        assert!(app.wt_hibp_items.is_empty());
        assert!(app.cloud_sends.is_empty());
        assert!(app.send_draft.password.is_empty());
        // 纪元递增（视图模块级明文失效依据）。
        assert_eq!(app.lock_epoch, epoch_before + 1);
    }

    /// 锁定后到达的云端回报必须被忽略（迟到 Sync 守卫）。
    #[test]
    fn stale_cloud_report_ignored_after_lock() {
        let mut app = make_demo_app(Tab::Vault, false);
        let epoch = app.lock_epoch;
        assert!(!app.stale_cloud_report_ignored(epoch));
        assert!(app.stale_cloud_report_ignored(epoch.wrapping_add(1)));
        app.lock_now();
        assert!(app.stale_cloud_report_ignored(epoch));
        assert!(app.stale_cloud_report_ignored(app.lock_epoch));
        // 未解锁（无保险库）同样忽略。
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let bare = fresh_app(dir.path().join("v.kvlt"));
        assert!(bare.locked);
        assert!(bare.vault.is_none());
        assert!(bare.stale_cloud_report_ignored(bare.lock_epoch));
    }

    /// MasterKey 缓存：save_vault 走 relock_with_key（无主密码也可保存），
    /// lock_now 后缓存清空且 vault_file 缺失时保存报错。
    #[test]
    fn save_vault_uses_cached_key_and_errors_without_file() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mut app = fresh_app(dir.path().join("v.kvlt"));
        app.try_create("主密码").expect("创建");
        assert!(app.cached_master_key.is_some());
        // 丢弃主密码：缓存的主密钥足以完成保存（P0 免二次 Argon2id 路径）。
        app.master_password = None;
        app.save_vault().expect("缓存主密钥应足以保存");
        // 锁定后：缓存与主密码均不可用。
        app.lock_now();
        assert!(app.save_vault().is_err());
        // vault_file 缺失（内存态演示库）→ 错误向上传播而非静默成功。
        let mut demo = make_demo_app(Tab::Vault, false);
        demo.vault_file = None;
        assert!(demo.save_vault().is_err());
    }

    #[test]
    fn on_main_window_closed_clears_ui_caches_and_arms_heap_trim_without_locking() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mut app = fresh_app(dir.path().join("v.kvlt"));
        app.try_create("主密码").expect("创建");
        app.cfg.lock_on_close = false;
        app.set_close_tray = true;
        let _ = app.filtered_item_ids();
        app.on_main_window_closed();
        assert!(!app.locked, "未开启关闭即锁定时应保持解锁");
        assert!(!app.should_quit);
        assert!(app.trim_heap_pending);
        app.sync_tray_residence(true, false);
        assert!(!app.trim_heap_pending);
    }

    #[test]
    fn on_main_window_closed_without_tray_requests_quit() {
        let dir = tempfile::tempdir().expect("创建临时目录失败");
        let mut app = fresh_app(dir.path().join("v.kvlt"));
        app.set_close_tray = false;
        app.on_main_window_closed();
        assert!(app.should_quit);
        assert!(!app.trim_heap_pending);
    }

    #[test]
    fn clipboard_keep_alive_predicates_and_hash_match() {
        let now = std::time::Instant::now();
        let dl = Some(now + std::time::Duration::from_secs(30));
        let old = now - std::time::Duration::from_secs(10);
        let fresh = now - std::time::Duration::from_secs(9);

        assert!(super::should_refresh_keep_alive(true, dl, old, now));
        assert!(!super::should_refresh_keep_alive(false, dl, old, now));
        assert!(!super::should_refresh_keep_alive(true, Some(now), old, now));
        assert!(!super::should_refresh_keep_alive(true, None, old, now));
        assert!(!super::should_refresh_keep_alive(true, dl, fresh, now));

        let hash = super::sha256_bytes(b"hunter2");
        assert!(super::clipboard_matches_secret("hunter2", &hash));
        assert!(!super::clipboard_matches_secret("user-copied-text", &hash));
        assert!(!super::clipboard_matches_secret("", &hash));
    }
}

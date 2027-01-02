//! `App` trait 实现：主题注入、自动锁定检测、Toast 弹出、
//! 托盘 / 热键 / 通知 / 单实例生命周期与常驻判定。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use cpui::{App, AppControl, Appearance, TextScale, Ui, Window};
use cpui_desktop::{Event as ShortcutEvent, GlobalShortcuts, SingleInstance, Tray};
use cpui_notify::Notifications;
use keyvault_core::bitwarden::apply_sync;
use keyvault_core::config::ThemeMode;

use crate::app::KeyVaultApp;
use crate::bus::{AppMsg, CloudSendOutcome, SyncOutcome, UiBus};
use crate::platform;
use crate::theme::build_theme_ext;
use crate::toast_state::ToastTone;

/// keyvaultd 心跳间隔：每 30 秒一次 `attach()` + `prompt_list()` 轮询。
const DAEMON_HEARTBEAT: Duration = Duration::from_secs(30);

/// 上次心跳触发时刻（模块级节流，不往 `app.rs` 加字段；`None` = 尚未
/// 触发过 → 首次 update 立即触发一次，尽早声明 UI 在场抑制 `--prompt` 拉起）。
static LAST_HEARTBEAT: Mutex<Option<Instant>> = Mutex::new(None);

/// 上次回报的待决审批摘要（与 `AppMsg::DaemonPrompts` 载荷比对，仅列表
/// 变化时 Toast，避免每 30 秒重复刷同一条提醒）。
static LAST_PROMPTS: Mutex<Option<Vec<String>>> = Mutex::new(None);

/// 外部浏览器打开命令探测列表（Wave 7 跨平台）：Linux 及其它 Unix
/// `xdg-open`、macOS `open`、Windows `explorer.exe`（`ToolDetected` 的
/// tool 字段仍统一为 `"browser"`）。
fn browser_open_tools() -> &'static [&'static str] {
    #[cfg(windows)]
    {
        &["explorer.exe"]
    }
    #[cfg(target_os = "macos")]
    {
        &["open"]
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        &["xdg-open"]
    }
}

impl App for KeyVaultApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        // Wave 10 P1-17：窗口防截图（幂等；allow_screenshots=false 时生效，
        // Windows/macOS 平台 API，Linux 由合成器决定——见 window_privacy.rs）。
        crate::window_privacy::apply(ui, self.cfg.allow_screenshots);
        // 主题 / AMOLED / 缩放 / 语言缓存：不变时跳过重建。
        let theme_needs_apply = ui.local_mut(
            "theme_settings_cache",
            || None::<(ThemeMode, u32, bool, bool, u16, u16, bool)>,
            |c| {
                let cur = (
                    self.set_theme, self.set_accent, self.set_compact,
                    self.cfg.display.amoled, self.cfg.display.ui_zoom_pct,
                    self.cfg.display.text_scale_pct, crate::i18n::is_en(),
                );
                let hit = *c == Some(cur);
                *c = Some(cur);
                !hit
            },
        );
        if theme_needs_apply {
            ui.set_title(platform::app_display_name());
            let light = build_theme_ext(false, self.set_accent, self.set_compact, false);
            let dark = build_theme_ext(true, self.set_accent, self.set_compact, self.cfg.display.amoled);
            ui.set_themes(light, dark);
            ui.set_appearance(match self.set_theme {
                ThemeMode::System => Appearance::System,
                ThemeMode::Light => Appearance::Light,
                ThemeMode::Dark => Appearance::Dark,
            });
            ui.set_zoom(self.cfg.display.ui_zoom_factor());
            let pct = keyvault_core::config::clamp_zoom_pct(self.cfg.display.text_scale_pct);
            ui.set_text_scale(if pct == 100 { TextScale::System } else { TextScale::Fixed(self.cfg.display.text_scale_factor()) });
        }
        ui.set_toast_position(cpui::ToastPosition::BottomRight);

        // 用户真实交互（点击 / 任意按键 / 滚轮）→ 刷新自动锁定计时。
        // Wave 8 P0：`pointer.is_some()` 仅表示指针位于窗口内——鼠标悬停
        // 不动也恒为真，叠加每秒 TOTP 重绘帧会**永久**重置截止时刻。
        // 悬停（含空闲重绘）不算活动；按下 / 按键 / 滚动才触碰计时。
        let busy = {
            let input = ui.input();
            input.pressed
                || input.secondary
                || input.middle_pressed
                || !input.keys.is_empty()
                || input.scroll != 0.0
                || input.scroll_x != 0.0
        };
        if busy && !self.locked {
            self.touch_auto_lock();
        }

        // 平台原生关闭窗口快捷键（macOS ⌘W / Windows & Linux Alt+F4），走 request_close。
        crate::views::keyboard::handle_close_window_shortcut(ui);
        // Wave 7.5 Track C：服务代理模式激活时整窗接管（不进本地锁定 /
        // 壳层渲染流；「切换本地模式」deactivate 后自然回落本地锁定页）。
        if crate::views::daemon_vault::is_active() {
            crate::views::daemon_vault::render(self, ui);
        } else if self.locked {
            crate::views::lock::render(self, ui);
        } else {
            crate::shell::render(self, ui);
            crate::views::modals::render_all(self, ui);
            // Quick Search 悬浮面板（Wave 4）：热键触发，独立于当前页签。
            crate::views::quick_search::render(self, ui);
            crate::autotype_confirm::render(self, ui);
        }

        // Toast 队列统一弹出（后台线程经 UiBus 推入 / 视图直接推入）。
        while let Some(toast) = self.toasts.pop_front() {
            let tone = match toast.tone {
                ToastTone::Info => cpui::Tone::Accent,
                ToastTone::Success => cpui::Tone::Success,
                ToastTone::Warning => cpui::Tone::Warning,
                ToastTone::Error => cpui::Tone::Danger,
            };
            drop(ui.toast(toast.title).description(toast.body).tone(tone));
        }

        // 明文自动重新遮蔽（到期立即收起密码与行内机密）。
        self.tick_auto_remask();
        #[cfg(target_os = "linux")]
        crate::autotype::wayland::poll_ui(self);
        // TOTP 倒计时、明文自动遮蔽倒计时或剪贴板自动清空进行中时每秒重绘；
        // 开启了定时 Bitwarden 自动同步时每 60 秒唤醒一次（不会重置自动锁定计时）。
        let totp_tick = crate::views::totp_ring::should_tick_totp(self);
        if totp_tick || self.reveal_deadline.is_some() || self.clipboard_deadline.is_some() {
            ui.request_repaint_after(std::time::Duration::from_secs(1));
        } else if crate::bw_auto_sync::has_pending_push(self) {
            ui.request_repaint_after(std::time::Duration::from_secs(5));
        } else if !self.locked && crate::views::modals_kdbx::has_kdbx_accounts(self) {
            ui.request_repaint_after(std::time::Duration::from_secs(30));
        } else if crate::bw_auto_sync::has_periodic_enabled(self)
            || crate::remote_sync_ui::has_periodic_enabled(self)
        {
            ui.request_repaint_after(std::time::Duration::from_secs(60));
        }
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        // ===== 懒初始化：总线 / 托盘 / 热键 / 通知，统一绑定 Waker =====
        if self.bus.is_none() {
            let waker = app.waker();
            self.bus = Some(UiBus::new(self.tx.clone(), waker.clone()));
        }
        // SSH Agent：每帧轮询（锁定/解锁迁移或密钥数变化 → 重刷快照；同步确认开关）。
        crate::ssh_agent_ui::poll(self);
        // 浏览器集成：首次 update 载入配对列表；配置启用时启动 UDS 监听。
        if !self.browser_bootstrapped {
            self.browser_bootstrapped = true;
            crate::browser::load_pairings(self);
            if self.cfg.browser.enabled {
                crate::browser::start_bridge(self);
            }
            // Wave 7.5 Track C：服务模式无感探测——`cfg.daemon.enabled` 且
            // keyvaultd 已解锁时直接 activate 接管主界面，跳过输主密码
            // （本进程零解密副本）。Wave 8：探测卸载到后台线程（socket
            // 连接 + 状态往返不再阻塞首帧），结果经 `DaemonProbed` 回来后
            // 在消息臂内做一次性接管判断（`daemon_takeover_checked` 防重）。
            if let Some(bus) = self.bus.as_ref() {
                bus.spawn(|bus| {
                    bus.send(AppMsg::DaemonProbed(crate::daemon_client::probe_default()));
                });
            }
            // 系统指纹 / 生物识别可用性后台探测（不阻塞首帧）+ 总线登记
            //（`has_stored_cached` 缓存未命中时的异步刷新也走它）。
            if let Some(bus) = self.bus.as_ref() {
                crate::biometric::probe_availability_async(bus);
                crate::biometric::set_bus(bus);
            }
            // Wave 3：启动一次性尝试系统密钥环快捷解锁（未启用 / 未存凭据为
            // no-op；服务模式已接管、已启用指纹解锁或已启用 PIN 解锁时跳过）。
            if self.locked
                && !self.first_run
                && !crate::views::daemon_vault::is_active()
                && !self.cfg.biometric_unlock
                && !crate::pin_unlock::is_enabled(&self.vault_path
                // Wave 10 P2-12：重启后保持锁定——跳过静默密钥环自动解锁。
                ) && !self.cfg.lock_after_reboot
            {
                if keyvault_core::config::last_load_corrupt() {
                    self.push_toast(
                        ToastTone::Warning,
                        "配置文件损坏，已禁用自动解锁",
                        "config.toml 解析失败，请用主密码手动解锁并检查配置",
                    );
                } else {
                    crate::keyring_unlock::try_auto_unlock(self);
                }
            }
        }
        if let Some(inst) = &self.instance {
            inst.wake_with(app.waker());
        }
        if !self.tray_tried {
            self.tray_tried = true;
            if let Some(icon) = platform::tray_icon()
                && let Ok(tray) = Tray::new(platform::APP_ID, &icon) {
                    tray.wake_with(app.waker());
                    self.tray = Some(tray);
                    self.refresh_tray();
                }
        }
        if !self.notify_tried {
            self.notify_tried = true;
            self.notifications = Notifications::new(platform::app_display_name(), app.waker()).ok();
        }
        if self.shortcuts.is_none()
            && let Ok(shortcuts) = GlobalShortcuts::new(platform::APP_ID) {
                shortcuts.wake_with(app.waker());
                self.shortcuts = Some(shortcuts);
            }
        if !self.hotkey_bound && self.shortcuts.is_some() {
            self.hotkey_bound = true;
            self.rebind_hotkeys();
        }
        if !self.tool_probe_started {
            self.tool_probe_started = true;
            let bus = self.bus.clone().expect("总线已初始化");
            bus.spawn(|bus| {
                let git = platform::probe_tool(&["git"]);
                bus.send(AppMsg::ToolDetected { tool: "git", path: git });
                let browser = platform::probe_tool(browser_open_tools());
                bus.send(AppMsg::ToolDetected { tool: "browser", path: browser });
            });
        }

        // ===== keyvaultd 心跳（Wave 7 Track C）：服务模式启用时每 30 秒后台
        // `attach()` 声明 UI 在场（抑制 daemon 重复拉起 `--prompt`）+
        // `prompt_list()` 轮询待决审批。Wave 8：本地锁定且未进入服务代理
        // 模式时跳过（无会话可声明，纯空转连接）。节流用模块级 static
        // （不往 app.rs 加字段）；服务不在场时 connect 快速失败 → 静默返回。
        if self.cfg.daemon.enabled
            && (!self.locked || crate::views::daemon_vault::is_active())
        {
            let due = {
                let mut last =
                    LAST_HEARTBEAT.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let elapsed = last.map(|t| t.elapsed()).unwrap_or(Duration::MAX);
                if elapsed >= DAEMON_HEARTBEAT {
                    *last = Some(Instant::now());
                    true
                } else {
                    false
                }
            };
            if due {
                let bus = self.bus.clone().expect("总线已初始化");
                bus.spawn(|bus| {
                    let Ok(mut client) = crate::daemon_client::DaemonClient::connect(
                        &crate::daemon_client::default_socket_path(),
                    ) else {
                        // 服务不在场属正常状态：静默返回，不打扰用户。
                        return;
                    };
                    // UI 在场声明（120 秒）；失败容忍（老版本 daemon 无此 op）。
                    let _ = client.attach();
                    // 待决审批列表：成功 → 回报 UI；失败静默（服务不可达正常）。
                    if let Ok(prompts) = client.prompt_list() {
                        let list: Vec<String> = prompts
                            .into_iter()
                            .map(|p| format!("[{}] {}", p.kind, p.summary))
                            .collect();
                        bus.send(AppMsg::DaemonPrompts(list));
                    }
                });
            }
        }

        // ===== 单实例二次启动 → 唤窗（Wayland activation token） =====
        let activations: Vec<Option<String>> = self
            .instance
            .iter()
            .flat_map(SingleInstance::activations)
            .map(|act| act.activation_token().map(str::to_owned))
            .collect();
        for token in activations {
            self.request_open_main(token);
        }

        // ===== 托盘事件 =====
        let events: Vec<cpui_desktop::TrayEvent> =
            self.tray.iter().flat_map(Tray::events).collect();
        for event in events {
            match event {
                cpui_desktop::TrayEvent::Clicked => self.request_open_main(None),
                cpui_desktop::TrayEvent::Menu(id) if id == "quit" => self.should_quit = true,
                cpui_desktop::TrayEvent::Menu(id) if id == "lock" => self.lock_now(),
                cpui_desktop::TrayEvent::Menu(id) if id == "open" => self.request_open_main(None),
                cpui_desktop::TrayEvent::Menu(id) if id == "close_to_tray" => {
                    self.set_close_tray = !self.set_close_tray;
                    self.cfg.close_to_tray = self.set_close_tray;
                    self.save_cfg();
                    self.refresh_tray();
                }
                cpui_desktop::TrayEvent::Menu(_) => {}
                // `TrayEvent` 为 non_exhaustive：未来新增事件静默忽略。
                _ => {}
            }
        }

        // ===== 全局热键事件 =====
        let hotkey_events: Vec<ShortcutEvent> =
            self.shortcuts.iter().flat_map(GlobalShortcuts::events).collect();
        for event in hotkey_events {
            if let ShortcutEvent::Pressed(shortcut) = event {
                if Some(shortcut) == self.hotkey_show {
                    self.request_open_main(None);
                } else if Some(shortcut) == self.hotkey_search {
                    // Quick Search 悬浮面板（Wave 4）：唤窗 + 置一次性触发器，
                    // 面板本体在 `views::quick_search::render` 内打开。
                    self.request_open_main(None);
                    self.quick_search_trigger = true;
                } else if Some(shortcut) == self.hotkey_autotype {
                    crate::autotype::window::handle_auto_type_hotkey(self);
                }
            }
        }

        // ===== 后台总线消息（含外部工具一次性自动回填守卫） =====
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                AppMsg::ToolDetected { tool, path } => {
                    match tool {
                        "git" => {
                            if let Some(detected) = path {
                                self.set_git_ok = true;
                                if !self.set_git_autofilled && self.set_git_path.is_empty() {
                                    self.set_git_path = detected;
                                    self.set_git_autofilled = true;
                                }
                            } else {
                                self.set_git_ok = false;
                            }
                        }
                        "browser" => {
                            if let Some(detected) = path {
                                self.set_browser_ok = true;
                                if !self.set_browser_autofilled && self.set_browser_path.is_empty() {
                                    self.set_browser_path = detected;
                                    self.set_browser_autofilled = true;
                                }
                            } else {
                                self.set_browser_ok = false;
                            }
                        }
                        _ => {}
                    }
                }
                AppMsg::Browser(request) => {
                    // 浏览器桥接：领域决策回到 UI 线程处理并就地/经弹窗回传。
                    crate::browser::on_browser_request(self, request);
                }
                // ===== HIBP 在线泄露检测完成：命中集回写 watchtower =====
                AppMsg::HibpDone { epoch, result } => {
                    if epoch == self.lock_epoch {
                        self.hibp_busy = false;
                    }
                    if self.stale_cloud_report_ignored(epoch) {
                        continue;
                    }
                    match result {
                        Ok(ids) => {
                            let hit_count = ids.len();
                            self.wt_hibp_items = ids.into_iter().collect();
                            self.refresh_watchtower();
                            if hit_count == 0 {
                                self.toast_ok("在线检测完成", "未发现已知泄露密码");
                            } else {
                                self.toast_ok(
                                    "在线检测完成",
                                    format!("命中 {hit_count} 条泄露密码（体检页「已泄露」类目）"),
                                );
                            }
                        }
                        Err(text) => self.toast_err("HIBP 在线检测失败", text),
                    }
                }
                // ===== Bitwarden 拉取同步完成：会话常驻 + 合并 + 冲突入队 =====
                // 锁定 / 纪元不匹配 / 账户删除或端点变更期间到达的迟到回报整体忽略。
                AppMsg::BitwardenSyncDone {
                    epoch,
                    account_id,
                    expected_endpoint,
                    pending_prefs,
                    is_auto,
                    result,
                } => {
                    if epoch == self.lock_epoch {
                        self.sync_busy = false;
                    }
                    if self.stale_cloud_report_ignored(epoch) {
                        continue;
                    }
                    let endpoint_matches = self.vault.as_ref().is_some_and(|vault| {
                        vault.accounts.iter().any(|a| {
                            a.id == account_id
                                && matches!(
                                    &a.kind,
                                    keyvault_core::model::AccountKind::Bitwarden {
                                        server_url,
                                        email,
                                    } if (server_url.as_str(), email.as_str())
                                        == (expected_endpoint.0.as_str(), expected_endpoint.1.as_str())
                                )
                        })
                    });
                    if !endpoint_matches {
                        continue;
                    }
                    match *result {
                        Ok(SyncOutcome { client, sync }) => {
                            let rotated_refresh = client.refresh_token().map(str::to_owned);
                            // 仅在非自动同步、当前无会话或同一账户时安装会话（防后台同步劫持活跃会话）。
                            let install_session = !is_auto
                                || self.bw_session.is_none()
                                || self.bw_session_account.as_deref()
                                    == Some(account_id.as_str());
                            if install_session {
                                self.bw_session = Some(client);
                                self.bw_session_account = Some(account_id.clone());
                            }
                            crate::bw_auto_sync::record_success(&account_id);
                            if let (Some(vault), Some(prefs)) =
                                (self.vault.as_mut(), pending_prefs)
                            {
                                if prefs.remember_password {
                                    vault
                                        .sync_state
                                        .account_prefs
                                        .insert(account_id.clone(), prefs);
                                } else {
                                    vault.sync_state.account_prefs.remove(&account_id);
                                }
                            }
                            crate::views::accounts_sync::persist_refresh_token(self, &account_id, rotated_refresh.as_deref());
                            let mut report = self
                                .vault
                                .as_mut()
                                .map(|vault| apply_sync(vault, &account_id, &sync));
                            if let Some(report) = &mut report {
                                if !report.conflicts.is_empty() {
                                    let had_conflicts = !self.sync_conflicts.queue.is_empty();
                                    let fresh: Vec<_> = std::mem::take(&mut report.conflicts)
                                        .into_iter()
                                        .filter(|pair| {
                                            !self.sync_conflicts.queue.iter().any(|existing| {
                                                existing.local.id == pair.local.id
                                                    && existing.mapping.cipher_id
                                                        == pair.mapping.cipher_id
                                            })
                                        })
                                        .collect();
                                    if !fresh.is_empty() {
                                        let count = fresh.len();
                                        self.push_toast(
                                            ToastTone::Error,
                                            "检测到同步冲突",
                                            format!("{count} 条云端冲突待处理，请逐条决策"),
                                        );
                                        if is_auto && had_conflicts {
                                            for pair in fresh {
                                                self.sync_conflicts
                                                    .sources
                                                    .insert(pair.local.id.clone(), "Bitwarden".to_owned());
                                                self.sync_conflicts.queue.push_back(pair);
                                            }
                                        } else {
                                            self.sync_conflicts.push_tagged("Bitwarden", fresh);
                                        }
                                    }
                                }
                                let (added, updated, conflicted) =
                                    (report.added, report.updated, report.conflicted);
                                // 账户同步时间推进 + 落盘 + 体检刷新。
                                if let Some(vault) = self.vault.as_mut()
                                    && let Some(account) = vault
                                        .accounts
                                        .iter_mut()
                                        .find(|a| a.id == account_id)
                                {
                                    account.last_sync_at = Some(chrono::Utc::now());
                                    account.updated_at = chrono::Utc::now();
                                }
                                if let Err(e) = self.save_vault() {
                                    self.toast_err("保存失败", e.to_string());
                                }
                                self.refresh_watchtower();
                                let summary = format!("新增 {added} / 更新 {updated} / 冲突 {conflicted}");
                                if sync.skipped_ciphers > 0 {
                                    self.push_toast(ToastTone::Warning, "Bitwarden 同步完成（部分跳过）", format!("{summary} / 跳过 {} 条", sync.skipped_ciphers));
                                } else {
                                    self.toast_ok("Bitwarden 同步完成", summary);
                                }
                                let bidir_ready = self.bw_session_account.as_deref() == Some(account_id.as_str())
                                    && self.vault.as_ref().is_some_and(|v| v.sync_mode(&account_id) == keyvault_core::model::SyncMode::Bidirectional);
                                if bidir_ready {
                                    crate::views::accounts::start_auto_push_if_ready(self, &account_id);
                                }
                            }
                        }
                        Err(text) => {
                            if is_auto
                                && crate::bw_auto_sync::record_failure(self, &account_id)
                            {
                                if let Err(e) = self.save_vault() {
                                    self.toast_err("保存失败", e.to_string());
                                }
                                self.push_toast(
                                    ToastTone::Warning,
                                    "已暂停自动同步",
                                    format!(
                                        "Bitwarden 连续失败 3 次，已暂停自动同步（已保留记住的密码）：{text}"
                                    ),
                                );
                            } else {
                                self.toast_err("Bitwarden 同步失败", text);
                            }
                        }
                    }
                }
                // ===== 推送写回完成：映射推进（cipher UUID 确认）+ 落盘 =====
                // Wave 8：`Err` 携带**已确认的部分 ack**——逐条推送中途失败时，
                // 成功过的条目映射照样持久化（重推幂等，丢弃会映射漂移）。
                AppMsg::BitwardenPushDone { epoch, account_id, result } => {
                    if epoch == self.lock_epoch {
                        self.sync_busy = false;
                    }
                    if self.stale_cloud_report_ignored(epoch) {
                        continue;
                    }
                    let (acks, failure) = match result {
                        Ok(acks) => (acks, None),
                        Err((acks, text)) => (acks, Some(text)),
                    };
                    let count = acks.len();
                    if let Some(vault) = self.vault.as_mut() {
                        for (item_id, cipher_id) in acks {
                            keyvault_core::bitwarden::sync::set_mapping_for(vault, &account_id, &item_id, &cipher_id, chrono::Utc::now());
                        }
                    }
                    if let Some(text) = failure {
                        self.toast_err(
                            "Bitwarden 推送失败",
                            format!("已确认 {count} 条后中断：{text}（已完成的映射已保存，可重推）"),
                        );
                    } else {
                        self.toast_ok("推送完成", format!("已推送 {count} 条本地修改到 Bitwarden"));
                    }
                    if let Err(e) = self.save_vault() {
                        self.toast_err("保存失败", e.to_string());
                    }
                    self.refresh_watchtower();
                }
                // ===== 云端 Sends 动作完成：列表缓存 / 链接剪贴板 / 删除 =====
                AppMsg::CloudSendDone { epoch, result } => {
                    if epoch == self.lock_epoch {
                        self.sends_busy = false;
                    }
                    if self.stale_cloud_report_ignored(epoch) {
                        continue;
                    }
                    match result {
                        Ok(CloudSendOutcome::Listed(sends)) => {
                            let count = sends.len();
                            self.cloud_sends = sends;
                            self.toast_ok("云端发送已同步", format!("共 {count} 条云端 Send"));
                        }
                        Ok(CloudSendOutcome::Uploaded(link)) => {
                            // Send key 仅创建端可得：链接即本地拼出，复制后即弃。
                            self.push_toast(
                                ToastTone::Info,
                                "云端 Send 已创建",
                                format!("分享链接：{}", link.url),
                            );
                            self.copy_secret(&link.url, "分享链接");
                        }
                        Ok(CloudSendOutcome::Deleted(id)) => {
                            self.cloud_sends.retain(|send| send.id != id);
                            self.toast_ok("已删除云端发送", "远端 Send 已删除");
                        }
                        Err(text) => self.toast_err("云端发送操作失败", text),
                    }
                }
                // ===== SSH Agent 服务事件：状态回写 / 签名审批弹窗触发 =====
                AppMsg::SshAgent(event) => {
                    crate::ssh_agent_ui::on_event(self, event);
                }
                // ===== keyvaultd 待决审批回报（Wave 7 Track C）：空列表静默；
                // 列表相对上次变化且非空才 Toast（模块级去重，避免 30 秒轮询
                // 重复刷同一条提醒）。摘要仅进 Toast，不打到 stdout/stderr。
                AppMsg::DaemonPrompts(prompts) => {
                    let changed = {
                        let mut last = LAST_PROMPTS
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let changed = last.as_ref() != Some(&prompts);
                        *last = Some(prompts.clone());
                        changed
                    };
                    if changed && !prompts.is_empty() {
                        let n = prompts.len();
                        let first = prompts[0].as_str();
                        self.push_toast(
                            ToastTone::Warning,
                            "keyvaultd 有待决审批",
                            format!("共 {n} 条待审批（首条：{first}；请到后台服务页处理）"),
                        );
                    }
                }
                AppMsg::BiometricAvailability(avail) => {
                    crate::biometric::set_availability(avail);
                }
                AppMsg::BiometricCacheUpdated | AppMsg::Redraw => {}
                AppMsg::BiometricDone {
                    purpose,
                    vault_path,
                    epoch,
                    result,
                } => {
                    crate::biometric::on_done(self, purpose, vault_path, epoch, result);
                }
                // ===== Wave 8 冻结契约新增变体接线 =====
                // keyvaultd 异步探测完成：回写状态（锁定页入口消费）+ 首次
                // 到达时做一次服务模式接管判断（`daemon_takeover_checked`
                // 防轮询探测重复触发接管 Toast）。
                AppMsg::DaemonProbed(status) => {
                    let takeover_now = !self.daemon_takeover_checked && status.is_some();
                    self.daemon_status = status;
                    // 接管判断仅首次到达时做一次（防锁定页轮询探测重复触发）。
                    if !takeover_now {
                        continue;
                    }
                    self.daemon_takeover_checked = true;
                    let Some(status) = self.daemon_status.clone() else {
                        continue;
                    };
                    if self.cfg.daemon.enabled
                        && !status.locked
                        && self.locked
                        && !self.first_run
                        && !crate::views::daemon_vault::is_active()
                    {
                        crate::views::daemon_vault::activate(status);
                        self.push_toast(
                            ToastTone::Info,
                            "已进入服务代理模式",
                            "keyvaultd 已在后台解锁，本窗口未解密本地保险库",
                        );
                    } else {
                        // Wave 5：仅提示，不改变本进程行为。
                        let state = if status.locked {
                            "已锁定".to_owned()
                        } else {
                            format!("已解锁 · {} 条条目", status.item_count)
                        };
                        self.push_toast(
                            ToastTone::Info,
                            "检测到后台服务 keyvaultd",
                            format!("服务模式运行中（{state}）；设置 → 后台服务可管理"),
                        );
                    }
                }
                // Track B（email-relay 创建）与 KDBX 重操作：Toast 反馈。
                AppMsg::RelayCreated(result) => match result {
                    Ok(text) => self.toast_ok("中继邮箱就绪", text),
                    Err(text) => self.toast_err("中继邮箱失败", text),
                },
                AppMsg::KdbxOpDone(result) => {
                    // KDBX 导出弹窗的 busy 门控复位（导出完成 / 失败均可再操作）。
                    crate::views::modals_kdbx::on_kdbx_op_done();
                    match result {
                        Ok(text) => self.toast_ok("KDBX 操作完成", text),
                        Err(text) => self.toast_err("KDBX 操作失败", text),
                    }
                }
                // KDBX 后台导入完成：条目并入保险库 + 落盘（Wave 8 异步卸载）。
                AppMsg::KdbxImportDone {
                    epoch,
                    account_id,
                    result,
                } => {
                    if self.stale_cloud_report_ignored(epoch) {
                        continue;
                    }
                    match *result {
                        Ok((label, mut items, folders)) => {
                            let exists = self
                                .vault
                                .as_ref()
                                .is_some_and(|v| v.accounts.iter().any(|a| a.id == account_id));
                            if !exists {
                                self.push_toast(
                                    ToastTone::Warning,
                                    "KDBX 导入已忽略",
                                    format!("目标账户已不存在，跳过导入「{label}」"),
                                );
                                continue;
                            }
                            for item in &mut items {
                                item.account_id = account_id.clone();
                            }
                            let count = items.len();
                            if let Some(vault) = self.vault.as_mut() {
                                vault.merge_folders(folders);
                                for item in items {
                                    if let Some(existing) = vault.items.iter_mut().find(|x| x.id == item.id) {
                                        *existing = item;
                                    } else {
                                        vault.items.push(item);
                                    }
                                }
                                if let Some(account) = vault.accounts.iter_mut().find(|a| a.id == account_id) {
                                    account.last_sync_at = Some(chrono::Utc::now());
                                    account.updated_at = chrono::Utc::now();
                                }
                            }
                            if let Err(e) = self.save_vault() {
                                self.toast_err("保存失败", e.to_string());
                            }
                            self.refresh_watchtower();
                            self.toast_ok("KDBX 已导入", format!("「{label}」共 {count} 条"));
                        }
                        Err(text) => self.toast_err("KDBX 导入失败", text),
                    }
                }
                // 加密备份后台导出完成（Wave 8 异步卸载 Argon2id 派生）。
                AppMsg::BackupExported(result) => {
                    crate::views::modals_kdbx::on_backup_op_done();
                    match result {
                        Ok(text) => self.toast_ok("备份已创建", text),
                        Err(text) => self.toast_err("备份失败", text),
                    }
                }
                // Track C（settings_rules 备份目录异步刷新）：交接给视图模块
                // 静态槽，下一帧渲染时采纳（Wake 已由 bus.send 触发重绘）。
                AppMsg::BackupListReady(list) => {
                    crate::views::settings_rules::on_backup_list_ready(list);
                }
                // Track C（settings_gpg 异步操作反馈）。
                AppMsg::GpgOpDone(result) => match result {
                    Ok(text) => self.toast_ok("GPG 操作完成", text),
                    Err(text) => self.toast_err("GPG 操作失败", text),
                },
                // Track C（watchtower 异步扫描回报）：直接替换报告。
                AppMsg::WatchtowerDone { epoch, report } => {
                    if epoch == self.lock_epoch {
                        crate::views::watchtower::set_scanning(false);
                    }
                    if self.stale_cloud_report_ignored(epoch) {
                        continue;
                    }
                    self.wt_report = Some(report);
                }
                AppMsg::UnlockDone {
                    epoch, vault_path, from_biometric, toast_title, toast_body, result,
                } => {
                    self.handle_unlock_done(epoch, vault_path, from_biometric, toast_title, toast_body, *result);
                }
                AppMsg::RemoteSyncReady => crate::remote_sync_ui::drain(self),
                // Wave 10 Track E：更新检查后台回报（静态槽 → 设置页展示）。
                AppMsg::UpdateCheckDone(result) => crate::update_check::on_result(result),
            }
        }

        // ===== 自动同步调度与外部 KDBX 变更监测 =====
        crate::app_run_poll::tick(self);
        if self.drive_tray_window_lifecycle(app) {
            crate::browser::stop_bridge(self);
            crate::ssh_agent_ui::stop(self);
            self.save_cfg();
            self.tray = None;
            self.shortcuts = None;
            self.instance = None;
            app.quit();
        }
    }

    fn close_requested(&mut self, window: Window) -> bool {
        if window == Window::MAIN {
            self.on_main_window_closed();
        }
        true
    }
}

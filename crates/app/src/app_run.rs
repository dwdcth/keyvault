//! `App` trait 实现：主题注入、自动锁定检测、Toast 弹出、
//! 托盘 / 热键 / 通知 / 单实例生命周期与常驻判定。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use cpui::{App, AppControl, Appearance, Ui, Window};
use cpui_desktop::{Event as ShortcutEvent, GlobalShortcuts, SingleInstance, Tray};
use cpui_notify::Notifications;
use keyvault_core::bitwarden::{apply_sync, set_mapping};
use keyvault_core::config::ThemeMode;

use crate::app::KeyVaultApp;
use crate::bus::{AppMsg, CloudSendOutcome, SyncOutcome, UiBus};
use crate::platform;
use crate::theme::build_theme;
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
        // 主题注入：跟随设置草稿，即时生效。Wave 5.6 性能优化：三元组
        // （`set_theme` / `set_accent` / `set_compact`）不变时跳过重建——
        // local 缓存初值 `None` 与任何真实三元组不等 → 首帧必设一次；
        // 纯重绘帧（指针移动 / TOTP 倒计时）不再重复 build_theme×2。
        // 设置页改动主题 / 强调色 / 紧凑模式 → 下帧比较不等 → 重设，体验不变。
        let theme_needs_apply = ui.local_mut(
            "theme_settings_cache",
            || None::<(ThemeMode, u32, bool)>,
            |cache: &mut Option<(ThemeMode, u32, bool)>| {
                let current = (self.set_theme, self.set_accent, self.set_compact);
                let hit = *cache == Some(current);
                *cache = Some(current);
                // 命中（三元组与上次一致）→ 无需重设；未命中 → 需要下发主题。
                !hit
            },
        );
        if theme_needs_apply {
            let light = build_theme(false, self.set_accent, self.set_compact);
            let dark = build_theme(true, self.set_accent, self.set_compact);
            ui.set_themes(light, dark);
            let appearance = match self.set_theme {
                ThemeMode::System => Appearance::System,
                ThemeMode::Light => Appearance::Light,
                ThemeMode::Dark => Appearance::Dark,
            };
            ui.set_appearance(appearance);
        }
        ui.set_toast_position(cpui::ToastPosition::BottomRight);

        // 用户活跃（按下 / 按键 / 移动指针）→ 刷新自动锁定计时。
        let busy = ui.input().pressed
            || !ui.input().keys.is_empty()
            || ui.input().pointer.is_some();
        if busy && !self.locked {
            self.touch_auto_lock();
        }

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

        // TOTP 倒计时或剪贴板自动清空倒计时进行中时每秒重绘（否则侧栏计数静止）。
        let totp_tick = !self.locked
            && self.item(self.vault_selected.as_deref()).is_some_and(|i| i.has_totp());
        if totp_tick || self.clipboard_deadline.is_some() {
            ui.request_repaint_after(std::time::Duration::from_secs(1));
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
            // （本进程零解密副本）。**先于**本地密钥环快捷解锁执行，避免
            // 服务模式下产生无谓的本地解密副本。
            let mut daemon_took_over = false;
            if let Some(status) = crate::daemon_client::probe_default() {
                if self.cfg.daemon.enabled && !status.locked {
                    daemon_took_over = true;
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
            // 系统指纹 / 生物识别可用性后台探测（不阻塞首帧）。
            if let Some(bus) = self.bus.as_ref() {
                crate::biometric::probe_availability_async(bus);
            }
            // Wave 3：启动一次性尝试系统密钥环快捷解锁（未启用 / 未存凭据为
            // no-op；服务模式已接管或已启用指纹解锁时跳过——后者必须先过指纹验证）。
            if self.locked
                && !self.first_run
                && !daemon_took_over
                && !self.cfg.biometric_unlock
            {
                crate::keyring_unlock::try_auto_unlock(self);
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
                    tray.set_tooltip(if self.locked { "KeyVault · 已锁定" } else { "KeyVault" });
                    tray.set_menu(&platform::build_tray_menu(self.locked, self.set_close_tray));
                    self.tray = Some(tray);
                }
        }
        if !self.notify_tried {
            self.notify_tried = true;
            self.notifications = Notifications::new(platform::APP_NAME, app.waker()).ok();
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
        // `prompt_list()` 轮询待决审批。节流用模块级 static（不往 app.rs
        // 加字段）；服务不在场时 connect 快速失败 → 静默返回不发消息。
        if self.cfg.daemon.enabled {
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
                AppMsg::HibpDone(result) => {
                    self.cloud_busy = false;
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
                AppMsg::BitwardenSyncDone { account_id, result } => {
                    self.cloud_busy = false;
                    match *result {
                        Ok(SyncOutcome { client, sync }) => {
                            // 登录会话常驻（推送 / Sends 复用）+ 合并远端载荷。
                            self.bw_session = Some(client);
                            self.bw_session_account = Some(account_id.clone());
                            let mut report = self
                                .vault
                                .as_mut()
                                .map(|vault| apply_sync(vault, &account_id, &sync));
                            if let Some(report) = &mut report {
                                if !report.conflicts.is_empty() {
                                    let count = report.conflicts.len();
                                    self.push_toast(
                                        ToastTone::Error,
                                        "检测到同步冲突",
                                        format!("{count} 条云端冲突待处理，请逐条决策"),
                                    );
                                    self.sync_conflicts
                                        .push_all(std::mem::take(&mut report.conflicts));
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
                                let _ = self.save_vault();
                                self.refresh_watchtower();
                                self.toast_ok(
                                    "Bitwarden 同步完成",
                                    format!("新增 {added} / 更新 {updated} / 冲突 {conflicted}"),
                                );
                            }
                        }
                        Err(text) => self.toast_err("Bitwarden 同步失败", text),
                    }
                }
                // ===== 推送写回完成：映射推进（cipher UUID 确认）+ 落盘 =====
                AppMsg::BitwardenPushDone(result) => {
                    self.cloud_busy = false;
                    match result {
                        Ok(acks) => {
                            let count = acks.len();
                            if let Some(vault) = self.vault.as_mut() {
                                for (item_id, cipher_id) in acks {
                                    set_mapping(vault, &item_id, &cipher_id, chrono::Utc::now());
                                }
                            }
                            let _ = self.save_vault();
                            self.refresh_watchtower();
                            self.toast_ok("推送完成", format!("已推送 {count} 条本地修改到 Bitwarden"));
                        }
                        Err(text) => self.toast_err("Bitwarden 推送失败", text),
                    }
                }
                // ===== 云端 Sends 动作完成：列表缓存 / 链接剪贴板 / 删除 =====
                AppMsg::CloudSendDone(result) => {
                    self.cloud_busy = false;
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
                AppMsg::BiometricDone { purpose, result } => {
                    crate::biometric::on_done(self, purpose, result);
                }
            }
        }

        // ===== 剪贴板自动清空 =====
        if let Some(deadline) = self.clipboard_deadline
            && std::time::Instant::now() >= deadline {
                self.clear_clipboard_now();
                self.push_toast(ToastTone::Info, "剪贴板已清空", "敏感内容已按设置自动清除");
            }

        // ===== 自动锁定 =====
        if !self.locked
            && let Some(deadline) = self.auto_lock_deadline
                && std::time::Instant::now() >= deadline {
                    self.lock_now();
                    self.push_toast(ToastTone::Warning, "已自动锁定", "长时间无操作");
                }

        // ===== 重开主窗（Wayland 下取代 hide_window/show_window 的正确做法） =====
        if self.reopen_main && !self.should_quit {
            self.reopen_main = false;
            let token = self.reopen_main_token.take();
            app.open_window(Window::MAIN, self.main_window_options());
            app.focus_window_with_token(Window::MAIN, token.as_deref());
        }

        // ===== 常驻判定：主动退出，或无窗口且无法托盘驻留时才退出 =====
        let quit_now = self.should_quit
            || app.windows().is_empty() && (!self.set_close_tray || self.tray.is_none());
        if quit_now {
            // 退出前停止浏览器桥接监听与 SSH Agent 守护进程（防遗留 socket）。
            crate::browser::stop_bridge(self);
            crate::ssh_agent_ui::stop(self);
            self.save_cfg();
            app.quit();
        }
    }

    fn close_requested(&mut self, window: Window) -> bool {
        // close-to-tray：主窗关闭请求只保存配置并返回（不退出不隐藏），
        // 由 update 的常驻判定决定是否真正退出；启用「关闭即锁」时先清空内存锁定。
        if window == Window::MAIN {
            if self.cfg.lock_on_close && !self.locked && !crate::views::daemon_vault::is_active() {
                self.lock_now();
            }
            self.save_cfg();
            if !self.set_close_tray {
                self.should_quit = true;
            }
        }
        true
    }
}
//! `App` trait 实现：主题注入、自动锁定检测、Toast 弹出、
//! 托盘 / 热键 / 通知 / 单实例生命周期与常驻判定。

use cpui::{App, AppControl, Appearance, Ui, Window};
use cpui_desktop::{Event as ShortcutEvent, GlobalShortcuts, SingleInstance, Tray};
use cpui_notify::Notifications;
use keyvault_core::config::ThemeMode;

use crate::app::KeyVaultApp;
use crate::bus::{AppMsg, UiBus};
use crate::platform;
use crate::theme::build_theme;
use crate::toast_state::ToastTone;

impl App for KeyVaultApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        // 主题注入：跟随设置草稿，即时生效（每帧设置等价、幂等）。
        let light = build_theme(false, self.set_accent, self.set_compact);
        let dark = build_theme(true, self.set_accent, self.set_compact);
        ui.set_themes(light, dark);
        let appearance = match self.set_theme {
            ThemeMode::System => Appearance::System,
            ThemeMode::Light => Appearance::Light,
            ThemeMode::Dark => Appearance::Dark,
        };
        ui.set_appearance(appearance);
        ui.set_toast_position(cpui::ToastPosition::BottomRight);

        // 用户活跃（按下 / 按键 / 移动指针）→ 刷新自动锁定计时。
        let busy = ui.input().pressed
            || !ui.input().keys.is_empty()
            || ui.input().pointer.is_some();
        if busy && !self.locked {
            self.touch_auto_lock();
        }

        if self.locked {
            crate::views::lock::render(self, ui);
        } else {
            crate::shell::render(self, ui);
            crate::views::modals::render_all(self, ui);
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
        // 浏览器集成：首次 update 载入配对列表；配置启用时启动 UDS 监听。
        if !self.browser_bootstrapped {
            self.browser_bootstrapped = true;
            crate::browser::load_pairings(self);
            if self.cfg.browser.enabled {
                crate::browser::start_bridge(self);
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
                let browser = platform::probe_tool(&["xdg-open"]);
                bus.send(AppMsg::ToolDetected { tool: "browser", path: browser });
            });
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
                    self.request_open_main(None);
                    self.tab = crate::app::Tab::Vault;
                    self.vault_search.clear();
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
            // 退出前停止浏览器桥接监听（join 连接线程，防遗留 socket）。
            crate::browser::stop_bridge(self);
            self.save_cfg();
            app.quit();
        }
    }

    fn close_requested(&mut self, window: Window) -> bool {
        // close-to-tray：主窗关闭请求只保存配置并返回（不退出不隐藏），
        // 由 update 的常驻判定决定是否真正退出。
        if window == Window::MAIN {
            self.save_cfg();
            if !self.set_close_tray {
                self.should_quit = true;
            }
        }
        true
    }
}
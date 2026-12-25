//! Quick Search 独立悬浮快速搜索面板（Wave 4，Spotlight 式）。
//!
//! 触发：全局热键（`ctrl-alt-f`）→ `app.quick_search_trigger` 置位 →
//! 本模块首行消费并 `ui.open_dialog("quick_search")`。
//!
//! 键盘（cpui 0.4.3 API 事实）：↑/↓ / Enter / Esc 用
//! `ui.key_pressed(cpui::Key::Up / Key::Down / Key::Enter / Key::Escape)`；
//! Shift+Enter 用 `ui.key_pressed(Key::Enter) && ui.input().shift`；
//! Ctrl+T 用 `ui.shortcut_pressed(cpui::Shortcut::command('t'))`。
//!
//! 搜索复用 `search::filter_items_named`（高级限定语法自动生效）。
//! 面板状态（query / cursor / 结果快照）全部 `ui.local_mut` 局部承载。
//!
//! 实现注记：输入框自动聚焦后会认领 `EDITING` 键集（含 ↑/↓/Enter），
//! 事后 `key_pressed` 不再触发；因此这些键在声明输入框**之前**经
//! `ui.take_key(..)` 优先消费，输入框本身不再看到它们（也不影响
//! 普通字符输入）。

use cpui::{IconName, Shortcut, Style, Tone, Ui};
use keyvault_core::search::SearchFilter;

use crate::app::KeyVaultApp;
use crate::theme::empty_state;

/// 面板跨帧局部状态（`ui.local_mut("quick_search_state")` 承载；触发时重置）。
#[derive(Debug, Clone, Default)]
struct QuickSearchLocal {
    /// 搜索词。
    query: String,
    /// 光标所在结果序号（0 起）。
    cursor: usize,
    /// 上一帧搜索词（词变则光标归零，避免指向旧结果）。
    prev_query: String,
}

/// 结果行快照（闭包内只读，键盘动作延迟派发）。
struct Hit {
    /// 条目 ID。
    id: String,
    /// 名称。
    name: String,
    /// 用户名（空显示为 —）。
    username: String,
    /// 类型中文名。
    kind_label: &'static str,
    /// 是否配置了 TOTP。
    has_totp: bool,
}

/// 键盘派发的复制 / 关闭动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuickAction {
    /// Enter：复制密码。
    CopyPassword,
    /// Shift+Enter：复制用户名。
    CopyUsername,
    /// Ctrl+T：复制 TOTP 验证码。
    CopyTotp,
    /// Esc：关闭面板。
    Close,
}

/// 面板渲染（`app_run.rs` 在解锁态每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 一次性触发器：消费并重置局部分状态，再打开弹窗。
    let trigger = std::mem::take(&mut app.quick_search_trigger);
    // 防御：锁定 / 无保险库时不渲染（触发器已消费；若弹窗残留则关闭）。
    if app.vault.is_none() {
        if ui.is_dialog_open("quick_search") {
            ui.close_dialog("quick_search");
        }
        return;
    }

    let mut state: QuickSearchLocal =
        ui.local_mut("quick_search_state", QuickSearchLocal::default, |s| {
            s.clone()
        });
    if trigger {
        state = QuickSearchLocal::default();
        ui.open_dialog("quick_search");
    }

    ui.dialog("quick_search")
        .title("快速搜索")
        .children(|ui| {
            // ===== 键盘优先消费（输入框聚焦前；否则被文本编辑键集吃掉） =====
            let pressed_up = ui.take_key(cpui::Key::Up);
            let pressed_down = ui.take_key(cpui::Key::Down);
            let pressed_enter = ui.take_key(cpui::Key::Enter);
            let pressed_esc = ui.take_key(cpui::Key::Escape);
            let shift = ui.input().shift;

            // ===== 搜索输入框（自动聚焦；高级限定语法自动生效） =====
            ui.text_input(&mut state.query)
                .placeholder("搜索或 user: / site: / tag: / has:totp …")
                .icon(IconName::Search)
                .autofocus()
                .w_fill();

            // 搜索词变化 → 光标归零。
            if state.query != state.prev_query {
                state.cursor = 0;
                state.prev_query = state.query.clone();
            }
            let query_active = !state.query.trim().is_empty();

            // ===== 结果快照（前 8 条；非回收站视图） =====
            let filter = SearchFilter {
                query: state.query.clone(),
                ..Default::default()
            };
            let hits: Vec<Hit> = app
                .vault
                .as_ref()
                .map(|vault| {
                    keyvault_core::search::filter_items_named(vault, &filter)
                        .into_iter()
                        .take(8)
                        .map(|item| Hit {
                            id: item.id.clone(),
                            name: item.name.clone(),
                            username: if item.username.is_empty() {
                                "—".to_owned()
                            } else {
                                item.username.clone()
                            },
                            kind_label: item.kind_tag().label(),
                            has_totp: item.has_totp(),
                        })
                        .collect()
                })
                .unwrap_or_default();
            let has_results = query_active && !hits.is_empty();

            // 光标收敛到结果范围内。
            if has_results {
                if state.cursor >= hits.len() {
                    state.cursor = hits.len() - 1;
                }
            } else {
                state.cursor = 0;
            }

            let t = ui.theme();
            let muted = t.muted_foreground;
            let accent = t.accent;
            let radius_sm = t.radius_sm;
            let selected_bg = accent.alpha(0.14);

            // ===== 列表 / 空态 / 空查询提示 =====
            if !query_active {
                ui.container(
                    Style::column()
                        .w_fill()
                        .py(18)
                        .px(12)
                        .gap(8)
                        .items_center(),
                )
                .children(|ui| {
                    ui.icon(IconName::Search).size(22).text_color(muted);
                    ui.text("输入关键词开始快速搜索").text_sm().muted();
                    ui.text("支持 user: / site: / tag: / folder: / type: / has:totp 等限定语法")
                        .text_sm()
                        .muted();
                    ui.text("Enter 复制密码 · Shift+Enter 复制用户名 · Ctrl+T 复制 TOTP · Esc 关闭")
                        .text_sm()
                        .muted();
                });
            } else if hits.is_empty() {
                empty_state(
                    ui,
                    IconName::Search,
                    "无匹配条目",
                    "调整关键词，或试试 user: / site: / tag: / has:totp 等限定语法",
                );
            } else {
                ui.column().gap(2).children(|ui| {
                    for (idx, hit) in hits.iter().enumerate() {
                        let selected = idx == state.cursor;
                        let row_style = if selected {
                            Style::row()
                                .w_fill()
                                .px(10)
                                .py(6)
                                .gap(8)
                                .items_center()
                                .bg(selected_bg)
                                .rounded(radius_sm)
                        } else {
                            Style::row()
                                .w_fill()
                                .px(10)
                                .py(6)
                                .gap(8)
                                .items_center()
                                .rounded(radius_sm)
                        };
                        ui.key(hit.id.as_str(), |ui| {
                            ui.container(row_style).children(|ui| {
                                ui.text(if selected { "▶" } else { " " })
                                    .text_sm()
                                    .text_color(accent);
                                ui.text(&hit.name)
                                    .font_semibold()
                                    .truncate()
                                    .w_fill();
                                ui.text(&hit.username)
                                    .text_sm()
                                    .muted()
                                    .truncate()
                                    .w(160);
                                ui.badge(hit.kind_label).tone(Tone::Neutral);
                                if hit.has_totp {
                                    ui.badge("TOTP").tone(Tone::Accent);
                                }
                            });
                        });
                    }
                });
                ui.text("↑/↓ 选择 · Enter 复制密码 · Shift+Enter 复制用户名 · Ctrl+T 复制 TOTP · Esc 关闭")
                    .text_sm()
                    .muted();
            }

            // ===== 键盘动作（结果渲染完成后统一派发） =====
            let mut action: Option<QuickAction> = None;
            if has_results {
                let len = hits.len();
                if pressed_up {
                    state.cursor = (state.cursor + len - 1) % len;
                }
                if pressed_down {
                    state.cursor = (state.cursor + 1) % len;
                }
                if pressed_enter {
                    action = Some(if shift {
                        QuickAction::CopyUsername
                    } else {
                        QuickAction::CopyPassword
                    });
                }
                if ui.shortcut_pressed(Shortcut::command('t')) {
                    action = Some(QuickAction::CopyTotp);
                }
            }
            if pressed_esc {
                action = Some(QuickAction::Close);
            }

            // 目标条目从结果快照取（光标已收敛）。
            let target = if has_results {
                hits.get(state.cursor).map(|hit| hit.id.clone())
            } else {
                None
            };
            match action {
                Some(QuickAction::Close) => ui.close_dialog("quick_search"),
                Some(QuickAction::CopyUsername) => {
                    if let Some(id) = target
                        && let Some(username) = app.item(Some(&id)).map(|item| item.username.clone())
                    {
                        if username.is_empty() {
                            app.toast_err("无用户名", "该条目未填写用户名");
                        } else {
                            app.copy_secret(&username, "用户名");
                            ui.close_dialog("quick_search");
                        }
                    }
                }
                Some(QuickAction::CopyPassword) => {
                    if let Some(id) = target
                        && let Some(password) = app
                            .item(Some(&id))
                            .map(|item| item.password.as_str().to_owned())
                    {
                        if password.is_empty() {
                            app.toast_err("无密码", "该条目未保存密码");
                        } else {
                            app.copy_secret(&password, "密码");
                            ui.close_dialog("quick_search");
                        }
                    }
                }
                Some(QuickAction::CopyTotp) => {
                    if let Some(id) = target {
                        let code = app
                            .item(Some(&id))
                            .and_then(|item| item.totp.as_ref())
                            .map(|config| {
                                keyvault_core::totp::code(
                                    config,
                                    chrono::Utc::now().timestamp() as u64,
                                )
                            });
                        match code {
                            Some(code) => {
                                app.copy_secret(&code, "TOTP 验证码");
                                ui.close_dialog("quick_search");
                            }
                            None => app.toast_err("无 TOTP", "该条目未配置动态验证码"),
                        }
                    }
                }
                None => {}
            }
        });

    // 写回局部状态（含光标移动 / 搜索词更新；关闭帧保持原值）。
    ui.local_mut("quick_search_state", QuickSearchLocal::default, |s| {
        *s = state;
    });
}

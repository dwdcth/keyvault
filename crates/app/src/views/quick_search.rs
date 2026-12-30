//! Quick Search 独立悬浮快速搜索面板（Wave 4，Spotlight 式）。
//!
//! 触发：全局热键（`ctrl-alt-f`）→ `app.quick_search_trigger` 置位 →
//! 本模块首行消费并 `ui.open_dialog("quick_search")`。
//! Wave 10 P1-26：Auto-Type 直达热键（默认 `ctrl-alt-t`）→
//! [`trigger_auto_type`]（模块静态槽）→ 同一弹窗的 **Auto-Type 模式**
//! （仅显示可输入条目，Enter 直接自动输入）。
//!
//! 键盘（cpui 0.4.3 API 事实）：↑/↓ / Enter / Esc 用
//! `ui.key_pressed(cpui::Key::Up / Key::Down / Key::Enter / Key::Escape)`；
//! Shift+Enter 用 `ui.key_pressed(Key::Enter) && ui.input().shift`；
//! Ctrl/Cmd+Enter 用 `ui.input().command`（触发自动输入）；
//! Ctrl+T 用 `ui.shortcut_pressed(cpui::Shortcut::command('t'))`；
//! Ctrl/Cmd+O 用 `ui.shortcut_pressed(cpui::Shortcut::command('o'))`
//! （Wave 10 P2-22：打开条目网址）。
//!
//! 搜索复用 `search::filter_items_named`（高级限定语法自动生效）。
//! 面板状态（query / cursor / 结果快照）全部 `ui.local_mut` 局部承载。
//!
//! 实现注记：输入框自动聚焦后会认领 `EDITING` 键集（含 ↑/↓/Enter），
//! 事后 `key_pressed` 不再触发；因此这些键在声明输入框**之前**经
//! `ui.take_key(..)` 优先消费，输入框本身不再看到它们（也不影响
//! 普通字符输入）。

use std::sync::atomic::{AtomicBool, Ordering};

use cpui::{IconName, Shortcut, Style, Tone, Ui};
use keyvault_core::model::{ItemKind, VaultItem};
use keyvault_core::search::SearchFilter;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::empty_state;
use crate::views::modals_reprompt::{self, PendingSecret};
// Track 2 公共判定（vault/mod.rs re-export）：条目开启 reprompt 且不在
// 验证宽限期内 → 敏感出口须先过 `modals_reprompt::guard`。
use crate::views::vault::needs_reprompt;

// P0-4（Track 2 补派）：reprompt 门控部件（行数红线拆分挂载；主字段 /
// TOTP / Auto-Type 三动作先过主密码重验门）。
#[path = "quick_search_reprompt.rs"]
mod reprompt_gate;

use self::reprompt_gate::{
    MainFieldGate, defer_main_field, main_field_gate, take_deferred_if_verified,
};

/// Auto-Type 直达热键的一次性触发槽（`app_run.rs` 热键事件臂调用
/// [`trigger_auto_type`]；`render` 首行消费并重置）。
static AUTO_TYPE_TRIGGER: AtomicBool = AtomicBool::new(false);

/// 置位 Auto-Type 模式触发器（全局热键 `ctrl-alt-t` 按下时调用）。
pub fn trigger_auto_type() {
    AUTO_TYPE_TRIGGER.store(true, Ordering::Relaxed);
}

/// 面板跨帧局部状态（`ui.local_mut("quick_search_state")` 承载；触发时重置）。
#[derive(Debug, Clone, Default)]
struct QuickSearchLocal {
    /// 搜索词。
    query: String,
    /// 光标所在结果序号（0 起）。
    cursor: usize,
    /// 上一帧搜索词（词变则光标归零，避免指向旧结果）。
    prev_query: String,
    /// Auto-Type 模式（直达热键触发；仅显示可输入条目，Enter 直接自动输入）。
    autotype_mode: bool,
    /// Auto-Type 触发时捕获的活动窗口标题（仅用于内存排序，不记录日志）。
    window_title: Option<String>,
    /// 命中缓存（签名/纪元/query/模式/窗口标题一致时复用）。
    cache: Option<HitsCache>,
}

/// 命中结果缓存条目。
#[derive(Debug, Clone)]
struct HitsCache {
    stamp: (usize, usize, i64),
    epoch: u64,
    query: String,
    autotype: bool,
    window_title: Option<String>,
    hits: Vec<Hit>,
}

/// 结果行快照（闭包内只读，键盘动作延迟派发；进缓存需 Clone/Debug）。
#[derive(Clone, Debug)]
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

/// 键盘 / 鼠标派发的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuickAction {
    /// Enter / 行点击：复制主字段（按条目类型选择，Wave 10 P2-22）。
    CopyMainField,
    /// Shift+Enter：复制用户名。
    CopyUsername,
    /// Ctrl+T：复制 TOTP 验证码。
    CopyTotp,
    /// Ctrl/Cmd+Enter 或行内按钮：自动输入（Auto-Type）。
    AutoType,
    /// Ctrl/Cmd+O 或行内按钮：打开条目网址。
    OpenUrl,
    /// Ctrl/Cmd+E 或行内按钮：编辑条目。
    Edit,
    /// Esc：关闭面板。
    Close,
}

/// 按条目类型选择主字段（Wave 10 P2-22；登录→密码、卡→卡号、笔记→
/// 备注、银行账户→账号等；空值在调用侧过滤并提示）。
fn main_field(item: &VaultItem) -> Option<(String, &'static str)> {
    match &item.kind {
        ItemKind::Login(_) => Some((item.password.as_str().to_owned(), "密码")),
        ItemKind::Card(card) => Some((card.number.as_str().to_owned(), "卡号")),
        ItemKind::Note => Some((item.notes.clone(), "备注")),
        ItemKind::BankAccount(bank) => Some((bank.account_number.as_str().to_owned(), "账号")),
        ItemKind::Identity(identity) => {
            if !identity.full_name.is_empty() {
                Some((identity.full_name.clone(), "姓名"))
            } else if !identity.email.is_empty() {
                Some((identity.email.clone(), "邮箱"))
            } else {
                None
            }
        }
        ItemKind::SshKey(key) => Some((key.public_key.clone(), "公钥")),
        ItemKind::Env(env) => env
            .variables
            .first()
            .map(|v| (v.value.as_str().to_owned(), "变量值")),
        ItemKind::DriversLicense(license) => Some((license.number.as_str().to_owned(), "驾照号")),
        ItemKind::Passport(passport) => Some((passport.number.as_str().to_owned(), "护照号")),
        ItemKind::GpgKey(gpg) => Some((gpg.fingerprint.clone(), "指纹")),
    }
}

/// 条目是否可自动输入（引擎对非登录条目默认序列 `{PASSWORD}`——
/// 有密码即有可输入内容）。
fn can_autotype(item: &VaultItem) -> bool {
    keyvault_core::autotype_meta::is_enabled(item)
        && (matches!(item.kind, ItemKind::Login(_)) || !item.password.is_empty())
}

/// 保险库廉价签名（条目数 / 回收站数 / 最新更新时间；所有条目变更路径
/// 至少推进一项——编辑与同步必推 updated_at，回收站切换推 deleted 数）。
fn vault_stamp(app: &KeyVaultApp) -> (usize, usize, i64) {
    let Some(vault) = app.vault.as_ref() else {
        return (0, 0, i64::MIN);
    };
    let (mut deleted, mut max_updated) = (0_usize, i64::MIN);
    for item in &vault.items {
        if item.deleted {
            deleted += 1;
        }
        let ts = item.updated_at.timestamp_micros();
        if ts > max_updated {
            max_updated = ts;
        }
    }
    (vault.items.len(), deleted, max_updated)
}

/// 面板渲染（`app_run.rs` 在解锁态每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 一次性触发器：消费并重置局部分状态，再打开弹窗。
    let trigger = std::mem::take(&mut app.quick_search_trigger);
    // Auto-Type 直达热键触发（P1-26）：与普通触发同弹窗，进 Auto-Type 模式。
    let auto_type_trigger = AUTO_TYPE_TRIGGER.swap(false, Ordering::Relaxed);
    // 防御：锁定 / 无保险库时不渲染（触发器已消费；若弹窗残留则关闭）。
    if app.vault.is_none() {
        if ui.is_dialog_open("quick_search") {
            ui.close_dialog("quick_search");
        }
        return;
    }

    // ===== P0-4（Track 2 补派）：reprompt 延迟主字段的完成轮询 =====
    // 验证通过（弹窗宽限生效）后本地逐字复制挂起值并收起面板；跨锁定
    // 纪元 / 条目消失时槽位在 helper 内丢弃。
    if let Some((value, label)) = take_deferred_if_verified(app) {
        let label_tr = crate::i18n::tr_dyn(&label);
        app.copy_secret(&value, &label_tr);
        if ui.is_dialog_open("quick_search") {
            ui.close_dialog("quick_search");
        }
    }

    let mut state: QuickSearchLocal =
        ui.local_mut("quick_search_state", QuickSearchLocal::default, |s| {
            s.clone()
        });
    if trigger || auto_type_trigger {
        state = QuickSearchLocal::default();
        state.autotype_mode = auto_type_trigger;
        if auto_type_trigger {
            state.window_title = crate::autotype::window::peek_last_title();
        }
        ui.open_dialog("quick_search");
    }

    ui.dialog("quick_search")
        .title(if state.autotype_mode { "Auto-Type" } else { tr("快速搜索") })
        .children(|ui| {
            // ===== 键盘优先消费（输入框聚焦前；否则被文本编辑键集吃掉） =====
            let pressed_up = ui.take_key(cpui::Key::Up);
            let pressed_down = ui.take_key(cpui::Key::Down);
            let pressed_enter = ui.take_key(cpui::Key::Enter);
            let pressed_esc = ui.take_key(cpui::Key::Escape);
            let shift = ui.input().shift;
            let command = ui.input().command;

            // ===== 搜索输入框（自动聚焦；高级限定语法自动生效） =====
            ui.text_input(&mut state.query)
                .placeholder(tr(if state.autotype_mode {
                    "Auto-Type 模式 · 搜索后 Enter 直接自动输入"
                } else {
                    "搜索或 user: / site: / tag: / has:totp …"
                }))
                .icon(IconName::Search)
                .autofocus()
                .w_fill();

            // 搜索词变化 → 光标归零。
            if state.query != state.prev_query {
                state.cursor = 0;
                state.prev_query = state.query.clone();
            }
            let query_active = !state.query.trim().is_empty();

            // ===== 结果快照（前 8 条；非回收站视图；Wave 8 缓存复用）=====
            // `(保险库签名, 锁定纪元, query, 模式)` 一致时直接复用上次命中——
            // 指针移动 / TOTP 倒计时等重绘帧不再全量字符串匹配。
            let stamp = vault_stamp(app);
            let hits: Vec<Hit> = if let Some(cache) = state.cache.take().filter(|c| {
                c.stamp == stamp
                    && c.epoch == app.lock_epoch
                    && c.query == state.query
                    && c.autotype == state.autotype_mode
                    && c.window_title == state.window_title
            }) {
                cache.hits
            } else {
                let filter = SearchFilter {
                    query: state.query.clone(),
                    ..Default::default()
                };
                app.vault
                    .as_ref()
                    .map(|vault| {
                        let mut matched: Vec<&VaultItem> = if query_active {
                            keyvault_core::search::filter_items_named(vault, &filter)
                        } else {
                            let mut recents: Vec<&VaultItem> =
                                vault.items.iter().filter(|i| !i.deleted).collect();
                            let at_target = state.autotype_mode.then(|| crate::autotype::window::peek_last_target(app.lock_epoch)).flatten();
                            recents.sort_by(|a, b| {
                                let score_a = at_target.as_ref().map_or((0, 0), |t| crate::autotype::window::match_score_for_target(a, t));
                                let score_b = at_target.as_ref().map_or((0, 0), |t| crate::autotype::window::match_score_for_target(b, t));
                                score_b
                                    .cmp(&score_a)
                                    .then_with(|| b.favorite.cmp(&a.favorite))
                                    .then_with(|| b.updated_at.cmp(&a.updated_at))
                            });
                            recents
                        };
                        matched.retain(|item| !state.autotype_mode || can_autotype(item));
                        matched
                            .into_iter()
                            .take(8)
                            .map(|item| Hit {
                                id: item.id.clone(),
                                name: item.name.clone(),
                                username: if item.username.is_empty() { "—".to_owned() } else { item.username.clone() },
                                kind_label: item.kind_tag().label(),
                                has_totp: item.has_totp(),
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            };
            state.cache = Some(HitsCache {
                stamp,
                epoch: app.lock_epoch,
                query: state.query.clone(),
                autotype: state.autotype_mode,
                window_title: state.window_title.clone(),
                hits: hits.clone(),
            });
            let has_results = !hits.is_empty();

            // 光标收敛到结果范围内。
            if has_results {
                if state.cursor >= hits.len() {
                    state.cursor = hits.len() - 1;
                }
            } else {
                state.cursor = 0;
            }

            let t = ui.theme();
            let accent = t.accent;
            let radius_sm = t.radius_sm;
            let selected_bg = accent.alpha(0.14);

            // 动作收集（行点击在此之前的列表闭包内写入；键盘键如下）。
            let mut action: Option<QuickAction> = None;

            if hits.is_empty() {
                empty_state(
                    ui,
                    IconName::Search,
                    tr(if query_active { "无匹配条目" } else { "密码库为空" }),
                    tr(if query_active {
                        "调整关键词，或试试 user: / site: / tag: / has:totp 等限定语法"
                    } else {
                        "先新建条目后即可在此快速检索"
                    }),
                );
            } else {
                if !query_active {
                    let subtitle = tr(if state.autotype_mode && state.window_title.is_some() {
                        "已按当前活动窗口匹配排序 · 输入关键词过滤"
                    } else {
                        "常用 / 最近更新 · 输入关键词实时过滤"
                    });
                    ui.text(subtitle).text_sm().muted();
                }
                ui.column().gap(2).children(|ui| {
                    let mut row_clicked: Option<usize> = None;
                    let mut autotype_clicked: Option<usize> = None;
                    let mut open_url_clicked: Option<usize> = None;
                    let mut edit_clicked: Option<usize> = None;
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
                            // Wave 8：整行可点击（children_with_response）；
                            // Wave 9：行尾「自动输入」按钮优先于整行点击；
                            // Wave 10 P2-22：追加「打开」网址按钮。
                            let (_, resp) = ui.container(row_style).children_with_response(|ui| {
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
                                    .w(112);
                                ui.badge(tr(hit.kind_label)).tone(Tone::Neutral);
                                if hit.has_totp {
                                    ui.badge("TOTP").tone(Tone::Accent);
                                }
                                let (k_enter, k_open, k_edit) = (super::keyboard::key_hint("Enter"), super::keyboard::key_hint("O"), super::keyboard::key_hint("E"));
                                let at_tip = if is_en() { format!("Auto-Type ({k_enter})") } else { format!("自动输入（{k_enter}）") };
                                if ui.button("").ghost().small().icon_only().icon(IconName::Keyboard).tooltip(&at_tip).clicked() {
                                    autotype_clicked = Some(idx);
                                }
                                let edit_tip = if is_en() { format!("Edit item ({k_edit})") } else { format!("编辑条目（{k_edit}）") };
                                if ui.button("").ghost().small().icon_only().icon(IconName::Edit).tooltip(&edit_tip).clicked() {
                                    edit_clicked = Some(idx);
                                }
                                let open_tip = if is_en() { format!("Open URL ({k_open})") } else { format!("打开网址（{k_open}）") };
                                if ui.button("").ghost().small().icon_only().icon(IconName::Globe).tooltip(&open_tip).clicked() {
                                    open_url_clicked = Some(idx);
                                }
                            });
                            if resp.clicked() {
                                row_clicked = Some(idx);
                            }
                        });
                    }
                    if let Some(idx) = autotype_clicked {
                        state.cursor = idx;
                        action = Some(QuickAction::AutoType);
                    } else if let Some(idx) = edit_clicked {
                        state.cursor = idx;
                        action = Some(QuickAction::Edit);
                    } else if let Some(idx) = open_url_clicked {
                        state.cursor = idx;
                        action = Some(QuickAction::OpenUrl);
                    } else if let Some(idx) = row_clicked {
                        state.cursor = idx;
                        action = Some(if state.autotype_mode {
                            QuickAction::AutoType
                        } else {
                            QuickAction::CopyMainField
                        });
                    }
                });
                let hint = if state.autotype_mode {
                    tr("↑/↓ 选择 · Enter/点击 直接自动输入 · Esc 关闭").to_owned()
                } else if is_en() {
                    format!(
                        "↑/↓ Move · Enter Primary · Shift+Enter User · {} Auto-Type · {} Edit · {} TOTP · {} URL · Esc Close",
                        super::keyboard::key_hint("Enter"),
                        super::keyboard::key_hint("E"),
                        super::keyboard::key_hint("T"),
                        super::keyboard::key_hint("O"),
                    )
                } else {
                    format!(
                        "↑/↓ 选择 · Enter 主字段 · Shift+Enter 用户名 · {} 自动输入 · {} 编辑 · {} TOTP · {} 网址 · Esc 关闭",
                        super::keyboard::key_hint("Enter"),
                        super::keyboard::key_hint("E"),
                        super::keyboard::key_hint("T"),
                        super::keyboard::key_hint("O"),
                    )
                };
                ui.text(hint).text_sm().muted();
            }

            // ===== 键盘 / 行点击动作（声明于列表渲染前，结果渲染完成后派发） =====
            if has_results {
                let len = hits.len();
                if pressed_up {
                    state.cursor = (state.cursor + len - 1) % len;
                }
                if pressed_down {
                    state.cursor = (state.cursor + 1) % len;
                }
                if pressed_enter {
                    action = Some(if command || state.autotype_mode {
                        QuickAction::AutoType
                    } else if shift {
                        QuickAction::CopyUsername
                    } else {
                        QuickAction::CopyMainField
                    });
                }
                if ui.shortcut_pressed(Shortcut::command('t')) {
                    action = Some(QuickAction::CopyTotp);
                }
                if ui.shortcut_pressed(Shortcut::command('o')) {
                    action = Some(QuickAction::OpenUrl);
                }
                if ui.shortcut_pressed(Shortcut::command('e')) {
                    action = Some(QuickAction::Edit);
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
                Some(QuickAction::Close) => {
                    crate::autotype::window::clear_last_target();
                    ui.close_dialog("quick_search");
                }
                Some(QuickAction::CopyUsername) => {
                    if let Some(id) = target
                        && let Some(username) = app.item(Some(&id)).map(|item| item.username.clone())
                    {
                        if username.is_empty() {
                            app.toast_err(tr("无用户名"), tr("该条目未填写用户名"));
                        } else {
                            // 用户名保持模板展开语义（Wave 8 行为）。
                            copy_expanding(app, &id, &username, tr("用户名"), true);
                            ui.close_dialog("quick_search");
                        }
                    }
                }
                Some(QuickAction::CopyMainField) => {
                    if let Some(id) = target {
                        // P0-4（Track 2 补派）：reprompt 条目先过主密码重验门。
                        let needs = needs_reprompt(app, &id);
                        match app.item(Some(&id)).map(|item| main_field_gate(needs, item)) {
                            Some(MainFieldGate::DelegateCopyPassword) => {
                                // 登录主字段 = 密码：验证通过后由弹窗执行侧
                                // 逐字复制（面板本次不执行）。
                                modals_reprompt::guard(
                                    ui,
                                    app,
                                    &id,
                                    needs,
                                    PendingSecret::CopyPassword,
                                );
                            }
                            Some(MainFieldGate::DeferLocally { label, value }) => {
                                // 非登录主字段：入本地延迟槽 + 哨兵触发弹窗，
                                // 验证通过后由本模块逐字复制（保 P1-11 语义）。
                                defer_main_field(ui, app, &id, needs, value, label);
                            }
                            _ => match app.item(Some(&id)).and_then(main_field) {
                                Some((value, label)) if !value.trim().is_empty() => {
                                    // P1-11：主字段（密码 / 卡号 / 备注…）是原始
                                    // 秘密值——逐字复制，不做 `{...}` 二次展开。
                                    copy_expanding(app, &id, &value, tr(label), false);
                                    ui.close_dialog("quick_search");
                                }
                                _ => app.toast_err(
                                    tr("该条目没有可复制的主字段"),
                                    tr("试试 Shift+Enter 复制用户名，或选择其他条目"),
                                ),
                            },
                        }
                    }
                }
                Some(QuickAction::CopyTotp) => {
                    if let Some(id) = target {
                        let needs = needs_reprompt(app, &id);
                        ui.close_dialog("quick_search");
                        if modals_reprompt::guard(ui, app, &id, needs, PendingSecret::CopyTotp) {
                            let code = app
                                .item(Some(&id))
                                .and_then(|item| item.totp.as_ref())
                                .map(|config| keyvault_core::totp::code(config, unix_now()));
                            match code {
                                Some(code) => app.copy_secret(&code, tr("TOTP 验证码")),
                                None => app.toast_err(tr("无 TOTP"), tr("该条目未配置动态验证码")),
                            }
                        }
                    }
                }
                Some(QuickAction::OpenUrl) => {
                    if let Some(id) = target {
                        match app
                            .item(Some(&id))
                            .and_then(|item| item.primary_url().map(str::to_owned))
                        {
                            Some(url) => {
                                // 复用 detail.rs 的 URL Overrides 改写 +
                                // scheme/host 安全校验 + 浏览器拉起。
                                crate::views::vault::detail::open_url(app, &url);
                                ui.close_dialog("quick_search");
                            }
                            None => app.toast_err(tr("无网址"), tr("该条目未配置网址")),
                        }
                    }
                }
                Some(QuickAction::Edit) => {
                    if let Some(id) = target {
                        if app.item(Some(&id)).is_none() {
                            app.toast_err(tr("条目已不存在"), tr("请重新搜索后再试"));
                            ui.close_dialog("quick_search");
                        } else {
                            let needs = needs_reprompt(app, &id);
                            ui.close_dialog("quick_search");
                            if modals_reprompt::guard(ui, app, &id, needs, PendingSecret::EditItem) {
                                app.open_edit(Some(&id));
                            }
                        }
                    }
                }
                Some(QuickAction::AutoType) => {
                    if let Some(id) = target {
                        let needs = needs_reprompt(app, &id);
                        ui.close_dialog("quick_search");
                        if modals_reprompt::guard(ui, app, &id, needs, PendingSecret::AutoType) {
                            if app.cfg.auto_type_always_confirm {
                                let target = crate::autotype::window::peek_last_target(app.lock_epoch);
                                if let Some(item) = app.item(Some(&id)) {
                                    let (seq, pat) = crate::autotype::window::resolve_sequence_for_target(item, target.as_ref());
                                    crate::autotype_confirm::open(id, item.name.clone(), item.username.clone(), seq, pat, target, app.lock_epoch);
                                }
                            } else {
                                crate::autotype::trigger(app, &id);
                            }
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

/// 复制条目字段值。
///
/// - `expand = true`（用户名等**模板语义**字段）：值含 `{` 时先展开安全
///   占位符（如用户名存了 `{username}` 模板），展开失败回退复制原值；
/// - `expand = false`（P1-11：密码 / 卡号等**原始秘密**）：逐字复制，绝不
///   做占位符二次展开——秘密值本身含 `{username}` 字样时展开会把它替换
///   成别的字段值，复制到的就不是用户的真实秘密。
fn copy_expanding(app: &mut KeyVaultApp, item_id: &str, value: &str, label: &str, expand: bool) {
    let expanded: Option<Result<String, ()>> = if expand && value.contains('{') {
        match (app.item(Some(item_id)), app.vault.as_ref()) {
            (Some(item), Some(vault)) => Some(
                keyvault_core::placeholders::expand(value, item, vault, unix_now()).map_err(|_| ()),
            ),
            _ => None,
        }
    } else {
        None
    };
    match expanded {
        Some(Ok(text)) => app.copy_secret(&text, label),
        Some(Err(())) => {
            let msg = if is_en() { format!("{label} contains an unresolved placeholder; copied raw value") } else { format!("{label}含无法解析的占位符，已复制原值") };
            app.toast_err(tr("占位符展开失败"), msg);
            app.copy_secret(value, label);
        }
        None => app.copy_secret(value, label),
    }
}

/// 当前 Unix 秒（`{TOTP}` 占位符计算；时钟回拨钳为 0）。
fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use keyvault_core::model::{
        BankAccountData, CardData, EnvData, EnvVar, IdentityData, LoginData, SecretString,
    };

    fn base_item(kind: ItemKind) -> VaultItem {
        let at = Utc::now();
        VaultItem {
            id: "i1".to_owned(),
            account_id: "a1".to_owned(),
            name: "条目".to_owned(),
            username: "alice".to_owned(),
            password: SecretString::new("s3cr3t"),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind,
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: at,
            updated_at: at,
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    /// 主字段按条目类型选择（P2-22 核心映射表）。
    #[test]
    fn main_field_selection_by_kind() {
        let (value, label) = main_field(&base_item(ItemKind::Login(LoginData::default()))).expect("登录");
        assert_eq!((value.as_str(), label), ("s3cr3t", "密码"));

        let mut card = base_item(ItemKind::Card(CardData {
            number: SecretString::new("4111111111111111"),
            ..CardData::default()
        }));
        let (value, label) = main_field(&card).expect("卡");
        assert_eq!((value.as_str(), label), ("4111111111111111", "卡号"));

        card.kind = ItemKind::Note;
        card.notes = "机密笔记内容".to_owned();
        assert_eq!(
            main_field(&card),
            Some(("机密笔记内容".to_owned(), "备注"))
        );

        card.kind = ItemKind::BankAccount(BankAccountData {
            account_number: SecretString::new("6222020200112233445"),
            ..BankAccountData::default()
        });
        assert_eq!(
            main_field(&card),
            Some(("6222020200112233445".to_owned(), "账号"))
        );

        card.kind = ItemKind::Identity(IdentityData {
            full_name: "张三".to_owned(),
            ..IdentityData::default()
        });
        assert_eq!(
            main_field(&card),
            Some(("张三".to_owned(), "姓名"))
        );

        // 姓名空 → 邮箱回退。
        card.kind = ItemKind::Identity(IdentityData {
            email: "z@example.com".to_owned(),
            ..IdentityData::default()
        });
        assert_eq!(
            main_field(&card),
            Some(("z@example.com".to_owned(), "邮箱"))
        );

        card.kind = ItemKind::Env(EnvData {
            variables: vec![EnvVar {
                key: "API_KEY".to_owned(),
                value: SecretString::new("sk-123"),
            }],
        });
        assert_eq!(
            main_field(&card),
            Some(("sk-123".to_owned(), "变量值"))
        );
    }

    /// 空主字段：笔记无内容 / Env 无变量 / Identity 双空 → `None` 或空值
    /// （调用侧据此提示「无可复制主字段」）。
    #[test]
    fn main_field_empty_cases() {
        let note = base_item(ItemKind::Note);
        assert_eq!(main_field(&note).map(|(v, _)| v), Some(String::new()));
        let env = base_item(ItemKind::Env(EnvData::default()));
        assert_eq!(main_field(&env), None);
        let identity = base_item(ItemKind::Identity(IdentityData::default()));
        assert_eq!(main_field(&identity), None);
    }

    /// 可自动输入判定：登录条目恒可；非登录看密码；无密码笔记不可。
    #[test]
    fn can_autotype_rules() {
        assert!(can_autotype(&base_item(ItemKind::Login(LoginData::default()))));
        let mut note = base_item(ItemKind::Note);
        note.password = SecretString::new("");
        assert!(!can_autotype(&note), "无密码笔记不可自动输入");
        note.password = SecretString::new("pw");
        assert!(can_autotype(&note), "有密码的非登录条目走默认密码序列");
    }

    /// Auto-Type 触发槽：置位 / 消费（swap 语义一次性）。
    #[test]
    fn auto_type_trigger_slot_roundtrip() {
        assert!(!AUTO_TYPE_TRIGGER.load(Ordering::Relaxed), "测试前置：槽为空");
        trigger_auto_type();
        assert!(AUTO_TYPE_TRIGGER.swap(false, Ordering::Relaxed), "消费必须读到 true");
        assert!(!AUTO_TYPE_TRIGGER.swap(false, Ordering::Relaxed), "二次消费必须为 false");
    }

    /// 占位符展开：`{username}` 在复制时替换为条目实际用户名（expand=true）；
    /// 原始秘密（expand=false）不再二次展开。
    #[test]
    fn copy_expands_placeholders_only_for_template_fields() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        // copy_expanding 无返回值且剪贴板在测试环境可能不可用——这里只验证
        // 展开路径不 panic 且占位符确实可解析（失败会退回原值复制）。
        copy_expanding(&mut app, &id, "user:{username}", "用户名", true);
        // 无占位符路径。
        copy_expanding(&mut app, &id, "plain", "用户名", true);
        // 未知占位符 → 展开失败 → 回退原值（不 panic）。
        copy_expanding(&mut app, &id, "{no_such_placeholder}", "用户名", true);
        // P1-11：秘密值含 `{...}` 字样 → 逐字复制路径（不展开、不 panic）。
        copy_expanding(&mut app, &id, "p@ss{username}w0rd", "密码", false);
    }

    /// 缓存签名：条目更新推进签名（缓存失效依据）。
    #[test]
    fn vault_stamp_advances_on_update() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let base = vault_stamp(&app);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        app.item_mut(&id).unwrap().updated_at = chrono::Utc::now();
        assert_ne!(base, vault_stamp(&app));
    }
}

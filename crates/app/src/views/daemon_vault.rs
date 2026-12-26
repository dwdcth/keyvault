//! 轻量服务代理主视图（Wave 7.5 Track C；Wave 8 Track C 异步化重构）。
//!
//! `cfg.daemon.enabled` 且 `keyvaultd` 已解锁时无感接管主界面：本窗口
//! **不解密本地 `.kvlt`**，数据经 `DaemonClient` 现取现用（仅缓存列表摘要
//! 与当前选中条目详情，换选即弃）；跨帧状态走模块级 `static Mutex`（零
//! 新增依赖、零改动 `app.rs`）。
//!
//! Wave 8 三条铁律：
//! - **渲染前 drop 全局守卫**：每帧只在「维护决策 + 快照」「动作回写」
//!   两个短临界区内持锁，渲染与 IPC 全程无锁（防跨渲染持锁死锁）；
//! - **IPC 全部后台线程**：搜索 / 详情 / TOTP / 备份 / 生成 / 解锁 /
//!   锁定各起独立线程（独立连接），结果经短临界区写回；进行中置
//!   `fetching` + `request_repaint_after` 轮询采纳（无可用总线消息变体，
//!   不动 bus.rs）；
//! - **Enter 不再全局劫持**：搜索输入框用自身 `submitted()`（回车提交
//!   搜索），错误条 `unlock_pw` 的回车提交「解锁并继续」，互不干扰。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use cpui::{IconName, Style, Tone, Ui};

use crate::app::{KeyVaultApp, ToastTone};
use crate::daemon_client::{self, DaemonClient, StatusInfo};
use crate::daemon_ops::{DaemonItemDetail, DaemonListItem};

/// 后台线程 → UI 的 Toast 交接队列（独立于视图状态——「锁定服务」等动作
/// 会 deactivate 清空状态，Toast 仍需送达）。
static PENDING_TOASTS: Mutex<Vec<(ToastTone, String, String)>> = Mutex::new(Vec::new());

/// 服务代理会话代际（`clear_on_lock` / `deactivate` 递增，隔离跨会话后台回写）。
static SESSION_GEN: AtomicU64 = AtomicU64::new(0);

/// 在途后台取数守卫（线程结束 / 连接失败 / panic 时统一递减 `in_flight`）。
struct FetchGuard(u64);

impl Drop for FetchGuard {
    fn drop(&mut self) {
        if SESSION_GEN.load(Ordering::Acquire) != self.0 {
            return;
        }
        let mut guard = lock_state();
        if let Some(st) = guard.as_mut() {
            st.in_flight = st.in_flight.saturating_sub(1);
        }
    }
}

/// 服务代理跨帧 UI 状态。
struct DaemonUiState {
    /// status 快照（顶栏条目数）。
    status: StatusInfo,
    /// 搜索词 + 列表缓存（摘要，不含密码）+ 首次加载标志。
    query: String,
    items: Vec<DaemonListItem>,
    loaded: bool,
    /// 选中条目 + 详情缓存（现取现用，换选即弃）+ 对应关系 + TOTP 现码缓存。
    selected: Option<String>,
    detail: Option<DaemonItemDetail>,
    detail_for: Option<String>,
    /// TOTP（码 / 剩余秒 / 获取时刻）。
    totp: Option<(String, u32, Instant)>,
    /// 密码显隐 + 「解锁并继续」草稿（仅会话内存）+ 服务端错误文案。
    reveal_pw: bool,
    unlock_pw: String,
    error: String,
    /// 在途后台取数任务计数（> 0 时禁用冲突按钮并轮询重绘）。
    in_flight: usize,
}

impl DaemonUiState {
    fn new(status: StatusInfo) -> Self {
        Self {
            status,
            query: String::new(),
            items: Vec::new(),
            loaded: false,
            selected: None,
            detail: None,
            detail_for: None,
            totp: None,
            reveal_pw: false,
            unlock_pw: String::new(),
            error: String::new(),
            in_flight: 0,
        }
    }
}

/// 模块级状态（惰性初始化，零新增依赖；毒锁恢复，绝不 panic）。
fn lock_state() -> MutexGuard<'static, Option<DaemonUiState>> {
    static STATE: OnceLock<Mutex<Option<DaemonUiState>>> = OnceLock::new();
    STATE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// 服务代理视图是否激活（激活时 `App::ui` 直接渲染本视图）。
pub fn is_active() -> bool {
    lock_state().is_some()
}

/// 进入服务代理模式（已激活时仅刷新状态快照，幂等）。
pub fn activate(status: StatusInfo) {
    let mut guard = lock_state();
    match guard.as_mut() {
        Some(st) => st.status = status,
        None => *guard = Some(DaemonUiState::new(status)),
    }
}

/// 锁定清理钩子（`app_security::lock_now` 与 [`deactivate`] 调用）：
/// 清空后台生成密码的待复制槽并推进会话代际，防止密码跨会话泄露。
pub fn clear_on_lock() {
    SESSION_GEN.fetch_add(1, Ordering::AcqRel);
    let mut req = COPY_REQUEST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(mut pw) = req.take() {
        pw.clear();
    }
}

/// 退出服务代理模式（「切换本地模式」；自然回落本地锁定 / 解锁流）。
pub fn deactivate() {
    clear_on_lock();
    *lock_state() = None;
}

/// 后台线程推入一条 Toast（UI 线程渲染帧统一 drain）。
fn push_toast(tone: ToastTone, title: &str, body: String) {
    PENDING_TOASTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((tone, title.to_owned(), body));
}

/// 密码遮蔽（与 vault/detail.rs mask_secret 同语义）。
fn mask(value: &str) -> String {
    "•".repeat(value.chars().count().min(24))
}

/// 标签 + mono 值（可选遮蔽）+ 复制按钮行（pending 延迟派发）。
fn copy_row(
    ui: &mut Ui<'_>,
    label: &str,
    value: &str,
    masked: bool,
    copy: Option<(&str, &'static str)>,
    copy_req: &mut Option<(String, &'static str)>,
) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(64);
        let shown = if masked { mask(value) } else { value.to_owned() };
        ui.text(shown).text_sm().mono().truncate().w_fill();
        if let Some((text, tag)) = copy
            && ui.button("").ghost().small().icon_only().icon(IconName::Copy).tooltip("复制").clicked()
        {
            *copy_req = Some((text.to_owned(), tag));
        }
    });
}

/// 选中条目是否需要 TOTP（列表徽章或详情 URI 命中）。
fn needs_totp(st: &DaemonUiState) -> bool {
    st.selected.as_deref().is_some_and(|id| {
        st.items.iter().any(|i| i.id == id && i.has_totp)
            || st.detail.as_ref().is_some_and(|d| d.totp_uri.is_some())
    })
}

/// 渲染帧快照（渲染全程与全局状态无借用关系）。
struct Snapshot {
    status_item_count: usize,
    loaded: bool,
    rows: Vec<DaemonListItem>,
    selected: Option<String>,
    detail: Option<DaemonItemDetail>,
    totp: Option<(String, u64)>,
    error: String,
    query: String,
    unlock_pw: String,
    reveal_pw: bool,
    fetching: bool,
}

/// 后台取数线程：持有可选 [`FetchGuard`] 直至任务结束或连接失败，避免提前清 `fetching`。
fn bg_thread(fg: Option<FetchGuard>, job: impl FnOnce(DaemonClient) + Send + 'static) {
    std::thread::spawn(move || {
        let _fg = fg;
        if let Ok(client) = DaemonClient::connect(&daemon_client::default_socket_path()) {
            job(client);
        } else if let Some(ref g) = _fg
            && SESSION_GEN.load(Ordering::Acquire) == g.0
        {
            let mut guard = lock_state();
            if let Some(st) = guard.as_mut() {
                st.error = "连接 keyvaultd 失败（服务可能已停止）".to_owned();
            }
            // `guard` 在此先 drop，随后 `_fg` drop 递减 `in_flight`（无重入锁）。
        }
    });
}

/// 服务代理主视图渲染（`App::ui` 在 `is_active()` 时整窗调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // TOTP 倒计时 / 剪贴板清空需每秒重绘；后台取数进行中加密集轮询。
    ui.request_repaint_after(Duration::from_secs(1));

    // ===== 阶段 A：Toast 交接 + 维护决策 + 快照（短临界区，随即放锁）=====
    let (snapshot, maintenance, maintenance_fg): (
        Option<Snapshot>,
        Option<&'static str>,
        Option<FetchGuard>,
    ) = {
        let mut guard = lock_state();
        let Some(st) = guard.as_mut() else {
            return;
        };
        // 后台 Toast 交接（含已 deactivate 的「锁定服务」结果）。
        for (tone, title, body) in PENDING_TOASTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            app.push_toast(tone, title, body);
        }
        // 维护性取数决策（首载 / 换选详情 / TOTP 过期）——只挑一种，
        // 完成后的下一帧会再评估剩余需求。
        let mut maintenance: Option<&'static str> = None;
        if st.error.is_empty() && st.in_flight == 0 {
            if !st.loaded {
                maintenance = Some("initial");
            } else if st.selected.is_some() && st.detail_for != st.selected {
                maintenance = Some("detail");
            } else {
                let totp_stale = st
                    .totp
                    .as_ref()
                    .is_some_and(|(_, rem, at)| at.elapsed().as_secs() >= *rem as u64);
                if needs_totp(st) && (st.totp.is_none() || totp_stale) {
                    maintenance = Some("totp");
                }
            }
        }
        let maintenance_fg = maintenance.map(|_| next_fetch_guard(st));
        let snapshot = Snapshot {
            status_item_count: st.status.item_count,
            loaded: st.loaded,
            rows: st.items.clone(),
            selected: st.selected.clone(),
            detail: st.detail.clone(),
            totp: st.totp.as_ref().map(|(code, rem, at)| {
                (code.clone(), (*rem as u64).saturating_sub(at.elapsed().as_secs()))
            }),
            error: st.error.clone(),
            query: st.query.clone(),
            unlock_pw: st.unlock_pw.clone(),
            reveal_pw: st.reveal_pw,
            fetching: st.in_flight > 0,
        };
        (Some(snapshot), maintenance, maintenance_fg)
    }; // ← 全局守卫在此 drop：渲染与 IPC 全程不持锁。
    let Some(snap) = snapshot else {
        return;
    };

    if snap.fetching {
        ui.request_repaint_after(Duration::from_millis(150));
    }

    // ===== 阶段 B：渲染（无锁；快照只读，动作全部延迟收集）=====
    let t = ui.theme();
    let accent = t.accent;
    let muted_fg = t.muted_foreground;
    let border = t.border;
    let surface = t.surface;
    let radius_sm = t.radius_sm;
    let selected_bg = accent.alpha(0.12);
    let selected_id = snap.selected.clone();
    let rows = snap.rows.clone();
    let detail = snap.detail.clone();
    let totp_view = snap.totp.clone();
    let error_text = snap.error.clone();
    let mut query = snap.query.clone();
    let mut unlock_pw = snap.unlock_pw.clone();
    let reveal_pw = snap.reveal_pw;
    let item_count = snap.status_item_count;
    let loaded = snap.loaded;
    let fetching = snap.fetching;

    let (mut want_search, mut want_refresh, mut want_backup) = (false, false, false);
    let (mut want_lock_service, mut want_local, mut want_generate) = (false, false, false);
    let mut want_unlock_service = false;
    let mut pending_select: Option<String> = None;
    let mut toggle_reveal = false;
    let mut copy_req: Option<(String, &'static str)> = None;

    ui.column().w_fill().h_fill().p(16).gap(12).children(|ui| {
        // 顶栏：模式徽章 + 全局操作。
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.icon(IconName::Server).size(16).text_color(accent);
            ui.text(format_args!(
                "服务代理模式 · keyvaultd 已连接（{item_count} 条条目，本窗口未解密本地库）"
            ))
            .font_semibold().truncate().w_fill();
            let busy = fetching;
            // 三个操作按钮逐个构建（Element 持有 &mut Ui，同一时刻只能存活一个）。
            {
                let mut b = ui.button("刷新").outline().small().icon(IconName::Refresh);
                if busy {
                    b = b.disabled(true);
                }
                if b.clicked() {
                    want_refresh = true;
                }
            }
            {
                let mut b = ui.button("立即备份").outline().small().icon(IconName::Archive);
                if busy {
                    b = b.disabled(true);
                }
                if b.clicked() {
                    want_backup = true;
                }
            }
            {
                let mut b = ui.button("锁定服务").outline().small().icon(IconName::Lock);
                if busy {
                    b = b.disabled(true);
                }
                if b.clicked() {
                    want_lock_service = true;
                }
            }
            if ui.button("切换本地模式").ghost().small().icon(IconName::ArrowLeftRight).clicked() {
                want_local = true;
            }
        });

        // 搜索行（Wave 8：Enter 由输入框自身 submitted 语义处理，
        // 不再全局 take_key 劫持——错误条的 unlock_pw 输入框回车不受影响）。
        let mut search_submitted = false;
        ui.row().w_fill().gap(8).children(|ui| {
            let input = ui
                .text_input(&mut query)
                .placeholder("搜索条目（名称 / 用户名），回车执行")
                .icon(IconName::Search)
                .w_fill();
            search_submitted = input.submitted();
            if ui.button("搜索").primary().small().icon(IconName::Search).clicked() {
                want_search = true;
            }
        });
        if search_submitted {
            want_search = true;
        }

        // 主体：左列表 + 右详情。
        ui.row().w_fill().h_fill().gap(12).children(|ui| {
            // 左：条目滚动列表（名称 ghost 按钮整行可点，照 vault 列表）。
            ui.container(
                Style::column().w(300).h_fill().bg(surface).border(1, border).rounded(radius_sm),
            )
            .children(|ui| {
                ui.scroll().w_fill().h_fill().p(8).gap(4).children(|ui| {
                    if rows.is_empty() {
                        ui.text(if loaded { "无匹配条目" } else if fetching { "加载中…" } else { "无匹配条目" })
                            .text_sm()
                            .muted();
                    }
                    for row in &rows {
                        let selected = Some(&row.id) == selected_id.as_ref();
                        let mut style = Style::column().w_fill().px(8).py(6).gap(2).rounded(radius_sm);
                        if selected {
                            style = style.bg(selected_bg);
                        }
                        ui.key(row.id.as_str(), |ui| {
                            ui.container(style).children(|ui| {
                                ui.row().w_fill().gap(6).items_center().children(|ui| {
                                    if ui.button(row.name.as_str()).ghost().small().w_fill().clicked() {
                                        pending_select = Some(row.id.clone());
                                    }
                                    if row.favorite {
                                        ui.icon(IconName::Star).size(12).text_color(accent);
                                    }
                                    if row.has_totp {
                                        ui.badge("TOTP").tone(Tone::Accent);
                                    }
                                });
                                let username =
                                    if row.username.is_empty() { "—" } else { row.username.as_str() };
                                ui.text(username).text_sm().muted().truncate();
                            });
                        });
                    }
                });
            });

            // 右：选中条目详情（现取现用）。
            ui.container(
                Style::column().w_fill().h_fill().bg(surface).border(1, border)
                    .rounded(radius_sm).p(14).gap(10),
            )
            .children(|ui| {
                let Some(d) = &detail else {
                    crate::theme::empty_state(
                        ui, IconName::Key, "未选中条目", "点击左侧条目查看详情（经 keyvaultd 现取）",
                    );
                    return;
                };
                ui.heading(d.name.as_str());
                // 用户名 / URL 行（复制走 app.copy_secret 倒计时）。
                let copy_user = (!d.username.is_empty()).then_some((d.username.as_str(), "用户名"));
                copy_row(ui, "用户名", &d.username, false, copy_user, &mut copy_req);
                for url in &d.urls {
                    copy_row(ui, "URL", url, false, Some((url.as_str(), "URL")), &mut copy_req);
                }
                // 密码行：默认遮蔽 + 显隐切换 + 复制。
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text("密码").text_sm().muted().w(64);
                    let shown = if reveal_pw { d.password.clone() } else { mask(&d.password) };
                    ui.text(shown).text_sm().mono().truncate().w_fill();
                    let eye = if reveal_pw { IconName::EyeOff } else { IconName::Eye };
                    let tip = if reveal_pw { "隐藏明文" } else { "显示明文" };
                    if ui.button("").ghost().small().icon_only().icon(eye).tooltip(tip).clicked() {
                        toggle_reveal = true;
                    }
                    if ui.button("").ghost().small().icon_only().icon(IconName::Copy)
                        .tooltip("复制密码").disabled(d.password.is_empty()).clicked()
                    {
                        copy_req = Some((d.password.clone(), "密码"));
                    }
                });
                // TOTP 现码（缓存倒计时，过期自动重取）。
                if d.totp_uri.is_some() {
                    match &totp_view {
                        Some((code, rem)) => {
                            ui.row().w_fill().gap(10).items_center().children(|ui| {
                                ui.text("TOTP").text_sm().muted().w(64);
                                ui.text(code.as_str()).text_sm().mono().text_size(16);
                                ui.text(format_args!("{rem}s 后刷新")).text_sm().muted();
                                if ui.button("").ghost().small().icon_only().icon(IconName::Copy)
                                    .tooltip("复制验证码").clicked()
                                {
                                    copy_req = Some((code.clone(), "TOTP 验证码"));
                                }
                            });
                        }
                        None => {
                            ui.text("TOTP 现码获取中…").text_sm().muted();
                        }
                    }
                }
                ui.text(format_args!("更新于 {}", d.updated_at)).text_sm().muted();
            });
        });

        // 服务端错误 → 主密码解锁并继续 / 返回本地模式。
        if !error_text.is_empty() {
            ui.alert(error_text.as_str()).danger();
            let mut unlock_submitted = false;
            ui.row().w_fill().gap(8).children(|ui| {
                let input = ui
                    .text_input(&mut unlock_pw)
                    .placeholder("输入主密码解锁 keyvaultd 并继续")
                    .password().revealable().mono().w_fill();
                unlock_submitted = input.submitted();
                if ui.button("解锁并继续").primary().small().icon(IconName::Unlock)
                    .disabled(unlock_pw.is_empty()).clicked()
                {
                    want_unlock_service = true;
                }
                if ui.button("返回本地模式").outline().small().icon(IconName::ArrowLeftRight).clicked() {
                    want_local = true;
                }
            });
            if unlock_submitted && !unlock_pw.is_empty() {
                want_unlock_service = true;
            }
        }
        // 底部密码生成条（daemon 本地生成，不落库）。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.icon(IconName::Key).size(14).text_color(muted_fg);
            ui.text("密码生成器（keyvaultd 生成，不落库）").text_sm().muted().w_fill();
            if ui.button("生成 20 位并复制").primary().small().icon(IconName::Sparkle).clicked() {
                want_generate = true;
            }
        });
    });

    // ===== 阶段 C：动作回写（短临界区）+ IPC 线程派发（无锁）=====
    {
        let mut guard = lock_state();
        let Some(st) = guard.as_mut() else {
            return;
        };
        // 草稿 / 显隐写回。
        st.query = query.clone();
        st.unlock_pw = unlock_pw.clone();
        st.reveal_pw = reveal_pw;
        if toggle_reveal {
            st.reveal_pw = !st.reveal_pw;
        }
        if let Some(id) = pending_select.as_ref() {
            st.selected = Some(id.clone());
            st.detail = None;
            st.detail_for = None;
            st.totp = None;
        }
    }

    // 维护性取数（阶段 A 决策）：首载 / 详情 / TOTP。
    if let (Some(kind), Some(fg)) = (maintenance, maintenance_fg) {
        spawn_maintenance(kind, fg, query.clone(), selected_id.clone());
    }
    // 用户动作派发（各自持有 FetchGuard；全部步骤结束后才递减 in_flight）。
    if want_refresh && let Some(fg) = begin_fetch() {
        let query = query.clone();
        bg_thread(Some(fg), move |mut c| {
            let status = c.status();
            let mut guard = lock_state();
            let Some(st) = guard.as_mut() else { return };
            match status {
                Ok(status) => st.status = status,
                Err(e) => {
                    st.error = e;
                    return;
                }
            }
            drop(guard);
            apply_search(query, &mut c);
        });
    }
    if want_search && let Some(fg) = begin_fetch() {
        let query = query;
        bg_thread(Some(fg), move |mut c| apply_search(query, &mut c));
    }
    if let Some(id) = pending_select && let Some(fg) = begin_fetch() {
        bg_thread(Some(fg), move |mut c| {
            apply_detail(&id, &mut c);
            apply_totp(&id, &mut c);
        });
    }
    if want_backup && let Some(fg) = begin_fetch() {
        bg_thread(Some(fg), move |mut c| {
            match c.backup_now() {
                Ok(path) => push_toast(ToastTone::Success, "备份完成", format!("快照已写入 {path}")),
                Err(e) => push_toast(ToastTone::Error, "备份失败", e),
            }
        });
    }
    if want_generate && let Some(fg) = begin_fetch() {
        let generation = fg.0;
        bg_thread(Some(fg), move |mut c| {
            match c.generate(20) {
                Ok(pw) => {
                    if SESSION_GEN.load(Ordering::Acquire) == generation {
                        // 复制需要 UI 线程的剪贴板句柄：经待复制槽交接（见 COPY_REQUEST）。
                        COPY_REQUEST.lock().unwrap_or_else(|e| e.into_inner()).replace(pw);
                    }
                }
                Err(e) => push_toast(ToastTone::Error, "生成失败", e),
            }
        });
    }
    if want_unlock_service && let Some(fg) = begin_fetch() {
        let pw = unlock_pw.clone();
        bg_thread(Some(fg), move |mut c| {
            let result = c
                .unlock(&pw)
                .map(|_| ())
                .and_then(|_| c.status());
            let mut guard = lock_state();
            let Some(st) = guard.as_mut() else { return };
            match result {
                Ok(status) => {
                    st.status = status;
                    st.error.clear();
                    st.unlock_pw.clear();
                    st.loaded = false;
                }
                Err(e) => {
                    st.error = e.clone();
                    drop(guard);
                    push_toast(ToastTone::Error, "解锁服务失败", e);
                    return;
                }
            }
            drop(guard);
            let mut c2 = match DaemonClient::connect(&daemon_client::default_socket_path()) {
                Ok(c) => c,
                Err(e) => {
                    push_toast(ToastTone::Error, "解锁服务失败", e);
                    return;
                }
            };
            apply_search(String::new(), &mut c2);
            push_toast(ToastTone::Success, "服务已解锁", "已恢复服务代理模式".to_owned());
        });
    }

    // ===== 退出类操作（先放锁再 deactivate，防自死锁）=====
    let exit_local = want_local || want_lock_service;
    // 锁定服务：后台线程执行 IPC，完成后 Toast（状态已清，走模块级队列）。
    if want_lock_service {
        bg_thread(None, move |mut c| match c.lock() {
            Ok(()) => push_toast(ToastTone::Success, "服务已锁定", "keyvaultd 内存明文已擦除；已切回本地模式".to_owned()),
            Err(e) => push_toast(ToastTone::Error, "锁定服务失败", format!("已切回本地模式：{e}")),
        });
    }
    if exit_local {
        deactivate();
    }

    // ===== 待复制交接（后台生成密码 → UI 剪贴板；用户点击的复制优先）=====
    let copy_action = copy_req.or_else(|| {
        COPY_REQUEST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .map(|text| (text, "生成的密码"))
    });
    if let Some((text, label)) = copy_action {
        app.copy_secret(&text, label);
    }
}

/// 后台线程 → UI 的待复制槽（剪贴板句柄只在 UI 线程使用）。
static COPY_REQUEST: Mutex<Option<String>> = Mutex::new(None);

/// 持锁前提下递增在途计数并返回守卫。
fn next_fetch_guard(st: &mut DaemonUiState) -> FetchGuard {
    st.in_flight += 1;
    FetchGuard(SESSION_GEN.load(Ordering::Acquire))
}

/// 递增在途计数（派发后台取数前调用；短临界区）。
fn begin_fetch() -> Option<FetchGuard> {
    lock_state().as_mut().map(next_fetch_guard)
}

/// 维护性取数线程（首载 / 详情 / TOTP；阶段 A 决策派发）。
fn spawn_maintenance(kind: &'static str, fg: FetchGuard, query: String, selected: Option<String>) {
    bg_thread(Some(fg), move |mut c| match kind {
        "initial" => apply_search(query, &mut c),
        "detail" => {
            if let Some(id) = selected {
                apply_detail(&id, &mut c);
                apply_totp(&id, &mut c);
            }
        }
        _ => {
            if let Some(id) = selected {
                apply_totp(&id, &mut c);
            }
        }
    });
}

/// 搜索结果写回（短临界区；失败写错误文案）。
fn apply_search(query: String, client: &mut DaemonClient) {
    let result = client.list(&query, 100);
    let mut guard = lock_state();
    let Some(st) = guard.as_mut() else { return };
    match result {
        Ok(items) => {
            st.items = items;
            st.loaded = true;
            st.error.clear();
        }
        Err(e) => st.error = e,
    }
}

/// 详情写回（仅当选中条目仍匹配时更新，防旧响应覆盖新选）。
fn apply_detail(id: &str, client: &mut DaemonClient) {
    let result = client.get(id);
    let mut guard = lock_state();
    let Some(st) = guard.as_mut() else { return };
    if st.selected.as_deref() != Some(id) {
        return;
    }
    match result {
        Ok(d) => {
            st.detail = Some(d);
            st.detail_for = Some(id.to_owned());
            st.error.clear();
        }
        Err(e) => st.error = e,
    }
}

/// TOTP 现码写回（仅在选中条目仍匹配且需要 TOTP 时请求 / 写回）。
fn apply_totp(id: &str, client: &mut DaemonClient) {
    let needs = {
        let guard = lock_state();
        let Some(st) = guard.as_ref() else { return };
        needs_totp(st) && st.selected.as_deref() == Some(id)
    };
    if !needs {
        return;
    }
    let result = client.totp(id);
    let mut guard = lock_state();
    let Some(st) = guard.as_mut() else { return };
    if st.selected.as_deref() != Some(id) {
        return;
    }
    match result {
        Ok(t) => st.totp = Some((t.code, t.remaining_secs.max(1), Instant::now())),
        Err(e) => st.error = e,
    }
}

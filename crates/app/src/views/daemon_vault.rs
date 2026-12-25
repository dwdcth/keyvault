//! 轻量服务代理主视图（Wave 7.5 Track C）。
//!
//! `cfg.daemon.enabled` 且 `keyvaultd` 已解锁时无感接管主界面：本窗口
//! **不解密本地 `.kvlt`**，数据经 `DaemonClient` 现取现用（仅缓存列表摘要
//! 与当前选中条目详情，换选即弃）；跨帧状态走模块级 `static Mutex`（零
//! 新增依赖、零改动 `app.rs`），渲染照 `settings_service.rs` 惯用法。

use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use cpui::{IconName, Key, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::daemon_client::{self, DaemonClient, StatusInfo};
use crate::daemon_ops::{DaemonItemDetail, DaemonListItem};

/// 服务代理跨帧 UI 状态。
struct DaemonUiState {
    /// 常驻控制连接（出错即弃，下次操作自动重连）+ status 快照（顶栏条目数）。
    client: Option<DaemonClient>,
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
}

impl DaemonUiState {
    fn new(status: StatusInfo) -> Self {
        Self {
            client: None,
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

/// 退出服务代理模式（「切换本地模式」；自然回落本地锁定 / 解锁流）。
pub fn deactivate() {
    *lock_state() = None;
}

/// 出错路径：丢弃连接（下次操作重连）并记录文案。
fn fail(st: &mut DaemonUiState, err: String) {
    st.client = None;
    st.error = err;
}

/// 确保连接在场后执行一次操作（连接 / 操作失败统一 `Err`）。
fn call<T>(
    st: &mut DaemonUiState,
    op: impl FnOnce(&mut DaemonClient) -> Result<T, String>,
) -> Result<T, String> {
    if st.client.is_none() {
        st.client = Some(DaemonClient::connect(&daemon_client::default_socket_path())?);
    }
    st.client.as_mut().map(op).unwrap_or_else(|| Err("连接不可用".to_owned()))
}

/// 执行搜索（同步 ≤2s，照 settings_service 惯例；失败 → 解锁条）。
fn search(st: &mut DaemonUiState) {
    st.loaded = true;
    let query = st.query.clone();
    match call(st, |c| c.list(&query, 100)) {
        Ok(items) => { st.items = items; st.error.clear(); }
        Err(e) => fail(st, e),
    }
}

/// 取选中条目详情（现取现用；成功即推进 detail_for）。
fn fetch_detail(st: &mut DaemonUiState) {
    let Some(id) = st.selected.clone() else { return; };
    match call(st, |c| c.get(&id)) {
        Ok(d) => { st.detail = Some(d); st.detail_for = Some(id); st.error.clear(); }
        Err(e) => fail(st, e),
    }
}/// 取选中条目 TOTP 现码（列表徽章或详情 URI 命中才请求）。
fn fetch_totp(st: &mut DaemonUiState) {
    let has = st.selected.as_deref().is_some_and(|id| {
        st.items.iter().any(|i| i.id == id && i.has_totp)
            || st.detail.as_ref().is_some_and(|d| d.totp_uri.is_some())
    });
    let Some(id) = st.selected.clone() else { return; };
    if has {
        match call(st, |c| c.totp(&id)) {
            Ok(t) => st.totp = Some((t.code, t.remaining_secs.max(1), Instant::now())),
            Err(e) => fail(st, e),
        }
    }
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

/// 服务代理主视图渲染（`App::ui` 在 `is_active()` 时整窗调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut guard = lock_state();
    let Some(st) = guard.as_mut() else { return; };

    // TOTP 倒计时 / 剪贴板清空需每秒重绘。
    ui.request_repaint_after(Duration::from_secs(1));

    // 首帧加载 + 选中失效补取 + TOTP 过期重取（同步 ≤2s）。
    if st.error.is_empty() {
        if !st.loaded {
            search(st);
        }
        if st.selected.is_some() && st.detail_for != st.selected {
            fetch_detail(st);
        }
        let totp_stale =
            st.totp.as_ref().is_some_and(|(_, rem, at)| at.elapsed().as_secs() >= *rem as u64);
        if st.totp.is_none() || totp_stale {
            fetch_totp(st);
        }
    }

    // ===== 快照（闭包内零 &mut 状态；照 vault/mod.rs RowView 模式）=====
    let t = ui.theme();
    let accent = t.accent;
    let muted_fg = t.muted_foreground;
    let border = t.border;
    let surface = t.surface;
    let radius_sm = t.radius_sm;
    let selected_bg = accent.alpha(0.12);
    let item_count = st.status.item_count;
    let loaded = st.loaded;
    let selected_id = st.selected.clone();
    let rows = st.items.clone();
    let detail = st.detail.clone();
    let totp_view: Option<(String, u64)> = st
        .totp
        .as_ref()
        .map(|(code, rem, at)| (code.clone(), (*rem as u64).saturating_sub(at.elapsed().as_secs())));
    let error_text = st.error.clone();
    let mut query = st.query.clone();
    let mut unlock_pw = st.unlock_pw.clone();
    let reveal_pw = st.reveal_pw;

    // pending 动作（容器闭包外统一派发）。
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
            if ui.button("刷新").outline().small().icon(IconName::Refresh).clicked() {
                want_refresh = true;
            }
            if ui.button("立即备份").outline().small().icon(IconName::Archive).clicked() {
                want_backup = true;
            }
            if ui.button("锁定服务").outline().small().icon(IconName::Lock).clicked() {
                want_lock_service = true;
            }
            if ui.button("切换本地模式").ghost().small().icon(IconName::ArrowLeftRight).clicked() {
                want_local = true;
            }
        });

        // 搜索行（Enter 先于输入框认领，照 quick_search 惯用法）。
        let pressed_enter = ui.take_key(Key::Enter);
        ui.row().w_fill().gap(8).children(|ui| {
            ui.text_input(&mut query)
                .placeholder("搜索条目（名称 / 用户名），回车执行")
                .icon(IconName::Search)
                .w_fill();
            if ui.button("搜索").primary().small().icon(IconName::Search).clicked() || pressed_enter {
                want_search = true;
            }
        });

        // 主体：左列表 + 右详情。
        ui.row().w_fill().h_fill().gap(12).children(|ui| {
            // 左：条目滚动列表（名称 ghost 按钮整行可点，照 vault 列表）。
            ui.container(
                Style::column().w(300).h_fill().bg(surface).border(1, border).rounded(radius_sm),
            )
            .children(|ui| {
                ui.scroll().w_fill().h_fill().p(8).gap(4).children(|ui| {
                    if rows.is_empty() {
                        ui.text(if loaded { "无匹配条目" } else { "加载中…" }).text_sm().muted();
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
            ui.row().w_fill().gap(8).children(|ui| {
                ui.text_input(&mut unlock_pw)
                    .placeholder("输入主密码解锁 keyvaultd 并继续")
                    .password().revealable().mono().w_fill();
                if ui.button("解锁并继续").primary().small().icon(IconName::Unlock)
                    .disabled(unlock_pw.is_empty()).clicked()
                {
                    want_unlock_service = true;
                }
                if ui.button("返回本地模式").outline().small().icon(IconName::ArrowLeftRight).clicked() {
                    want_local = true;
                }
            });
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

    // ===== 派发（网络调用同步 ≤2s；失败 → 解锁条 / Toast）=====
    if want_refresh {
        st.client = None;
        st.error.clear();
        if let Ok(status) = call(st, |c| c.status()) { st.status = status; }
        search(st);
    }
    if want_search {
        st.query = query.clone();
        search(st);
    }
    if let Some(id) = pending_select {
        st.selected = Some(id);
        st.detail = None;
        st.detail_for = None;
        st.totp = None;
        fetch_detail(st);
        fetch_totp(st);
    }
    if toggle_reveal {
        st.reveal_pw = !st.reveal_pw;
    }
    if want_backup {
        match call(st, |c| c.backup_now()) {
            Ok(path) => app.toast_ok("备份完成", format!("快照已写入 {path}")),
            Err(e) => { fail(st, e.clone()); app.toast_err("备份失败", e); }
        }
    }
    if want_generate {
        match call(st, |c| c.generate(20)) {
            Ok(pw) => app.copy_secret(&pw, "生成的密码"),
            Err(e) => { fail(st, e.clone()); app.toast_err("生成失败", e); }
        }
    }
    if want_unlock_service {
        let pw = unlock_pw.clone();
        match DaemonClient::connect(&daemon_client::default_socket_path())
            .and_then(|mut c| c.unlock(&pw).map(|_| c))
            .and_then(|mut c| c.status())
        {
            Ok(status) => {
                st.status = status;
                st.client = None;
                st.error.clear();
                st.unlock_pw.clear();
                unlock_pw.clear();
                st.loaded = false;
                search(st);
                app.toast_ok("服务已解锁", "已恢复服务代理模式");
            }
            Err(e) => { st.error = e.clone(); app.toast_err("解锁服务失败", e); }
        }
    }
    // 锁定服务走独立新连接（不占用常驻连接）。
    let lock_service_result = if want_lock_service {
        Some(DaemonClient::connect(&daemon_client::default_socket_path()).and_then(|mut c| c.lock()))
    } else {
        None
    };

    // 写回草稿 / 显隐；退出类操作先放锁再 deactivate（防自死锁）。
    st.query = query;
    st.unlock_pw = unlock_pw;
    st.reveal_pw = reveal_pw;
    let exit_local = want_local || want_lock_service;
    drop(guard);
    if exit_local {
        deactivate();
    }
    match lock_service_result {
        Some(Ok(())) => app.toast_ok("服务已锁定", "keyvaultd 内存明文已擦除；已切回本地模式"),
        Some(Err(e)) => app.toast_err("锁定服务失败", format!("已切回本地模式：{e}")),
        None => {}
    }
    if let Some((text, label)) = copy_req {
        app.copy_secret(&text, label);
    }
}

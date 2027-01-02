//! Bitwarden 无密码登录审批（AuthRequests）右侧抽屉面板（Wave 10.5 Track 2D）。
//!
//! 入口：账户页 Bitwarden 卡片点击「登录审批」按钮调用 [`open`]，打开右侧抽屉
//! 并经 `UiBus` 异步拉取 `GET /api/auth-requests`（UI 线程零阻塞）。
//!
//! 安全守卫：
//! - 异步回报应用前严格核验 `generation`、`lock_epoch`、`!app.locked`
//!   与 `app.bw_session_account == account_id`（锁定或切换会话后迟到结果一律丢弃）；
//! - 批准登录必须经过**两步显式确认**：勾选「我已核对接入码与设备公钥指纹」
//!   并经 `modals_reprompt::verify_master_password` 验证本地保险库主密码；
//! - 主密码缓冲以 `Zeroizing<String>` 承载并直接托管于模块级 [`STATE`]
//!   （零 `ui.local` 残留），在提交 / 取消 / 切换 / 关闭 / 锁定时立即清零。

use std::sync::{LazyLock, Mutex};

use cpui::{IconName, Side, Style, Tone, Ui};
use keyvault_core::bitwarden::{
    AuthRequestDto, BitwardenClient, auth_request_fingerprint, list_auth_requests,
    respond_auth_request,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{app::{KeyVaultApp, ToastTone}, i18n::{is_en, tr}};
use crate::bus::UiBus;
use crate::theme::{empty_state, fmt_rel_time};

const SHEET_ID: &str = "bw_auth_requests";
const SHEET_W: f32 = 560.0;

static WAKER: Mutex<Option<cpui::Waker>> = Mutex::new(None);
static STATE: LazyLock<Mutex<PanelState>> = LazyLock::new(|| Mutex::new(PanelState::new()));
static RESULTS: Mutex<Vec<AsyncResult>> = Mutex::new(Vec::new());

struct PanelState {
    generation: u64,
    open: bool,
    want_open: bool,
    account_id: Option<String>,
    epoch: u64,
    busy: bool,
    busy_request_id: Option<String>,
    requests: Vec<AuthRequestDto>,
    error: Option<String>,
    status: Option<String>,
    confirm: ConfirmDraft,
}

impl PanelState {
    fn new() -> Self {
        Self {
            generation: 0,
            open: false,
            want_open: false,
            account_id: None,
            epoch: u64::MAX,
            busy: false,
            busy_request_id: None,
            requests: Vec::new(),
            error: None,
            status: None,
            confirm: ConfirmDraft::new(),
        }
    }

    fn reset_and_bump(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.open = false;
        self.want_open = false;
        self.account_id = None;
        self.epoch = u64::MAX;
        self.busy = false;
        self.busy_request_id = None;
        self.requests.clear();
        self.error = None;
        self.status = None;
        self.confirm.reset(self.generation);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BeginError {
    Busy,
    SessionExpired,
}

enum AsyncResult {
    Listed {
        generation: u64,
        epoch: u64,
        account_id: String,
        result: Result<Vec<AuthRequestDto>, String>,
    },
    Responded {
        generation: u64,
        epoch: u64,
        account_id: String,
        request_id: String,
        approved: bool,
        result: Result<(), String>,
    },
}

#[derive(Clone, Default)]
struct ConfirmDraft {
    generation: u64,
    target_id: Option<String>,
    verified_checked: bool,
    master_password: Zeroizing<String>,
    error: Option<String>,
}

impl std::fmt::Debug for ConfirmDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfirmDraft")
            .field("generation", &self.generation)
            .field("target_id", &self.target_id)
            .field("verified_checked", &self.verified_checked)
            .field("master_password", &"«已遮蔽»")
            .field("error", &self.error)
            .finish()
    }
}

impl ConfirmDraft {
    fn new() -> Self {
        Self {
            generation: 0,
            target_id: None,
            verified_checked: false,
            master_password: Zeroizing::new(String::new()),
            error: None,
        }
    }

    fn reset(&mut self, generation: u64) {
        self.master_password.zeroize();
        self.generation = generation;
        self.target_id = None;
        self.verified_checked = false;
        self.error = None;
    }

    fn select_target(&mut self, generation: u64, request_id: String) {
        self.reset(generation);
        self.target_id = Some(request_id);
    }
}

enum SheetAction {
    Refresh,
    Deny(AuthRequestDto),
    RequestApprove(String),
    CancelApprove,
    ConfirmApprove(AuthRequestDto),
}

fn wake_ui() {
    if let Some(waker) = WAKER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        waker.wake();
    }
}

/// 打开登录审批抽屉并立即在后台拉取待审批请求。
pub fn open(account_id: String, bus: &UiBus, client: BitwardenClient, epoch: u64) {
    let generation = {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        st.generation = st.generation.wrapping_add(1);
        st.open = true;
        st.want_open = true;
        st.account_id = Some(account_id.clone());
        st.epoch = epoch;
        st.busy = true;
        st.busy_request_id = None;
        st.requests.clear();
        st.error = None;
        st.status = None;
        let cur_gen = st.generation;
        st.confirm.reset(cur_gen);
        cur_gen
    };
    RESULTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    spawn_list(bus, client, generation, epoch, account_id);
    wake_ui();
}

/// 锁定清理（`app_security::lock_now` 接线点）：清空列表、状态、开关、
/// 唤醒器并递增代数，使在途异步响应被彻底丢弃。
#[cfg_attr(not(test), allow(dead_code))]
pub fn clear_on_lock() {
    STATE.lock().unwrap_or_else(|e| e.into_inner()).reset_and_bump();
    RESULTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    *WAKER.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 抽屉渲染入口（`modals_sync::render` 或 `modals::render_all` 每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    *WAKER.lock().unwrap_or_else(|e| e.into_inner()) = Some(ui.waker());
    drain_results(app);

    let (want_open, is_open, mut cur_gen, account_id, busy, busy_id, requests, error, status, mut confirm) = {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        let valid = st.open
            && !app.locked
            && app.lock_epoch == st.epoch
            && st
                .account_id
                .as_deref()
                .is_some_and(|acc| app.bw_session_account.as_deref() == Some(acc));
        if st.open && !valid {
            st.reset_and_bump();
            RESULTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
        let want_open = st.want_open && st.open;
        if want_open {
            st.want_open = false;
        }
        (
            want_open,
            st.open,
            st.generation,
            st.account_id.clone(),
            st.busy,
            st.busy_request_id.clone(),
            st.requests.clone(),
            st.error.clone(),
            st.status.clone(),
            st.confirm.clone(),
        )
    };
    let snap_gen = cur_gen;

    if confirm.generation != cur_gen
        || confirm
            .target_id
            .as_deref()
            .is_some_and(|tid| !requests.iter().any(|r| r.id == tid))
    {
        confirm.reset(cur_gen);
    }

    if want_open && !ui.is_dialog_open(SHEET_ID) {
        ui.open_dialog(SHEET_ID);
    }
    if !is_open {
        if ui.is_dialog_open(SHEET_ID) {
            ui.close_dialog(SHEET_ID);
        }
        confirm.reset(cur_gen);
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if st.generation == snap_gen {
            st.confirm.reset(snap_gen);
        }
        return;
    }

    let mut action = None;
    let desc = match account_id.as_deref() {
        Some(acc) if is_en() => format!("{} pending requests ({acc}) · Verify access code & public key fingerprint.", requests.len()),
        Some(acc) => format!("当前账户待审批 {} 条（{acc}）· 请先核对接入码与设备公钥指纹。", requests.len()),
        None => tr("请先核对接入码与设备公钥指纹后再批准登录。").to_owned(),
    };
    let _ = ui.sheet(SHEET_ID).title(tr("无密码登录审批")).description(desc).side(Side::Right).size(SHEET_W)
        .children(|ui| {
            action = render_body(
                ui,
                busy,
                busy_id.as_deref(),
                &requests,
                error.as_deref(),
                status.as_deref(),
                &mut confirm,
            );
        });

    if ui.dialog_dismissed(SHEET_ID) {
        let next_gen = {
            let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.reset_and_bump();
            st.generation
        };
        RESULTS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        confirm.reset(next_gen);
    } else if let Some(act) = action {
        handle_action(app, act, &mut confirm, &mut cur_gen);
    }

    // 仅在渲染期间未发生锁定/关闭/刷新推进代际时回写草稿（避免覆盖 clear_on_lock）。
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if st.generation == cur_gen {
        st.confirm = confirm;
    } else {
        confirm.master_password.zeroize();
    }
}

fn render_body(
    ui: &mut Ui<'_>,
    busy: bool,
    busy_request_id: Option<&str>,
    requests: &[AuthRequestDto],
    error: Option<&str>,
    status: Option<&str>,
    confirm: &mut ConfirmDraft,
) -> Option<SheetAction> {
    let mut action = None;
    ui.column().w_fill().min_w(0.0).h_fill().gap(12).children(|ui| {
        ui.row().w_fill().min_w(0.0).gap(8).items_center().justify_between().children(|ui| {
            let cnt = if is_en() { format!("{} pending", requests.len()) } else { format!("待审批 {} 条", requests.len()) };
            ui.badge(cnt)
                .tone(if requests.is_empty() { Tone::Neutral } else { Tone::Warning });
            let label = tr(if busy && busy_request_id.is_none() { "刷新中…" } else { "刷新" });
            if ui.button(label).outline().small().icon(IconName::Refresh).disabled(busy).clicked() {
                action = Some(SheetAction::Refresh);
            }
        });
        if let Some(err) = error {
            ui.alert(err).danger();
        }
        if let Some(msg) = status {
            ui.alert(msg).success();
        }
        if busy && requests.is_empty() {
            ui.column().w_fill().h_fill().gap(10).items_center().justify_center().children(|ui| {
                ui.spinner();
                ui.text(tr("正在拉取待审批的登录请求…")).text_sm().muted();
            });
            return;
        }
        if requests.is_empty() {
            empty_state(
                ui,
                IconName::ShieldCheck,
                tr("暂无待审批的登录请求"),
                tr("其他设备发起「使用设备登录」请求后会显示在此处。"),
            );
            return;
        }
        ui.scroll().w_fill().min_w(0.0).h_fill().scrollbar_gutter().pr(10).gap(10).children(|ui| {
            for req in requests {
                let is_confirming = confirm.target_id.as_deref() == Some(req.id.as_str());
                let card_busy = busy && busy_request_id == Some(req.id.as_str());
                ui.key(req.id.as_str(), |ui| {
                    if let Some(act) = render_request_card(ui, req, busy, card_busy, is_confirming, confirm) {
                        action = Some(act);
                    }
                });
            }
        });
    });
    action
}

fn render_request_card(
    ui: &mut Ui<'_>,
    req: &AuthRequestDto,
    any_busy: bool,
    card_busy: bool,
    is_confirming: bool,
    confirm: &mut ConfirmDraft,
) -> Option<SheetAction> {
    let t = ui.theme();
    let (surface, muted_bg, border, radius, radius_sm, accent, warn, danger) =
        (t.surface, t.muted, t.border, t.radius_lg, t.radius_sm, t.accent, t.warning, t.danger);
    let device = non_empty(req.request_device_type.as_deref(), tr("未知设备"));
    let origin = non_empty(req.origin.as_deref(), tr("未提供"));
    let ip = non_empty(req.request_ip_address.as_deref(), tr("未知"));
    let access_code = non_empty(req.request_access_code.as_deref(), tr("未提供"));
    let created = req
        .creation_date
        .map(|dt| format!("{} ({})", dt.format("%Y-%m-%d %H:%M UTC"), fmt_rel_time(dt)))
        .unwrap_or_else(|| tr("未知").to_owned());
    let fingerprint = auth_request_fingerprint(&req.public_key);
    let fp_ok = fingerprint.is_ok();

    let mut action = None;
    let card = Style::column().w_fill().min_w(0.0).p(14).gap(10).bg(surface)
        .border(1, if is_confirming { warn.alpha(0.7) } else { border }).rounded(radius);
    ui.container(card).children(|ui| {
        ui.row().w_fill().min_w(0.0).gap(8).items_center().justify_between().children(|ui| {
            ui.row().w_fill().min_w(0.0).gap(6).items_center().children(|ui| {
                ui.icon(device_icon(device)).size(16).text_color(accent);
                ui.text(device).font_semibold().truncate();
            });
            ui.badge(tr(if card_busy { "处理中…" } else { "待审批" })).warning();
        });
        meta_row(ui, tr("来源"), origin, true);
        meta_row(ui, tr("IP 地址"), ip, true);
        meta_row(ui, tr("创建时间"), &created, false);

        let info_box = Style::column().w_fill().min_w(0.0).p(8).gap(4).bg(muted_bg).rounded(radius_sm);
        ui.container(info_box).children(|ui| {
            ui.text(tr("接入码")).text_sm().muted();
            ui.text(access_code).font_bold().mono().selectable().w_fill();
        });
        ui.container(info_box).children(|ui| {
            ui.text(tr("公钥指纹 (SHA-256)")).text_sm().muted();
            match fingerprint {
                Ok(fp) => {
                    for line in split_fingerprint_lines(&fp) {
                        ui.text(line).text_sm().mono().selectable().w_fill();
                    }
                }
                Err(e) => {
                    let msg = if is_en() { format!("Invalid public key, approval blocked: {e}") } else { format!("公钥无效，禁止批准：{e}") };
                    ui.text(msg).text_sm().text_color(danger).w_fill();
                }
            }
        });

        if !is_confirming {
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui.button(tr("拒绝")).outline().small().disabled(any_busy).clicked() {
                    action = Some(SheetAction::Deny(req.clone()));
                }
                if ui.button(tr("批准登录")).primary().small().icon(IconName::ShieldCheck)
                    .disabled(any_busy || !fp_ok).clicked()
                {
                    action = Some(SheetAction::RequestApprove(req.id.clone()));
                }
            });
        } else {
            ui.alert(tr("批准后将把本账户 UserKey 经 RSA-OAEP 加密发送给该设备。请务必在请求设备上核对上方接入码与公钥指纹完全一致。")).warning();
            ui.checkbox(&mut confirm.verified_checked, tr("我已核对接入码与设备公钥指纹"));
            let resp = ui.text_input(&mut confirm.master_password).password().revealable()
                .placeholder(tr("输入本地保险库主密码以确认批准")).w_fill().response();
            let submitted = resp.submitted();
            if resp.changed() && confirm.error.is_some() {
                confirm.error = None;
            }
            if let Some(err) = confirm.error.as_deref() {
                ui.alert(err).danger();
            }
            let ready = !any_busy && confirm.verified_checked && !confirm.master_password.is_empty();
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                if ui.button(tr("取消")).outline().small().disabled(any_busy).clicked() {
                    action = Some(SheetAction::CancelApprove);
                }
                if ui.button(tr("确认批准登录")).danger().small().icon(IconName::ShieldCheck)
                    .disabled(!ready).clicked() || (submitted && ready)
                {
                    action = Some(SheetAction::ConfirmApprove(req.clone()));
                }
            });
        }
    });
    action
}

fn non_empty<'a>(value: Option<&'a str>, fallback: &'a str) -> &'a str {
    value.filter(|s| !s.trim().is_empty()).unwrap_or(fallback)
}

fn meta_row(ui: &mut Ui<'_>, label: &str, value: &str, mono: bool) {
    ui.row().w_fill().min_w(0.0).gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(68).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        let _ = if mono {
            ui.text(value).text_sm().mono().w_fill().truncate()
        } else {
            ui.text(value).text_sm().w_fill().truncate()
        };
    });
}

fn handle_action(app: &mut KeyVaultApp, action: SheetAction, confirm: &mut ConfirmDraft, cur_gen: &mut u64) {
    match action {
        SheetAction::RequestApprove(id) => confirm.select_target(*cur_gen, id),
        SheetAction::CancelApprove => confirm.reset(*cur_gen),
        SheetAction::Refresh => match begin_refresh(app) {
            Ok((bus, client, account_id, epoch, generation)) => {
                *cur_gen = generation;
                confirm.reset(generation);
                spawn_list(&bus, client, generation, epoch, account_id);
            }
            Err(BeginError::Busy) => {}
            Err(BeginError::SessionExpired) => {
                app.toast_err(tr("无法刷新"), tr("当前 Bitwarden 会话已失效，请重新同步登录"));
            }
        },
        SheetAction::Deny(req) => match begin_respond(app, &req.id) {
            Ok((bus, client, account_id, epoch, generation)) => {
                confirm.reset(generation);
                spawn_respond(&bus, client, generation, epoch, account_id, req, false);
            }
            Err(BeginError::Busy) => {}
            Err(BeginError::SessionExpired) => {
                app.toast_err(tr("无法拒绝"), tr("当前 Bitwarden 会话已失效，请重新同步登录"));
            }
        },
        SheetAction::ConfirmApprove(req) => {
            if !confirm.verified_checked {
                confirm.error = Some(tr("请先勾选确认已核对接入码与设备公钥指纹。").to_owned());
                return;
            }
            if app.vault_file.is_none() {
                confirm.error = Some(tr("当前保险库未绑定文件，无法验证主密码。").to_owned());
                return;
            }
            if !crate::views::modals_reprompt::verify_master_password(app, confirm.master_password.as_str()) {
                confirm.error = Some(tr("主密码不正确，请重试。").to_owned());
                return;
            }
            match begin_respond(app, &req.id) {
                Ok((bus, client, account_id, epoch, generation)) => {
                    confirm.reset(generation);
                    spawn_respond(&bus, client, generation, epoch, account_id, req, true);
                }
                Err(BeginError::Busy) => {}
                Err(BeginError::SessionExpired) => {
                    confirm.reset(*cur_gen);
                    app.toast_err(tr("无法批准"), tr("当前 Bitwarden 会话已失效，请重新同步登录"));
                }
            }
        }
    }
}

fn active_session(app: &KeyVaultApp, target_account: &str) -> Option<(UiBus, BitwardenClient, u64)> {
    if app.locked || app.bw_session_account.as_deref() != Some(target_account) {
        return None;
    }
    Some((app.bus.clone()?, app.bw_session.clone()?, app.lock_epoch))
}

fn begin_refresh(app: &KeyVaultApp) -> Result<(UiBus, BitwardenClient, String, u64, u64), BeginError> {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let account_id = st.account_id.clone().ok_or(BeginError::SessionExpired)?;
    let (bus, client, epoch) = active_session(app, &account_id).ok_or(BeginError::SessionExpired)?;
    if st.busy {
        return Err(BeginError::Busy);
    }
    st.generation = st.generation.wrapping_add(1);
    st.epoch = epoch;
    st.busy = true;
    st.busy_request_id = None;
    st.error = None;
    st.status = None;
    Ok((bus, client, account_id, epoch, st.generation))
}

fn begin_respond(
    app: &KeyVaultApp,
    request_id: &str,
) -> Result<(UiBus, BitwardenClient, String, u64, u64), BeginError> {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let account_id = st.account_id.clone().ok_or(BeginError::SessionExpired)?;
    let (bus, client, epoch) = active_session(app, &account_id).ok_or(BeginError::SessionExpired)?;
    if st.busy {
        return Err(BeginError::Busy);
    }
    st.busy = true;
    st.busy_request_id = Some(request_id.to_owned());
    st.error = None;
    st.status = None;
    Ok((bus, client, account_id, epoch, st.generation))
}

fn spawn_list(bus: &UiBus, client: BitwardenClient, generation: u64, epoch: u64, account_id: String) {
    bus.spawn(move |_bus| {
        let result = list_auth_requests(&client)
            .map(|items| items.into_iter().filter(AuthRequestDto::is_pending).collect())
            .map_err(|e| if is_en() { format!("Failed to fetch login requests: {e}") } else { format!("拉取登录审批请求失败: {e}") });
        RESULTS.lock().unwrap_or_else(|e| e.into_inner()).push(AsyncResult::Listed {
            generation,
            epoch,
            account_id,
            result,
        });
        wake_ui();
    });
}

fn spawn_respond(
    bus: &UiBus,
    client: BitwardenClient,
    generation: u64,
    epoch: u64,
    account_id: String,
    req: AuthRequestDto,
    approve: bool,
) {
    let (request_id, public_key) = (req.id, req.public_key);
    bus.spawn(move |_bus| {
        let result = respond_auth_request(&client, &request_id, &public_key, approve).map_err(|e| {
            if is_en() { format!("Failed to {} login request: {e}", if approve { "approve" } else { "deny" }) } else { format!("{}登录请求失败: {e}", if approve { "批准" } else { "拒绝" }) }
        });
        RESULTS.lock().unwrap_or_else(|e| e.into_inner()).push(AsyncResult::Responded {
            generation,
            epoch,
            account_id,
            request_id,
            approved: approve,
            result,
        });
        wake_ui();
    });
}

fn drain_results(app: &mut KeyVaultApp) {
    let batch = std::mem::take(&mut *RESULTS.lock().unwrap_or_else(|e| e.into_inner()));
    let mut toasts: Vec<(ToastTone, &'static str, String)> = Vec::new();
    {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        for item in batch {
            match item {
                AsyncResult::Listed { generation, epoch, account_id, result } => {
                    if !matches_live_state(app, &st, generation, epoch, &account_id) {
                        continue;
                    }
                    st.busy = false;
                    st.busy_request_id = None;
                    match result {
                        Ok(items) => {
                            st.requests = items;
                            st.error = None;
                        }
                        Err(msg) => st.error = Some(msg),
                    }
                }
                AsyncResult::Responded { generation, epoch, account_id, request_id, approved, result } => {
                    if !matches_live_state(app, &st, generation, epoch, &account_id) {
                        continue;
                    }
                    st.busy = false;
                    st.busy_request_id = None;
                    match result {
                        Ok(()) => {
                            st.requests.retain(|r| r.id != request_id);
                            st.error = None;
                            let msg = tr(if approved { "已批准该设备的无密码登录请求。" } else { "已拒绝该登录请求。" }).to_owned();
                            st.status = Some(msg.clone());
                            toasts.push((ToastTone::Success, tr(if approved { "已批准登录" } else { "已拒绝登录" }), msg));
                        }
                        Err(msg) => {
                            st.error = Some(msg.clone());
                            toasts.push((ToastTone::Error, tr("操作失败"), msg));
                        }
                    }
                }
            }
        }
    }
    for (tone, title, body) in toasts {
        app.push_toast(tone, title, body);
    }
}

fn matches_live_state(app: &KeyVaultApp, st: &PanelState, generation: u64, epoch: u64, account_id: &str) -> bool {
    !app.locked
        && epoch == app.lock_epoch
        && app.bw_session_account.as_deref() == Some(account_id)
        && st.open
        && st.generation == generation
        && st.epoch == epoch
        && st.account_id.as_deref() == Some(account_id)
}

fn device_icon(device: &str) -> IconName {
    let lower = device.to_ascii_lowercase();
    if lower.contains("ios") || lower.contains("android") || lower.contains("iphone") || lower.contains("mobile") {
        IconName::Smartphone
    } else if lower.contains("chrome") || lower.contains("firefox") || lower.contains("safari")
        || lower.contains("edge") || lower.contains("web")
    {
        IconName::Globe
    } else {
        IconName::Monitor
    }
}

fn split_fingerprint_lines(fp: &str) -> Vec<String> {
    fp.split(' ').collect::<Vec<_>>().chunks(8).map(|chunk| chunk.join(" ")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn clear_on_lock_bumps_generation_and_resets_panel() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let before = {
            let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.open = true;
            st.want_open = true;
            st.busy = true;
            st.account_id = Some("acc-1".to_owned());
            st.epoch = 3;
            st.error = Some("err".to_owned());
            st.status = Some("ok".to_owned());
            st.requests.push(AuthRequestDto { id: "req-1".to_owned(), ..AuthRequestDto::default() });
            st.confirm.target_id = Some("req-1".to_owned());
            st.confirm.verified_checked = true;
            st.confirm.master_password = Zeroizing::new("secret-pw".to_owned());
            st.generation
        };
        RESULTS.lock().unwrap_or_else(|e| e.into_inner()).push(AsyncResult::Listed {
            generation: before,
            epoch: 3,
            account_id: "acc-1".to_owned(),
            result: Ok(Vec::new()),
        });
        clear_on_lock();
        let st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        assert!(st.generation > before);
        assert!(!st.open && !st.want_open && !st.busy);
        assert!(st.account_id.is_none() && st.requests.is_empty());
        assert!(st.error.is_none() && st.status.is_none());
        assert!(st.confirm.target_id.is_none());
        assert!(!st.confirm.verified_checked);
        assert!(st.confirm.master_password.is_empty(), "锁定时主密码必须立即清零");
        assert!(RESULTS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
    }

    #[test]
    fn begin_errors_distinguish_busy_and_expired() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_on_lock();
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Accounts, false);
        assert!(matches!(begin_refresh(&app), Err(BeginError::SessionExpired)));
        let (tx, _rx) = std::sync::mpsc::channel();
        app.bus = Some(crate::bus::UiBus::new(tx, cpui::Waker::new(|| {})));
        app.bw_session = Some(BitwardenClient::new("https://vault.example.net").expect("client"));
        app.bw_session_account = Some("acc-1".to_owned());
        {
            let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.open = true;
            st.account_id = Some("acc-1".to_owned());
            st.epoch = app.lock_epoch;
            st.busy = true;
        }
        assert!(matches!(begin_refresh(&app), Err(BeginError::Busy)));
        assert!(matches!(begin_respond(&app, "req-1"), Err(BeginError::Busy)));
        clear_on_lock();
    }

    #[test]
    fn drain_results_drops_mismatched_epoch_account_or_generation() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_on_lock();
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Accounts, false);
        app.bw_session_account = Some("acc-1".to_owned());
        let cur_gen = {
            let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
            st.open = true;
            st.account_id = Some("acc-1".to_owned());
            st.epoch = app.lock_epoch;
            st.busy = true;
            st.generation
        };
        let req = AuthRequestDto { id: "stale".to_owned(), ..AuthRequestDto::default() };
        RESULTS.lock().unwrap_or_else(|e| e.into_inner()).extend([
            AsyncResult::Listed {
                generation: cur_gen.wrapping_sub(1),
                epoch: app.lock_epoch,
                account_id: "acc-1".to_owned(),
                result: Ok(vec![req.clone()]),
            },
            AsyncResult::Listed {
                generation: cur_gen,
                epoch: app.lock_epoch + 1,
                account_id: "acc-1".to_owned(),
                result: Ok(vec![req.clone()]),
            },
            AsyncResult::Listed {
                generation: cur_gen,
                epoch: app.lock_epoch,
                account_id: "other-acc".to_owned(),
                result: Ok(vec![req]),
            },
        ]);
        drain_results(&mut app);
        let st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        assert!(st.requests.is_empty(), "陈旧或跨账户回报不得写入列表");
        assert!(st.busy, "陈旧回报不得清空 busy");
        drop(st);
        clear_on_lock();
    }

    #[test]
    fn fingerprint_lines_and_device_icon_helpers() {
        let fp = "AAAA BBBB CCCC DDDD EEEE FFFF 0000 1111 2222 3333 4444 5555 6666 7777 8888 9999";
        let lines = split_fingerprint_lines(fp);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], "AAAA BBBB CCCC DDDD EEEE FFFF 0000 1111");
        assert_eq!(lines[1], "2222 3333 4444 5555 6666 7777 8888 9999");
        assert_eq!(device_icon("iOS"), IconName::Smartphone);
        assert_eq!(device_icon("Chrome Extension"), IconName::Globe);
        assert_eq!(device_icon("Linux Desktop"), IconName::Monitor);
    }
}

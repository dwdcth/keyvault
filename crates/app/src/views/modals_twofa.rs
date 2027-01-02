//! Bitwarden 两步验证（2FA）登录弹窗（Wave 10 Track A，P0-1）。
//!
//! ## 线程协议（worker 在后台线程，弹窗在 UI 线程）
//!
//! ```text
//! UI 线程                                worker 线程（sync worker 内）
//! ───────                                ────────────────────────────
//! render() 每帧刷新全局 WAKER ──────────► (UiTwoFactorCallback::obtain)
//! 弹窗打开（PENDING 非空）                 存入 prompt + reply sender
//! 用户输入验证码 ── reply(Code) ────────►  recv 命中 → 返回 Ok(code)
//! 「重发邮件」── reply(ResendEmail) ───►  POST send-email-login → STATUS
//! 「取消」───── reply(Cancel) ─────────►  返回 Err（登录失败回报）
//! （超时）                                recv_timeout 到点 → Err
//! ```
//!
//! - 唤醒走 `cpui::Ui::waker()` 的跨线程 [`cpui::Waker`]（Send + Sync，
//!   官方即为此用法设计）——**不新增 AppMsg 变体**，`app_run.rs` 零改动；
//! - P0-1 / Phase 4 范围：TOTP（Authenticator）、Email（含重发）、
//!   YubiKey OTP（USB HID 键盘直出，`type=3`）与 FIDO2 / WebAuthn
//!   （`type=7`，浏览器连接器支持 USB 安全密钥、本机生物识别及手机扫码
//!   `caBLEv2`，并保留手动粘贴断言 JSON 兜底）；
//! - 回调由 `accounts::sync_worker_body` 接入（不再硬传 `None`）。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cpui::{IconName, Ui};
use keyvault_core::bitwarden::{
    BitwardenClient, PreloginResponse, TwoFactorCallback, TwoFactorPrompt, TwoFactorProvider,
    TwoFactorSubmission,
};
use zeroize::{Zeroize, Zeroizing};

use crate::i18n::{is_en, tr};

/// 验证码输入等待上限（worker 侧 recv 超时；超时后登录失败并收起弹窗）。
const PROMPT_TIMEOUT: Duration = Duration::from_secs(180);

// ===== 全局线程协议槽（UI 线程 ↔ worker 线程） =====

/// 请求单调序号（P1-8：迟到的旧请求收尾只清理**自身**槽位，不误清新请求）。
static REQUEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_request_id() -> u64 {
    REQUEST_SEQ.fetch_add(1, Ordering::Relaxed) + 1
}

/// 仅当当前待决槽仍是 `id` 的请求时清空（迟到的旧收尾不得误清新请求）。
fn clear_pending_if(id: u64) {
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    if pending.as_ref().is_some_and(|p| p.id == id) {
        *pending = None;
    }
}

/// UI 线程每帧刷新的跨线程唤醒器（`render()` 顶部更新）。
static WAKER: Mutex<Option<cpui::Waker>> = Mutex::new(None);

/// 渲染/单测互斥锁：twofa 单测与视觉测试的帧渲染共享（render 轮询
/// PENDING 会消费单测放入的提示，双方必须串行）。
#[cfg(test)]
pub(crate) static TWOFA_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// 单测隔离标志：true 期间 `render` 跳过 WAKER/PENDING 轮询——并行渲染
/// 的视觉测试帧不会消费单测放入全局槽的提示（生产构建无此代码）。
#[cfg(test)]
static TEST_ISOLATED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 弹窗反馈行（重发邮件结果等；worker 写 + 唤醒，UI 读）。
#[derive(Debug, Clone)]
struct StatusLine {
    text: String,
    is_error: bool,
}

static STATUS: Mutex<Option<StatusLine>> = Mutex::new(None);

/// 待决 2FA 提示（worker 写 + 唤醒；UI 读取渲染并经 `reply` 回传）。
struct PendingTwoFactor {
    /// 单调请求 ID（P1-8：收尾只清理自身）。
    id: u64,
    prompt: TwoFactorPrompt,
    reply: mpsc::Sender<TwoFactorReply>,
    webauthn_cancel: Arc<AtomicBool>,
    webauthn_busy: bool,
    /// 当前弹窗输入草稿（模块级 Zeroizing 托管，锁定 clear_on_lock 立即擦除）。
    draft_code: Zeroizing<String>,
}

static PENDING: Mutex<Option<PendingTwoFactor>> = Mutex::new(None);

/// UI → worker 的回复（提交凭据 / 重发邮件 / 启动 WebAuthn / 取消）。
#[derive(Debug)]
pub enum TwoFactorReply {
    /// 用户提交指定提供方的验证码 / YubiKey OTP / WebAuthn 断言 JSON。
    Submit {
        /// 实际使用的提供方。
        provider: TwoFactorProvider,
        /// 凭据载荷。
        token: String,
    },
    /// 重发验证码邮件（仅 Email 提供方）。
    ResendEmail,
    /// 启动浏览器连接器执行 FIDO2 / WebAuthn 验证（支持 USB 安全密钥与手机扫码 caBLEv2）。
    StartWebAuthn,
    /// 用户取消。
    Cancel,
}

/// 唤醒 UI 重绘（Waker 尚未就绪时静默跳过——弹窗在下一次重绘时出现）。
fn wake_ui() {
    if let Some(waker) = WAKER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        waker.wake();
    }
}

/// 仅当 `PENDING` 当前仍为 `id` 时写反馈行并唤醒（防止旧 worker 污染新弹窗）。
fn set_status_for(id: u64, text: String, is_error: bool) {
    let updated = {
        let pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        if pending.as_ref().is_some_and(|p| p.id == id) {
            *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(StatusLine { text, is_error });
            true
        } else {
            false
        }
    };
    if updated {
        wake_ui();
    }
}

#[cfg(test)]
fn set_status(text: String, is_error: bool) {
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = Some(StatusLine { text, is_error });
    wake_ui();
}

// ===== worker 侧回调（accounts::sync_worker_body 接入） =====

/// 经弹窗 UI 索取两步验证码的回调（在 worker 线程执行、阻塞等待 UI 输入）。
///
/// 持有重发邮件所需的全部素材（base_url / 邮箱 / 主密码 / KDF 参数）——
/// 重发请求在 worker 线程发出（UI 线程零阻塞、凭据不出 worker）。
pub struct UiTwoFactorCallback {
    base_url: String,
    email: String,
    password: Zeroizing<String>,
    kdf: PreloginResponse,
}

impl UiTwoFactorCallback {
    /// 构造（素材来自 sync worker 的登录参数快照）。
    pub fn new(
        base_url: impl Into<String>,
        email: impl Into<String>,
        password: impl Into<String>,
        kdf: PreloginResponse,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            email: email.into(),
            password: Zeroizing::new(password.into()),
            kdf,
        }
    }

    /// 带自定义超时的取码主体（测试可注入短超时），返回 `(provider, token)`。
    fn obtain_submission_with_timeout(
        &self,
        prompt: &TwoFactorPrompt,
        timeout: Duration,
    ) -> Result<TwoFactorSubmission, keyvault_core::CoreError> {
        let (reply_tx, reply_rx) = mpsc::channel::<TwoFactorReply>();
        let (wa_tx, wa_rx) = mpsc::channel::<Result<String, crate::webauthn_2fa::WebAuthn2faError>>();
        let webauthn_cancel = Arc::new(AtomicBool::new(false));
        let my_id = next_request_id();
        {
            let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old) = pending.as_ref() {
                old.webauthn_cancel.store(true, Ordering::Release);
            }
            *pending = Some(PendingTwoFactor {
                id: my_id,
                prompt: prompt.clone(),
                reply: reply_tx,
                webauthn_cancel: Arc::clone(&webauthn_cancel),
                webauthn_busy: false,
                draft_code: Zeroizing::new(String::new()),
            });
            *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        wake_ui();
        let deadline = Instant::now() + timeout;
        let mut wa_started = false;
        let result = loop {
            if wa_started {
                match wa_rx.try_recv() {
                    Ok(wa_res) => {
                        wa_started = false;
                        set_webauthn_busy(my_id, false);
                        match wa_res {
                            Ok(token) => {
                                break Ok(TwoFactorSubmission {
                                    provider: TwoFactorProvider::WebAuthn,
                                    token,
                                });
                            }
                            Err(crate::webauthn_2fa::WebAuthn2faError::Cancelled) => {
                                set_status_for(my_id, tr("已取消安全密钥验证，可重试或改用其他方式。").to_owned(), false);
                            }
                            Err(err) => {
                                let msg = if is_en() { format!("{err} (or paste assertion JSON manually)") } else { format!("{err}（也可手动粘贴断言 JSON）") };
                                set_status_for(my_id, msg, true);
                            }
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => {}
                    Err(mpsc::TryRecvError::Disconnected) => {
                        wa_started = false;
                        set_webauthn_busy(my_id, false);
                        set_status_for(my_id, tr("WebAuthn 后台线程异常退出，请重试或手动粘贴断言 JSON。").to_owned(), true);
                    }
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(tr("两步验证输入超时").to_owned());
            }
            let wait = if wa_started {
                remaining.min(Duration::from_millis(50))
            } else {
                remaining
            };
            match reply_rx.recv_timeout(wait) {
                Ok(TwoFactorReply::Submit { provider, token }) => {
                    webauthn_cancel.store(true, Ordering::Release);
                    break Ok(TwoFactorSubmission { provider, token });
                }
                Ok(TwoFactorReply::ResendEmail) => {
                    let outcome = BitwardenClient::new(&self.base_url)
                        .and_then(|client| {
                            client.request_email_2fa_code(
                                &self.email,
                                self.password.as_str(),
                                &self.kdf,
                            )
                        })
                        .map_err(|e| e.to_string());
                    match outcome {
                        Ok(()) => {
                            let target = prompt.email_hint.as_deref().unwrap_or(&self.email);
                            let msg = if is_en() { format!("Verification code resent to {target}") } else { format!("验证码邮件已重发至 {target}") };
                            set_status_for(my_id, msg, false);
                        }
                        Err(text) => set_status_for(my_id, if is_en() { format!("Resend failed: {text}") } else { format!("重发失败：{text}") }, true),
                    }
                }
                Ok(TwoFactorReply::StartWebAuthn) => {
                    if wa_started {
                        continue;
                    }
                    let Some(challenge) = prompt.webauthn_challenge.clone() else {
                        set_status_for(my_id, tr("服务端未返回 WebAuthn 挑战参数，请改用其他验证方式。").to_owned(), true);
                        continue;
                    };
                    webauthn_cancel.store(false, Ordering::Release);
                    wa_started = true;
                    set_webauthn_busy(my_id, true);
                    set_status_for(my_id, tr("已在浏览器打开验证页，请使用安全密钥、生物识别或手机扫码完成验证…").to_owned(), false);
                    let req = crate::webauthn_2fa::WebAuthn2faRequest {
                        base_url: self.base_url.clone(),
                        challenge,
                        timeout: remaining.min(Duration::from_secs(120)),
                    };
                    let cancel_bg = Arc::clone(&webauthn_cancel);
                    let tx_bg = wa_tx.clone();
                    if std::thread::Builder::new()
                        .name("keyvault-webauthn-2fa".to_owned())
                        .spawn(move || {
                            let _ = tx_bg.send(crate::webauthn_2fa::obtain_assertion(&req, &cancel_bg));
                        })
                        .is_err()
                    {
                        wa_started = false;
                        set_webauthn_busy(my_id, false);
                        set_status_for(my_id, tr("启动 WebAuthn 线程失败，请重试或手动粘贴断言 JSON。").to_owned(), true);
                    }
                }
                Ok(TwoFactorReply::Cancel) => {
                    webauthn_cancel.store(true, Ordering::Release);
                    break Err(tr("用户取消了两步验证").to_owned());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if !wa_started {
                        break Err(tr("两步验证输入超时").to_owned());
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    webauthn_cancel.store(true, Ordering::Release);
                    break Err(tr("两步验证弹窗已关闭").to_owned());
                }
            }
        };
        webauthn_cancel.store(true, Ordering::Release);
        clear_pending_if(my_id);
        wake_ui();
        result.map_err(keyvault_core::CoreError::Other)
    }
}

fn set_webauthn_busy(id: u64, busy: bool) {
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(p) = pending.as_mut() && p.id == id {
        p.webauthn_busy = busy;
    }
    drop(pending);
    wake_ui();
}

impl TwoFactorCallback for UiTwoFactorCallback {
    fn obtain(&self, prompt: &TwoFactorPrompt) -> Result<String, keyvault_core::CoreError> {
        self.obtain_submission_with_timeout(prompt, PROMPT_TIMEOUT).map(|s| s.token)
    }

    fn obtain_submission(
        &self,
        prompt: &TwoFactorPrompt,
    ) -> Result<TwoFactorSubmission, keyvault_core::CoreError> {
        self.obtain_submission_with_timeout(prompt, PROMPT_TIMEOUT)
    }
}

/// 供测试 / 外部检视：当前待决提示快照（provider / 邮箱提示）。
#[cfg(test)]
pub fn pending_prompt() -> Option<(TwoFactorProvider, Option<String>)> {
    PENDING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|pending| (pending.prompt.provider, pending.prompt.email_hint.clone()))
}

/// 锁定清理（`app_security::lock_now` 接线点，主控侧调用）：向待决请求
/// 回传 `Cancel`（worker 立即返回失败，不悬挂），并清空 PENDING / STATUS /
/// WAKER（P1-8：锁屏后弹窗与反馈行不得残留）。
#[cfg_attr(not(test), allow(dead_code))] // app_security.rs（主控）接线前的预留钩子
pub fn clear_on_lock() {
    let cancelled = {
        let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        pending.take().map(|p| {
            p.webauthn_cancel.store(true, Ordering::Release);
            p.reply.send(TwoFactorReply::Cancel).is_ok()
        })
    };
    *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *WAKER.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if cancelled.is_some() {
        wake_ui();
    }
}

// ===== UI 侧弹窗（modals_sync::render 每帧挂载） =====

/// 2FA 弹窗渲染入口（`modals_sync::render` 调用）。
///
/// 每帧：刷新 WAKER → 轮询 PENDING（非空开弹窗、空则收起）→ 弹窗内
/// 验证码输入 / 重发邮件 / 取消。code 草稿经 `ui.local` 承载（与
/// `bw_sync_pw` 同款读写同作用域纪律）。
pub fn render(ui: &mut Ui<'_>) {
    // 单测隔离期跳过（防并行渲染帧消费测试槽；见 TEST_ISOLATED）。
    #[cfg(test)]
    if TEST_ISOLATED.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // WAKER 每帧刷新（Arc 克隆，开销可忽略）。
    *WAKER.lock().unwrap_or_else(|e| e.into_inner()) = Some(ui.waker());

    let pending = PENDING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|pending| {
            (
                pending.id,
                pending.prompt.provider,
                pending.prompt.available_providers.clone(),
                pending.prompt.email_hint.clone(),
                pending.prompt.webauthn_challenge.is_some(),
                pending.webauthn_busy,
                pending.draft_code.clone(),
            )
        });
    let Some((pending_id, default_provider, available, email_hint, has_wa_challenge, wa_busy, mut code)) =
        pending
    else {
        if ui.is_dialog_open("bw_2fa") {
            ui.close_dialog("bw_2fa");
        }
        ui.local_mut("bw_2fa_provider", || (0u64, 0u8), |s| *s = (0, 0));
        *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        return;
    };
    if !ui.is_dialog_open("bw_2fa") {
        ui.open_dialog("bw_2fa");
    }

    let mut active_provider = ui.local_mut("bw_2fa_provider", || (0u64, default_provider.as_u8()), |s| {
        if s.0 != pending_id {
            *s = (pending_id, default_provider.as_u8());
        }
        TwoFactorProvider::from_u8(s.1).unwrap_or(default_provider)
    });
    if !available.is_empty() && !available.contains(&active_provider) {
        active_provider = default_provider;
    }
    let prev_provider = active_provider;
    let mut submitted = false;
    let mut cancelled = false;
    let mut resend = false;
    let mut start_webauthn = false;
    ui.dialog("bw_2fa").title(tr("两步验证")).children(|ui| {
        ui.scroll().w_fill().h(320.0).scrollbar_gutter().pr(10).gap(10).children(|ui| {
        if available.len() > 1 {
            ui.segmented(&mut active_provider).children(|group| {
                for &p in &available {
                    group.item(p, tr(p.label()));
                }
            });
        }
        match active_provider {
            TwoFactorProvider::Authenticator => {
                ui.text(tr("该账户已启用两步验证，请输入验证器 App 中的动态验证码。")).text_sm().muted();
            }
            TwoFactorProvider::Email => {
                let target = email_hint.as_deref().unwrap_or(tr("注册邮箱"));
                let msg = if is_en() { format!("Verification code sent to {target}. Check your email and enter the code.") } else { format!("验证码已发送至 {target}，请查收邮件并输入验证码。") };
                ui.text(msg).text_sm().muted();
            }
            TwoFactorProvider::YubiKeyOtp => {
                ui.text(tr("请插入 YubiKey 并轻触按键，OTP（USB HID 键盘直出）将自动输入并提交。")).text_sm().muted();
            }
            TwoFactorProvider::WebAuthn => {
                ui.text(tr("支持 USB 安全密钥、本机生物识别以及手机扫码跨设备通行密钥（caBLEv2）。")).text_sm().muted();
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if wa_busy {
                        ui.spinner();
                    }
                    let btn_label = tr(if wa_busy { "等待浏览器完成验证…" } else { "在浏览器中验证（安全密钥 / 手机扫码）" });
                    if ui
                        .button(btn_label)
                        .primary()
                        .small()
                        .icon(IconName::ShieldCheck)
                        .disabled(wa_busy || !has_wa_challenge)
                        .clicked()
                    {
                        start_webauthn = true;
                    }
                });
            }
        }
        let status = STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(status) = status {
            if status.is_error {
                ui.alert(&status.text).danger();
            } else {
                ui.alert(&status.text).primary();
            }
        }
        let placeholder = tr(match active_provider {
            TwoFactorProvider::Authenticator | TwoFactorProvider::Email => "6 位验证码",
            TwoFactorProvider::YubiKeyOtp => "轻触 YubiKey 自动填入 OTP（Enter 提交）",
            TwoFactorProvider::WebAuthn => "或手动粘贴 WebAuthn 断言 JSON",
        });
        let response = ui
            .text_input(&mut code)
            .placeholder(placeholder)
            .w_fill()
            .autofocus()
            .response();
        submitted = response.submitted();
        });
        let is_email = active_provider == TwoFactorProvider::Email;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            if is_email && ui.button(tr("重发邮件")).outline().small().icon(IconName::Mail).clicked() {
                resend = true;
            }
            if ui.button(tr("取消")).outline().small().clicked() {
                cancelled = true;
            }
            if ui.button(tr("验证")).primary().small().disabled(code.trim().is_empty()).clicked() {
                submitted = true;
            }
        });
    });

    // 切换提供方时清空草稿，避免 WebAuthn JSON 残留拼进 YubiKey HID 输入。
    if active_provider != prev_provider {
        code.zeroize();
    }
    ui.local_mut("bw_2fa_provider", || (0u64, 0u8), |s| *s = (pending_id, active_provider.as_u8()));
    let send_reply = |reply: TwoFactorReply| {
        if let Some(pending) = PENDING.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
            && pending.id == pending_id
        {
            let _ = pending.reply.send(reply);
        }
    };
    if resend {
        send_reply(TwoFactorReply::ResendEmail);
    }
    if start_webauthn {
        send_reply(TwoFactorReply::StartWebAuthn);
    }
    if cancelled || ui.dialog_dismissed("bw_2fa") {
        send_reply(TwoFactorReply::Cancel);
        clear_pending_if(pending_id);
        code.zeroize();
        ui.close_dialog("bw_2fa");
    } else if submitted && !code.trim().is_empty() {
        send_reply(TwoFactorReply::Submit {
            provider: active_provider,
            token: code.trim().to_owned(),
        });
        clear_pending_if(pending_id);
        code.zeroize();
        ui.close_dialog("bw_2fa");
    } else if let Some(pending) = PENDING.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
        && pending.id == pending_id
    {
        pending.draft_code = code;
    }
}

// ===== 内联测试（线程协议：不走 UI，直接驱动回调） =====

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    /// 全局 PENDING / STATUS 为进程级静态——三个用例必须串行（cargo test
    /// 默认并行线程会互相踩槽）。
    use super::TWOFA_TEST_LOCK as TEST_LOCK;
    use super::TEST_ISOLATED;

    /// 测试期隔离守卫：置位隔离标志，Drop 复位（RAII）。
    struct Isolate;
    impl Drop for Isolate {
        fn drop(&mut self) {
            TEST_ISOLATED.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn isolate() -> Isolate {
        TEST_ISOLATED.store(true, std::sync::atomic::Ordering::SeqCst);
        Isolate
    }

    fn callback(base_url: &str) -> UiTwoFactorCallback {
        UiTwoFactorCallback::new(
            base_url,
            "alice@example.com",
            "correct horse 主密码",
            PreloginResponse {
                kdf: 0,
                iterations: 100_000,
                memory: None,
                parallelism: None,
            },
        )
    }

    fn prompt(provider: TwoFactorProvider) -> TwoFactorPrompt {
        TwoFactorPrompt {
            provider,
            available_providers: vec![provider],
            email_hint: Some("alice@example.com".to_owned()),
            webauthn_challenge: None,
        }
    }

    /// 等待 PENDING 出现并取回 reply 克隆。
    fn wait_pending() -> mpsc::Sender<TwoFactorReply> {
        for _ in 0..1200 {
            if let Some(pending) = PENDING.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                return pending.reply.clone();
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("PENDING 未在 1 秒内出现");
    }

    #[test]
    fn obtain_returns_code_and_clears_pending() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        let callback = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            callback.obtain_submission_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_secs(5))
        });
        let reply = wait_pending();
        assert_eq!(
            pending_prompt(),
            Some((TwoFactorProvider::Authenticator, Some("alice@example.com".to_owned())))
        );
        reply.send(TwoFactorReply::Submit {
            provider: TwoFactorProvider::Authenticator,
            token: "654321".to_owned(),
        }).expect("发送失败");
        let sub = handle.join().expect("join 失败").expect("应返回验证码");
        assert_eq!(sub.provider, TwoFactorProvider::Authenticator);
        assert_eq!(sub.token, "654321");
        assert!(pending_prompt().is_none(), "返回后 PENDING 应清空");
    }

    #[test]
    fn obtain_cancel_and_timeout_paths() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        let cb1 = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            cb1.obtain_submission_with_timeout(&prompt(TwoFactorProvider::Email), Duration::from_secs(5))
        });
        wait_pending().send(TwoFactorReply::Cancel).expect("发送失败");
        let err = handle.join().expect("join 失败").unwrap_err();
        assert!(err.to_string().contains("取消"), "实际: {err:?}");
        let cb2 = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            cb2.obtain_submission_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_millis(80))
        });
        let err = handle.join().expect("join 失败").unwrap_err();
        assert!(err.to_string().contains("超时"), "实际: {err:?}");
        assert!(pending_prompt().is_none());
    }

    #[test]
    fn obtain_resend_email_hits_endpoint_then_accepts_code() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        // 回环 mock：send-email-login → 200 {}。
        let listener = TcpListener::bind("127.0.0.1:0").expect("回环绑定失败");
        let port = listener.local_addr().expect("地址失败").port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            // 循环读直到体字段出现（TCP 首段可能只含头部）。
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let mut collected = String::new();
            let mut buf = [0_u8; 2048];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        collected.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if collected.contains("masterPasswordHash") {
                            break;
                        }
                    }
                }
            }
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                        Content-Length: 2\r\nConnection: close\r\n\r\n{}";
            stream.write_all(resp.as_bytes()).expect("write");
            collected
        });
        let callback = callback(&format!("http://127.0.0.1:{port}"));
        let handle = std::thread::spawn(move || {
            callback.obtain_submission_with_timeout(&prompt(TwoFactorProvider::Email), Duration::from_secs(5))
        });
        let reply = wait_pending();
        reply.send(TwoFactorReply::ResendEmail).expect("发送失败");
        for _ in 0..1200 {
            if STATUS.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let status = status.expect("重发后应有反馈行");
        assert!(!status.is_error, "重发应成功：{status:?}");
        assert!(status.text.contains("已重发"), "实际: {status:?}");
        reply.send(TwoFactorReply::Submit {
            provider: TwoFactorProvider::Email,
            token: "123456".to_owned(),
        }).expect("发送失败");
        assert_eq!(handle.join().expect("join 失败").expect("应成功").token, "123456");
        let head = server.join().expect("server join 失败");
        assert!(head.contains("/api/two-factor/send-email-login"), "请求头: {head}");
        assert!(head.contains("masterPasswordHash"), "请求体: {head}");
    }

    #[test]
    fn stale_worker_cleanup_keeps_newer_pending() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        let cb_a = callback("http://127.0.0.1:1");
        let handle_a = std::thread::spawn(move || {
            cb_a.obtain_submission_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_millis(60))
        });
        let _reply_a = wait_pending();
        let cb_b = callback("http://127.0.0.1:1");
        let handle_b = std::thread::spawn(move || {
            cb_b.obtain_submission_with_timeout(&prompt(TwoFactorProvider::Email), Duration::from_secs(5))
        });
        for _ in 0..1200 {
            if pending_prompt().is_some_and(|(p, _)| p == TwoFactorProvider::Email) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(pending_prompt().map(|(p, _)| p), Some(TwoFactorProvider::Email));
        let err_a = handle_a.join().expect("join A").unwrap_err();
        assert!(err_a.to_string().contains("超时"), "实际: {err_a:?}");
        assert_eq!(
            pending_prompt().map(|(p, _)| p),
            Some(TwoFactorProvider::Email),
            "旧请求收尾后新请求必须仍在"
        );
        let reply_b = wait_pending();
        reply_b.send(TwoFactorReply::Submit {
            provider: TwoFactorProvider::Email,
            token: "999999".to_owned(),
        }).expect("发送失败");
        assert_eq!(handle_b.join().expect("join B").expect("应成功").token, "999999");
        assert!(pending_prompt().is_none());
    }

    #[test]
    fn clear_on_lock_cancels_pending_and_clears_state() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        set_status("验证码邮件已重发".to_owned(), false);
        assert!(STATUS.lock().unwrap_or_else(|e| e.into_inner()).is_some());
        let cb = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            cb.obtain_submission_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_secs(5))
        });
        let _reply = wait_pending();
        assert!(pending_prompt().is_some());
        clear_on_lock();
        assert!(pending_prompt().is_none(), "PENDING 已清空");
        assert!(STATUS.lock().unwrap_or_else(|e| e.into_inner()).is_none(), "STATUS 已清空");
        let err = handle.join().expect("join").unwrap_err();
        assert!(err.to_string().contains("取消"), "worker 应收到 Cancel：{err:?}");
        clear_on_lock();
    }

    #[test]
    fn yubikey_and_webauthn_provider_switch_submit_correctly() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        let p = TwoFactorPrompt {
            provider: TwoFactorProvider::YubiKeyOtp,
            available_providers: vec![TwoFactorProvider::YubiKeyOtp, TwoFactorProvider::WebAuthn],
            email_hint: None,
            webauthn_challenge: Some(serde_json::json!({"challenge": "c1"})),
        };
        let cb = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            cb.obtain_submission_with_timeout(&p, Duration::from_secs(5))
        });
        let reply = wait_pending();
        reply.send(TwoFactorReply::Submit {
            provider: TwoFactorProvider::WebAuthn,
            token: r#"{"id":"cid","type":"public-key"}"#.to_owned(),
        }).expect("发送失败");
        let sub = handle.join().expect("join").expect("ok");
        assert_eq!(sub.provider, TwoFactorProvider::WebAuthn);
        assert!(sub.token.contains("cid"));
    }
}

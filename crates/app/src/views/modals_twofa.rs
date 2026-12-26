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
//! - P0-1 范围：TOTP（Authenticator）与 Email 验证码 + 重发邮件；
//!   **YubiKey OTP（HID）与 FIDO2 2FA 明确延期**（不引 `nusb`，见 spec 红线）；
//! - 回调由 `accounts::sync_worker_body` 接入（不再硬传 `None`）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::Duration;

use cpui::{IconName, Ui};
use keyvault_core::bitwarden::{
    BitwardenClient, PreloginResponse, TwoFactorCallback, TwoFactorPrompt, TwoFactorProvider,
};
use zeroize::{Zeroize, Zeroizing};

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
}

static PENDING: Mutex<Option<PendingTwoFactor>> = Mutex::new(None);

/// UI → worker 的回复（验证码 / 重发邮件 / 取消）。
#[derive(Debug)]
pub enum TwoFactorReply {
    /// 用户提交的验证码。
    Code(String),
    /// 重发验证码邮件（仅 Email 提供方）。
    ResendEmail,
    /// 用户取消。
    Cancel,
}

/// 唤醒 UI 重绘（Waker 尚未就绪时静默跳过——弹窗在下一次重绘时出现）。
fn wake_ui() {
    if let Some(waker) = WAKER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        waker.wake();
    }
}

/// 写反馈行并唤醒（重发结果展示）。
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

    /// 带自定义超时的取码主体（测试可注入短超时）。
    fn obtain_with_timeout(
        &self,
        prompt: &TwoFactorPrompt,
        timeout: Duration,
    ) -> Result<String, keyvault_core::CoreError> {
        let (reply_tx, reply_rx) = mpsc::channel::<TwoFactorReply>();
        let my_id = next_request_id();
        {
            let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
            // 新提示覆盖旧槽（sync_busy 门控下不应并发；防御性清理）。
            *pending = Some(PendingTwoFactor {
                id: my_id,
                prompt: prompt.clone(),
                reply: reply_tx,
            });
            *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        wake_ui();
        let result = loop {
            match reply_rx.recv_timeout(timeout) {
                Ok(TwoFactorReply::Code(code)) => break Ok(code),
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
                        Ok(()) => set_status(
                            format!("验证码邮件已重发至 {}", prompt.email_hint.as_deref().unwrap_or(&self.email)),
                            false,
                        ),
                        Err(text) => set_status(format!("重发失败：{text}"), true),
                    }
                }
                Ok(TwoFactorReply::Cancel) => break Err("用户取消了两步验证".to_owned()),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    break Err("两步验证输入超时".to_owned())
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    break Err("两步验证弹窗已关闭".to_owned())
                }
            }
        };
        // 收尾：仅清理**自身**请求的槽位（P1-8：迟到收尾不得误清覆盖上来的
        // 新请求）+ 唤醒（弹窗据此收起）。
        clear_pending_if(my_id);
        wake_ui();
        result.map_err(keyvault_core::CoreError::Other)
    }
}

impl TwoFactorCallback for UiTwoFactorCallback {
    fn obtain(&self, prompt: &TwoFactorPrompt) -> Result<String, keyvault_core::CoreError> {
        self.obtain_with_timeout(prompt, PROMPT_TIMEOUT)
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
        pending
            .take()
            .map(|p| p.reply.send(TwoFactorReply::Cancel).is_ok())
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

    let pending: Option<(u64, TwoFactorProvider, Option<String>)> = PENDING
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|pending| {
            (
                pending.id,
                pending.prompt.provider,
                pending.prompt.email_hint.clone(),
            )
        });
    let Some((pending_id, provider, email_hint)) = pending else {
        // 无待决：收起弹窗并清反馈（worker 已返回 / 超时 / 已提交）。
        if ui.is_dialog_open("bw_2fa") {
            ui.close_dialog("bw_2fa");
        }
        clear_code_draft(ui);
        *STATUS.lock().unwrap_or_else(|e| e.into_inner()) = None;
        return;
    };
    if !ui.is_dialog_open("bw_2fa") {
        ui.open_dialog("bw_2fa");
    }

    let mut code = ui.local("bw_2fa_code", String::new);
    let mut submitted = false;
    let mut cancelled = false;
    let mut resend = false;
    ui.dialog("bw_2fa").title("两步验证").children(|ui| {
        match provider {
            TwoFactorProvider::Authenticator => {
                ui.text("该账户已启用两步验证，请输入验证器 App 中的动态验证码。")
                    .text_sm()
                    .muted();
            }
            TwoFactorProvider::Email => {
                let target = email_hint.as_deref().unwrap_or("注册邮箱");
                ui.text(format!("验证码已发送至 {target}，请查收邮件并输入验证码。"))
                    .text_sm()
                    .muted();
            }
        }
        // worker 反馈行（重发结果）。
        let status = STATUS.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(status) = status {
            if status.is_error {
                ui.alert(&status.text).danger();
            } else {
                ui.alert(&status.text).primary();
            }
        }
        let response = ui
            .text_input(&mut code)
            .placeholder("6 位验证码")
            .w_fill()
            .autofocus()
            .response();
        submitted = response.submitted();
        let is_email = provider == TwoFactorProvider::Email;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            if is_email
                && ui
                    .button("重发邮件")
                    .outline()
                    .small()
                    .icon(IconName::Mail)
                    .clicked()
            {
                resend = true;
            }
            if ui.button("取消").outline().small().clicked() {
                cancelled = true;
            }
            if ui
                .button("验证")
                .primary()
                .small()
                .disabled(code.trim().is_empty())
                .clicked()
            {
                submitted = true;
            }
        });
    });

    let send_reply = |reply: TwoFactorReply| {
        if let Some(pending) = PENDING.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = pending.reply.send(reply);
        }
    };
    if resend {
        send_reply(TwoFactorReply::ResendEmail);
    }
    if cancelled || ui.dialog_dismissed("bw_2fa") {
        send_reply(TwoFactorReply::Cancel);
        // P1-8：只清理本帧渲染的那个请求（期间被新请求覆盖时不误清）。
        clear_pending_if(pending_id);
        clear_code_draft(ui);
        ui.close_dialog("bw_2fa");
    } else if submitted && !code.trim().is_empty() {
        // 不 take：code 归还 else 分支的 local_mut 回写路径；提交即整体
        // 清草稿（clear_code_draft）+ 关弹窗，输入不会残留。
        send_reply(TwoFactorReply::Code(code.trim().to_owned()));
        // 提交后清槽（worker 返回时不再需要 UI）。
        clear_pending_if(pending_id);
        clear_code_draft(ui);
        ui.close_dialog("bw_2fa");
    } else {
        ui.local_mut("bw_2fa_code", String::new, |stored| *stored = code);
    }
}

/// 清空验证码草稿（提交 / 取消 / 收起时）。
fn clear_code_draft(ui: &mut Ui<'_>) {
    ui.local_mut("bw_2fa_code", String::new, |stored| {
        stored.zeroize();
        *stored = String::new();
    });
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
            email_hint: Some("alice@example.com".to_owned()),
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
            callback.obtain_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_secs(5))
        });
        let reply = wait_pending();
        assert_eq!(
            pending_prompt(),
            Some((TwoFactorProvider::Authenticator, Some("alice@example.com".to_owned())))
        );
        reply.send(TwoFactorReply::Code("654321".to_owned())).expect("发送失败");
        let code = handle.join().expect("join 失败").expect("应返回验证码");
        assert_eq!(code, "654321");
        assert!(pending_prompt().is_none(), "返回后 PENDING 应清空");
    }

    #[test]
    fn obtain_cancel_and_timeout_paths() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        // 取消。
        let cb1 = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            cb1.obtain_with_timeout(&prompt(TwoFactorProvider::Email), Duration::from_secs(5))
        });
        wait_pending().send(TwoFactorReply::Cancel).expect("发送失败");
        let err = handle.join().expect("join 失败").unwrap_err();
        assert!(err.to_string().contains("取消"), "实际: {err:?}");
        // 超时。
        let cb2 = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            cb2.obtain_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_millis(80))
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
            callback.obtain_with_timeout(&prompt(TwoFactorProvider::Email), Duration::from_secs(5))
        });
        let reply = wait_pending();
        reply.send(TwoFactorReply::ResendEmail).expect("发送失败");
        // 等反馈行出现（重发成功）。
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
        reply.send(TwoFactorReply::Code("123456".to_owned())).expect("发送失败");
        assert_eq!(handle.join().expect("join 失败").expect("应成功"), "123456");
        // mock 收到的请求：路径 + masterPasswordHash 非空。
        let head = server.join().expect("server join 失败");
        assert!(head.contains("/api/two-factor/send-email-login"), "请求头: {head}");
        assert!(head.contains("masterPasswordHash"), "请求体: {head}");
    }

    /// P1-8 回归：迟到的旧请求收尾不得误清覆盖上来的新请求。
    #[test]
    fn stale_worker_cleanup_keeps_newer_pending() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        // worker A（短超时）：入槽后立刻被 worker B 覆盖。
        let cb_a = callback("http://127.0.0.1:1");
        let handle_a = std::thread::spawn(move || {
            cb_a.obtain_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_millis(60))
        });
        let _reply_a = wait_pending();
        // worker B 覆盖同一槽（sync_busy 门控失效时的防御路径）。
        let cb_b = callback("http://127.0.0.1:1");
        let handle_b = std::thread::spawn(move || {
            cb_b.obtain_with_timeout(&prompt(TwoFactorProvider::Email), Duration::from_secs(5))
        });
        // 等 B 的提示确实占据槽位。
        for _ in 0..1200 {
            if pending_prompt().is_some_and(|(p, _)| p == TwoFactorProvider::Email) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(pending_prompt().map(|(p, _)| p), Some(TwoFactorProvider::Email));
        // A 超时收尾（旧 id）：不得清掉 B 的待决槽。
        let err_a = handle_a.join().expect("join A").unwrap_err();
        assert!(err_a.to_string().contains("超时"), "实际: {err_a:?}");
        assert_eq!(
            pending_prompt().map(|(p, _)| p),
            Some(TwoFactorProvider::Email),
            "旧请求收尾后新请求必须仍在"
        );
        // B 正常完成路径不受影响。
        let reply_b = wait_pending();
        reply_b.send(TwoFactorReply::Code("999999".to_owned())).expect("发送失败");
        assert_eq!(handle_b.join().expect("join B").expect("应成功"), "999999");
        assert!(pending_prompt().is_none());
    }

    /// P1-8 回归：clear_on_lock 回传 Cancel、清空 PENDING / STATUS。
    #[test]
    fn clear_on_lock_cancels_pending_and_clears_state() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let _iso = isolate();
        set_status("验证码邮件已重发".to_owned(), false);
        assert!(STATUS.lock().unwrap_or_else(|e| e.into_inner()).is_some());
        let cb = callback("http://127.0.0.1:1");
        let handle = std::thread::spawn(move || {
            cb.obtain_with_timeout(&prompt(TwoFactorProvider::Authenticator), Duration::from_secs(5))
        });
        let _reply = wait_pending();
        assert!(pending_prompt().is_some());
        clear_on_lock();
        assert!(pending_prompt().is_none(), "PENDING 已清空");
        assert!(STATUS.lock().unwrap_or_else(|e| e.into_inner()).is_none(), "STATUS 已清空");
        let err = handle.join().expect("join").unwrap_err();
        assert!(err.to_string().contains("取消"), "worker 应收到 Cancel：{err:?}");
        // 幂等：空槽再清一次不 panic。
        clear_on_lock();
    }
}

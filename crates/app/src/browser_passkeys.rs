//! 浏览器 Passkey 桌面确认与凭据选择流程（挂载为 `browser::passkeys`）。
//!
//! 对齐官方 KeePassXC `BrowserService::showPasskeysAuthenticationPrompt` /
//! `showPasskeysRegisterPrompt`：不再静默用首条凭据签名或无提示新建，
//! 而是在有效匹配时唤起主窗弹出确认/选择框；0 匹配或前置校验失败时
//! 立即回传错误码（避免无意义弹窗，交回浏览器按 fallback 处理）。

use std::sync::mpsc;

use keyvault_browser_bridge as bridge;
use keyvault_browser_bridge::passkeys::PasskeysPayload;
use keyvault_core::passkeys::PasskeyAlg;

use crate::app::KeyVaultApp;
use crate::bus::BrowserReply;
use crate::toast_state::ToastTone;

/// 弹窗展示的 Passkey 候选摘要（不暴露私钥）。
#[derive(Debug, Clone)]
pub struct PasskeyCandidate {
    /// credential id（传给 `assert_with_credential`）。
    pub id: String,
    /// 用户名。
    pub user_name: String,
    /// 显示名（空时前端隐藏或回退）。
    pub user_display_name: String,
    /// 算法短标签（`ES256` / `EdDSA`）。
    pub alg_label: &'static str,
    /// 当前签名计数。
    pub sign_count: u32,
}

/// 待审批的 Passkey 请求类型。
#[derive(Debug)]
pub enum PendingPasskeyKind {
    /// WebAuthn 认证断言确认（支持多凭据选择）。
    Get {
        /// 原始协议请求。
        req: PasskeysPayload,
        /// 解析后的 RP ID。
        rp_id: String,
        /// 页面 origin。
        origin: String,
        /// 匹配到的候选凭据列表（非空）。
        candidates: Vec<PasskeyCandidate>,
        /// 当前选中的候选索引。
        selected: usize,
    },
    /// WebAuthn 新建通行密钥确认。
    Register {
        /// 原始协议请求。
        req: PasskeysPayload,
        /// 解析后的 RP ID。
        rp_id: String,
        /// RP 显示名（可选）。
        rp_name: String,
        /// 页面 origin。
        origin: String,
        /// 用户名。
        user_name: String,
        /// 用户显示名（可选）。
        user_display_name: String,
    },
}

/// 一条待确认的 Passkey 请求（`reply` 仅发送一次）。
#[derive(Debug)]
pub struct PendingPasskey {
    /// 请求详情。
    pub kind: PendingPasskeyKind,
    /// 回传给阻塞中浏览器连接线程的通道。
    pub reply: Option<mpsc::Sender<BrowserReply>>,
}

/// 处理 `passkeys-register`：前置校验通过后入队弹窗等待用户确认。
pub fn handle_register(
    app: &mut KeyVaultApp,
    req: PasskeysPayload,
    reply: mpsc::Sender<BrowserReply>,
) {
    if app.locked || app.vault.is_none() {
        let _ = reply.send(BrowserReply::PasskeysErr("Database not opened".to_owned()));
        return;
    }
    if req.url.as_deref().is_some_and(|u| {
        keyvault_core::url_match::is_blocked(&app.cfg.url_rules.blocked_uris, u)
    }) {
        let _ = reply.send(BrowserReply::PasskeysErr("Site is blocked".to_owned()));
        return;
    }
    let Some(vault) = app.vault.as_ref() else {
        let _ = reply.send(BrowserReply::PasskeysErr("Database not opened".to_owned()));
        return;
    };
    let rp_id = match bridge::passkeys::validate_register_request(&vault.passkeys, &req) {
        Ok(rp_id) => rp_id,
        Err(err) => {
            let _ = reply.send(BrowserReply::PasskeysErr(err));
            return;
        }
    };
    cancel_pending(app);
    let user_name = req
        .user_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("user")
        .to_owned();
    let user_display_name = req
        .user_display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
        .to_owned();
    let rp_name = req
        .rp_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
        .to_owned();
    let origin = req.url.clone().unwrap_or_default();
    app.browser.pending_passkey = Some(PendingPasskey {
        kind: PendingPasskeyKind::Register {
            req,
            rp_id,
            rp_name,
            origin,
            user_name,
            user_display_name,
        },
        reply: Some(reply),
    });
    app.request_open_main(None);
}

/// 处理 `passkeys-get`：0 匹配立即回错并轻提示；有匹配则唤窗弹窗确认/选择。
pub fn handle_get(
    app: &mut KeyVaultApp,
    req: PasskeysPayload,
    reply: mpsc::Sender<BrowserReply>,
) {
    if app.locked || app.vault.is_none() {
        let _ = reply.send(BrowserReply::PasskeysErr("Database not opened".to_owned()));
        return;
    }
    if req.url.as_deref().is_some_and(|u| {
        keyvault_core::url_match::is_blocked(&app.cfg.url_rules.blocked_uris, u)
    }) {
        let _ = reply.send(BrowserReply::PasskeysErr("Site is blocked".to_owned()));
        return;
    }
    let Some(vault) = app.vault.as_ref() else {
        let _ = reply.send(BrowserReply::PasskeysErr("Database not opened".to_owned()));
        return;
    };
    let (rp_id, matches) = match bridge::passkeys::matching_credentials(&vault.passkeys, &req) {
        Ok(res) => res,
        Err(err) => {
            let _ = reply.send(BrowserReply::PasskeysErr(err));
            return;
        }
    };
    if matches.is_empty() {
        let _ = reply.send(BrowserReply::PasskeysErr("no matching credential".to_owned()));
        app.push_toast(
            ToastTone::Info,
            format!("未找到 {rp_id} 的通行密钥"),
            "保险库中暂无匹配的 Passkey，已交回浏览器处理",
        );
        return;
    }
    let candidates = matches
        .into_iter()
        .map(|cred| PasskeyCandidate {
            id: cred.id.clone(),
            user_name: cred.user_name.clone(),
            user_display_name: cred.user_display_name.clone(),
            alg_label: match cred.alg {
                PasskeyAlg::Es256 => "ES256",
                PasskeyAlg::EdDsa => "EdDSA",
            },
            sign_count: cred.sign_count,
        })
        .collect();
    cancel_pending(app);
    let origin = req.url.clone().unwrap_or_default();
    app.browser.pending_passkey = Some(PendingPasskey {
        kind: PendingPasskeyKind::Get {
            req,
            rp_id,
            origin,
            candidates,
            selected: 0,
        },
        reply: Some(reply),
    });
    app.request_open_main(None);
}

/// 切换当前选中的认证候选索引。
pub fn select_candidate(app: &mut KeyVaultApp, index: usize) {
    if let Some(pending) = app.browser.pending_passkey.as_mut()
        && let PendingPasskeyKind::Get {
            candidates,
            selected,
            ..
        } = &mut pending.kind
        && index < candidates.len()
    {
        *selected = index;
    }
}

/// 完成桌面确认弹窗审批（`approve = false` 回传 `request canceled` / code 22）。
pub fn resolve_pending(app: &mut KeyVaultApp, approve: bool) {
    let Some(mut pending) = app.browser.pending_passkey.take() else {
        return;
    };
    let Some(reply) = pending.reply.take() else {
        return;
    };
    if !approve {
        let _ = reply.send(BrowserReply::PasskeysErr("request canceled".to_owned()));
        return;
    }
    if app.locked || app.vault.is_none() {
        let _ = reply.send(BrowserReply::PasskeysErr("Database not opened".to_owned()));
        return;
    }
    match pending.kind {
        PendingPasskeyKind::Register { req, rp_id, .. } => {
            let answer = execute_register(app, &req);
            if matches!(answer, BrowserReply::PasskeysOk(_)) {
                app.push_toast(
                    ToastTone::Success,
                    "已创建通行密钥",
                    format!("站点：{rp_id}"),
                );
            }
            let _ = reply.send(answer);
        }
        PendingPasskeyKind::Get {
            req,
            rp_id,
            candidates,
            selected,
            ..
        } => {
            let chosen_id = candidates
                .get(selected)
                .or_else(|| candidates.first())
                .map(|c| c.id.as_str());
            let answer = execute_get(app, &req, chosen_id);
            if matches!(answer, BrowserReply::PasskeysOk(_)) {
                app.push_toast(
                    ToastTone::Success,
                    "通行密钥已授权",
                    format!("站点：{rp_id}"),
                );
            }
            let _ = reply.send(answer);
        }
    }
}

/// 取消待确认的 Passkey 请求（锁定或停止桥接时调用，防连接线程悬挂）。
pub fn cancel_pending(app: &mut KeyVaultApp) {
    if let Some(mut pending) = app.browser.pending_passkey.take()
        && let Some(reply) = pending.reply.take()
    {
        let _ = reply.send(BrowserReply::PasskeysErr("request canceled".to_owned()));
    }
}

/// 执行注册并持久化；保存失败回滚末尾新凭据。
fn execute_register(app: &mut KeyVaultApp, req: &PasskeysPayload) -> BrowserReply {
    let Some(vault) = app.vault.as_mut() else {
        return BrowserReply::PasskeysErr("Database not opened".to_owned());
    };
    match bridge::passkeys::register_into(&mut vault.passkeys, req) {
        Ok(resp) => match app.save_vault() {
            Ok(()) => BrowserReply::PasskeysOk(resp),
            Err(e) => {
                if let Some(vault) = app.vault.as_mut() {
                    vault.passkeys.pop();
                }
                BrowserReply::PasskeysErr(e.to_string())
            }
        },
        Err(err) => BrowserReply::PasskeysErr(err),
    }
}

/// 执行断言并持久化；保存失败精确回滚 `sign_count`。
fn execute_get(
    app: &mut KeyVaultApp,
    req: &PasskeysPayload,
    chosen_id: Option<&str>,
) -> BrowserReply {
    let Some(vault) = app.vault.as_mut() else {
        return BrowserReply::PasskeysErr("Database not opened".to_owned());
    };
    let prev_counts: Vec<(String, u32)> = vault
        .passkeys
        .iter()
        .map(|c| (c.id.clone(), c.sign_count))
        .collect();
    match bridge::passkeys::assert_with_credential(&mut vault.passkeys, req, chosen_id) {
        Ok(resp) => {
            let mutated = vault
                .passkeys
                .iter()
                .zip(prev_counts.iter())
                .find_map(|(cred, (prev_id, prev_count))| {
                    (cred.id == *prev_id && cred.sign_count != *prev_count)
                        .then(|| (cred.id.clone(), *prev_count))
                });
            match app.save_vault() {
                Ok(()) => BrowserReply::PasskeysOk(resp),
                Err(e) => {
                    if let Some((cred_id, old_count)) = mutated {
                        rollback_sign_count(app, &cred_id, old_count);
                    }
                    BrowserReply::PasskeysErr(e.to_string())
                }
            }
        }
        Err(err) => BrowserReply::PasskeysErr(err),
    }
}

fn rollback_sign_count(app: &mut KeyVaultApp, cred_id: &str, old_count: u32) {
    let Some(vault) = app.vault.as_mut() else {
        return;
    };
    if let Some(cred) = vault.passkeys.iter_mut().find(|c| c.id == cred_id) {
        cred.sign_count = old_count;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Tab;
    use keyvault_core::passkeys::generate;

    fn temp_app() -> (tempfile::TempDir, KeyVaultApp) {
        let dir = tempfile::tempdir().expect("tempdir");
        let vp = dir.path().join("v.kvlt");
        let mut app = KeyVaultApp::new(
            None,
            crate::config::AppConfig::default(),
            vp.with_file_name("config.toml"),
            vp,
        );
        app.try_create("主密码").expect("create vault");
        (dir, app)
    }

    fn get_payload(origin: &str, rp_id: Option<&str>) -> PasskeysPayload {
        PasskeysPayload {
            url: Some(origin.to_owned()),
            rp_id: rp_id.map(str::to_owned),
            challenge: Some("Y2hhbA==".to_owned()),
            ..PasskeysPayload::default()
        }
    }

    #[test]
    fn zero_match_replies_immediately_and_toasts() {
        let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
        let (tx, rx) = mpsc::channel();
        handle_get(&mut app, get_payload("https://google.com", None), tx);
        assert!(app.browser.pending_passkey.is_none());
        let reply = rx.try_recv().expect("应立即回复");
        match reply {
            BrowserReply::PasskeysErr(err) => assert_eq!(err, "no matching credential"),
            other => panic!("意外回复: {other:?}"),
        }
        assert!(
            app.toasts.iter().any(|t| t.title.contains("google.com")),
            "应弹出未找到通行密钥轻提示"
        );
    }

    #[test]
    fn multi_match_selects_second_and_cancel_returns_canceled() {
        let (_dir, mut app) = temp_app();
        let c1 = generate(PasskeyAlg::Es256, "example.com", "alice", "Alice", vec![1]).unwrap();
        let c2 = generate(PasskeyAlg::EdDsa, "example.com", "bob", "Bob", vec![2]).unwrap();
        let c2_id = c2.id.clone();
        let vault = app.vault.as_mut().unwrap();
        vault.passkeys.push(c1);
        vault.passkeys.push(c2);

        // 选择第 2 个凭据并批准
        let (tx, rx) = mpsc::channel();
        handle_get(&mut app, get_payload("https://example.com", Some("example.com")), tx);
        assert!(app.browser.pending_passkey.is_some());
        assert!(app.reopen_main);
        select_candidate(&mut app, 1);
        resolve_pending(&mut app, true);
        let reply = rx.try_recv().expect("应收到回复");
        assert!(matches!(reply, BrowserReply::PasskeysOk(_)));
        let vault = app.vault.as_ref().unwrap();
        assert_eq!(vault.passkeys[0].sign_count, 0);
        assert_eq!(vault.passkeys[1].id, c2_id);
        assert_eq!(vault.passkeys[1].sign_count, 1);

        // 取消返回 request canceled
        let (tx, rx) = mpsc::channel();
        handle_get(&mut app, get_payload("https://example.com", Some("example.com")), tx);
        resolve_pending(&mut app, false);
        match rx.try_recv().expect("应收到取消回复") {
            BrowserReply::PasskeysErr(err) => assert_eq!(err, "request canceled"),
            other => panic!("意外回复: {other:?}"),
        }
    }

    #[test]
    fn register_prevalidates_approves_and_lock_cancels() {
        let (_dir, mut app) = temp_app();
        let bad_req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            user_id: Some("!!!bad".to_owned()),
            ..PasskeysPayload::default()
        };
        let (tx, rx) = mpsc::channel();
        handle_register(&mut app, bad_req, tx);
        assert!(app.browser.pending_passkey.is_none());
        assert!(matches!(rx.try_recv(), Ok(BrowserReply::PasskeysErr(_))));

        let reg_req = PasskeysPayload {
            url: Some("https://example.com".to_owned()),
            rp_id: Some("example.com".to_owned()),
            user_name: Some("carol".to_owned()),
            challenge: Some("cmVnLWNoYWw=".to_owned()),
            ..PasskeysPayload::default()
        };
        let (tx, rx) = mpsc::channel();
        handle_register(&mut app, reg_req.clone(), tx);
        assert!(app.browser.pending_passkey.is_some());
        resolve_pending(&mut app, true);
        assert!(matches!(rx.try_recv(), Ok(BrowserReply::PasskeysOk(_))));
        assert_eq!(app.vault.as_ref().unwrap().passkeys.len(), 1);

        // lock_now 取消待审批 Passkey
        let (tx, rx) = mpsc::channel();
        handle_register(&mut app, reg_req, tx);
        assert!(app.browser.pending_passkey.is_some());
        app.lock_now();
        assert!(app.browser.pending_passkey.is_none());
        match rx.try_recv().expect("锁定应取消待确认请求") {
            BrowserReply::PasskeysErr(err) => assert_eq!(err, "request canceled"),
            other => panic!("意外回复: {other:?}"),
        }
    }
}

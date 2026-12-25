//! 详情面板 Passkeys 区块（Wave 7 Track A）：展示与当前条目 URL 域名匹配的
//! WebAuthn 软件凭据（`rp_id` / 用户名 / 算法 / 签名计数 + 删除）。
//!
//! 匹配语义复用 `core::passkeys::rp_id_matches(rp_id, origin)`：凭据的
//! `rp_id` 须等于条目 URL 的 host 或为其可注册父域（https 安全上下文；
//! http 仅回环放行），与浏览器桥接注册 / 断言的 RP ID 门禁完全一致。
//!
//! 铁律：
//! - `detail.rs::render` 的卡片闭包内每帧调用（选中条目 URL 非空时）；
//! - URL 为空或无匹配凭据 → 整块不渲染；
//! - 删除走「闭包外统一派发」：循环内只收集待删 credential id；
//! - 循环交互控件包 `ui.key(credential id)`。

use cpui::{IconName, Tone, Ui};

use keyvault_core::model::Vault;
use keyvault_core::passkeys::{PasskeyAlg, PasskeyCredential};

use crate::app::KeyVaultApp;

/// label 列宽（与 `detail.rs` 的 `LABEL_W` 约定一致）。
const LABEL_W: f32 = 84.0;

/// 一条 Passkey 的只读渲染快照（循环内不借用保险库）。
struct PasskeyView {
    /// credential id（删除依据 + `ui.key` 稳定 ID）。
    id: String,
    /// RP ID（注册域名）。
    rp_id: String,
    /// 用户名。
    user_name: String,
    /// 算法中文名。
    alg: &'static str,
    /// 签名计数。
    sign_count: u32,
}

/// Passkeys 区块渲染（`detail.rs` 卡片闭包内每帧调用）。
pub(super) fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>, url: &str) {
    // URL 为空 / 保险库不可用 → 整块不渲染。
    if url.trim().is_empty() {
        return;
    }
    let Some(vault) = app.vault.as_ref() else {
        return;
    };
    let matched = matching_passkeys(vault, url);
    if matched.is_empty() {
        return;
    }

    let mut pending_delete: Vec<String> = Vec::new();

    // 标题行：区块名 + 匹配计数。
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text("Passkeys").text_sm().muted().w(LABEL_W);
        ui.text(format!("{} 个匹配本站域名的凭据", matched.len()))
            .text_sm()
            .muted()
            .w_fill();
    });

    // 凭据行：RP 徽章 + 用户名 + 算法 + 签名计数 + 删除。
    for cred in &matched {
        ui.key(&cred.id, |ui| {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.badge(&cred.rp_id).tone(Tone::Neutral);
                ui.text(&cred.user_name).text_sm().mono().truncate().w_fill();
                ui.badge(cred.alg).tone(Tone::Neutral);
                ui.text(format!("签名 {}", cred.sign_count))
                    .text_sm()
                    .muted();
                if ui
                    .button("")
                    .danger()
                    .small()
                    .icon_only()
                    .icon(IconName::Trash)
                    .tooltip("删除该 Passkey")
                    .clicked()
                {
                    pending_delete.push(cred.id.clone());
                }
            });
        });
    }

    // ===== 闭包外统一派发删除 =====
    for id in pending_delete {
        delete_passkey(app, &id);
    }
}

/// 收集 `rp_id` 与条目 URL 匹配的凭据快照（顺序与 `vault.passkeys` 一致）。
fn matching_passkeys(vault: &Vault, url: &str) -> Vec<PasskeyView> {
    vault
        .passkeys
        .iter()
        .filter(|cred| keyvault_core::passkeys::rp_id_matches(&cred.rp_id, url))
        .map(|cred: &PasskeyCredential| PasskeyView {
            id: cred.id.clone(),
            rp_id: cred.rp_id.clone(),
            user_name: cred.user_name.clone(),
            alg: alg_label(&cred.alg),
            sign_count: cred.sign_count,
        })
        .collect()
}

/// 算法中文名（COSE alg 注释）。
fn alg_label(alg: &PasskeyAlg) -> &'static str {
    match alg {
        PasskeyAlg::Es256 => "ES256",
        PasskeyAlg::EdDsa => "EdDSA",
    }
}

/// 删除一条 Passkey 并保存保险库（失败仅 Toast，不中断渲染）。
fn delete_passkey(app: &mut KeyVaultApp, cred_id: &str) {
    let removed = app
        .vault
        .as_mut()
        .map(|vault| {
            let before = vault.passkeys.len();
            vault.passkeys.retain(|c| c.id != cred_id);
            before != vault.passkeys.len()
        })
        .unwrap_or(false);
    if !removed {
        return; // 已不存在（重复点击 / 并发删除防御）。
    }
    match app.save_vault() {
        Ok(()) => app.toast_ok("Passkey 已删除", "该站点的 WebAuthn 凭据已移除"),
        Err(e) => app.toast_err("保存失败", e.to_string()),
    }
}

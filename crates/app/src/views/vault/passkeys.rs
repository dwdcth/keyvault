//! 详情面板 Passkeys 区块（Wave 7 Track A）：展示与当前条目 URL 域名匹配的
//! WebAuthn 软件凭据（`rp_id` / 用户名 / 算法 / 签名计数 + 删除）。
//!
//! 匹配语义复用 `core::passkeys::rp_id_matches(rp_id, origin)`：凭据的
//! `rp_id` 须等于条目 URL 的 host 或为其可注册父域（https 安全上下文；
//! http 仅回环放行），与浏览器桥接注册 / 断言的 RP ID 门禁完全一致。
//! Wave 8：次要 `urls` 同样参与匹配（此前只看主 URL）；删除走二次确认。
//!
//! 铁律：
//! - `detail.rs::render` 的卡片闭包内每帧调用（选中条目 URL 非空时）；
//! - URL 全空或无匹配凭据 → 整块不渲染；
//! - 删除走确认弹窗：循环内只收集待删 credential id，确认后统一派发；
//! - 循环交互控件包 `ui.key(credential id)`。

use cpui::{IconName, Tone, Ui};

use keyvault_core::model::Vault;
use keyvault_core::passkeys::{PasskeyAlg, PasskeyCredential};

use crate::app::KeyVaultApp;

/// label 列宽（与 `detail.rs` 的 `LABEL_W` 约定一致）。
const LABEL_W: f32 = 84.0;

/// 删除确认弹窗 key。
const CONFIRM_DIALOG: &str = "passkey_delete_confirm";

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

/// Passkeys 区块渲染（`detail.rs` 卡片闭包内每帧调用；urls = 主 + 次要全集）。
pub(super) fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>, urls: &[String]) {
    // URL 全空 / 保险库不可用 → 整块不渲染。
    let urls: Vec<&str> = urls.iter().map(|u| u.trim()).filter(|u| !u.is_empty()).collect();
    if urls.is_empty() {
        return;
    }
    let Some(vault) = app.vault.as_ref() else {
        return;
    };
    let matched = matching_passkeys(vault, &urls);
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

    // 凭据行：RP 徽章 + 用户名 + 算法 + 签名计数 + 删除（经确认弹窗）。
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

    // ===== 删除二次确认（Wave 8：凭据删除不可恢复）=====
    let mut confirm_target: Option<String> =
        ui.local_mut("passkey_confirm_local", Option::default, |s| s.clone());
    if let Some(id) = pending_delete.first() {
        confirm_target = Some(id.clone());
    }
    if confirm_target.is_some() && !ui.is_dialog_open(CONFIRM_DIALOG) {
        ui.open_dialog(CONFIRM_DIALOG);
    }
    let mut confirmed = false;
    let mut cancelled = false;
    ui.dialog(CONFIRM_DIALOG).title("删除 Passkey").children(|ui| {
        let danger = ui.theme().danger;
        ui.text("删除后该站点的 WebAuthn 登录将不可用，需要重新注册。")
            .text_color(danger);
        ui.row().gap(8).children(|ui| {
            if ui.button("确认删除").danger().icon(IconName::Trash).clicked() {
                confirmed = true;
            }
            if ui.button("取消").outline().clicked() {
                cancelled = true;
            }
        });
    });
    if cancelled {
        confirm_target = None;
        ui.close_dialog(CONFIRM_DIALOG);
    }
    if confirmed {
        let target = confirm_target.take();
        if ui.is_dialog_open(CONFIRM_DIALOG) {
            ui.close_dialog(CONFIRM_DIALOG);
        }
        if let Some(id) = target {
            delete_passkey(app, &id);
        }
    }
    if ui.dialog_dismissed(CONFIRM_DIALOG) {
        confirm_target = None;
    }
    ui.local_mut("passkey_confirm_local", Option::default, |s| *s = confirm_target);
}

/// 收集 `rp_id` 与任一 URL 匹配的凭据快照（顺序与 `vault.passkeys` 一致）。
fn matching_passkeys(vault: &Vault, urls: &[&str]) -> Vec<PasskeyView> {
    vault
        .passkeys
        .iter()
        .filter(|cred| urls.iter().any(|u| keyvault_core::passkeys::rp_id_matches(&cred.rp_id, u)))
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

/// 删除一条 Passkey、记录墓碑防 Bitwarden 同步复活，并保存保险库（失败仅 Toast）。
fn delete_passkey(app: &mut KeyVaultApp, cred_id: &str) {
    let removed = app
        .vault
        .as_mut()
        .map(|vault| {
            let before = vault.passkeys.len();
            vault.passkeys.retain(|c| c.id != cred_id);
            let did_remove = before != vault.passkeys.len();
            if did_remove {
                vault
                    .sync_state
                    .deleted_passkey_ids
                    .insert(cred_id.to_owned());
            }
            did_remove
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

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::Vault;

    /// 次要 URL 上的 RP ID 也参与匹配（Wave 8 P1）。
    #[test]
    fn matching_passkeys_covers_secondary_urls() {
        use keyvault_core::model::SecretString;
        let mut vault = Vault::default();
        let cred = PasskeyCredential {
            id: "c1".to_owned(),
            raw_id: Vec::new(),
            rp_id: "gitlab.example.com".to_owned(),
            user_name: "banshan".to_owned(),
            user_display_name: String::new(),
            user_id: vec![1],
            alg: PasskeyAlg::Es256,
            private_key: SecretString::new("x"),
            cose_public_key: vec![],
            sign_count: 3,
            created_at: chrono::Utc::now(),
        };
        vault.passkeys.push(cred);
        let urls = ["https://example.com".to_owned(), "https://gitlab.example.com/login".to_owned()];
        let refs: Vec<&str> = urls.iter().map(|s| s.as_str()).collect();
        let matched = matching_passkeys(&vault, &refs);
        assert_eq!(matched.len(), 1, "次要 URL 域名命中也须列出凭据");
        // 只给不相关的 URL → 无匹配。
        let none = ["https://other.net".to_owned()];
        let refs: Vec<&str> = none.iter().map(|s| s.as_str()).collect();
        assert!(matching_passkeys(&vault, &refs).is_empty());
    }

    #[test]
    fn delete_passkey_records_tombstone() {
        use crate::app::Tab;
        use keyvault_core::model::SecretString;
        let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
        let cred = PasskeyCredential {
            id: "pk-del-1".to_owned(),
            raw_id: Vec::new(),
            rp_id: "example.com".to_owned(),
            user_name: "alice".to_owned(),
            user_display_name: String::new(),
            user_id: vec![1],
            alg: PasskeyAlg::Es256,
            private_key: SecretString::new("x"),
            cose_public_key: vec![],
            sign_count: 0,
            created_at: chrono::Utc::now(),
        };
        app.vault.as_mut().expect("vault").passkeys.push(cred);

        delete_passkey(&mut app, "missing-id");
        assert!(
            app.vault
                .as_ref()
                .expect("vault")
                .sync_state
                .deleted_passkey_ids
                .is_empty()
        );

        delete_passkey(&mut app, "pk-del-1");
        let vault = app.vault.as_ref().expect("vault");
        assert!(vault.passkeys.is_empty());
        assert!(vault.sync_state.deleted_passkey_ids.contains("pk-del-1"));
    }
}

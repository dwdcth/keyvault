//! 设置页「加密算法与抗量子工具」面板（Wave 9）：
//! - 卡 1：当前保险库对称算法（XChaCha20-Poly1305 / AES-256-GCM）与 Argon2id KDF 档位重加密；
//! - 卡 2：纯 Rust 后量子密码工具（FIPS 205 SLH-DSA / FIPS 204 ML-DSA-87 / FIPS 203 ML-KEM-1024）。
//!
//! 耗时运算在后台线程执行，结果经 [`CRYPTO_OUTCOMES`] 回传并由 `app.bus` 唤醒重绘。
//! [`clear_on_lock`] 推进代际并丢弃在途结果；下帧同步零化私钥 / 口令 / 共享密钥草稿。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use cpui::{IconName, Style, Tone, Ui};
use keyvault_core::crypto::{kdf_tier_name, kdf_tier_params, KdfParams, MasterKey, VaultCipher};
use keyvault_core::model::SecretString;
use keyvault_core::pqc::{self, PqcKeyPair};
use keyvault_core::store::VaultFile;
use zeroize::{Zeroize, Zeroizing};

use crate::app::KeyVaultApp;
use crate::bus::{AppMsg, UiBus};
use crate::i18n::{is_en, tr};
use crate::theme::card_style;

const LOCAL_KEY: &str = "settings_crypto_local";
const LABEL_W: f32 = 156.0;
const PREVIEW_MAX_CHARS: usize = 512;

static CRYPTO_OUTCOMES: Mutex<Vec<CryptoOutcome>> = Mutex::new(Vec::new());
static LOCK_GEN: AtomicU64 = AtomicU64::new(0);

/// 锁定清理钩子（建议由 `app_security::lock_now` 调用）。
pub fn clear_on_lock() {
    LOCK_GEN.fetch_add(1, Ordering::AcqRel);
    CRYPTO_OUTCOMES.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn push_outcome(generation: u64, outcome: CryptoOutcome) {
    if LOCK_GEN.load(Ordering::Acquire) == generation {
        CRYPTO_OUTCOMES.lock().unwrap_or_else(|e| e.into_inner()).push(outcome);
    }
}

fn spawn_job(bus: Option<UiBus>, lock_gen: u64, job: impl FnOnce() -> CryptoOutcome + Send + 'static) {
    std::thread::spawn(move || {
        push_outcome(lock_gen, job());
        if let Some(b) = bus {
            // 仅作 Waker 重绘唤醒，无额外状态副作用。
            b.send(AppMsg::BiometricCacheUpdated);
        }
    });
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum PqcTab {
    #[default]
    SlhDsa,
    MlDsa87,
    MlKem1024,
}

enum CryptoOutcome {
    Rekeyed { epoch: u64, result: Result<(VaultFile, MasterKey), String> },
    Keygen { tab: PqcTab, result: Result<PqcKeyPair, String> },
    Signed { tab: PqcTab, result: Result<String, String> },
    Verified { tab: PqcTab, result: Result<bool, String> },
    Encapsulated(Result<(String, SecretString), String>),
    Decapsulated(Result<SecretString, String>),
}

#[derive(Clone, Default)]
struct SignState {
    kp: Option<PqcKeyPair>, reveal_sk: bool,
    sign_sk: Zeroizing<String>, sign_msg: String, signature: String,
    verify_pk: String, verify_msg: String, verify_sig: String, verify_ok: Option<bool>,
}

impl SignState {
    fn wipe(&mut self) {
        self.kp = None; self.reveal_sk = false; self.verify_ok = None;
        self.sign_sk.zeroize(); self.sign_msg.zeroize(); self.signature.clear();
        self.verify_msg.zeroize(); self.verify_sig.clear();
    }
}

#[derive(Clone, Default)]
struct KemState {
    kp: Option<PqcKeyPair>, reveal_sk: bool,
    encap_pk: String, encap_ct: String, encap_ss: Option<SecretString>, reveal_encap_ss: bool,
    decap_sk: Zeroizing<String>, decap_ct: String, decap_ss: Option<SecretString>, reveal_decap_ss: bool,
}

impl KemState {
    fn wipe(&mut self) {
        self.kp = None; self.reveal_sk = false;
        self.encap_ct.clear(); self.encap_ss = None; self.reveal_encap_ss = false;
        self.decap_sk.zeroize(); self.decap_ct.clear(); self.decap_ss = None; self.reveal_decap_ss = false;
    }
}

#[derive(Clone, Default)]
struct CryptoState {
    epoch: u64, lock_gen: u64, busy: bool, inited: bool,
    cipher_id: String, kdf_tier: String, rekey_pw: Zeroizing<String>,
    tab: PqcTab, slh: SignState, mldsa: SignState, mlkem: KemState,
}

fn wipe_on_epoch(st: &mut CryptoState, epoch: u64) {
    let lock_gen = LOCK_GEN.load(Ordering::Acquire);
    if st.epoch == epoch && st.lock_gen == lock_gen { return; }
    st.epoch = epoch;
    st.lock_gen = lock_gen;
    st.busy = false;
    st.inited = false;
    st.rekey_pw.zeroize();
    st.slh.wipe();
    st.mldsa.wipe();
    st.mlkem.wipe();
}

fn cipher_id(c: VaultCipher) -> &'static str {
    if c == VaultCipher::Aes256Gcm { "aes256gcm" } else { "xchacha20" }
}

fn parse_cipher(id: &str) -> VaultCipher {
    if id == "aes256gcm" { VaultCipher::Aes256Gcm } else { VaultCipher::XChaCha20Poly1305 }
}

fn kdf_tier_id(kdf: &KdfParams) -> &'static str {
    match kdf_tier_name(kdf) {
        "增强（128 MiB）" => "strong",
        "极高（256 MiB）" => "paranoid",
        _ => "standard",
    }
}

fn drain_outcomes(app: &mut KeyVaultApp, st: &mut CryptoState) {
    let outcomes = std::mem::take(&mut *CRYPTO_OUTCOMES.lock().unwrap_or_else(|e| e.into_inner()));
    for outcome in outcomes {
        st.busy = false;
        match outcome {
            CryptoOutcome::Rekeyed { epoch, result } => {
                if epoch != app.lock_epoch || app.locked { continue; }
                match result {
                    Ok((mut vf, key)) if vf.path == app.vault_path => {
                        let desc = format!("{} · {}", tr(vf.cipher.display_name()), tr(kdf_tier_name(&vf.kdf)));
                        vf.drop_ciphertext();
                        app.vault_file = Some(vf);
                        app.cached_master_key = Some(key);
                        app.toast_ok(tr("保险库已重新加密"), desc);
                    }
                    Ok(_) => {}
                    Err(e) => app.toast_err(tr("重新加密失败"), e),
                }
            }
            CryptoOutcome::Keygen { tab, result: Ok(kp) } => {
                match tab {
                    PqcTab::SlhDsa => { st.slh.kp = Some(kp); st.slh.reveal_sk = false; }
                    PqcTab::MlDsa87 => { st.mldsa.kp = Some(kp); st.mldsa.reveal_sk = false; }
                    PqcTab::MlKem1024 => { st.mlkem.kp = Some(kp); st.mlkem.reveal_sk = false; }
                }
                app.toast_ok(tr("PQC 密钥对已生成"), tr("私钥默认遮蔽，仅驻留当前会话内存"));
            }
            CryptoOutcome::Keygen { result: Err(e), .. } => app.toast_err(tr("PQC 密钥生成失败"), e),
            CryptoOutcome::Signed { tab, result: Ok(sig) } => {
                if tab == PqcTab::SlhDsa { st.slh.signature = sig; } else { st.mldsa.signature = sig; }
                app.toast_ok(tr("签名完成"), tr("已生成 Base64 编码后量子签名"));
            }
            CryptoOutcome::Signed { result: Err(e), .. } => app.toast_err(tr("PQC 签名失败"), e),
            CryptoOutcome::Verified { tab, result: Ok(ok) } => {
                if tab == PqcTab::SlhDsa { st.slh.verify_ok = Some(ok); } else { st.mldsa.verify_ok = Some(ok); }
                if ok { app.toast_ok(tr("验签通过"), tr("签名与公钥、原文一致")); }
                else { app.toast_err(tr("验签未通过"), tr("签名或原文不匹配")); }
            }
            CryptoOutcome::Verified { result: Err(e), .. } => app.toast_err(tr("PQC 验签失败"), e),
            CryptoOutcome::Encapsulated(Ok((ct, ss))) => {
                st.mlkem.encap_ct = ct;
                st.mlkem.encap_ss = Some(ss);
                st.mlkem.reveal_encap_ss = false;
                app.toast_ok(tr("封装完成"), tr("共享密钥已默认遮蔽"));
            }
            CryptoOutcome::Encapsulated(Err(e)) => app.toast_err(tr("ML-KEM 封装失败"), e),
            CryptoOutcome::Decapsulated(Ok(ss)) => {
                st.mlkem.decap_ss = Some(ss);
                st.mlkem.reveal_decap_ss = false;
                app.toast_ok(tr("解封装完成"), tr("已恢复共享密钥（隐式拒绝语义）"));
            }
            CryptoOutcome::Decapsulated(Err(e)) => app.toast_err(tr("ML-KEM 解封装失败"), e),
        }
    }
}

/// 渲染「加密算法与抗量子工具」双卡片（`settings_dev.rs` 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut st: CryptoState = ui.local_mut(LOCAL_KEY, CryptoState::default, |s| s.clone());
    wipe_on_epoch(&mut st, app.lock_epoch);
    drain_outcomes(app, &mut st);
    if st.cipher_id.is_empty() { st.cipher_id = "xchacha20".to_owned(); }
    if st.kdf_tier.is_empty() { st.kdf_tier = "standard".to_owned(); }
    if !st.inited && let Some(vf) = app.vault_file.as_ref() {
        st.inited = true;
        st.cipher_id = cipher_id(vf.cipher).to_owned();
        st.kdf_tier = kdf_tier_id(&vf.kdf).to_owned();
    }
    render_vault_crypto_card(app, ui, &mut st);
    render_pqc_card(app, ui, &mut st);
    ui.local_mut(LOCAL_KEY, CryptoState::default, |s| *s = st);
}

fn render_vault_crypto_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut CryptoState) {
    let t = ui.theme();
    let card = card_style(&t);
    let current = app.vault_file.as_ref().map(|vf| (vf.version, vf.cipher.display_name(), kdf_tier_name(&vf.kdf), vf.kdf));
    let has_vault = app.vault_file.is_some() && app.vault.is_some();
    let mut want_rekey = false;

    ui.container(card).children(|ui| {
        ui.heading(tr("保险库加密算法与 KDF 档位（零椭圆曲线）"));
        if let Some((ver, c_name, tier, kdf)) = current {
            row_field(ui, tr("当前算法"), false, |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.badge(format!("KVLT v{ver}")).success();
                    ui.text(tr(c_name)).text_sm().w_fill();
                });
            });
            row_field(ui, tr("当前 Argon2id"), false, |ui| {
                ui.text(format!("{} · {} MiB / t={} / p={}", tr(tier), kdf.m_kib / 1024, kdf.t_cost, kdf.p_cost)).text_sm().mono().muted();
            });
        } else {
            row_field(ui, tr("当前保险库"), false, |ui| { ui.badge(tr("未打开本地保险库文件")).tone(Tone::Neutral); });
        }
        let cipher_opts = [
            ("xchacha20".to_owned(), tr(VaultCipher::XChaCha20Poly1305.display_name())),
            ("aes256gcm".to_owned(), tr(VaultCipher::Aes256Gcm.display_name())),
        ];
        row_field(ui, tr("目标加密算法"), false, |ui| { ui.select(&mut st.cipher_id, &cipher_opts).w_fill(); });
        let kdf_opts = [
            ("standard".to_owned(), tr("标准 64 MiB（t=3, p=4）")),
            ("strong".to_owned(), tr("增强 128 MiB（t=4, p=4）")),
            ("paranoid".to_owned(), tr("偏执 256 MiB（t=4, p=4）")),
        ];
        row_field(ui, tr("目标 KDF 档位"), false, |ui| { ui.select(&mut st.kdf_tier, &kdf_opts).w_fill(); });
        row_field(ui, tr("确认当前主密码"), false, |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let submitted = ui.text_input(&mut st.rekey_pw).password().revealable()
                    .placeholder(tr("输入当前主密码以确认重新加密")).w_fill().response().submitted();
                let disabled = st.busy || !has_vault || st.rekey_pw.is_empty();
                if ui.button(tr("重新加密当前保险库")).primary().small().icon(IconName::ShieldCheck).disabled(disabled).clicked()
                    || (submitted && !disabled)
                {
                    want_rekey = true;
                }
            });
        });
        if st.busy {
            ui.row().gap(8).items_center().children(|ui| { ui.spinner(); ui.text(tr("后台密码运算中…")).text_sm().muted(); });
        }
        ui.text(tr(".kvlt 从一开始就不使用椭圆曲线；浏览器桥接（X25519）与 Passkeys/Bitwarden（ES256/EdDSA）受外部协议强制约束，无法单方面替换。"))
            .text_sm().muted();
    });

    if want_rekey && !st.busy {
        let (Some(old_vf), Some(vault)) = (app.vault_file.clone(), app.vault.clone()) else { return; };
        let pw = Zeroizing::new(std::mem::take(&mut *st.rekey_pw));
        let (cipher, kdf, epoch, lock_gen) = (parse_cipher(&st.cipher_id), kdf_tier_params(&st.kdf_tier), app.lock_epoch, LOCK_GEN.load(Ordering::Acquire));
        st.busy = true;
        spawn_job(app.bus.clone(), lock_gen, move || {
            let result = old_vf.unlock(&pw).and_then(|_| old_vf.rekey_with_options(&vault, &pw, cipher, kdf)).map_err(|e| e.to_string());
            CryptoOutcome::Rekeyed { epoch, result }
        });
    }
}

fn render_pqc_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut CryptoState) {
    let t = ui.theme();
    let card = card_style(&t);
    let (bus, lock_gen, busy) = (app.bus.clone(), LOCK_GEN.load(Ordering::Acquire), st.busy);
    ui.container(card).children(|ui| {
        ui.heading(tr("抗量子密码工具（FIPS 203 / 204 / 205 · 纯 Rust）"));
        ui.segmented(&mut st.tab).children(|g| {
            g.item(PqcTab::SlhDsa, tr("SLH-DSA（纯哈希最保守）"));
            g.item(PqcTab::MlDsa87, tr("ML-DSA-87（CNSA 2.0 签名）"));
            g.item(PqcTab::MlKem1024, tr("ML-KEM-1024（密钥封装）"));
        });
        if busy {
            ui.row().gap(8).items_center().children(|ui| { ui.spinner(); ui.text(tr("后台运算中…")).text_sm().muted(); });
        }
        match st.tab {
            PqcTab::SlhDsa => render_sign_tab(app, ui, &mut st.slh, PqcTab::SlhDsa, busy, &mut st.busy, bus, lock_gen),
            PqcTab::MlDsa87 => render_sign_tab(app, ui, &mut st.mldsa, PqcTab::MlDsa87, busy, &mut st.busy, bus, lock_gen),
            PqcTab::MlKem1024 => render_kem_tab(app, ui, &mut st.mlkem, busy, &mut st.busy, bus, lock_gen),
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_sign_tab(
    app: &mut KeyVaultApp, ui: &mut Ui<'_>, s: &mut SignState, tab: PqcTab,
    busy: bool, set_busy: &mut bool, bus: Option<UiBus>, lock_gen: u64,
) {
    let is_slh = tab == PqcTab::SlhDsa;
    let label = if is_slh { "SLH-DSA-SHAKE-128f" } else { "ML-DSA-87" };
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w_fill();
        if ui.button(tr("生成密钥对")).primary().small().icon(IconName::Plus).disabled(busy).clicked() {
            *set_busy = true;
            spawn_job(bus.clone(), lock_gen, move || CryptoOutcome::Keygen {
                tab, result: (if is_slh { pqc::slh_dsa_keygen() } else { pqc::ml_dsa_87_keygen() }).map_err(|e| e.to_string()),
            });
        }
    });
    if render_keypair(app, ui, s.kp.as_ref(), &mut s.reveal_sk, label) && let Some(kp) = s.kp.as_ref() {
        s.verify_pk = kp.public_key_b64.clone();
        *s.sign_sk = kp.secret_key_b64.as_str().to_owned();
    }
    row_field(ui, tr("签名私钥 (Base64)"), true, |ui| { ui.textarea(&mut s.sign_sk).h(60).w_fill().mono(); });
    row_field(ui, tr("待签消息"), true, |ui| { ui.textarea(&mut s.sign_msg).h(52).w_fill().mono(); });
    if ui.button(tr("签名")).primary().small().icon(IconName::Edit).disabled(busy || s.sign_sk.trim().is_empty()).clicked() {
        let (sk, msg) = (Zeroizing::new(s.sign_sk.trim().to_owned()), s.sign_msg.as_bytes().to_vec());
        *set_busy = true;
        spawn_job(bus.clone(), lock_gen, move || CryptoOutcome::Signed {
            tab, result: (if is_slh { pqc::slh_dsa_sign(&sk, &msg) } else { pqc::ml_dsa_87_sign(&sk, &msg) }).map_err(|e| e.to_string()),
        });
    }
    if !s.signature.is_empty() { copy_output(app, ui, tr("签名结果"), &s.signature, tr("PQC 签名")); }
    row_field(ui, tr("验签公钥 (Base64)"), true, |ui| { ui.textarea(&mut s.verify_pk).h(52).w_fill().mono(); });
    row_field(ui, tr("原文"), true, |ui| { ui.textarea(&mut s.verify_msg).h(52).w_fill().mono(); });
    row_field(ui, tr("签名 (Base64)"), true, |ui| { ui.textarea(&mut s.verify_sig).h(60).w_fill().mono(); });
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        if ui.button(tr("验证签名")).primary().small().icon(IconName::ShieldCheck)
            .disabled(busy || s.verify_pk.trim().is_empty() || s.verify_sig.trim().is_empty()).clicked()
        {
            let (pk, sig, msg) = (s.verify_pk.trim().to_owned(), s.verify_sig.trim().to_owned(), s.verify_msg.as_bytes().to_vec());
            *set_busy = true;
            spawn_job(bus, lock_gen, move || CryptoOutcome::Verified {
                tab, result: (if is_slh { pqc::slh_dsa_verify(&pk, &msg, &sig) } else { pqc::ml_dsa_87_verify(&pk, &msg, &sig) }).map_err(|e| e.to_string()),
            });
        }
        match s.verify_ok {
            Some(true) => { ui.badge(tr("验签通过")).success(); }
            Some(false) => { ui.badge(tr("验签失败")).danger(); }
            None => { ui.badge(tr("尚未验证")).tone(Tone::Neutral); }
        }
    });
}

fn render_kem_tab(
    app: &mut KeyVaultApp, ui: &mut Ui<'_>, k: &mut KemState,
    busy: bool, set_busy: &mut bool, bus: Option<UiBus>, lock_gen: u64,
) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("ML-KEM-1024（FIPS 203 · 隐式拒绝）")).text_sm().muted().w_fill();
        if ui.button(tr("生成密钥对")).primary().small().icon(IconName::Plus).disabled(busy).clicked() {
            *set_busy = true;
            spawn_job(bus.clone(), lock_gen, || CryptoOutcome::Keygen { tab: PqcTab::MlKem1024, result: pqc::ml_kem_1024_keygen().map_err(|e| e.to_string()) });
        }
    });
    if render_keypair(app, ui, k.kp.as_ref(), &mut k.reveal_sk, "ML-KEM-1024") && let Some(kp) = k.kp.as_ref() {
        k.encap_pk = kp.public_key_b64.clone();
        *k.decap_sk = kp.secret_key_b64.as_str().to_owned();
    }
    row_field(ui, tr("封装公钥 (Base64)"), true, |ui| { ui.textarea(&mut k.encap_pk).h(52).w_fill().mono(); });
    if ui.button(tr("封装生成共享密钥")).primary().small().icon(IconName::Lock).disabled(busy || k.encap_pk.trim().is_empty()).clicked() {
        let pk = k.encap_pk.trim().to_owned();
        *set_busy = true;
        spawn_job(bus.clone(), lock_gen, move || CryptoOutcome::Encapsulated(pqc::ml_kem_1024_encapsulate(&pk).map_err(|e| e.to_string())));
    }
    if !k.encap_ct.is_empty() { copy_output(app, ui, tr("密文 (CT)"), &k.encap_ct, tr("ML-KEM 密文")); }
    if let Some(ss) = k.encap_ss.as_ref() { secret_output(app, ui, tr("封装共享密钥"), ss.as_str(), &mut k.reveal_encap_ss, tr("ML-KEM 共享密钥")); }
    row_field(ui, tr("解封装私钥种子"), true, |ui| { ui.textarea(&mut k.decap_sk).h(52).w_fill().mono(); });
    row_field(ui, tr("密文 (Base64)"), true, |ui| { ui.textarea(&mut k.decap_ct).h(52).w_fill().mono(); });
    if ui.button(tr("解封装恢复共享密钥")).primary().small().icon(IconName::Key)
        .disabled(busy || k.decap_sk.trim().is_empty() || k.decap_ct.trim().is_empty()).clicked()
    {
        let (dk, ct) = (Zeroizing::new(k.decap_sk.trim().to_owned()), k.decap_ct.trim().to_owned());
        *set_busy = true;
        spawn_job(bus, lock_gen, move || CryptoOutcome::Decapsulated(pqc::ml_kem_1024_decapsulate(&dk, &ct).map_err(|e| e.to_string())));
    }
    if let Some(ss) = k.decap_ss.as_ref() { secret_output(app, ui, tr("解封装共享密钥"), ss.as_str(), &mut k.reveal_decap_ss, tr("ML-KEM 共享密钥")); }
}

fn render_keypair(app: &mut KeyVaultApp, ui: &mut Ui<'_>, kp: Option<&PqcKeyPair>, reveal_sk: &mut bool, label: &str) -> bool {
    let Some(kp) = kp else { return false; };
    let mut do_fill = false;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("公钥指纹")).text_sm().muted().w(LABEL_W);
        ui.text(&kp.fingerprint).text_sm().mono().truncate().w_fill();
        if ui.button(tr("复制指纹")).ghost().small().icon(IconName::Copy).clicked() { app.copy_secret(&kp.fingerprint, label); }
        if ui.button(tr("填入下方")).outline().small().clicked() { do_fill = true; }
    });
    copy_output(app, ui, tr("公钥 (Base64)"), &kp.public_key_b64, label);
    secret_output(app, ui, tr("私钥 / 种子"), kp.secret_key_b64.as_str(), reveal_sk, label);
    do_fill
}

fn copy_output(app: &mut KeyVaultApp, ui: &mut Ui<'_>, title: &str, text: &str, copy_label: &str) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(if is_en() { format!("{title} ({} bytes)", text.len()) } else { format!("{title}（{} 字节）", text.len()) }).text_sm().muted().w_fill();
        if ui.button(tr("复制")).ghost().small().icon(IconName::Copy).clicked() {
            if crate::platform::copy_text(text) { app.toast_ok(tr("已复制"), copy_label); }
            else { app.toast_err(tr("复制失败"), tr("剪贴板不可用")); }
        }
    });
    let shown = if text.chars().count() > PREVIEW_MAX_CHARS {
        let head = text.chars().take(PREVIEW_MAX_CHARS).collect::<String>();
        if is_en() {
            format!("{head}… (truncated, {} chars total; click Copy)", text.len())
        } else {
            format!("{head}…（已截断，共 {} 字符，请点击复制）", text.len())
        }
    } else { text.to_owned() };
    mono_box(ui, &shown);
}

fn secret_output(app: &mut KeyVaultApp, ui: &mut Ui<'_>, title: &str, secret: &str, reveal: &mut bool, label: &str) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(title).text_sm().muted().w(LABEL_W);
        ui.text(tr(if *reveal { "明文显示中" } else { "已遮蔽" })).text_sm().muted().w_fill();
        if ui.button("").ghost().small().icon_only().icon(if *reveal { IconName::EyeOff } else { IconName::Eye })
            .tooltip(tr(if *reveal { "隐藏" } else { "显示" })).clicked() { *reveal = !*reveal; }
        if ui.button(tr("复制")).ghost().small().icon(IconName::Copy).clicked() { app.copy_secret(secret, label); }
    });
    if *reveal { mono_box(ui, secret); }
}

fn mono_box(ui: &mut Ui<'_>, text: &str) {
    let t = ui.theme();
    let style = Style::column().w_fill().p(8).bg(t.muted).border(1, t.border).rounded(t.radius_sm);
    ui.container(style).children(|ui| { ui.text(text).text_sm().mono().w_fill().selectable(); });
}

fn row_field(ui: &mut Ui<'_>, label: &str, top: bool, control: impl FnOnce(&mut Ui<'_>)) {
    let row = ui.row().w_fill().gap(8);
    let row = if top { row.items_start() } else { row.items_center() };
    row.children(|ui| {
        ui.container(Style::row().w(LABEL_W).items_center()).children(|ui| { ui.text(label).text_sm().muted(); });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

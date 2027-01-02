//! GPG 图形面板（Wave 7.5 Track A：密钥生成 / 签名验签 / 加解密）。
//!
//! 由 `settings_dev.rs::render_gpg_tools` 一行委托挂载；全部能力复用
//! `keyvault-gpg-tools`（rPGP 纯 Rust 引擎，零系统 gpg 依赖）。跨帧草稿统一
//! 走 `ui.local_mut("settings_gpg_local")`（[`GpgState`]），零改动 `app.rs`；
//! 私钥口令与明文只驻留会话内存，绝不落盘 / 打印。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use cpui::{FileDialog, IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::i18n::{is_en, tr};
use crate::theme::card_style;

const LOCAL_KEY: &str = "settings_gpg_local";
const DLG_SAVE_PUB: &str = "settings_gpg_save_public";
const DLG_SAVE_SEC: &str = "settings_gpg_save_secret";
const LABEL_W: f32 = 156.0;

/// 后台操作结果交接槽（worker → UI 线程下一帧取用；drain 即清）。
static GPG_OUTCOMES: Mutex<Vec<GpgOutcome>> = Mutex::new(Vec::new());

/// 锁定清理代际（`clear_on_lock` 递增，丢弃在途旧结果并在下帧擦除面板草稿）。
static LOCK_GEN: AtomicU64 = AtomicU64::new(0);

/// 锁定清理钩子（`app_security::lock_now` 调用）：清空交接槽并推进清理代际，
/// 防止解密明文 / 私钥 Armor 跨越锁屏边界保留。
pub fn clear_on_lock() {
    LOCK_GEN.fetch_add(1, Ordering::AcqRel);
    GPG_OUTCOMES.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// 仅在锁定代际未变化时写入结果槽（防止锁屏前在途任务完成后回填明文）。
fn push_outcome(generation: u64, outcome: GpgOutcome) {
    if LOCK_GEN.load(Ordering::Acquire) == generation {
        GPG_OUTCOMES.lock().unwrap_or_else(|e| e.into_inner()).push(outcome);
    }
}

/// 后台 GPG 操作完成结果（worker 写入 [`GPG_OUTCOMES`]，渲染帧 drain）。
enum GpgOutcome {
    /// 密钥生成完成（含公私钥 Armor）。
    Keygen(KeygenOut),
    /// Detached 签名完成。
    Sign(String),
    /// 验签结论（true = 通过）。
    Verify(bool),
    /// 加密密文完成。
    Encrypt(String),
    /// 解密明文完成（仅会话内存驻留）。
    Decrypt(String),
    /// 操作失败（仅用于解除 `busy` 状态；错误 Toast 经 `GpgOpDone` 发出）。
    Failed,
}

/// 分段标签：密钥生成 / 签名验签 / 加解密。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum GpgTab {
    #[default]
    Keygen,
    SignVerify,
    Crypt,
}

/// 生成结果快照。
#[derive(Clone)]
struct KeygenOut {
    fingerprint: String,
    user_id: String,
    key_type: String,
    armored_public: String,
    armored_secret: String,
}

/// 面板跨帧草稿（仅会话内存；刻意不 derive Debug 防误打印机密）。
#[derive(Clone, Default)]
struct GpgState {
    tab: GpgTab,
    /// 本状态最近对齐的锁定纪元（`app.lock_epoch` 变化即清空全部明文）。
    epoch: u64,
    /// 本状态最近对齐的锁定清理代际（`clear_on_lock` 推进即清空全部明文）。
    lock_gen: u64,
    /// 后台操作进行中（按钮禁用防重入）。
    busy: bool,
    user_id: String,
    keygen_password: String,
    keygen: Option<KeygenOut>,
    reveal_secret: bool,
    sign_secret: String,
    sign_password: String,
    sign_text: String,
    signature: String,
    verify_public: String,
    verify_text: String,
    verify_sig: String,
    verify_ok: Option<bool>,
    enc_public: String,
    enc_plain: String,
    encrypted: String,
    dec_secret: String,
    dec_password: String,
    dec_cipher: String,
    decrypted: Option<String>,
    reveal_decrypted: bool,
}

/// 锁定纪元或清理代际推进 → 清空面板内全部明文（口令 / 私钥 Armor / 待签文本 / 明文 / 密文结果）。
///
/// 公开材料（验签公钥 / 原文）不属机密，保留以减少用户重输成本。
fn wipe_secrets_on_epoch(st: &mut GpgState, epoch: u64) {
    let lock_gen = LOCK_GEN.load(Ordering::Acquire);
    if st.epoch == epoch && st.lock_gen == lock_gen {
        return;
    }
    st.epoch = epoch;
    st.lock_gen = lock_gen;
    st.keygen_password.clear();
    st.keygen = None;
    st.reveal_secret = false;
    st.sign_secret.clear();
    st.sign_password.clear();
    st.sign_text.clear();
    st.signature.clear();
    st.enc_plain.clear();
    st.encrypted.clear();
    st.dec_secret.clear();
    st.dec_password.clear();
    st.dec_cipher.clear();
    st.decrypted = None;
    st.reveal_decrypted = false;
    st.busy = false;
}

/// drain 后台结果到面板状态（worker 经静态槽交接；Toast 由 `GpgOpDone` 臂出）。
fn drain_outcomes(st: &mut GpgState) {
    let outcomes: Vec<GpgOutcome> =
        std::mem::take(&mut *GPG_OUTCOMES.lock().unwrap_or_else(|e| e.into_inner()));
    for outcome in outcomes {
        st.busy = false;
        match outcome {
            GpgOutcome::Keygen(out) => {
                st.keygen = Some(out);
                st.reveal_secret = false;
            }
            GpgOutcome::Sign(sig) => st.signature = sig,
            GpgOutcome::Verify(ok) => st.verify_ok = Some(ok),
            GpgOutcome::Encrypt(msg) => st.encrypted = msg,
            GpgOutcome::Decrypt(plain) => {
                st.decrypted = Some(plain);
                st.reveal_decrypted = false;
            }
            GpgOutcome::Failed => {}
        }
    }
}

/// GPG 面板渲染（由 `settings_dev.rs` 一行委托）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 文件对话框结果每帧无条件轮询（任何按钮分支之前）。
    poll_save_dialogs(app, ui);
    let mut st: GpgState = ui.local_mut(LOCAL_KEY, GpgState::default, |s| s.clone());
    // 锁定纪元 / 清理代际失效先擦除，再采纳本代际后台结果。
    wipe_secrets_on_epoch(&mut st, app.lock_epoch);
    drain_outcomes(&mut st);

    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("GPG 工具"));
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("OpenPGP 引擎")).text_sm().muted();
            ui.badge(tr("rPGP · 纯 Rust")).success();
        });
        ui.text(tr("内置 Ed25519 / Curve25519 密钥生成、ASCII Armor 导入导出、指纹计算、文本签名验签与加解密（纯 Rust rPGP 引擎，不依赖系统 gpg / gpgme）；私钥口令与明文只驻留本会话内存。"))
        .text_sm()
        .muted();
        ui.segmented(&mut st.tab).children(|group| {
            group.item(GpgTab::Keygen, tr("密钥生成"));
            group.item(GpgTab::SignVerify, tr("签名验签"));
            group.item(GpgTab::Crypt, tr("加解密"));
        });
        if st.busy {
            ui.row().gap(8).items_center().children(|ui| {
                ui.spinner();
                ui.text(tr("后台执行中…（结果到达后自动回填）")).text_sm().muted();
            });
        }
        match st.tab {
            GpgTab::Keygen => keygen_section(app, ui, &mut st),
            GpgTab::SignVerify => signverify_section(app, ui, &mut st),
            GpgTab::Crypt => crypt_section(app, ui, &mut st),
        }
        ui.text(tr("命令行同样可用：keyvault-cli gpg keygen / fingerprint / sign / verify / encrypt / decrypt"))
            .text_sm()
            .muted();
    });
    ui.local_mut(LOCAL_KEY, GpgState::default, |s| *s = st);
}

/// 每帧无条件轮询保存 Armor 的文件对话框结果。
fn poll_save_dialogs(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if let Some(path) = chosen_path(ui, DLG_SAVE_PUB) {
        let armor = ui.local_mut(LOCAL_KEY, GpgState::default, |s| {
            s.keygen.as_ref().map(|k| k.armored_public.clone())
        });
        save_armor(app, &path, armor.as_deref(), false, tr("公钥 Armor"));
    }
    if let Some(path) = chosen_path(ui, DLG_SAVE_SEC) {
        let armor = ui.local_mut(LOCAL_KEY, GpgState::default, |s| {
            s.keygen.as_ref().map(|k| k.armored_secret.clone())
        });
        save_armor(app, &path, armor.as_deref(), true, tr("私钥 Armor"));
    }
}

/// 取对话框首个选中路径（owned，立即结束对 `ui` 的借用）。
fn chosen_path(ui: &Ui<'_>, key: &str) -> Option<PathBuf> {
    ui.file_dialog_result(key).and_then(|paths| paths.first().cloned())
}

/// 保存对话框结果：把当前生成结果写入用户选定路径。
fn save_armor(app: &mut KeyVaultApp, path: &Path, text: Option<&str>, secret: bool, label: &str) {
    let Some(text) = text else {
        app.toast_err(tr("保存失败"), tr("尚未生成密钥对"));
        return;
    };
    match write_armor(path, text, secret) {
        Ok(()) => app.toast_ok(tr("已保存"), if is_en() { format!("{label} written to {}", path.display()) } else { format!("{label} 已写入 {}", path.display()) }),
        Err(e) => app.toast_err(tr("保存失败"), if is_en() { format!("Failed to write file: {e}") } else { format!("写入文件失败: {e}") }),
    }
}

/// 写出 Armor 文本；Unix 下私钥文件以 0600 权限创建。
fn write_armor(path: &Path, text: &str, secret: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    if secret {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut f = std::fs::OpenOptions::new()
            .write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(text.as_bytes())?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        return Ok(());
    }
    #[cfg(not(unix))]
    let _ = secret;
    std::fs::write(path, text)
}

/// 密钥生成段：User ID + 可选口令 → 指纹 / 公钥 Armor / 私钥 Armor（默认遮蔽）。
fn keygen_section(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut GpgState) {
    field(ui, "User ID", false, |ui| {
        ui.text_input(&mut st.user_id)
            .placeholder("Name <email>")
            .w_fill();
    });
    let mut submitted = false;
    field(ui, tr("私钥口令"), false, |ui| {
        submitted = ui
            .text_input(&mut st.keygen_password)
            .password()
            .revealable()
            .placeholder(tr("可选；留空生成无口令私钥"))
            .w_fill()
            .response()
            .submitted();
    });
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text("ed25519 + curve25519（AES256 / SHA2-256）").text_sm().muted().w_fill();
        if ui.button(tr("生成密钥对")).primary().small().icon(IconName::Plus).disabled(st.busy).clicked()
            || (submitted && !st.busy && !st.user_id.trim().is_empty())
        {
            do_keygen(app, st);
        }
    });

    let reveal = st.reveal_secret;
    let mut toggle = false;
    if let Some(out) = st.keygen.as_ref() {
        // 指纹行。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("指纹")).text_sm().muted().w(LABEL_W);
            ui.text(&out.fingerprint).text_sm().mono().truncate().w_fill();
            if ui.button(tr("复制")).ghost().small().icon(IconName::Copy).clicked() {
                app.copy_secret(&out.fingerprint, tr("GPG 指纹"));
            }
        });
        ui.text(if is_en() {
            format!("User ID: {} · Algorithm: {}", out.user_id, out.key_type)
        } else {
            format!("User ID：{} · 算法：{}", out.user_id, out.key_type)
        }).text_sm().muted();

        // 公钥 Armor：复制 / 保存到文件。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("公钥 Armor")).text_sm().muted().w(LABEL_W);
            ui.text(if is_en() { format!("{} bytes", out.armored_public.len()) } else { format!("{} 字节", out.armored_public.len()) }).text_sm().muted().w_fill();
            if ui.button(tr("复制")).ghost().small().icon(IconName::Copy).clicked() {
                app.copy_secret(&out.armored_public, tr("GPG 公钥 Armor"));
            }
            if ui.button(tr("保存到文件")).outline().small().icon(IconName::Save).clicked() {
                ui.show_file_dialog(DLG_SAVE_PUB, FileDialog::save_file()
                    .title(tr("保存 GPG 公钥 Armor")).file_name("gpg-public.asc"));
            }
        });
        output_box(ui, &out.armored_public);

        // 私钥 Armor：默认遮蔽 / 显隐切换 / 复制 / 保存到文件。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("私钥 Armor")).text_sm().muted().w(LABEL_W);
            ui.text(tr(if reveal { "明文显示中" } else { "已遮蔽" })).text_sm().muted().w_fill();
            if ui.button("").ghost().small().icon_only()
                .icon(if reveal { IconName::EyeOff } else { IconName::Eye })
                .tooltip(tr(if reveal { "隐藏私钥 Armor" } else { "显示私钥 Armor" }))
                .clicked()
            {
                toggle = true;
            }
            if ui.button(tr("复制")).ghost().small().icon(IconName::Copy).clicked() {
                app.copy_secret(&out.armored_secret, tr("GPG 私钥 Armor"));
            }
            if ui.button(tr("保存到文件")).outline().small().icon(IconName::Save).clicked() {
                ui.show_file_dialog(DLG_SAVE_SEC, FileDialog::save_file()
                    .title(tr("保存 GPG 私钥 Armor")).file_name("gpg-secret.asc"));
            }
        });
        if reveal {
            output_box(ui, &out.armored_secret);
        } else {
            let msg = if is_en() {
                format!("(Private key Armor masked: {} bytes; click the eye icon to reveal)", out.armored_secret.len())
            } else {
                format!("（私钥 Armor 已遮蔽：{} 字节，点击眼睛图标显示）", out.armored_secret.len())
            };
            output_box(ui, &msg);
        }
    }
    if toggle {
        st.reveal_secret = !st.reveal_secret;
    }
}

/// 签名验签段：签名（私钥 + 原文）与验签（公钥 + 原文 + 签名）。
fn signverify_section(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut GpgState) {
    ui.text(tr("签名（私钥 + 原文 → Detached ASCII Armor 签名）")).text_sm().font_semibold();
    field(ui, tr("私钥 Armor"), true, |ui| {
        ui.textarea(&mut st.sign_secret).placeholder("-----BEGIN PGP PRIVATE KEY BLOCK-----").h(90).w_fill().mono();
    });
    let mut submitted = false;
    field(ui, tr("私钥口令"), false, |ui| {
        submitted = ui
            .text_input(&mut st.sign_password)
            .password()
            .revealable()
            .placeholder(tr("无口令私钥可留空"))
            .w_fill()
            .response()
            .submitted();
    });
    field(ui, tr("待签文本"), true, |ui| {
        ui.textarea(&mut st.sign_text).placeholder(tr("输入待签名的文本")).h(72).w_fill().mono();
    });
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        if ui.button(tr("生成 Detached 签名")).primary().small().icon(IconName::Edit).disabled(st.busy).clicked()
            || (submitted && !st.busy && !st.sign_secret.trim().is_empty() && !st.sign_text.is_empty())
        {
            do_sign(app, st);
        }
    });
    if !st.signature.is_empty() {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("签名结果")).text_sm().muted().w_fill();
            if ui.button(tr("复制签名")).ghost().small().icon(IconName::Copy).clicked() {
                app.copy_secret(&st.signature, tr("GPG Detached 签名"));
            }
        });
        output_box(ui, &st.signature);
    }

    ui.text(tr("验签（公钥 + 原文 + 签名 → 通过 / 失败徽章）")).text_sm().font_semibold();
    field(ui, tr("公钥 Armor"), true, |ui| {
        ui.textarea(&mut st.verify_public).placeholder("-----BEGIN PGP PUBLIC KEY BLOCK-----").h(80).w_fill().mono();
    });
    field(ui, tr("原文"), true, |ui| {
        ui.textarea(&mut st.verify_text).placeholder(tr("签名时的原始文本")).h(72).w_fill().mono();
    });
    field(ui, tr("签名"), true, |ui| {
        ui.textarea(&mut st.verify_sig).placeholder("-----BEGIN PGP SIGNATURE-----").h(80).w_fill().mono();
    });
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        if ui.button(tr("验证签名")).primary().small().icon(IconName::ShieldCheck).disabled(st.busy).clicked() {
            do_verify(app, st);
        }
        match st.verify_ok {
            Some(true) => { ui.badge(tr("验签通过")).success(); }
            Some(false) => { ui.badge(tr("验签失败")).danger(); }
            None => { ui.badge(tr("尚未验证")).tone(Tone::Neutral); }
        }
    });
}

/// 加解密段：加密（收件人公钥 + 明文）与解密（私钥 + 密文，默认遮蔽）。
fn crypt_section(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut GpgState) {
    ui.text(tr("加密（收件人公钥 + 明文 → ASCII Armor 密文）")).text_sm().font_semibold();
    field(ui, tr("收件人公钥"), true, |ui| {
        ui.textarea(&mut st.enc_public).placeholder("-----BEGIN PGP PUBLIC KEY BLOCK-----").h(80).w_fill().mono();
    });
    field(ui, tr("明文"), true, |ui| {
        ui.textarea(&mut st.enc_plain).placeholder(tr("输入待加密文本")).h(72).w_fill().mono();
    });
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        if ui.button(tr("加密")).primary().small().icon(IconName::Lock).disabled(st.busy).clicked() {
            do_encrypt(app, st);
        }
    });
    if !st.encrypted.is_empty() {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("密文结果")).text_sm().muted().w_fill();
            if ui.button(tr("复制密文")).ghost().small().icon(IconName::Copy).clicked() {
                app.copy_secret(&st.encrypted, tr("GPG 密文"));
            }
        });
        output_box(ui, &st.encrypted);
    }

    ui.text(tr("解密（私钥 + 密文 → 明文，默认遮蔽）")).text_sm().font_semibold();
    field(ui, tr("私钥 Armor"), true, |ui| {
        ui.textarea(&mut st.dec_secret).placeholder("-----BEGIN PGP PRIVATE KEY BLOCK-----").h(90).w_fill().mono();
    });
    let mut submitted = false;
    field(ui, tr("私钥口令"), false, |ui| {
        submitted = ui
            .text_input(&mut st.dec_password)
            .password()
            .revealable()
            .placeholder(tr("无口令私钥可留空"))
            .w_fill()
            .response()
            .submitted();
    });
    field(ui, tr("密文"), true, |ui| {
        ui.textarea(&mut st.dec_cipher).placeholder("-----BEGIN PGP MESSAGE-----").h(72).w_fill().mono();
    });
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        if ui.button(tr("解密")).primary().small().icon(IconName::Key).disabled(st.busy).clicked()
            || (submitted && !st.busy)
        {
            do_decrypt(app, st);
        }
    });

    let reveal = st.reveal_decrypted;
    let mut toggle = false;
    if let Some(plain) = st.decrypted.as_ref() {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("解密明文")).text_sm().muted().w(LABEL_W);
            ui.text(tr(if reveal { "明文显示中" } else { "已遮蔽" })).text_sm().muted().w_fill();
            if ui.button("").ghost().small().icon_only()
                .icon(if reveal { IconName::EyeOff } else { IconName::Eye })
                .tooltip(tr(if reveal { "隐藏明文" } else { "显示明文" }))
                .clicked()
            {
                toggle = true;
            }
            if ui.button(tr("复制明文")).ghost().small().icon(IconName::Copy).clicked() {
                app.copy_secret(plain, tr("GPG 解密明文"));
            }
        });
        if reveal {
            output_box(ui, plain);
        } else {
            let msg = if is_en() {
                format!("(Plaintext masked: {} bytes; click the eye icon to reveal)", plain.len())
            } else {
                format!("（明文已遮蔽：{} 字节，点击眼睛图标显示）", plain.len())
            };
            output_box(ui, &msg);
        }
    }
    if toggle {
        st.reveal_decrypted = !st.reveal_decrypted;
    }
}

/// 密钥生成动作（UiBus 后台执行；结果经静态槽回填，Toast 走 GpgOpDone）。
fn do_keygen(app: &mut KeyVaultApp, st: &mut GpgState) {
    let uid = st.user_id.trim().to_owned();
    if uid.is_empty() { app.toast_err(tr("无法生成"), tr("请先填写 User ID（如 Name <email>）")); return; }
    let pw = (!st.keygen_password.is_empty()).then(|| st.keygen_password.clone());
    let Some(bus) = app.bus.clone() else { return; };
    let generation = LOCK_GEN.load(Ordering::Acquire);
    st.busy = true;
    bus.spawn(move |bus| {
        match keyvault_gpg_tools::generate(&uid, pw.as_deref()) {
            Ok(kp) => {
                let out = KeygenOut { fingerprint: kp.fingerprint.clone(), user_id: kp.user_id,
                    key_type: kp.key_type.to_owned(), armored_public: kp.armored_public,
                    armored_secret: kp.armored_secret };
                push_outcome(generation, GpgOutcome::Keygen(out));
                let msg = if is_en() {
                    format!("Key pair generated: fingerprint {}", kp.fingerprint)
                } else {
                    format!("密钥对已生成：指纹 {}", kp.fingerprint)
                };
                bus.send(AppMsg::GpgOpDone(Ok(msg)));
            }
            Err(e) => {
                push_outcome(generation, GpgOutcome::Failed);
                let msg = if is_en() { format!("Key generation failed: {e}") } else { format!("密钥生成失败：{e}") };
                bus.send(AppMsg::GpgOpDone(Err(msg)));
            }
        }
    });
}

/// 签名动作（后台执行）。
fn do_sign(app: &mut KeyVaultApp, st: &mut GpgState) {
    let secret = st.sign_secret.trim().to_owned();
    if secret.is_empty() { app.toast_err(tr("无法签名"), tr("请先粘贴私钥 Armor")); return; }
    let pw = (!st.sign_password.is_empty()).then(|| st.sign_password.clone());
    let text = st.sign_text.clone();
    let Some(bus) = app.bus.clone() else { return; };
    let generation = LOCK_GEN.load(Ordering::Acquire);
    st.busy = true;
    bus.spawn(move |bus| {
        match keyvault_gpg_tools::sign_text(&secret, pw.as_deref(), &text) {
            Ok(sig) => {
                push_outcome(generation, GpgOutcome::Sign(sig));
                bus.send(AppMsg::GpgOpDone(Ok(tr("已生成 Detached ASCII Armor 签名").to_owned())));
            }
            Err(e) => {
                push_outcome(generation, GpgOutcome::Failed);
                let msg = if is_en() { format!("Signing failed: {e}") } else { format!("签名失败：{e}") };
                bus.send(AppMsg::GpgOpDone(Err(msg)));
            }
        }
    });
}

/// 验签动作（后台执行；结论写入通过 / 失败状态徽章）。
fn do_verify(app: &mut KeyVaultApp, st: &mut GpgState) {
    let public = st.verify_public.trim().to_owned();
    let sig = st.verify_sig.trim().to_owned();
    if public.is_empty() || sig.is_empty() {
        app.toast_err(tr("无法验签"), tr("请先粘贴公钥 Armor 与签名"));
        return;
    }
    let text = st.verify_text.clone();
    let Some(bus) = app.bus.clone() else { return; };
    let generation = LOCK_GEN.load(Ordering::Acquire);
    st.busy = true;
    bus.spawn(move |bus| {
        match keyvault_gpg_tools::verify_text(&public, &text, &sig) {
            Ok(()) => {
                push_outcome(generation, GpgOutcome::Verify(true));
                bus.send(AppMsg::GpgOpDone(Ok(tr("验签通过：签名与公钥、原文匹配").to_owned())));
            }
            Err(e) => {
                push_outcome(generation, GpgOutcome::Verify(false));
                let msg = if is_en() { format!("Verification failed: {e}") } else { format!("验签失败：{e}") };
                bus.send(AppMsg::GpgOpDone(Err(msg)));
            }
        }
    });
}

/// 加密动作（后台执行）。
fn do_encrypt(app: &mut KeyVaultApp, st: &mut GpgState) {
    let recipient = st.enc_public.trim().to_owned();
    if recipient.is_empty() { app.toast_err(tr("无法加密"), tr("请先粘贴收件人公钥 Armor")); return; }
    let plain = st.enc_plain.clone();
    let Some(bus) = app.bus.clone() else { return; };
    let generation = LOCK_GEN.load(Ordering::Acquire);
    st.busy = true;
    bus.spawn(move |bus| {
        match keyvault_gpg_tools::encrypt_text(&[recipient.as_str()], &plain) {
            Ok(msg) => {
                push_outcome(generation, GpgOutcome::Encrypt(msg));
                bus.send(AppMsg::GpgOpDone(Ok(tr("加密完成：已生成 ASCII Armor 密文").to_owned())));
            }
            Err(e) => {
                push_outcome(generation, GpgOutcome::Failed);
                let msg = if is_en() { format!("Encryption failed: {e}") } else { format!("加密失败：{e}") };
                bus.send(AppMsg::GpgOpDone(Err(msg)));
            }
        }
    });
}

/// 解密动作（后台执行；明文仅会话内存驻留，默认遮蔽）。
fn do_decrypt(app: &mut KeyVaultApp, st: &mut GpgState) {
    let secret = st.dec_secret.trim().to_owned();
    let cipher = st.dec_cipher.trim().to_owned();
    if secret.is_empty() || cipher.is_empty() {
        app.toast_err(tr("无法解密"), tr("请先粘贴私钥 Armor 与密文"));
        return;
    }
    let pw = (!st.dec_password.is_empty()).then(|| st.dec_password.clone());
    let Some(bus) = app.bus.clone() else { return; };
    let generation = LOCK_GEN.load(Ordering::Acquire);
    st.busy = true;
    bus.spawn(move |bus| {
        match keyvault_gpg_tools::decrypt_text(&secret, pw.as_deref(), &cipher) {
            Ok(plain) => {
                push_outcome(generation, GpgOutcome::Decrypt(plain));
                bus.send(AppMsg::GpgOpDone(Ok(tr("解密完成：明文默认遮蔽，点击眼睛图标显示或复制").to_owned())));
            }
            Err(e) => {
                push_outcome(generation, GpgOutcome::Failed);
                let msg = if is_en() { format!("Decryption failed: {e}") } else { format!("解密失败：{e}") };
                bus.send(AppMsg::GpgOpDone(Err(msg)));
            }
        }
    });
}

/// 字段行：固定宽标签列 + 填充控件区（`top` = 顶部对齐，供多行控件）。
fn field(ui: &mut Ui<'_>, label: &str, top: bool, control: impl FnOnce(&mut Ui<'_>)) {
    let row = ui.row().w_fill().gap(8);
    let row = if top { row.items_start() } else { row.items_center() };
    row.children(|ui| {
        ui.container(Style::row().w(LABEL_W).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

/// 等宽输出框：高度随行数自适应（56–150），超出部分滚动。
fn output_box(ui: &mut Ui<'_>, text: &str) {
    let t = ui.theme();
    let h = (text.lines().count() as f32 * 18.0).clamp(56.0, 150.0);
    let box_style = Style::column().w_fill().p(10).gap(4).bg(t.muted).border(1, t.border).rounded(t.radius_sm);
    ui.container(box_style).children(|ui| {
        ui.scroll().w_fill().h(h).scrollbar_gutter().pr(8).children(|ui| {
            ui.text(text).text_sm().mono().w_fill().selectable();
        });
    });
}

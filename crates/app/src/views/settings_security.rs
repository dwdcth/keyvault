//! 设置页「安全增强」节：系统指纹解锁 + 系统密钥环快捷解锁 + 硬件密钥信息卡。
//!
//! 从 `settings.rs::render` 末尾挂载；指纹验证在 `crate::biometric`
//! （Touch ID / Windows Hello / Linux fprintd），密钥环存取在 `crate::keyring_unlock`。
//! 启用指纹解锁后，启动阶段将跳过静默免密解锁，改为要求指纹验证。
use cpui::{IconName, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::biometric::{self, BioPurpose};
use crate::theme::card_style;

/// 渲染「安全增强」卡片（settings.rs 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_pin(app, ui);
    render_biometric(app, ui);
    render_keyring(app, ui);
    render_hardware(app, ui);
}

#[derive(Clone, Default)]
struct PinDraft {
    epoch: u64,
    vault_path: std::path::PathBuf,
    pin: String,
    confirm: String,
}

/// 本地 PIN 码快捷解锁卡（Argon2id + XChaCha20-Poly1305 保护主密码，5 次错误自动清除）。
fn render_pin(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let enabled = crate::pin_unlock::is_enabled(&app.vault_path);
    let rem = crate::pin_unlock::remaining_attempts(&app.vault_path);
    let can_enable = !app.locked && app.master_password.is_some() && !app.first_run;

    let mut draft = ui.local_mut("pin_settings_draft", PinDraft::default, |s| s.clone());
    if draft.epoch != app.lock_epoch || draft.vault_path != app.vault_path {
        draft = PinDraft {
            epoch: app.lock_epoch,
            vault_path: app.vault_path.clone(),
            pin: String::new(),
            confirm: String::new(),
        };
    }
    let mut want_save = false;
    let mut want_clear = false;

    ui.container(card).children(|ui| {
        ui.heading("PIN 码快捷解锁");
        ui.text(
            "使用 4–12 位本地 PIN 码快速解锁当前保险库（推荐 6 位数字）。\
             PIN 经 Argon2id + XChaCha20-Poly1305 加密保护主密码；连续输错 5 次自动清除 PIN 并回退主密码解锁。",
        )
        .text_sm()
        .muted();

        form_row(ui, "状态", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if enabled {
                    let left = rem.unwrap_or(crate::pin_unlock::MAX_FAILED_ATTEMPTS);
                    ui.badge(format!("已启用 · 剩余 {left} 次容错")).success();
                } else {
                    ui.badge("未启用").tone(Tone::Neutral);
                }
                ui.text("可与「系统指纹解锁」同时启用，锁定页一键切换。").text_sm().muted();
            });
        });

        let mut submitted = false;
        form_row(ui, if enabled { "新 PIN 码" } else { "设置 PIN 码" }, |ui| {
            submitted |= ui
                .text_input(&mut draft.pin)
                .password()
                .revealable()
                .placeholder("4–12 位（建议数字）")
                .w_fill()
                .response()
                .submitted();
        });
        form_row(ui, "确认 PIN 码", |ui| {
            submitted |= ui
                .text_input(&mut draft.confirm)
                .password()
                .revealable()
                .placeholder("再次输入 PIN 码")
                .w_fill()
                .response()
                .submitted();
        });

        let ready = can_enable && !draft.pin.is_empty() && !draft.confirm.is_empty();
        form_row(ui, "操作", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let label = if enabled { "更新 PIN 码" } else { "启用 PIN 解锁" };
                let mut btn = ui.button(label).primary().small().icon(IconName::Key);
                if !ready {
                    btn = btn.disabled(true);
                }
                if btn.clicked() || (submitted && ready) {
                    want_save = true;
                }
                if enabled
                    && ui
                        .button("禁用 PIN")
                        .danger()
                        .small()
                        .icon(IconName::Trash)
                        .clicked()
                {
                    want_clear = true;
                }
            });
        });
    });

    if want_save {
        if let Err(msg) = crate::pin_unlock::validate_pin(&draft.pin) {
            app.toast_err("PIN 格式无效", msg);
        } else if draft.pin != draft.confirm {
            app.toast_err("两次输入不一致", "请确认两次输入的 PIN 码完全相同");
        } else if let Some(master_pw) = app.master_password.as_ref().map(|p| p.as_str().to_owned()) {
            match crate::pin_unlock::enable(&app.vault_path, &draft.pin, &master_pw) {
                Ok(()) => {
                    draft.pin.clear();
                    draft.confirm.clear();
                    app.toast_ok("PIN 解锁已启用", "锁定后可直接使用 PIN 码快速解锁当前保险库");
                }
                Err(e) => app.toast_err("设置 PIN 失败", e),
            }
        } else {
            app.toast_err("设置 PIN 失败", "主密码不可用，请先解锁保险库");
        }
    }
    if want_clear {
        match crate::pin_unlock::clear(&app.vault_path) {
            Ok(()) => {
                draft.pin.clear();
                draft.confirm.clear();
                app.toast_ok("PIN 已禁用", "已删除当前保险库的 PIN 解锁数据");
            }
            Err(e) => app.toast_err("禁用 PIN 失败", e),
        }
    }
    ui.local_mut("pin_settings_draft", PinDraft::default, |s| *s = draft);
}

/// 系统指纹 / 生物识别解锁卡（Touch ID / Windows Hello / Linux fprintd）。
fn render_biometric(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let provider = biometric::provider_name();
    let avail = biometric::available_state();
    let busy = biometric::is_busy();
    let enabled = app.cfg.biometric_unlock;
    let can_enable = !app.locked && app.master_password.is_some() && !app.first_run;

    let mut want_enable = false;
    let mut want_disable = false;
    let mut want_test = false;
    let mut want_reprobe = false;

    ui.container(card).children(|ui| {
        ui.heading(format!("系统指纹解锁（{provider}）"));
        ui.text(
            "通过系统原生生物识别验证后再从系统密钥环读取主密码解锁保险库。\
             启用后，下次启动将跳过静默免密解锁，必须通过指纹验证。",
        )
        .text_sm()
        .muted();

        form_row(ui, "设备状态", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                match avail {
                    Some(true) => {
                        ui.badge("可用").success();
                    }
                    Some(false) => {
                        ui.badge("不可用").tone(Tone::Warning);
                    }
                    None => {
                        ui.badge("检测中").tone(Tone::Neutral);
                    }
                }
                if enabled {
                    ui.badge("已启用").success();
                } else {
                    ui.badge("未启用").tone(Tone::Neutral);
                }
                if ui
                    .button("重新检测")
                    .ghost()
                    .small()
                    .icon(IconName::Refresh)
                    .disabled(busy)
                    .clicked()
                {
                    want_reprobe = true;
                }
            });
        });

        form_row(ui, "生物识别", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if !enabled {
                    let mut btn = ui
                        .button(format!("启用 {provider} 解锁"))
                        .primary()
                        .small()
                        .icon(IconName::ShieldCheck);
                    if !can_enable || avail != Some(true) || busy {
                        let tip = if busy {
                            "正在等待系统验证"
                        } else if !can_enable {
                            "请先解锁保险库后再启用"
                        } else {
                            "当前设备暂未检测到可用指纹/生物识别"
                        };
                        btn = btn.disabled(true).tooltip(tip);
                    }
                    if btn.clicked() {
                        want_enable = true;
                    }
                } else {
                    if ui
                        .button(format!("禁用 {provider}"))
                        .danger()
                        .small()
                        .icon(IconName::Trash)
                        .disabled(busy)
                        .clicked()
                    {
                        want_disable = true;
                    }
                    if ui
                        .button("测试验证")
                        .outline()
                        .small()
                        .icon(IconName::Key)
                        .disabled(busy)
                        .clicked()
                    {
                        want_test = true;
                    }
                }
                if busy {
                    ui.spinner();
                    ui.text(format!("请在系统弹窗中完成 {provider} 验证…"))
                        .text_sm()
                        .muted();
                }
            });
        });

        ui.text(
            "macOS 使用 LocalAuthentication（Touch ID）；Windows 使用 Windows Hello；\
             Linux 调用 fprintd-verify（零 libdbus 依赖）。如升级前已开启指纹解锁，\
             锁定页点击验证一次后会自动补建状态标记。",
        )
        .text_sm()
        .muted();
    });

    if want_reprobe
        && let Some(bus) = app.bus.clone()
    {
        biometric::reprobe_availability_async(&bus);
    }
    if want_enable
        && let Some(bus) = app.bus.clone()
    {
        biometric::start_verify(
            &bus,
            BioPurpose::Enable,
            app.vault_path.clone(),
            app.lock_epoch,
            "验证身份以启用 KeyVault 指纹解锁",
        );
    }
    if want_test
        && let Some(bus) = app.bus.clone()
    {
        biometric::start_verify(
            &bus,
            BioPurpose::Test,
            app.vault_path.clone(),
            app.lock_epoch,
            "测试 KeyVault 指纹验证",
        );
    }
    if want_disable {
        biometric::disable(app);
    }
}

/// 系统密钥环快捷解锁卡：状态徽章 + 启用（存入当前主密码）/ 清除。
fn render_keyring(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 循环外收集的动作（闭包内只读 app）。
    let mut enable_clicked = false;
    let mut clear_clicked = false;
    let mut test_clicked = false;
    ui.container(card).children(|ui| {
        ui.heading("系统密钥环快捷解锁");
        ui.text(
            "把主密码（或派生解封材料）存入 OS 凭据存储（Linux Secret Service / \
             macOS Keychain / Windows Credential Manager），启动时自动解锁。\
             默认关闭；仅在显式启用后写入。",
        )
        .text_sm()
        .muted();

        // 状态行：已启用（有存凭据）/ 未启用。
        // Wave 8：改用 biometric 缓存查询（启动 / 增删时刷新），
        // 停止每帧 D-Bus / Secret Service IPC 往返。
        let stored = biometric::has_stored_cached(&app.vault_path);
        form_row(ui, "状态", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if stored {
                    ui.badge("已启用").success();
                } else {
                    ui.badge("未启用").tone(Tone::Neutral);
                }
                ui.text("启用后下次启动将免输主密码自动解锁。")
                    .text_sm()
                    .muted()
                    .w_fill();
            });
        });

        // 启用：需要已解锁（取当前主密码）+ 已有保险库文件。
        let can_enable = !app.locked && app.master_password.is_some() && !app.first_run;
        form_row(ui, "快捷解锁", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let mut btn = ui
                    .button("启用并存入主密码")
                    .outline()
                    .small()
                    .icon(IconName::Key);
                if !can_enable {
                    btn = btn.disabled(true).tooltip("需先解锁保险库后再启用");
                }
                if btn.clicked() {
                    enable_clicked = true;
                }
                let mut clear_btn = ui
                    .button("清除已存凭据")
                    .danger()
                    .small()
                    .icon(IconName::Trash);
                if !stored {
                    clear_btn = clear_btn.disabled(true).tooltip("当前未存有任何凭据");
                }
                if clear_btn.clicked() {
                    clear_clicked = true;
                }
            });
        });

        // 手动验证一次（模拟下次启动的自动解锁路径）。
        if stored {
            form_row(ui, "自检", |ui| {
                if ui
                    .button("测试读取凭据")
                    .ghost()
                    .small()
                    .icon(IconName::Search)
                    .clicked()
                {
                    test_clicked = true;
                }
            });
        }

        ui.text("Linux 无 Secret Service 守护（如未装 gnome-keyring）时功能自动降级，不影响其他能力；若已启用「PIN 码快捷解锁」或「系统指纹解锁」，启动时将跳过自动免密解锁。")
            .text_sm()
            .muted();
    });

    // ===== 循环外统一派发 =====
    if enable_clicked {
        let Some(password) = app.master_password.as_ref().map(|p| p.as_str().to_owned()) else {
            app.toast_err("启用失败", "主密码不可用（请先解锁保险库）");
            return;
        };
        match crate::keyring_unlock::store(&app.vault_path, &password) {
            Ok(()) => {
                biometric::refresh_stored_cache(&app.vault_path);
                app.toast_ok(
                    "快捷解锁已启用",
                    "主密码已存入系统密钥环，下次启动自动解锁",
                );
            }
            Err(e) => app.toast_err("启用失败", format!("系统密钥环不可用：{e}")),
        }
    }
    if clear_clicked {
        match crate::keyring_unlock::clear(&app.vault_path) {
            Ok(()) => {
                biometric::refresh_stored_cache(&app.vault_path);
                let bio_disabled = app.cfg.biometric_unlock;
                if bio_disabled {
                    app.cfg.biometric_unlock = false;
                    app.save_cfg();
                }
                let msg = if bio_disabled {
                    "快捷解锁凭据已从系统密钥环删除，并已同步关闭系统指纹解锁"
                } else {
                    "快捷解锁凭据已从系统密钥环删除"
                };
                app.toast_ok("已清除", msg);
            }
            Err(e) => app.toast_err("清除失败", e),
        }
    }
    if test_clicked {
        match crate::keyring_unlock::load(&app.vault_path) {
            Some(_) => app.toast_ok("自检通过", "系统密钥环凭据可正常读取"),
            None => app.toast_err("自检失败", "凭据缺失或系统密钥环不可用"),
        }
    }
}

/// 硬件密钥信息卡（YubiKey trait 边界说明，Wave 3 无交互）。
fn render_hardware(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let _ = app;
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("硬件密钥");
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("YubiKey Challenge-Response").text_sm().muted();
            ui.badge("接口就绪 · 待硬件接入").tone(Tone::Neutral);
        });
        ui.text(
            "核心已提供统一 Challenge-Response trait（含离线 mock），\
             真实硬件适配（keepass challenge_response / USB HID）在后续版本接入，\
             届时 .kdbx 导入可选用质询响应凭据。",
        )
        .text_sm()
        .muted();
    });
}

/// 表单行：固定宽 156 标签列 + 填充控件区（与 settings.rs 同款布局约定）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(cpui::Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

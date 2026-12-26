//! 设置页「安全增强」节：系统指纹解锁 + 系统密钥环快捷解锁 + 硬件密钥信息卡
//! + 修改主密码（Wave 10 P1-18）+ 重启保持锁定（P2-12）
//! + 隐私与限制（settings_privacy.rs 经 `#[path]` 挂载为子模块 `privacy`）。
//!
//! 从 `settings.rs::render` 末尾挂载；指纹验证在 `crate::biometric`
//! （Touch ID / Windows Hello / Linux fprintd），密钥环存取在 `crate::keyring_unlock`。
//! 启用指纹解锁后，启动阶段将跳过静默免密解锁，改为要求指纹验证。

#[path = "settings_privacy.rs"]
mod privacy;

use cpui::{IconName, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::biometric::{self, BioPurpose};
use crate::theme::card_style;

/// 渲染「安全增强」卡片（settings.rs 挂载）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_pin(app, ui);
    render_change_password(app, ui);
    render_biometric(app, ui);
    render_keyring(app, ui);
    render_lock_after_reboot(app, ui);
    render_hardware(app, ui);
    privacy::render(app, ui);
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

/// 修改主密码草稿（跨帧 `ui.local_mut` 承载；锁定纪元 / 切库即重置）。
/// P0-5：口令字段改 `Zeroizing<String>`（Drop 原位擦除，不驻留裸明文）。
#[derive(Clone, Default)]
struct ChangePwDraft {
    epoch: u64,
    vault_path: std::path::PathBuf,
    old: zeroize::Zeroizing<String>,
    new: zeroize::Zeroizing<String>,
    confirm: zeroize::Zeroizing<String>,
}

/// 修改主密码卡（P1-18）：旧 / 新 / 确认三框 → `store::change_password`
/// （旧口令错 → 原文件不动）→ 成功后**清除旧 PIN 与系统密钥环凭据**
/// （防旧口令残留失效）并提示重新设置。
///
/// P0-5 加固：密钥环**无条件**清理；重开句柄失败时同样清理并立即
/// `lock_now()`（防旧句柄 save_vault 把已换口令的库回滚成旧口令）；
/// 成功后推进 `lock_epoch` 使 reprompt 5 分钟宽限立即失效。
fn render_change_password(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let can_change = !app.locked && app.master_password.is_some() && !app.first_run;

    let mut draft = ui.local_mut("change_pw_draft", ChangePwDraft::default, |s| s.clone());
    if draft.epoch != app.lock_epoch || draft.vault_path != app.vault_path {
        draft = ChangePwDraft {
            epoch: app.lock_epoch,
            vault_path: app.vault_path.clone(),
            ..ChangePwDraft::default()
        };
    }
    let mut want_submit = false;

    ui.container(card).children(|ui| {
        ui.heading("修改主密码");
        ui.text(
            "更换保险库主密码：以当前口令解封后用新盐重新加密落盘（原文件先轮换为 \
             .bak 备份）。修改成功后会自动清除本地 PIN 与系统密钥环中的旧口令，\
             需要时请重新设置。",
        )
        .text_sm()
        .muted();

        let mut submitted = false;
        form_row(ui, "旧主密码", |ui| {
            submitted |= ui
                .text_input(&mut draft.old)
                .password()
                .revealable()
                .placeholder("当前主密码")
                .w_fill()
                .response()
                .submitted();
        });
        form_row(ui, "新主密码", |ui| {
            submitted |= ui
                .text_input(&mut draft.new)
                .password()
                .revealable()
                .placeholder("至少 8 位")
                .w_fill()
                .response()
                .submitted();
        });
        form_row(ui, "确认新密码", |ui| {
            submitted |= ui
                .text_input(&mut draft.confirm)
                .password()
                .revealable()
                .placeholder("再次输入新主密码")
                .w_fill()
                .response()
                .submitted();
        });

        let ready = can_change
            && !draft.old.is_empty()
            && !draft.new.is_empty()
            && !draft.confirm.is_empty();
        form_row(ui, "操作", |ui| {
            let mut btn = ui.button("修改主密码").primary().small().icon(IconName::Key);
            if !ready {
                btn = btn.disabled(true).tooltip(if can_change {
                    "请填写完整后提交"
                } else {
                    "需先解锁保险库后再修改"
                });
            }
            if btn.clicked() || (submitted && ready) {
                want_submit = true;
            }
        });
    });

    if want_submit
        && apply_change_password(app, &draft.old, &draft.new, &draft.confirm)
    {
        // 已消费提交（无论 reopen 是否成功）→ 清空草稿口令。
        draft.old.clear();
        draft.new.clear();
        draft.confirm.clear();
    }
    ui.local_mut("change_pw_draft", ChangePwDraft::default, |s| *s = draft);
}

/// 修改主密码动作（P0-5；提交分支与回归测试共用）。
///
/// 返回 `true` = 提交已消费（校验通过且改密流程走完，草稿应清空）；
/// `false` = 校验 / 改密失败（保留草稿供修正）。
fn apply_change_password(
    app: &mut KeyVaultApp,
    old: &str,
    new: &str,
    confirm: &str,
) -> bool {
    if new.chars().count() < 8 {
        app.toast_err("新密码过短", "新主密码至少需要 8 个字符");
        return false;
    }
    if new != confirm {
        app.toast_err("两次输入不一致", "请确认两次输入的新主密码完全相同");
        return false;
    }
    if new == old {
        app.toast_err("新旧密码相同", "新主密码不能与旧密码相同");
        return false;
    }
    match keyvault_core::store::change_password(&app.vault_path, old, new) {
        Ok(()) => {
            // 重开文件句柄并按新口令派生缓存密钥（防后续 save_vault 用旧
            // salt/旧 key 重封导致新口令打不开）。
            let reopen = keyvault_core::store::open(&app.vault_path).and_then(|file| {
                let key = keyvault_core::crypto::MasterKey::derive(new, &file.salt, &file.kdf)?;
                Ok((file, key))
            });
            match reopen {
                Ok((mut file, key)) => {
                    app.master_password =
                        Some(keyvault_core::model::SecretString::new(new.to_owned()));
                    file.drop_ciphertext();
                    app.vault_file = Some(file);
                    if app.cached_master_key.is_some() {
                        app.cached_master_key = Some(key);
                    }
                    // P0-5：主密码已换，旧口令验证过的 reprompt 5 分钟宽限
                    // 立即失效（推进纪元）。
                    app.lock_epoch += 1;
                    let tips = credential_cleanup_after_change(app);
                    app.toast_ok("主密码已修改", tips.join("；"));
                }
                Err(e) => {
                    // 文件已换口令但句柄重开失败：内存中仍是旧句柄（旧
                    // salt / 旧缓存密钥），任何一次 save_vault 都会把新口令
                    // 库回滚成旧口令——先清理旧口令派生的凭据，再立即锁定。
                    credential_cleanup_after_change(app);
                    app.lock_now();
                    app.toast_err(
                        "已修改但需重新解锁",
                        format!(
                            "主密码已变更，但重开保险库文件失败：{e}。\
                             已锁定并清理旧凭据，请用新密码重新解锁。"
                        ),
                    );
                }
            }
            true
        }
        Err(keyvault_core::CoreError::BadPassword) => {
            app.toast_err("旧主密码不正确", "原保险库文件未做任何改动");
            false
        }
        Err(e) => {
            app.toast_err("修改失败", e.to_string());
            false
        }
    }
}

/// 改密成功后的旧凭据清理（P0-5）：
///
/// - PIN：清空并**回报错误**（清不掉要让用户知道旧口令材料还在）；
/// - 系统密钥环：**无条件** `clear` + 刷新缓存——原先仅当
///   `has_stored_cached` 缓存命中时才清，缓存陈旧 / 漏报会留下旧口令；
/// - 指纹解锁开关：随密钥环凭据失效一并关闭。
fn credential_cleanup_after_change(app: &mut KeyVaultApp) -> Vec<&'static str> {
    let mut tips = vec!["主密码已修改，原文件已轮换为 .bak 备份"];
    match crate::pin_unlock::clear(&app.vault_path) {
        Ok(()) => tips.push("旧 PIN 已清除，可在上方重新设置"),
        Err(e) => app.toast_err("旧 PIN 清除失败", e),
    }
    let keyring_cleared = crate::keyring_unlock::clear(&app.vault_path).is_ok();
    biometric::refresh_stored_cache(&app.vault_path);
    if keyring_cleared {
        tips.push("系统密钥环旧凭据已清除，如需快捷解锁请重新启用");
    }
    if app.cfg.biometric_unlock {
        app.cfg.biometric_unlock = false;
        app.save_cfg();
    }
    tips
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

/// 重启后保持锁定开关（P2-12）：开启后启动阶段跳过静默密钥环自动解锁，
/// 每次开机 / 重启都要求显式解锁。
///
/// **消费端接线（主控）**：启动密钥环自动解锁路径（app 启动 / app_run）
/// 需读 `cfg.lock_after_reboot`——Track C 无权改 app 启动文件，见报告。
fn render_lock_after_reboot(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let enabled = app.cfg.lock_after_reboot;
    let mut want_toggle = false;

    ui.container(card).children(|ui| {
        ui.heading("重启后保持锁定");
        ui.text(
            "开启后，系统重启 / 重新登录时不再走密钥环静默自动解锁，\
             每次启动都需要显式输入主密码（或 PIN / 指纹）解锁。\
             适合担心他人能物理接触本机的场景。",
        )
        .text_sm()
        .muted();

        form_row(ui, "启动锁定", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let mut draft = enabled;
                if ui.checkbox(&mut draft, "重启 / 开机后保持锁定（跳过静默解锁）").changed() {
                    want_toggle = true;
                }
                if enabled {
                    ui.badge("已开启").success();
                } else {
                    ui.badge("未开启").tone(Tone::Neutral);
                }
            });
        });
    });

    if want_toggle {
        app.cfg.lock_after_reboot = !enabled;
        app.save_cfg();
        app.toast_ok(
            "设置已保存",
            if app.cfg.lock_after_reboot {
                "下次重启后启动将要求显式解锁"
            } else {
                "已恢复启动静默自动解锁路径"
            },
        );
    }
}

/// 硬件密钥信息卡（YubiKey OTP / FIDO2 WebAuthn 2FA / KDBX Challenge-Response 边界）。
fn render_hardware(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let _ = app;
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("硬件密钥");
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("YubiKey OTP & FIDO2 / WebAuthn 2FA").text_sm().muted();
            ui.badge("已支持（浏览器连接器）").success();
        });
        ui.text(crate::webauthn_2fa::platform_capability_summary()).text_sm().muted();
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text("KDBX Challenge-Response").text_sm().muted();
            ui.badge("接口就绪").tone(Tone::Neutral);
        });
        ui.text("离线质询响应 trait 已就绪；Linux 可选 ctap2-native 边界（默认零额外依赖）。")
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

#[cfg(test)]
mod tests {
    use super::*;

    /// 真实临时库文件上的应用（路径有效、PIN 可挂靠）。
    fn app_with_temp_vault(pw: &str) -> (KeyVaultApp, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("v.kvlt");
        keyvault_core::store::create(&path, pw, &crate::demo::demo_vault()).expect("create");
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Settings, false);
        app.vault_path = path;
        (app, dir)
    }

    /// P0-5 回归：校验失败与旧口令错误都不消费提交、不推进纪元。
    #[test]
    fn change_password_validations_rejected() {
        let (mut app, _d) = app_with_temp_vault("old-master-1");
        let toasts0 = app.toasts.len();
        let epoch0 = app.lock_epoch;
        assert!(!apply_change_password(&mut app, "old-master-1", "short", "short"), "过短");
        assert!(!apply_change_password(&mut app, "old-master-1", "new-master-9", "new-master-8"), "不一致");
        assert!(!apply_change_password(&mut app, "old-master-1", "old-master-1", "old-master-1"), "新旧相同");
        assert!(!apply_change_password(&mut app, "wrong-pw", "new-master-9", "new-master-9"), "旧口令错");
        assert_eq!(app.toasts.len(), toasts0 + 4, "每条失败一次 Toast");
        assert_eq!(app.lock_epoch, epoch0, "失败路径不得推进纪元");
    }

    /// P0-5 回归：成功路径换密钥、推进纪元（reprompt 宽限失效）、清 PIN。
    #[test]
    fn change_password_success_rotates_and_clears_pin() {
        let (mut app, _d) = app_with_temp_vault("old-master-1");
        crate::pin_unlock::enable(&app.vault_path, "123456", "old-master-1")
            .expect("预置 PIN");
        assert!(crate::pin_unlock::is_enabled(&app.vault_path));
        let epoch0 = app.lock_epoch;
        assert!(apply_change_password(&mut app, "old-master-1", "new-master-9", "new-master-9"));
        assert!(app.lock_epoch > epoch0, "成功后必须推进 lock_epoch");
        assert!(!crate::pin_unlock::is_enabled(&app.vault_path), "旧 PIN 已清除");
        assert_eq!(
            app.master_password.as_ref().map(|p| p.as_str().to_owned()),
            Some("new-master-9".to_owned())
        );
        assert!(!app.locked, "重开成功保持解锁态");
        // 新口令可解库、旧口令解不开（文件确实换密）。
        let file = keyvault_core::store::open(&app.vault_path).expect("open");
        let new_key =
            keyvault_core::crypto::MasterKey::derive("new-master-9", &file.salt, &file.kdf)
                .expect("derive");
        assert!(file.unlock_with_key(&new_key).is_ok());
        let old_key =
            keyvault_core::crypto::MasterKey::derive("old-master-1", &file.salt, &file.kdf)
                .expect("derive");
        assert!(file.unlock_with_key(&old_key).is_err());
    }

    /// P0-5 回归：清理链关闭指纹开关（密钥环凭据已随改密失效）。
    #[test]
    fn credential_cleanup_disables_biometric_toggle() {
        let (mut app, _d) = app_with_temp_vault("old-master-1");
        app.cfg.biometric_unlock = true;
        let tips = credential_cleanup_after_change(&mut app);
        assert!(!app.cfg.biometric_unlock, "指纹解锁开关随清理关闭");
        assert!(
            tips.iter().any(|t| t.contains("主密码已修改")),
            "提示含改密结果：{tips:?}"
        );
    }
}

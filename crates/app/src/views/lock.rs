//! 锁定 / 首次创建页：整窗居中的品牌卡片。
//!
//! 两个分支：
//! - `first_run`：创建主密码（zxcvbn 强度条 + 确认密码 + 引导提示）；
//! - 已有保险库：解锁（密码输入 + 保险库文件路径 + 浏览其他保险库文件）。
//!
//! 文件对话框铁律：`pick_vault_file` 的结果在 `render()` 顶部、任何 `if`
//! 之外每帧无条件轮询（与密码库页共用同一 key）。

use cpui::{Align, FileDialog, IconName, Style, Ui};

use crate::app::KeyVaultApp;
use crate::theme::brand_logo;

/// 居中主卡片宽度。
const CARD_W: f32 = 420.0;

/// zxcvbn 等级词（score 0..=4 依次对应）。
const STRENGTH_WORDS: [&str; 5] = ["弱", "一般", "良好", "很强", "极佳"];

/// 渲染锁定 / 首次创建页（`app.locked` 时由 `app_run` 调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 文件对话框轮询（铁律：render 顶部、任何 if 之外、每帧无条件）。
    if let Some(paths) = ui.file_dialog_result("pick_vault_file")
        && let Some(p) = paths.first() {
            app.vault_path = p.clone();
            app.first_run = false;
            app.lock_error = None;
        }

    let t = ui.theme();
    let background = t.background;
    let surface = t.surface;
    let border = t.border;
    let radius_lg = t.radius_lg;

    let version_line = format!(
        "v{} · 本地加密 · Argon2id + XChaCha20-Poly1305",
        crate::platform::APP_VERSION
    );

    // 整窗背景铺满，垂直 + 水平居中：主卡片 + 底部提示行。
    ui.container(
        Style::column()
            .w_fill()
            .h_fill()
            .bg(background)
            .items_center()
            .justify_center()
            .gap(14),
    )
    .children(|ui| {
        // 居中 420px 主卡片。
        ui.container(
            Style::column()
                .w(CARD_W)
                .p(28)
                .gap(16)
                .bg(surface)
                .border(1, border)
                .rounded(radius_lg),
        )
        .children(|ui| {
            // 品牌区：图标 + 产品名 + 版本行。
            ui.row().w_fill().justify_center().children(|ui| {
                brand_logo(ui, 64.0);
            });
            ui.text("KeyVault")
                .text_size(24)
                .font_bold()
                .text_align(Align::Center)
                .w_fill();
            ui.text(&version_line)
                .text_sm()
                .muted()
                .text_align(Align::Center)
                .w_fill();

            if app.first_run {
                create_card(app, ui);
            } else {
                unlock_card(app, ui);
            }
        });

        // 底部提示行。
        ui.text("数据存放于本地 · vault.kvlt · 零云端依赖")
            .text_sm()
            .muted()
            .text_align(Align::Center)
            .w_fill();
    });
}

/// 首次创建主密码卡片（强度条 / 确认密码 / 创建按钮）。
fn create_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.heading("创建主密码");

    // 主密码（输入变化即清除旧错误）。
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("主密码").text_sm().muted();
        if ui
            .text_input(&mut app.lock_password)
            .password()
            .revealable()
            .w_fill()
            .changed()
        {
            app.lock_error = None;
        }
    });

    // 确认密码。
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("确认密码").text_sm().muted();
        if ui
            .text_input(&mut app.lock_confirm)
            .password()
            .revealable()
            .w_fill()
            .changed()
        {
            app.lock_error = None;
        }
    });

    // 密码强度条 + 等级词。
    strength_bar(app, ui);

    // 引导提示。
    ui.text("主密码用于派生加密密钥，遗失无法找回，请牢记。")
        .text_sm()
        .muted()
        .line_clamp(2);

    // 主按钮：空密码或两次不一致时禁用。
    let password = app.lock_password.clone();
    let can_create = !app.lock_password.is_empty() && app.lock_password == app.lock_confirm;
    if ui
        .button("创建保险库")
        .primary()
        .w_fill()
        .icon(IconName::ShieldCheck)
        .disabled(!can_create)
        .clicked()
    {
        match app.try_create(&password) {
            Ok(()) => {
                app.lock_error = None;
                app.lock_password.clear();
                app.lock_confirm.clear();
                app.toast_ok("保险库已创建", "主密码已生效，本地默认账户已就绪");
            }
            Err(e) => app.lock_error = Some(e.to_string()),
        }
    }

    // 次按钮：浏览已有保险库文件。
    browse_button(ui);

    // 演示数据（任何时候可用）。
    demo_button(app, ui);

    // 错误条。
    error_bar(app, ui);
}

/// 解锁已有保险库卡片。
fn unlock_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.heading("解锁保险库");

    // 主密码（输入变化即清除旧错误）。
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("主密码").text_sm().muted();
        if ui
            .text_input(&mut app.lock_password)
            .password()
            .revealable()
            .w_fill()
            .changed()
        {
            app.lock_error = None;
        }
    });

    // 保险库文件路径（只读展示）。
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("保险库文件").text_sm().muted();
        ui.text(app.vault_path.display())
            .text_sm()
            .mono()
            .muted()
            .truncate()
            .w_fill();
    });

    // 解锁按钮：空密码禁用。
    let password = app.lock_password.clone();
    let pw_empty = app.lock_password.is_empty();
    if ui
        .button("解锁")
        .primary()
        .w_fill()
        .icon(IconName::Unlock)
        .disabled(pw_empty)
        .clicked()
    {
        match app.try_unlock(&password) {
            Ok(()) => {
                app.lock_error = None;
                app.lock_password.clear();
                app.lock_confirm.clear();
                app.toast_ok("已解锁", "保险库已打开");
            }
            Err(e) => app.lock_error = Some(e.to_string()),
        }
    }

    // 次按钮：浏览其他保险库文件。
    browse_button(ui);

    // 演示数据（任何时候可用）。
    demo_button(app, ui);

    // 错误条。
    error_bar(app, ui);
}

/// zxcvbn 密码强度条（canvas 按百分比填充）+ 等级词。
fn strength_bar(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let track = t.muted;
    let danger = t.danger;
    let warning = t.warning;
    let success = t.success;

    // 空密码不填充；0..=4 分 → (score+1)/5。
    // zxcvbn 对长密码单次毫秒级：**仅密码内容变化时重算**，逐帧重算会卡顿。
    let pw_empty = app.lock_password.is_empty();
    let pw = app.lock_password.clone();
    let score = ui.local_mut("pw_score_cache", || (String::new(), 0_u8), |(last, score)| {
        if last != &pw {
            *score = keyvault_core::generator::zxcvbn_score(&pw);
            *last = pw.clone();
        }
        *score
    });
    let fill = if pw_empty {
        0.0
    } else {
        (score as f32 + 1.0) / 5.0
    };
    let word = if pw_empty {
        "未设置"
    } else {
        STRENGTH_WORDS[(score as usize).min(4)]
    };
    let color = match score {
        0 => danger,
        1 | 2 => warning,
        _ => success,
    };

    ui.canvas(cpui::Sizing::FILL, cpui::Sizing::Fixed(6.0))
        .paint(move |p| {
            let (w, h) = p.size();
            p.rounded(cpui::Rect::new(0.0, 0.0, w, h), 3.0, track);
            if fill > 0.0 {
                // 至少画满一个圆角块，且不超过轨道宽。
                let fw = (w * fill).max(h).min(w);
                p.rounded(cpui::Rect::new(0.0, 0.0, fw, h), 3.0, color);
            }
        });
    ui.text(format!("密码强度：{word}")).text_sm().muted();
}

/// 「浏览已有保险库文件」次按钮（打开系统文件选择框）。
fn browse_button(ui: &mut Ui<'_>) {
    if ui
        .button("浏览已有保险库文件")
        .outline()
        .w_fill()
        .icon(IconName::FolderOpen)
        .clicked()
    {
        ui.show_file_dialog(
            "pick_vault_file",
            FileDialog::open_file()
                .title("选择保险库文件")
                .filter("KeyVault 保险库", &["kvlt"]),
        );
    }
}

/// 「载入演示数据」ghost 按钮（任何时候可见）。
fn demo_button(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if ui
        .button("载入演示数据")
        .ghost()
        .w_fill()
        .icon(IconName::Sparkle)
        .clicked()
    {
        app.seed_demo();
    }
}

/// 错误条（可关闭；关闭即清除状态）。
fn error_bar(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let err = app.lock_error.clone();
    if let Some(err) = err
        && ui.alert(&err).danger().closable().closed() {
            app.lock_error = None;
        }
}

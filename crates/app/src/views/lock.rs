//! 锁定 / 首次创建页：整窗居中的品牌卡片。
//!
//! 两个分支：
//! - `first_run`：创建主密码（zxcvbn 强度条 + 确认密码 + 引导提示）；
//! - 已有保险库：解锁（密码输入 + 保险库文件路径 + 浏览其他保险库文件）。
//!
//! 文件对话框铁律：`pick_vault_file` 的结果在 `render()` 顶部、任何 `if`
//! 之外每帧无条件轮询（与密码库页共用同一 key）。

use std::time::{Duration, Instant};

use cpui::{Align, FileDialog, IconName, Style, Ui};

use crate::app::KeyVaultApp;
use crate::daemon_client::{self, DaemonClient, StatusInfo};
use crate::theme::brand_logo;

/// 居中主卡片宽度。
const CARD_W: f32 = 420.0;

/// 锁定页 keyvaultd 探测节流间隔（probe 是 socket 连接，严禁每帧探测）。
const DAEMON_PROBE_INTERVAL: Duration = Duration::from_secs(10);

/// 锁定页 keyvaultd 探测缓存（`ui.local_mut` 承载，跨帧持久）。
#[derive(Debug, Clone, Default)]
struct DaemonProbe {
    /// 最近一次探测结果（`None` = 服务未运行 / 连接失败）。
    status: Option<StatusInfo>,
    /// 最近探测时刻（`None` = 尚未探测 → 首帧探测一次）。
    at: Option<Instant>,
}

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

    // 系统指纹 / 生物识别解锁按钮（启用且密钥环已有凭据时展示；带缓存不每帧查 Keychain）。
    if app.cfg.biometric_unlock && crate::biometric::has_stored_cached(&app.vault_path) {
        let provider = crate::biometric::provider_name();
        let busy = crate::biometric::is_busy();
        let label = if busy {
            format!("正在等待 {provider} 验证…")
        } else {
            format!("使用 {provider} 解锁")
        };
        if ui
            .button(label)
            .outline()
            .w_fill()
            .icon(IconName::ShieldCheck)
            .disabled(busy)
            .clicked()
            && let Some(bus) = app.bus.clone()
        {
            app.lock_error = None;
            crate::biometric::start_verify(
                &bus,
                crate::biometric::BioPurpose::Unlock,
                "解锁 KeyVault 本地密码库",
            );
        }
    }

    // 次按钮：浏览其他保险库文件。
    browse_button(ui);

    // 演示数据（任何时候可用）。
    demo_button(app, ui);

    // 错误条。
    error_bar(app, ui);

    // Wave 7.5 Track C：检测到 keyvaultd 在跑且已锁定 → 服务模式入口。
    daemon_entry(app, ui);
}

/// 锁定页底部服务模式入口：keyvaultd 在跑且已锁定时，输入主密码
/// `client.unlock` 成功后直接 `daemon_vault::activate` 进入轻量代理视图
/// （本进程零解密副本）。探测经 `ui.local_mut` 缓存 10s 节流，严禁每帧
/// socket 连接。
fn daemon_entry(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 探测节流：未探测过或距上次 >10s 才真正 connect（~500ms 预算）。
    let mut probe: DaemonProbe =
        ui.local_mut("lock_daemon_probe", DaemonProbe::default, |s| s.clone());
    if probe.at.is_none_or(|t| t.elapsed() > DAEMON_PROBE_INTERVAL) {
        probe.status = daemon_client::probe_default();
        probe.at = Some(Instant::now());
        ui.local_mut("lock_daemon_probe", DaemonProbe::default, |s| *s = probe.clone());
    }
    // 仅「运行中且已锁定」展示入口（已解锁的接管由启动流程负责）。
    if !matches!(&probe.status, Some(status) if status.locked) {
        return;
    }

    let border = ui.theme().border;
    let mut pw: String = ui.local_mut("lock_daemon_pw", String::new, |s| s.clone());
    let mut want_unlock = false;
    ui.container(Style::column().w_fill().gap(8).pt(6)).children(|ui| {
        // 1px 分割线。
        ui.container(Style::row().h(1).w_fill().bg(border)).children(|_| {});
        ui.text("检测到后台服务 keyvaultd（已锁定）——可不解锁本地库，直接进入服务模式：")
            .text_sm()
            .muted()
            .line_clamp(2);
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text_input(&mut pw)
                .placeholder("主密码（解锁后台服务）")
                .password()
                .revealable()
                .mono()
                .w_fill();
            if ui
                .button("解锁后台服务并进入")
                .outline()
                .small()
                .icon(IconName::Server)
                .disabled(pw.is_empty())
                .clicked()
            {
                want_unlock = true;
            }
        });
    });
    let password = pw.clone();
    ui.local_mut("lock_daemon_pw", String::new, |s| *s = pw);
    if !want_unlock {
        return;
    }
    // 新连接：unlock → status → activate 进入服务代理视图。
    match DaemonClient::connect(&daemon_client::default_socket_path())
        .and_then(|mut c| c.unlock(&password).map(|_| c))
        .and_then(|mut c| c.status())
    {
        Ok(status) => {
            crate::views::daemon_vault::activate(status);
            ui.local_mut("lock_daemon_pw", String::new, |s| s.clear());
            app.toast_ok(
                "已进入服务代理模式",
                "本窗口未解密本地库；全部数据经 keyvaultd 现取",
            );
        }
        Err(e) => app.toast_err("解锁服务失败", e),
    }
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

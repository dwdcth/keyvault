//! 两个分支：
//! - `first_run`：创建主密码（zxcvbn 强度条 + 确认密码 + 目标路径 + 更换位置 / 打开已有库）；
//! - 已有保险库：解锁（密码输入 + 保险库文件路径 + 打开其他库 / 新建保险库）。
//!
//! 文件对话框铁律：`pick_vault_file` 与 `pick_new_vault_file` 的结果必须在
//! `render()` 顶部、任何 `if` 之外每帧无条件轮询。

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cpui::{Align, FileDialog, IconName, Style, Ui};

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::daemon_client::{self, DaemonClient};
use crate::theme::brand_logo;

/// 居中主卡片宽度。
const CARD_W: f32 = 420.0;

/// 锁定页 keyvaultd 探测发起节流间隔（探测在后台线程，此处只控发起频率）。
const DAEMON_PROBE_INTERVAL: Duration = Duration::from_secs(10);

/// zxcvbn 等级词（score 0..=4 依次对应）。
const STRENGTH_WORDS: [&str; 5] = ["弱", "一般", "良好", "很强", "极佳"];

/// 从解锁页点「新建保险库」切入创建页时记住原保险库路径，供「返回解锁」还原。
static PREV_VAULT_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

fn lock_prev_path() -> std::sync::MutexGuard<'static, Option<PathBuf>> {
    PREV_VAULT_PATH.lock().unwrap_or_else(|e| e.into_inner())
}

/// 规范化父目录（裸相对文件名如 `"vault.kvlt"` 的 `parent()` 为 `Some("")`，映射为 `.`）。
fn parent_dir_or_dot(current: &Path) -> Option<&Path> {
    let dir = current.parent()?;
    if dir.as_os_str().is_empty() {
        Some(Path::new("."))
    } else {
        Some(dir)
    }
}

/// 扫描当前保险库同目录下的其它 `.kvlt` 文件（排序返回；目录不可读时静默为空）。
fn discover_sibling_vaults(current: &Path) -> Vec<String> {
    let Some(dir) = parent_dir_or_dot(current) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut found: Vec<String> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("kvlt"))
        })
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    found.sort();
    found
}

/// 用于路径去重的规范键（优先 `canonicalize`，文件暂不存在时退回原字符串）。
fn path_dedup_key(raw: &str) -> String {
    std::fs::canonicalize(raw)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| raw.to_owned())
}

/// 构造锁定页密码库下拉选项：当前路径置顶，合并存活的 MRU 历史与同目录 `.kvlt` 并去重。
fn vault_history_options(
    recent: &[String],
    current: &Path,
    siblings: &[String],
) -> Vec<(String, String)> {
    let mut seen: Vec<String> = Vec::with_capacity(recent.len() + siblings.len() + 1);
    let mut paths: Vec<String> = Vec::with_capacity(recent.len() + siblings.len() + 1);
    let mut push_unique = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = path_dedup_key(trimmed);
        if !seen.iter().any(|k| k == &key) {
            seen.push(key);
            paths.push(trimmed.to_owned());
        }
    };
    let cur_str = current.to_string_lossy();
    push_unique(&cur_str);
    for p in recent {
        let trimmed = p.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_file() {
            push_unique(trimmed);
        }
    }
    for p in siblings {
        push_unique(p);
    }
    paths
        .into_iter()
        .map(|full| {
            let name = Path::new(&full)
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .unwrap_or(&full);
            (full.clone(), format!("{name} — {full}"))
        })
        .collect()
}

/// 若用户在保存对话框未填后缀，自动补 `.kvlt`。
fn ensure_kvlt_ext(mut path: PathBuf) -> PathBuf {
    if path.extension().is_none() {
        path.set_extension("kvlt");
    }
    path
}

/// 切入创建新保险库模式（仅在从解锁态切换时保存原路径，保留随时返回的退路）。
fn enter_create_mode(
    app: &mut KeyVaultApp,
    prev: &mut Option<PathBuf>,
    chosen: PathBuf,
) {
    if !app.first_run {
        *prev = Some(app.vault_path.clone());
    }
    app.vault_path = ensure_kvlt_ext(chosen);
    app.first_run = true;
    app.lock_password.clear();
    app.lock_confirm.clear();
    app.lock_error = None;
}

/// 从新建模式取消并返回原保险库解锁页。
fn return_to_unlock(app: &mut KeyVaultApp, prev: &mut Option<PathBuf>) {
    if let Some(old_path) = prev.take() {
        app.vault_path = old_path;
        app.first_run = false;
        app.lock_password.clear();
        app.lock_confirm.clear();
        app.lock_error = None;
    }
}

/// 切换打开已有保险库文件（清掉残留密码与返回路径，并记住存在的文件）。
fn switch_to_existing(app: &mut KeyVaultApp, prev: &mut Option<PathBuf>, chosen: PathBuf) {
    *prev = None;
    let should_remember = chosen.is_file();
    app.vault_path = chosen;
    app.first_run = false;
    app.lock_password.clear();
    app.lock_confirm.clear();
    app.lock_error = None;
    if should_remember {
        let vp = app.vault_path.clone();
        app.cfg.record_recent_vault(&vp);
        app.save_cfg();
    }
}

/// 锁定页密码库下拉缓存（完整缓存 `vault_history_options`，纯重绘帧零 stat/canonicalize）。
#[derive(Default)]
struct VaultHistoryCache {
    dir: PathBuf,
    recent: Vec<String>,
    current: PathBuf,
    at: Option<Instant>,
    opts: Vec<(String, String)>,
}

/// 服务模式密码局部状态的默认值 `(password, lock_epoch, vault_path)`。
fn daemon_pw_default() -> (String, u64, PathBuf) {
    (String::new(), 0, PathBuf::new())
}

/// 切换锁定页模式或目标库时立即清空服务模式局部明文密码。
fn clear_daemon_pw(ui: &mut Ui<'_>) {
    ui.local_mut("lock_daemon_pw", daemon_pw_default, |s| {
        s.0.clear();
    });
}

/// 渲染锁定 / 首次创建页（`app.locked` 时由 `app_run` 调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 文件对话框轮询（铁律：render 顶部、任何 if 之外、每帧无条件）。
    if let Some(paths) = ui.file_dialog_result("pick_vault_file")
        && let Some(p) = paths.first().cloned()
    {
        switch_to_existing(app, &mut lock_prev_path(), p);
        clear_daemon_pw(ui);
    }
    if let Some(paths) = ui.file_dialog_result("pick_new_vault_file")
        && let Some(p) = paths.first().cloned()
    {
        enter_create_mode(app, &mut lock_prev_path(), p);
        clear_daemon_pw(ui);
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

        // 底部提示行：展示当前所选保险库文件名（缺失时回退 vault.kvlt）。
        let footer_name = app
            .vault_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or("vault.kvlt");
        let footer_line = format!("数据存放于本地 · {footer_name} · 零云端依赖");
        ui.text(&footer_line)
            .text_sm()
            .muted()
            .text_align(Align::Center)
            .w_fill();
    });
}

/// 首次创建主密码卡片（强度条 / 确认密码 / 创建按钮）。
fn create_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.heading("创建主密码");

    // 主密码（输入变化即清除旧错误；回车直接提交创建）。
    let mut submit = false;
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("主密码").text_sm().muted();
        let input = ui
            .text_input(&mut app.lock_password)
            .password()
            .revealable()
            .w_fill()
            .response();
        if input.changed() {
            app.lock_error = None;
        }
        submit |= input.submitted();
    });

    // 确认密码（回车同样提交）。
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("确认密码").text_sm().muted();
        let input = ui
            .text_input(&mut app.lock_confirm)
            .password()
            .revealable()
            .w_fill()
            .response();
        if input.changed() {
            app.lock_error = None;
        }
        submit |= input.submitted();
    });

    // 密码强度条 + 等级词。
    strength_bar(app, ui);

    // 加密算法（默认 XChaCha20-Poly1305；均属 256 位抗量子对称加密）。
    let mut cipher_val = ui.local_mut("lock_create_cipher", || "xchacha20".to_owned(), |s| s.clone());
    let cipher_opts = [("xchacha20".to_owned(), "XChaCha20-Poly1305（默认）"), ("aes256gcm".to_owned(), "AES-256-GCM")];
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("加密算法").text_sm().muted();
        ui.select(&mut cipher_val, &cipher_opts).w_fill();
    });
    let chosen_cipher = if cipher_val == "aes256gcm" { keyvault_core::crypto::VaultCipher::Aes256Gcm } else { keyvault_core::crypto::VaultCipher::XChaCha20Poly1305 };
    ui.local_mut("lock_create_cipher", || "xchacha20".to_owned(), |s| *s = cipher_val);

    // 目标保存路径（明示即将写入的文件位置，避免误覆盖）。
    let target_exists = app.vault_path.exists();
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("保险库文件").text_sm().muted();
        ui.text(app.vault_path.display())
            .text_sm()
            .mono()
            .muted()
            .truncate()
            .w_fill();
    });

    if app.first_run && target_exists {
        ui.alert("目标保险库文件已存在，为避免覆盖已有数据，请更换保存位置或直接打开已有库。")
            .danger();
    }

    // 引导提示。
    ui.text("主密码用于派生加密密钥，遗失无法找回，请牢记。")
        .text_sm()
        .muted()
        .line_clamp(2);

    // 主按钮：空密码、两次不一致或目标已存在时禁用（禁止静默覆盖已有库）。
    let password = app.lock_password.clone();
    let can_create = !app.lock_password.is_empty()
        && app.lock_password == app.lock_confirm
        && !target_exists;
    if ui
        .button("创建保险库")
        .primary()
        .w_fill()
        .icon(IconName::ShieldCheck)
        .disabled(!can_create)
        .clicked()
    {
        submit = true;
    }
    if submit && can_create {
        match create_vault_with_cipher(app, &password, chosen_cipher) {
            Ok(()) => {
                *lock_prev_path() = None;
                app.lock_error = None;
                app.lock_password.clear();
                app.lock_confirm.clear();
                app.toast_ok("保险库已创建", "主密码已生效，本地默认账户已就绪");
            }
            Err(e) => app.lock_error = Some(e.to_string()),
        }
    }

    // 次按钮行：打开已有库 / 更换新建位置。
    let current_path = app.vault_path.clone();
    ui.row().w_fill().gap(8).children(|ui| {
        open_vault_button(ui, "打开已有库");
        new_vault_button(ui, "更换位置", &current_path);
    });

    // 从已有库切来 → 提供「返回解锁」；真正首次创建且目标不存在 → 提供「载入演示数据」。
    let has_prev = lock_prev_path().is_some();
    if has_prev {
        if ui
            .button("返回解锁原保险库")
            .ghost()
            .w_fill()
            .icon(IconName::Unlock)
            .clicked()
        {
            return_to_unlock(app, &mut lock_prev_path());
            clear_daemon_pw(ui);
        }
    } else {
        demo_button(app, ui);
    }

    // 错误条。
    error_bar(app, ui);
}

/// 按选定对称算法创建新保险库（KVLT v2），随后通过 `try_unlock` 同步内部状态。
fn create_vault_with_cipher(app: &mut KeyVaultApp, password: &str, cipher: keyvault_core::crypto::VaultCipher) -> Result<(), keyvault_core::CoreError> {
    let mut vault = keyvault_core::model::Vault::default();
    vault.accounts.push(keyvault_core::model::Account {
        id: keyvault_core::model::Vault::new_uuid(),
        label: "本地保险库".to_owned(),
        kind: keyvault_core::model::AccountKind::Local,
        color_seed: app.cfg.accent,
        locked: false,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        last_sync_at: None,
    });
    keyvault_core::store::create_with_options(&app.vault_path, password, &vault, cipher, keyvault_core::crypto::ARGON2_DEFAULT)?;
    app.try_unlock(password)?;
    app.first_run = false;
    Ok(())
}

/// 解锁已有保险库卡片。
fn unlock_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.heading("解锁保险库");

    // 主密码（输入变化即清除旧错误；回车直接提交解锁）。
    let mut submit = false;
    ui.column().gap(4).w_fill().children(|ui| {
        ui.text("主密码").text_sm().muted();
        let input = ui
            .text_input(&mut app.lock_password)
            .password()
            .revealable()
            .w_fill()
            .response();
        if input.changed() {
            app.lock_error = None;
        }
        submit |= input.submitted();
    });

    // 保险库文件路径：合并存活历史与同目录 `.kvlt`（完整结果缓存 2 秒，纯重绘零 syscall）。
    let dir_key = parent_dir_or_dot(&app.vault_path)
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let vp_clone = app.vault_path.clone();
    let recent_ref = &app.cfg.recent_vaults;
    let history_opts = ui.local_mut(
        "lock_vault_history_cache",
        VaultHistoryCache::default,
        |cache| {
            let expired = cache
                .at
                .map(|t| t.elapsed() >= Duration::from_secs(2))
                .unwrap_or(true);
            if cache.dir != dir_key
                || cache.recent != *recent_ref
                || cache.current != vp_clone
                || expired
            {
                let siblings = discover_sibling_vaults(&vp_clone);
                cache.opts = vault_history_options(recent_ref, &vp_clone, &siblings);
                cache.dir = dir_key.clone();
                cache.recent = recent_ref.clone();
                cache.current = vp_clone.clone();
                cache.at = Some(Instant::now());
            }
            cache.opts.clone()
        },
    );
    ui.column().gap(4).w_fill().children(|ui| {
        if history_opts.len() > 1 {
            ui.text(format!("保险库文件（共 {} 个，点击切换）", history_opts.len()))
                .text_sm()
                .muted();
            let mut selected = app.vault_path.to_string_lossy().into_owned();
            if ui.select(&mut selected, &history_opts).w_fill().changed() {
                switch_to_existing(app, &mut lock_prev_path(), PathBuf::from(selected));
                clear_daemon_pw(ui);
            }
        } else {
            ui.text("保险库文件").text_sm().muted();
            ui.text(app.vault_path.display())
                .text_sm()
                .mono()
                .muted()
                .truncate()
                .w_fill();
        }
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
        submit = true;
    }
    if submit && !pw_empty {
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
                app.vault_path.clone(),
                app.lock_epoch,
                "解锁 KeyVault 本地密码库",
            );
        }
    }

    // 次按钮行：打开其他库 / 新建保险库（并排均衡布局）。
    let current_path = app.vault_path.clone();
    ui.row().w_fill().gap(8).children(|ui| {
        open_vault_button(ui, "打开其他库");
        new_vault_button(ui, "新建保险库", &current_path);
    });

    // 错误条。
    error_bar(app, ui);

    // Wave 7.5 Track C：检测到 keyvaultd 在跑且已锁定 → 服务模式入口。
    daemon_entry(app, ui);
}

/// 锁定页底部服务模式入口：keyvaultd 在跑且已锁定时，输入主密码
/// `client.unlock` 成功后直接 `daemon_vault::activate` 进入轻量代理视图
/// （本进程零解密副本）。Wave 8：探测卸载到 UiBus 后台线程（经
/// `AppMsg::DaemonProbed` 回写 `app.daemon_status`），本函数只做 10 秒
/// 节流的**发起**与结果消费——UI 线程不再有 socket 往返。
fn daemon_entry(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 节流：未探测过或距上次发起 >10s 才起后台探测线程。
    let last: Option<Instant> = ui.local_mut("lock_daemon_probe_at", || None, |s| *s);
    if last.is_none_or(|t| t.elapsed() > DAEMON_PROBE_INTERVAL) {
        ui.local_mut("lock_daemon_probe_at", || None, |s| {
            *s = Some(Instant::now())
        });
        if let Some(bus) = app.bus.clone() {
            bus.spawn(|bus| {
                bus.send(AppMsg::DaemonProbed(daemon_client::probe_default()));
            });
        }
    }
    // 仅「运行中且已锁定」展示入口（已解锁的接管由启动流程负责）。
    let Some(daemon_vault_path) = app
        .daemon_status
        .as_ref()
        .filter(|status| status.locked)
        .map(|status| status.vault_path.clone())
    else {
        return;
    };

    let border = ui.theme().border;
    // 服务模式密码（弹窗局部）：跟随 lock_epoch 与当前库路径失效（Wave 8 P0-9）。
    let (mut pw, seen_epoch, seen_path): (String, u64, PathBuf) =
        ui.local_mut("lock_daemon_pw", daemon_pw_default, |s| s.clone());
    if seen_epoch != app.lock_epoch || seen_path != app.vault_path {
        pw.clear();
    }
    let daemon_path_str = daemon_vault_path.trim();
    let daemon_note = if daemon_path_str.is_empty() {
        Some("注意：后台服务可能正在服务于其他保险库文件。".to_owned())
    } else if Path::new(daemon_path_str) != app.vault_path.as_path() {
        Some(format!(
            "注意：后台服务指向 {daemon_path_str}，与当前所选文件不同。"
        ))
    } else {
        None
    };
    let mut want_unlock = false;
    ui.container(Style::column().w_fill().gap(8).pt(6)).children(|ui| {
        // 1px 分割线。
        ui.container(Style::row().h(1).w_fill().bg(border)).children(|_| {});
        ui.text("检测到后台服务 keyvaultd（已锁定）——可不解锁本地库，直接进入服务模式：")
            .text_sm()
            .muted()
            .line_clamp(2);
        if let Some(note) = &daemon_note {
            ui.text(note).text_sm().muted().line_clamp(2);
        }
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            let submitted = ui
                .text_input(&mut pw)
                .placeholder("主密码（解锁后台服务）")
                .password()
                .revealable()
                .mono()
                .w_fill()
                .response()
                .submitted();
            if ui
                .button("解锁后台服务并进入")
                .outline()
                .small()
                .icon(IconName::Server)
                .disabled(pw.is_empty())
                .clicked()
                || (submitted && !pw.is_empty())
            {
                want_unlock = true;
            }
        });
    });
    let password = pw.clone();
    let vp_now = app.vault_path.clone();
    ui.local_mut("lock_daemon_pw", daemon_pw_default, |s| {
        *s = (pw, app.lock_epoch, vp_now);
    });
    if !want_unlock {
        return;
    }
    // 新连接：unlock → status → activate 进入服务代理视图。
    match DaemonClient::connect(&daemon_client::default_socket_path())
        .and_then(|mut c| c.unlock(&password).map(|_| c))
        .and_then(|mut c| c.status())
    {
        Ok(status) => {
            app.lock_password.clear();
            app.lock_confirm.clear();
            crate::views::daemon_vault::activate(status);
            clear_daemon_pw(ui);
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

/// 「打开已有库 / 打开其他库」次按钮（打开系统文件选择框）。
fn open_vault_button(ui: &mut Ui<'_>, label: &str) {
    if ui
        .button(label)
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

/// 「新建保险库 / 更换位置」次按钮（保存对话框选择新 `.kvlt` 文件位置）。
fn new_vault_button(ui: &mut Ui<'_>, label: &str, current_path: &Path) {
    if ui
        .button(label)
        .outline()
        .w_fill()
        .icon(IconName::Plus)
        .clicked()
    {
        let mut dialog = FileDialog::save_file()
            .title("新建保险库文件")
            .file_name("vault-new.kvlt")
            .filter("KeyVault 保险库", &["kvlt"]);
        if let Some(dir) = current_path.parent()
            && dir.is_dir()
        {
            dialog = dialog.directory(dir);
        }
        ui.show_file_dialog("pick_new_vault_file", dialog);
    }
}

/// 「载入演示数据」ghost 按钮（**仅首次创建页且目标文件不存在**时显示——
/// Wave 8 P0-1：绝不静默覆盖既有 `vault.kvlt`）。
fn demo_button(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if !app.first_run || app.vault_path.exists() {
        return;
    }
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

#[cfg(test)]
#[path = "lock_tests.rs"]
mod tests;

//! 密码库详情面板：条目类型化字段的只读展示与操作。
//!
//! 面板渲染基于闭包外构建的 [`DetailView`] 快照（[`build`]）；所有交互都在
//! 普通容器闭包内**直接**派发到 `app`（不经过表格闭包，无借用冲突——快照
//! 为独立本地数据，与 `&mut app` 互不借用）。
//!
//! 机密字段（密码 / 卡号 / CVV / SSH 私钥 / 隐藏自定义字段 / 环境变量值）
//! 共用 `app.vault_reveal_pw` 显隐开关；操作包括复制、编辑、收藏、
//! 恢复（回收站）、移入回收站与彻底删除（经 `modal_confirm_delete`）。

use cpui::{IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::card_style;
use crate::views::modals_reprompt::{guard, PendingSecret};

use super::detail_fields::{
    KindView, LABEL_W, build, copy_expanding, custom_fields, expiry_row, kind_fields,
    labeled_copy_row, mask_secret, notes_row, plain_row, tags_row, DetailView,
};
use super::rows_cache::kind_icon;

/// 详情面板内可点击的筛选跳转动作（在 `vault::render` 顶层写回 `vault_filter_local`）。
pub(crate) enum DetailJump {
    /// 按标签筛选。
    Tag(String),
    /// 按文件夹 ID 筛选。
    Folder(String),
    /// 按账户 ID 筛选。
    Account(String),
}

/// 详情面板渲染（`app.vault_selected` 为 `Some` 时由 `vault::render` 调用）。
pub(crate) fn render(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    jump: &mut Option<DetailJump>,
) {
    let Some(id) = app.vault_selected.clone() else {
        return;
    };
    let Some(d) = build(app, &id) else {
        // 条目已不存在（如被彻底删除）→ 清空选中。
        app.vault_selected = None;
        return;
    };
    // P0-4：行内显隐收敛——切换选中条目时清上一条目的行显隐状态。
    crate::views::modals_reprompt::focus_item(&id);

    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        header_row(app, ui, &d);
        // 用户名。
        if !d.username.is_empty() {
            labeled_copy_row(app, ui, &d, tr("用户名"), &d.username, tr("用户名"));
        }
        // 密码（显隐 / 复制 / 编辑 / 恢复 / 删除）。
        password_row(app, ui, &d);
        // 动态验证码。
        totp_row(app, ui, &d);
        // 主 URL（复制 + 打开：URL Overrides 改写 + 安全校验后拉起浏览器）。
        if !d.url.is_empty() {
            url_row(app, ui, &d);
        }
        // 次要 URL（Wave 8：次要 `urls` 一并展示，可复制；Wave 10 P1-1：
        // 非默认匹配模式以徽章标注）。
        for (idx, (u, mode)) in d.urls.iter().enumerate() {
            let url = u.clone();
            let mode = *mode;
            ui.key(("sec_url", idx, u.as_str()), |ui| {
                labeled_copy_row(app, ui, &d, if idx == 0 { tr("其他网址") } else { "" }, &url, tr("网址"));
                if let Some(label) = mode_label(mode) {
                    ui.badge(tr(label)).tone(Tone::Neutral);
                }
            });
        }
        // 类型化字段（按 kind 只读展示）。
        kind_fields(app, ui, &d);
        // 自定义字段。
        custom_fields(app, ui, &d);
        // 密码历史（P1-2）。
        password_history(app, ui, &d);
        // 标签 / 文件夹 / 账户（均支持点击快捷筛选）/ 时间元信息 / 备注。
        tags_row(ui, &d, jump);
        if let Some(fid) = &d.folder_id {
            clickable_meta_row(ui, tr("文件夹"), &d.folder, tr("筛选此文件夹"), || {
                *jump = Some(DetailJump::Folder(fid.clone()));
            });
        } else {
            plain_row(ui, tr("文件夹"), &d.folder);
        }
        if !d.account_label.is_empty() {
            if !d.account_id.is_empty() {
                clickable_meta_row(ui, tr("账户"), &d.account_label, tr("筛选此账户"), || {
                    *jump = Some(DetailJump::Account(d.account_id.clone()));
                });
            } else {
                plain_row(ui, tr("账户"), &d.account_label);
            }
        }
        render_org_meta_row(app, ui, &d);
        plain_row(ui, tr("更新时间"), &d.updated_disp);
        if let Some((disp, expired)) = &d.expires_disp {
            expiry_row(ui, disp, *expired);
        }
        notes_row(app, ui, &d);
        // 附件区块（Wave 3：上传 / 下载 / 删除 / 预览，独立文件实现）。
        // Wave 10 Track E：Auto-Type 序列模板行。
        crate::autotype_ui::render_detail_row(app, ui, &id);
        super::attachments::render(app, ui);
        // Passkeys 区块（Wave 7：与本条目 URL 域名匹配的 WebAuthn 凭据；
        // Wave 8 起次要 URLs 同样参与匹配）。
        super::passkeys::render(app, ui, &d.passkey_urls);
        // `.env` 导入 / 导出区块（Wave 7.5：仅环境变量条目）。
        if matches!(&d.kind, KindView::Env { .. }) {
            super::env_io::render(app, ui, &d.id);
        }
    });
}

/// 头行：类型徽章 + 名称 + 收藏星（激活态着色）+ 类型图标 + 关闭按钮。
fn header_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        let t = ui.theme();
        let muted_fg = t.muted_foreground;
        ui.badge(tr(d.tag.label())).primary();
        if d.reprompt {
            ui.badge(tr("主密码重验")).warning();
        }
        if d.archived {
            ui.badge(tr("已归档")).warning();
        }
        ui.heading(&d.name).w_fill().truncate();
        // 收藏星（Wave 8）：激活态强调色、未收藏弱化色；整星容器可点切换。
        let star_color = if d.favorite { t.accent } else { muted_fg };
        let radius_sm = t.radius_sm;
        let (_, resp) = ui
            .container(Style::row().p(4).rounded(radius_sm))
            .children_with_response(|ui| {
                ui.icon(IconName::Star).size(16).text_color(star_color);
            });
        if resp.clicked() {
            super::row_actions::toggle_favorite_and_save(app, &d.id);
        }
        // 快捷编辑 / 复制为新条目（reprompt 条目先过主密码门控）。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Edit)
            .tooltip(tr("编辑条目"))
            .clicked()
            && guard(ui, app, &d.id, d.reprompt, PendingSecret::EditItem)
        {
            app.open_edit(Some(&d.id));
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip(tr("复制为新条目"))
            .clicked()
            && guard(ui, app, &d.id, d.reprompt, PendingSecret::DuplicateItem)
        {
            super::row_actions::open_duplicate(app, &d.id);
        }
        // 条目图标（自定义图标 → 联网 Favicon → 内置品牌徽章）+ 关闭按钮。
        let resolved_icon = app
            .item(Some(&d.id))
            .and_then(|item| crate::brand_icons::resolve_icon(app, item, ui.waker()));
        if let Some(bmp) = resolved_icon {
            ui.image(bmp.as_ref()).size(18, 18);
        } else {
            ui.icon(kind_icon(d.tag)).size(16).text_color(muted_fg);
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Close)
            .tooltip(tr("关闭详情"))
            .clicked()
        {
            app.vault_selected = None;
        }
    });
}

/// 密码行：显隐 / 复制 / 编辑，及恢复（回收站）或移入回收站 / 彻底删除。
fn password_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    let revealed = app.vault_reveal_pw;
    let shown: String = if revealed {
        d.password.clone()
    } else {
        mask_secret(&d.password)
    };
    let eye = if revealed {
        IconName::EyeOff
    } else {
        IconName::Eye
    };
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(tr("密码")).text_sm().muted().w(LABEL_W);
        ui.text(&shown).text_sm().mono().truncate().w_fill();
        // 显隐切换（P1-3：reprompt 条目先验证主密码）。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(eye)
            .tooltip(if revealed {
                tr("隐藏明文")
            } else {
                tr("显示明文")
            })
            .clicked()
            && guard(ui, app, &d.id, d.reprompt, PendingSecret::Reveal)
        {
            app.set_reveal_pw(!app.vault_reveal_pw);
        }
        // 复制 / 编辑。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip(tr("复制密码"))
            .clicked()
            && guard(ui, app, &d.id, d.reprompt, PendingSecret::CopyPassword)
        {
            copy_expanding(app, &d.password, tr("密码"), &d.id);
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Edit)
            .tooltip(tr("编辑条目"))
            .clicked()
            // P0-4：编辑器内可见明文（密码 / 私钥 / TOTP），reprompt 条目
            // 打开编辑同样先过门控（宽限期内直接放行）。
            && guard(ui, app, &d.id, d.reprompt, PendingSecret::EditItem)
        {
            app.open_edit(Some(&d.id));
        }
        // 回收站条目：恢复 + 彻底删除；正常条目：移入回收站（确认弹窗）。
        if d.deleted {
            if ui
                .button("")
                .outline()
                .small()
                .icon_only()
                .icon(IconName::Refresh)
                .tooltip(tr("恢复条目"))
                .clicked()
            {
                super::row_actions::restore_and_save(app, &d.id);
            }
            if ui
                .button("")
                .danger()
                .small()
                .icon_only()
                .icon(IconName::Trash)
                .tooltip(tr("彻底删除"))
                .clicked()
            {
                app.modal_confirm_delete = Some(d.id.clone());
            }
        } else if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Trash)
            .tooltip(tr("移入回收站"))
            .clicked()
        {
            app.modal_confirm_delete = Some(d.id.clone());
        }
        // 归档 / 取消归档（P1-4：与回收站互斥——回收站条目不显示）。
        if !d.deleted {
            let (icon, tip) = if d.archived {
                (IconName::Undo, tr("取消归档"))
            } else {
                (IconName::Archive, tr("归档（列表默认隐藏）"))
            };
            if ui
                .button("")
                .ghost()
                .small()
                .icon_only()
                .icon(icon)
                .tooltip(tip)
                .clicked()
            {
                let mut toggled = false;
                if let Some(vault) = app.vault.as_mut()
                    && let Some(it) = vault.item_mut(&d.id)
                {
                    let now = chrono::Utc::now();
                    it.archived_at = if it.is_archived() { None } else { Some(now) };
                    it.updated_at = now;
                    keyvault_core::bitwarden::sync::mark_dirty(vault, &d.id);
                    toggled = true;
                }
                if toggled
                    && let Err(e) = app.save_vault()
                {
                    app.toast_err(tr("保存失败"), e.to_string());
                }
            }
        }
    });
}

/// 倒序展示下标 → 原始正向存储下标（`detail_fields::build` 已对
/// `password_history` 执行 `.rev()`，而 `modals_reprompt::execute` 按正向存储索引取值）。
fn history_orig_index(hist_len: usize, rev_idx: usize) -> Option<usize> {
    hist_len.checked_sub(1)?.checked_sub(rev_idx)
}

/// 密码历史区（P1-2）：倒序列出旧密码（遮蔽 + 相对时间 + 一键复制；
/// 复制经 reprompt 守卫）。
fn password_history(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    if d.password_history.is_empty() {
        return;
    }
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        let history_color = ui.theme().muted_foreground;
        ui.icon(IconName::History).size(14).text_color(history_color);
        ui.text(if is_en() {
            format!("Password history ({}, max 20)", d.password_history.len())
        } else {
            format!("密码历史（{} 条，封顶 20）", d.password_history.len())
        })
            .text_sm()
            .font_semibold();
    });
    let hist_len = d.password_history.len();
    for (rev_idx, (when, pw)) in d.password_history.iter().enumerate() {
        let Some(orig_idx) = history_orig_index(hist_len, rev_idx) else {
            continue;
        };
        let shown = if app.vault_reveal_pw {
            pw.clone()
        } else {
            super::detail_fields::mask_secret(pw)
        };
        ui.key(("pw_hist", rev_idx), |ui| {
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(tr("历史")).text_sm().muted().w(LABEL_W);
                ui.text(&shown).text_sm().mono().truncate().w_fill();
                ui.text(when.as_str()).text_sm().muted();
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::Copy)
                    .tooltip(tr("复制该历史密码"))
                    .clicked()
                    && guard(
                        ui,
                        app,
                        &d.id,
                        d.reprompt,
                        PendingSecret::CopyHistory(orig_idx),
                    )
                {
                    app.copy_secret(pw, tr("历史密码"));
                }
            });
        });
    }
}

/// 逐 URL 匹配模式徽章文本（默认域名不显示）。
fn mode_label(mode: Option<u8>) -> Option<&'static str> {
    match mode {
        Some(1) => Some("主机"),
        Some(2) => Some("前缀"),
        Some(3) => Some("完全"),
        Some(4) => Some("正则"),
        Some(5) => Some("从不"),
        _ => None,
    }
}

fn clickable_meta_row(
    ui: &mut Ui<'_>,
    label: &str,
    value: &str,
    tip: &str,
    on_click: impl FnOnce(),
) {
    let accent = ui.theme().accent;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(LABEL_W);
        let (_, resp) = ui
            .container(Style::row().px(4).py(1).rounded(4))
            .children_with_response(|ui| {
                ui.text(value).text_sm().text_color(accent).truncate();
            });
        ui.tooltip(&resp, tip);
        if resp.clicked() {
            on_click();
        }
    });
}

/// 动态验证码卡片：标题（周期）+ 分段大号码（≤5s 变红，点击复制）+ 环形倒计时 + 复制按钮。
///
/// 每秒重绘由 `app_run` 配合 `totp_ring::should_tick_totp` 驱动。
fn totp_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    let Some(cfg) = &d.totp else {
        return;
    };
    let now: u64 = chrono::Utc::now().timestamp().max(0) as u64;
    let masked = d.reprompt;
    let remaining = keyvault_core::totp::remaining_secs(cfg, now);
    let period = cfg.period.max(1);
    let t = ui.theme();
    let (surface, border, muted_fg, radius) = (t.surface, t.border, t.muted_foreground, t.radius);
    let (code, display_code, code_color) = if masked {
        (String::new(), "••• •••".to_owned(), muted_fg)
    } else {
        let raw = keyvault_core::totp::code(cfg, now);
        let disp = crate::views::totp_ring::format_code(&raw);
        let col = crate::views::totp_ring::code_color(&t, remaining);
        (raw, disp, col)
    };
    let caption = if is_en() {
        format!("One-time code · {period}s refresh")
    } else {
        format!("验证码 · {period} 秒刷新")
    };
    let mut want_copy = false;
    ui.container(
        Style::row()
            .w_fill()
            .px(12)
            .py(10)
            .gap(10)
            .items_center()
            .bg(surface)
            .border(1, border)
            .rounded(radius),
    )
    .children(|ui| {
        ui.icon(IconName::Clock).size(16).text_color(muted_fg);
        let (_, resp) = ui
            .container(Style::column().w_fill().gap(2))
            .children_with_response(|ui| {
                ui.text(caption).text_size(11).muted();
                ui.text(&display_code)
                    .text_size(22)
                    .font_bold()
                    .mono()
                    .text_color(code_color);
            });
        ui.tooltip(&resp, if masked { tr("验证主密码后复制验证码") } else { tr("点击复制验证码") });
        if resp.clicked() {
            want_copy = true;
        }
        crate::views::totp_ring::render_ring(ui, remaining, period, 32.0);
        if ui
            .button(tr("复制"))
            .outline()
            .small()
            .icon(IconName::Copy)
            .tooltip(if masked { tr("验证主密码后复制验证码") } else { tr("复制验证码") })
            .clicked()
        {
            want_copy = true;
        }
    });
    if want_copy && guard(ui, app, &d.id, d.reprompt, PendingSecret::CopyTotp) {
        let to_copy = if masked {
            keyvault_core::totp::code(cfg, now)
        } else {
            code
        };
        app.copy_secret(&to_copy, tr("动态验证码"));
    }
}

/// 网址行：点击网址直接打开 + 复制 + 浏览器按钮（URL Overrides 改写 → 安全校验 → 默认浏览器）。
fn url_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    let mut want_open = false;
    let accent = ui.theme().accent;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(tr("网址")).text_sm().muted().w(LABEL_W);
        let (_, resp) = ui
            .container(Style::row().w_fill().px(4).py(1).rounded(4))
            .children_with_response(|ui| {
                ui.text(&d.url)
                    .text_sm()
                    .mono()
                    .text_color(accent)
                    .truncate()
                    .w_fill();
            });
        ui.tooltip(&resp, tr("点击在浏览器中打开"));
        if resp.clicked() {
            want_open = true;
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip(tr("复制网址"))
            .clicked()
        {
            app.copy_secret(&d.url, tr("网址"));
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Globe)
            .tooltip(tr("在默认浏览器中打开"))
            .clicked()
        {
            want_open = true;
        }
    });
    if want_open {
        open_url(app, &d.url);
    }
}

/// 外部打开 URL：URL Overrides 改写（未命中用原 URL）→ 安全校验 → 拉起浏览器。
///
/// Wave 10 Track E：`pub(crate)` 供 `quick_search.rs`（P2-22 打开网址）与
/// `settings_desktop.rs`（更新检查下载页）复用同一安全路径。
pub(crate) fn open_url(app: &mut KeyVaultApp, url: &str) {
    let target = keyvault_core::url_match::resolve_override(&app.cfg.url_rules.url_overrides, url)
        .unwrap_or_else(|| url.to_owned());
    if !is_safe_external_url(&target) {
        app.toast_err(tr("拒绝打开链接"), tr("仅支持 http/https 且不含控制字符的网址"));
        return;
    }
    if let Err(e) = spawn_browser(app, &target) {
        app.toast_err(tr("打开链接失败"), e.to_string());
    }
}

/// 外部 URL 安全校验（红线）：优先 `url::Url::parse` 解析，要求 scheme 为
/// `http` / `https` 且 host 非空、不以 `-` 开头；同时拒绝控制字符与空白
/// （防 `file://` / `javascript:` 与命令行参数注入；解析失败即拒绝）。
pub(crate) fn is_safe_external_url(raw: &str) -> bool {
    if raw.is_empty() || raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    parsed.host_str().is_some_and(|host| !host.starts_with('-'))
}

/// 拉起浏览器（Wave 8：优先 `cfg.tools.browser_path` 用户配置的浏览器；
/// 未配置回退平台默认打开器。校验已由调用方完成）。
fn spawn_browser(app: &KeyVaultApp, url: &str) -> std::io::Result<()> {
    let custom = app.cfg.tools.browser_path.trim();
    if !custom.is_empty() {
        return std::process::Command::new(custom).arg(url).spawn().map(|_| ());
    }
    spawn_browser_default(url)
}

/// 平台默认打开器（校验已由调用方完成）。
/// 按平台拉起系统默认浏览器（校验已由调用方完成）。
#[cfg(target_os = "linux")]
pub(crate) fn spawn_browser_default(url: &str) -> std::io::Result<()> {
    std::process::Command::new("xdg-open").arg(url).spawn().map(|_| ())
}

/// 按平台拉起系统默认浏览器（校验已由调用方完成）。
#[cfg(target_os = "macos")]
pub(crate) fn spawn_browser_default(url: &str) -> std::io::Result<()> {
    std::process::Command::new("open").arg(url).spawn().map(|_| ())
}

/// 按平台拉起系统默认浏览器（不经 `cmd.exe` shell 解析：查询串中的
/// `&` / `|` / `%` 等元字符不会被二次解释，防命令注入）。
#[cfg(target_os = "windows")]
pub(crate) fn spawn_browser_default(url: &str) -> std::io::Result<()> {
    std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn()
        .map(|_| ())
}

/// 其余平台占位（保持跨目标可编译）。
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub(crate) fn spawn_browser_default(_url: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Other,
        crate::i18n::tr("当前平台未实现外部打开"),
    ))
}

/// 若条目归属 Bitwarden 组织/集合，渲染「组织 / 集合」元信息行与只读徽章。
fn render_org_meta_row(app: &KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    let Some(vault) = app.vault.as_ref() else {
        return;
    };
    let Some(mapping) = vault.item_mapping(&d.account_id, &d.id) else {
        return;
    };
    let Some((org_id, col_ids)) = vault
        .sync_state
        .cipher_org_meta
        .get(&d.account_id)
        .and_then(|m| m.get(&mapping.cipher_id))
    else {
        return;
    };
    let org_name = vault
        .sync_state
        .synced_org_names
        .get(&d.account_id)
        .and_then(|m| m.get(org_id))
        .map(String::as_str)
        .unwrap_or(org_id.as_str());
    let col_names: Vec<&str> = vault
        .sync_state
        .synced_collections
        .get(&d.account_id)
        .map(|list| {
            col_ids
                .iter()
                .filter_map(|cid| {
                    list.iter()
                        .find(|c| c.id == *cid && !c.name.is_empty())
                        .map(|c| c.name.as_str())
                })
                .collect()
        })
        .unwrap_or_default();
    let label = if col_names.is_empty() {
        org_name.to_owned()
    } else {
        format!("{org_name} / {}", col_names.join(", "))
    };
    let is_read_only = vault
        .sync_state
        .read_only_ciphers
        .get(&d.account_id)
        .is_some_and(|set| set.contains(&mapping.cipher_id));
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(tr("组织 / 集合")).text_sm().muted().w(LABEL_W);
        ui.text(&label).text_sm().truncate().w_fill();
        if is_read_only {
            ui.badge(tr("只读")).warning();
        }
    });
}

#[cfg(test)]
mod tests {
    use crate::views::totp_ring::format_code as format_totp_display;

    #[test]
    fn format_totp_display_groups_6_and_8_digit_codes() {
        assert_eq!(format_totp_display("123456"), "123 456");
        assert_eq!(format_totp_display("12345678"), "1234 5678");
        assert_eq!(format_totp_display("12345"), "12345");
        assert_eq!(format_totp_display("12ab56"), "12ab56");
    }

    #[test]
    fn copy_history_uses_original_forward_index() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        let now = chrono::Utc::now();
        {
            let item = app.item_mut(&id).unwrap();
            item.password_history.clear();
            for pw in ["oldest-pw", "middle-pw", "newest-pw"] {
                item.push_password_history(keyvault_core::model::SecretString::new(pw), now);
            }
        }
        let d = super::build(&app, &id).expect("detail view");
        assert_eq!(d.password_history.len(), 3);
        assert_eq!(d.password_history[0].1, "newest-pw");
        assert_eq!(d.password_history[1].1, "middle-pw");
        assert_eq!(d.password_history[2].1, "oldest-pw");
        for (rev_idx, (_, displayed_pw)) in d.password_history.iter().enumerate() {
            let orig_idx =
                super::history_orig_index(d.password_history.len(), rev_idx).expect("orig idx");
            assert_eq!(
                crate::views::modals_reprompt::history_password_at(&app, &id, orig_idx).as_deref(),
                Some(displayed_pw.as_str()),
            );
        }
        assert_eq!(super::history_orig_index(0, 0), None);
        assert_eq!(super::history_orig_index(2, 2), None);
    }
}

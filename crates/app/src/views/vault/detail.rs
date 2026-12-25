//! 密码库详情面板：条目类型化字段的只读展示与操作。
//!
//! 面板渲染基于闭包外构建的 [`DetailView`] 快照（[`build`]）；所有交互都在
//! 普通容器闭包内**直接**派发到 `app`（不经过表格闭包，无借用冲突——快照
//! 为独立本地数据，与 `&mut app` 互不借用）。
//!
//! 机密字段（密码 / 卡号 / CVV / SSH 私钥 / 隐藏自定义字段 / 环境变量值）
//! 共用 `app.vault_reveal_pw` 显隐开关；操作包括复制、编辑、收藏、
//! 恢复（回收站）、移入回收站与彻底删除（经 `modal_confirm_delete`）。

use cpui::{IconName, Tone, Ui};

use keyvault_core::model::{ItemKind, ItemKindTag, TotpConfig};

use crate::app::KeyVaultApp;
use crate::theme::card_style;

use super::kind_icon;

/// label 列宽（与表格视图的行布局语义一致）。
const LABEL_W: f32 = 84.0;

/// 详情面板渲染（`app.vault_selected` 为 `Some` 时由 `vault::render` 调用）。
pub(super) fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let Some(id) = app.vault_selected.clone() else {
        return;
    };
    let Some(d) = build(app, &id) else {
        // 条目已不存在（如被彻底删除）→ 清空选中。
        app.vault_selected = None;
        return;
    };

    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        header_row(app, ui, &d);
        // 用户名。
        if !d.username.is_empty() {
            labeled_copy_row(app, ui, &d, "用户名", &d.username, "用户名");
        }
        // 密码（显隐 / 复制 / 编辑 / 恢复 / 删除）。
        password_row(app, ui, &d);
        // 动态验证码。
        totp_row(app, ui, &d);
        // 主 URL（复制 + 打开：URL Overrides 改写 + 安全校验后拉起浏览器）。
        if !d.url.is_empty() {
            url_row(app, ui, &d);
        }
        // 类型化字段（按 kind 只读展示）。
        kind_fields(app, ui, &d);
        // 自定义字段。
        custom_fields(app, ui, &d);
        // 标签 / 文件夹 / 备注。
        tags_row(ui, &d);
        plain_row(ui, "文件夹", &d.folder);
        notes_row(ui, &d);
        // 附件区块（Wave 3：上传 / 下载 / 删除 / 预览，独立文件实现）。
        super::attachments::render(app, ui);
        // Passkeys 区块（Wave 7：与本条目 URL 域名匹配的 WebAuthn 凭据）。
        super::passkeys::render(app, ui, &d.url);
        // `.env` 导入 / 导出区块（Wave 7.5：仅环境变量条目）。
        if matches!(&d.kind, KindView::Env { .. }) {
            super::env_io::render(app, ui, &d.id);
        }
    });
}

/// 头行：类型徽章 + 名称 + 收藏星 + 类型图标 + 关闭按钮。
fn header_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        let t = ui.theme();
        let muted_fg = t.muted_foreground;
        ui.badge(d.tag.label()).primary();
        ui.heading(&d.name).w_fill().truncate();
        // 收藏星：点击切换 favorite 并立即保存。
        let tip = if d.favorite { "取消收藏" } else { "收藏" };
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Star)
            .tooltip(tip)
            .clicked()
        {
            let mut toggled = false;
            if let Some(it) = app.item_mut(&d.id) {
                it.favorite = !it.favorite;
                toggled = true;
            }
            if toggled && let Err(e) = app.save_vault() {
                app.toast_err("保存失败", e.to_string());
            }
        }
        // 类型图标 + 关闭按钮。
        ui.icon(kind_icon(d.tag)).size(16).text_color(muted_fg);
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Close)
            .tooltip("关闭详情")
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
        ui.text("密码").text_sm().muted().w(LABEL_W);
        ui.text(&shown).text_sm().mono().truncate().w_fill();
        // 显隐切换。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(eye)
            .tooltip(if revealed {
                "隐藏明文"
            } else {
                "显示明文"
            })
            .clicked()
        {
            app.vault_reveal_pw = !app.vault_reveal_pw;
        }
        // 复制 / 编辑。
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip("复制密码")
            .clicked()
        {
            copy_expanding(app, &d.password, "密码", &d.id);
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Edit)
            .tooltip("编辑条目")
            .clicked()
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
                .tooltip("恢复条目")
                .clicked()
            {
                let mut restored = false;
                if let Some(it) = app.item_mut(&d.id) {
                    it.deleted = false;
                    it.deleted_at = None;
                    restored = true;
                }
                if restored {
                    if let Err(e) = app.save_vault() {
                        app.toast_err("保存失败", e.to_string());
                    } else {
                        app.toast_ok("已恢复", "条目已移回密码库");
                    }
                    app.refresh_watchtower();
                }
            }
            if ui
                .button("")
                .danger()
                .small()
                .icon_only()
                .icon(IconName::Trash)
                .tooltip("彻底删除")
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
            .tooltip("移入回收站")
            .clicked()
        {
            app.modal_confirm_delete = Some(d.id.clone());
        }
    });
}

/// 动态验证码行：当前码 + 进度条 + 剩余秒 + 复制。
///
/// 每秒重绘由 `app_run` 的 `request_repaint_after(1s)` 驱动。
fn totp_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    let Some(cfg) = &d.totp else {
        return;
    };
    let now: u64 = chrono::Utc::now().timestamp().max(0) as u64;
    let code = keyvault_core::totp::code(cfg, now);
    let remaining = keyvault_core::totp::remaining_secs(cfg, now);
    let period = cfg.period.max(1) as f64;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text("动态验证码").text_sm().muted().w(LABEL_W);
        ui.text(&code).text_size(22).font_bold().mono().w_fill();
        ui.progress((remaining as f64 / period).min(1.0)).w(64);
        ui.text(format!("剩余 {remaining} 秒")).text_sm().muted();
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip("复制验证码")
            .clicked()
        {
            app.copy_secret(&code, "动态验证码");
        }
    });
}

/// 类型化字段（Login / Card / Identity / SshKey / Env 只读展示）。
fn kind_fields(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    match &d.kind {
        KindView::Login { app_hint } => {
            if !app_hint.is_empty() {
                labeled_copy_row(app, ui, d, "应用提示", app_hint, "应用提示");
            }
        }
        KindView::Card {
            cardholder,
            number,
            brand,
            expiry,
            cvv,
        } => {
            labeled_copy_row(app, ui, d, "持卡人", cardholder, "持卡人");
            secret_row(app, ui, d, "卡号", "卡号", number);
            labeled_copy_row(app, ui, d, "卡组织", brand, "卡组织");
            labeled_copy_row(app, ui, d, "有效期", expiry, "有效期");
            secret_row(app, ui, d, "安全码", "安全码", cvv);
        }
        KindView::Identity {
            full_name,
            email,
            phone,
            address,
            document,
        } => {
            labeled_copy_row(app, ui, d, "姓名", full_name, "姓名");
            labeled_copy_row(app, ui, d, "邮箱", email, "邮箱");
            labeled_copy_row(app, ui, d, "电话", phone, "电话");
            labeled_copy_row(app, ui, d, "地址", address, "地址");
            labeled_copy_row(app, ui, d, "证件号", document, "证件号");
        }
        KindView::Note => {
            // 笔记内容由「备注」行承载。
        }
        KindView::SshKey {
            public_key,
            private_key,
            fingerprint,
            comment,
        } => {
            // 公钥（截断展示 + 复制）。
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text("公钥").text_sm().muted().w(LABEL_W);
                ui.text(public_key).text_sm().mono().w_fill().line_clamp(2);
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::Copy)
                    .tooltip("复制公钥")
                    .clicked()
                {
                    app.copy_secret(public_key, "SSH 公钥");
                }
            });
            labeled_copy_row(app, ui, d, "指纹", fingerprint, "SSH 指纹");
            if !comment.is_empty() {
                labeled_copy_row(app, ui, d, "注释", comment, "密钥注释");
            }
            secret_row(app, ui, d, "私钥", "SSH 私钥", private_key);
        }
        KindView::Env { vars } => {
            for (key, value) in vars {
                let copy_label = key2(key);
                ui.key(key, |ui| {
                    secret_row(app, ui, d, key, &copy_label, value);
                });
            }
        }
    }
}

/// 自定义字段（hidden 走机密行遮蔽）。
fn custom_fields(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    for (label, value, hidden) in &d.fields {
        ui.key(label, |ui| {
            if *hidden {
                secret_row(app, ui, d, label, label, value);
            } else {
                labeled_copy_row(app, ui, d, label, value, label);
            }
        });
    }
}

/// 标签徽章行。
fn tags_row(ui: &mut Ui<'_>, d: &DetailView) {
    if d.tags.is_empty() {
        return;
    }
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text("标签").text_sm().muted().w(LABEL_W);
        ui.flow().gap(4).children(|ui| {
            for tag in &d.tags {
                ui.key(tag, |ui| {
                    ui.badge(tag.as_str()).tone(Tone::Neutral);
                });
            }
        });
    });
}

/// 备注行（最多 3 行）。
fn notes_row(ui: &mut Ui<'_>, d: &DetailView) {
    if d.notes.is_empty() {
        return;
    }
    ui.row().w_fill().gap(10).items_start().children(|ui| {
        ui.text("备注").text_sm().muted().w(LABEL_W);
        ui.text(&d.notes).text_sm().muted().line_clamp(3).w_fill();
    });
}

/// 「label + 值 + 复制」只读行（值含 `{` 时先展开安全占位符）。
fn labeled_copy_row(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    d: &DetailView,
    label: &str,
    value: &str,
    copy_label: &str,
) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(LABEL_W);
        ui.text(value).text_sm().mono().truncate().w_fill();
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip(format!("复制{copy_label}"))
            .clicked()
        {
            copy_expanding(app, value, copy_label, &d.id);
        }
    });
}

/// 「label + 遮蔽值 + 显隐切换 + 复制」机密行（共用 `app.vault_reveal_pw`；
/// 值含 `{` 时复制先展开安全占位符）。
fn secret_row(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    d: &DetailView,
    label: &str,
    copy_label: &str,
    value: &str,
) {
    let revealed = app.vault_reveal_pw;
    let shown: String = if revealed {
        value.to_owned()
    } else {
        mask_secret(value)
    };
    let eye = if revealed {
        IconName::EyeOff
    } else {
        IconName::Eye
    };
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(LABEL_W);
        ui.text(&shown).text_sm().mono().truncate().w_fill();
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(eye)
            .tooltip(if revealed {
                "隐藏明文"
            } else {
                "显示明文"
            })
            .clicked()
        {
            app.vault_reveal_pw = !app.vault_reveal_pw;
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip(format!("复制{copy_label}"))
            .clicked()
        {
            copy_expanding(app, value, copy_label, &d.id);
        }
    });
}

/// 网址行：复制 + 「打开」（URL Overrides 改写 → 安全校验 → 默认浏览器）。
fn url_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text("网址").text_sm().muted().w(LABEL_W);
        ui.text(&d.url).text_sm().mono().truncate().w_fill();
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Copy)
            .tooltip("复制网址")
            .clicked()
        {
            app.copy_secret(&d.url, "网址");
        }
        if ui
            .button("")
            .ghost()
            .small()
            .icon_only()
            .icon(IconName::Globe)
            .tooltip("在默认浏览器中打开")
            .clicked()
        {
            open_url(app, &d.url);
        }
    });
}

/// 复制带安全占位符的值：值含 `{` 时先 `placeholders::expand` 展开；
/// 展开失败 Toast 提示并回退复制原值（不崩溃、不向 stdout/stderr 打明文）。
fn copy_expanding(app: &mut KeyVaultApp, value: &str, label: &str, item_id: &str) {
    // 先在不可变借用内算出 owned 结果，释放后再可变借用 app 复制。
    let expanded: Option<Result<String, ()>> = if value.contains('{') {
        match (app.item(Some(item_id)), app.vault.as_ref()) {
            (Some(item), Some(vault)) => Some(
                keyvault_core::placeholders::expand(value, item, vault, unix_now())
                    .map_err(|_| ()),
            ),
            _ => None,
        }
    } else {
        None
    };
    match expanded {
        Some(Ok(text)) => app.copy_secret(&text, label),
        Some(Err(())) => {
            app.toast_err("占位符展开失败", format!("{label}含无法解析的占位符，已复制原值"));
            app.copy_secret(value, label);
        }
        None => app.copy_secret(value, label),
    }
}

/// 当前 Unix 秒（`{TOTP}` 占位符计算；时钟回拨钳为 0）。
fn unix_now() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// 外部打开 URL：URL Overrides 改写（未命中用原 URL）→ 安全校验 → 拉起浏览器。
fn open_url(app: &mut KeyVaultApp, url: &str) {
    let target = keyvault_core::url_match::resolve_override(&app.cfg.url_rules.url_overrides, url)
        .unwrap_or_else(|| url.to_owned());
    if !is_safe_external_url(&target) {
        app.toast_err("拒绝打开链接", "仅支持 http/https 且不含控制字符的网址");
        return;
    }
    if let Err(e) = spawn_browser(&target) {
        app.toast_err("打开链接失败", e.to_string());
    }
}

/// 外部 URL 安全校验（红线）：优先 `url::Url::parse` 解析，要求 scheme 为
/// `http` / `https` 且 host 非空、不以 `-` 开头；同时拒绝控制字符与空白
/// （防 `file://` / `javascript:` 与命令行参数注入；解析失败即拒绝）。
fn is_safe_external_url(raw: &str) -> bool {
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

/// 按平台拉起系统默认浏览器（校验已由调用方完成）。
#[cfg(target_os = "linux")]
fn spawn_browser(url: &str) -> std::io::Result<()> {
    std::process::Command::new("xdg-open").arg(url).spawn().map(|_| ())
}

/// 按平台拉起系统默认浏览器（校验已由调用方完成）。
#[cfg(target_os = "macos")]
fn spawn_browser(url: &str) -> std::io::Result<()> {
    std::process::Command::new("open").arg(url).spawn().map(|_| ())
}

/// 按平台拉起系统默认浏览器（不经 `cmd.exe` shell 解析：查询串中的
/// `&` / `|` / `%` 等元字符不会被二次解释，防命令注入）。
#[cfg(target_os = "windows")]
fn spawn_browser(url: &str) -> std::io::Result<()> {
    std::process::Command::new("rundll32.exe")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn()
        .map(|_| ())
}

/// 其余平台占位（保持跨目标可编译）。
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn spawn_browser(_url: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Other,
        "当前平台未实现外部打开",
    ))
}

/// 「label + 值」普通行（无复制按钮）。
fn plain_row(ui: &mut Ui<'_>, label: &str, value: &str) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(LABEL_W);
        ui.text(value).text_sm().truncate().w_fill();
    });
}

/// 遮蔽显示：≤16 个圆点；空值显示「（未设置）」。
fn mask_secret(value: &str) -> String {
    let n = value.chars().count().min(16);
    if n == 0 {
        "（未设置）".to_owned()
    } else {
        "●".repeat(n)
    }
}

/// 环境变量复制用的显示名（`KEY` → `环境变量 KEY`）。
fn key2(key: &str) -> String {
    format!("环境变量 {key}")
}

/// 详情面板数据快照（渲染期间与 `app` 无借用关系）。
struct DetailView {
    /// 条目 ID。
    id: String,
    /// 名称。
    name: String,
    /// 类型标签。
    tag: ItemKindTag,
    /// 是否收藏。
    favorite: bool,
    /// 是否回收站条目。
    deleted: bool,
    /// 用户名。
    username: String,
    /// 密码明文（快照即持有明文，与保险库内存态一致）。
    password: String,
    /// 主 URL。
    url: String,
    /// 标签。
    tags: Vec<String>,
    /// 文件夹名（无则「未分组」）。
    folder: String,
    /// 备注。
    notes: String,
    /// TOTP 配置。
    totp: Option<TotpConfig>,
    /// 自定义字段（label, 值, 是否隐藏）。
    fields: Vec<(String, String, bool)>,
    /// 类型化字段。
    kind: KindView,
}

/// 类型化字段快照。
enum KindView {
    /// 登录（应用提示）。
    Login { app_hint: String },
    /// 支付卡。
    Card {
        /// 持卡人。
        cardholder: String,
        /// 卡号。
        number: String,
        /// 卡组织。
        brand: String,
        /// 有效期（`MM / YYYY`）。
        expiry: String,
        /// 安全码。
        cvv: String,
    },
    /// 身份。
    Identity {
        /// 全名。
        full_name: String,
        /// 邮箱。
        email: String,
        /// 电话。
        phone: String,
        /// 地址。
        address: String,
        /// 证件号。
        document: String,
    },
    /// 笔记。
    Note,
    /// SSH 密钥。
    SshKey {
        /// 公钥。
        public_key: String,
        /// 私钥。
        private_key: String,
        /// 指纹。
        fingerprint: String,
        /// 注释。
        comment: String,
    },
    /// 环境变量。
    Env { vars: Vec<(String, String)> },
}

/// 从保险库按 ID 构建详情快照。
fn build(app: &KeyVaultApp, id: &str) -> Option<DetailView> {
    let item = app.item(Some(id))?;
    let kind = match &item.kind {
        ItemKind::Login(data) => KindView::Login {
            app_hint: data.app_hint.clone(),
        },
        ItemKind::Card(data) => KindView::Card {
            cardholder: data.cardholder.clone(),
            number: data.number.as_str().to_owned(),
            brand: data.brand.clone(),
            expiry: format!("{} / {}", data.expiry_month, data.expiry_year),
            cvv: data.cvv.as_str().to_owned(),
        },
        ItemKind::Identity(data) => KindView::Identity {
            full_name: data.full_name.clone(),
            email: data.email.clone(),
            phone: data.phone.clone(),
            address: data.address.clone(),
            document: data.document.clone(),
        },
        ItemKind::Note => KindView::Note,
        ItemKind::SshKey(data) => KindView::SshKey {
            public_key: data.public_key.clone(),
            private_key: data.private_key.as_str().to_owned(),
            fingerprint: data.fingerprint.clone(),
            comment: data.comment.clone(),
        },
        ItemKind::Env(data) => KindView::Env {
            vars: data
                .variables
                .iter()
                .map(|v| (v.key.clone(), v.value.as_str().to_owned()))
                .collect(),
        },
    };
    Some(DetailView {
        id: item.id.clone(),
        name: item.name.clone(),
        tag: item.kind_tag(),
        favorite: item.favorite,
        deleted: item.deleted,
        username: item.username.clone(),
        password: item.password.as_str().to_owned(),
        url: item.primary_url().unwrap_or_default().to_owned(),
        tags: item.tags.clone(),
        folder: app
            .vault
            .as_ref()
            .and_then(|v| v.folder_name(item.folder_id.as_deref()))
            .map(str::to_owned)
            .unwrap_or_else(|| "未分组".to_owned()),
        notes: item.notes.clone(),
        totp: item.totp.clone(),
        fields: item
            .fields
            .iter()
            .map(|f| (f.label.clone(), f.value.as_str().to_owned(), f.hidden))
            .collect(),
        kind,
    })
}

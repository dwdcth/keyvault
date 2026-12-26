//! 详情面板的字段快照与行渲染辅助（Wave 8 自 `detail.rs` 拆出，控行数红线）。
//!
//! 本文件承载：[`DetailView`] / [`KindView`] 快照结构与 [`build`] 聚合，
//! 以及各只读行渲染（标签 / 备注 / 普通行 / 到期行 / 机密行 / 可滚动等宽区）
//! 与安全占位符展开复制。编排与动作（头行 / 密码行 / TOTP / 外部打开）
//! 仍在 `detail.rs`。

use cpui::{IconName, Style, Tone, Ui};

use keyvault_core::model::{ItemKind, ItemKindTag, TotpConfig};

use crate::app::KeyVaultApp;
use crate::theme::fmt_rel_time;

/// label 列宽（与表格视图的行布局语义一致）。
pub(super) const LABEL_W: f32 = 84.0;

/// 类型化字段（Login / Card / Identity / SshKey / Env 只读展示）。
pub(super) fn kind_fields(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    match &d.kind {
        KindView::Login { app_hint } => {
            if !app_hint.is_empty() {
                labeled_copy_row(app, ui, d, "应用提示", app_hint, "应用提示");
            }
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text("自动输入").text_sm().muted().w(LABEL_W);
                if ui
                    .button("自动输入 (Auto-Type)")
                    .outline()
                    .small()
                    .icon(IconName::Key)
                    .tooltip("默认序列：{USERNAME}{TAB}{PASSWORD}{ENTER}")
                    .clicked()
                {
                    crate::autotype::trigger(app, &d.id);
                }
            });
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
            // 私钥（Wave 8：已显露时改可滚动等宽区——多行 PEM 不再被单行
            // 截断挤压；遮蔽 / 复制 / 显隐切换语义与其他机密行一致）。
            secret_row(app, ui, d, "私钥", "SSH 私钥", private_key);
            if app.vault_reveal_pw {
                mono_scroll_box(ui, private_key);
            }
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

/// 自定义字段（hidden 走机密行遮蔽；Wave 8：`ui.key` 用 `(idx, label)`
/// 唯一化——重名字段不再共享控件状态）。
pub(super) fn custom_fields(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    for (idx, (label, value, hidden)) in d.fields.iter().enumerate() {
        ui.key(("field", idx, label.as_str()), |ui| {
            if *hidden {
                secret_row(app, ui, d, label, label, value);
            } else {
                labeled_copy_row(app, ui, d, label, value, label);
            }
        });
    }
}

/// 标签徽章行。
pub(super) fn tags_row(ui: &mut Ui<'_>, d: &DetailView) {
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
pub(super) fn notes_row(ui: &mut Ui<'_>, d: &DetailView) {
    if d.notes.is_empty() {
        return;
    }
    ui.row().w_fill().gap(10).items_start().children(|ui| {
        ui.text("备注").text_sm().muted().w(LABEL_W);
        ui.text(&d.notes).text_sm().muted().line_clamp(3).w_fill();
    });
}

/// 「label + 值 + 复制」只读行（值含 `{` 时先展开安全占位符）。
pub(super) fn labeled_copy_row(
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
pub(super) fn secret_row(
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

/// 复制带安全占位符的值：值含 `{` 时先 `placeholders::expand` 展开；
/// 展开失败 Toast 提示并回退复制原值（不崩溃、不向 stdout/stderr 打明文）。
pub(super) fn copy_expanding(app: &mut KeyVaultApp, value: &str, label: &str, item_id: &str) {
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

/// 「label + 值」普通行（无复制按钮）。
pub(super) fn plain_row(ui: &mut Ui<'_>, label: &str, value: &str) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(LABEL_W);
        ui.text(value).text_sm().truncate().w_fill();
    });
}

/// 到期时间行（已过期 → danger 着色）。
pub(super) fn expiry_row(ui: &mut Ui<'_>, disp: &str, expired: bool) {
    let danger = ui.theme().danger;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text("到期时间").text_sm().muted().w(LABEL_W);
        if expired {
            ui.text(disp).text_sm().text_color(danger);
        } else {
            ui.text(disp).text_sm().muted();
        }
    });
}

/// 可滚动等宽区（Wave 8：已显露的 SSH 私钥等多行机密展示）。
fn mono_scroll_box(ui: &mut Ui<'_>, text: &str) {
    let t = ui.theme();
    let h = (text.lines().count() as f32 * 18.0).clamp(72.0, 220.0);
    let style = Style::column()
        .w_fill()
        .p(10)
        .bg(t.muted)
        .border(1, t.border)
        .rounded(t.radius_sm);
    ui.container(style).children(|ui| {
        ui.scroll().w_fill().h(h).children(|ui| {
            ui.text(text).text_sm().mono().w_fill().selectable();
        });
    });
}

/// 遮蔽显示：≤16 个圆点；空值显示「（未设置）」。
pub(super) fn mask_secret(value: &str) -> String {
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
pub(super) struct DetailView {
    /// 条目 ID。
    pub(super) id: String,
    /// 名称。
    pub(super) name: String,
    /// 类型标签。
    pub(super) tag: ItemKindTag,
    /// 是否收藏。
    pub(super) favorite: bool,
    /// 是否回收站条目。
    pub(super) deleted: bool,
    /// 用户名。
    pub(super) username: String,
    /// 密码明文（快照即持有明文，与保险库内存态一致）。
    pub(super) password: String,
    /// 主 URL。
    pub(super) url: String,
    /// 次要 URL（Wave 8：`urls[1..]`）。
    pub(super) urls: Vec<String>,
    /// Passkey 匹配用 URL 全集（主 + 次）。
    pub(super) passkey_urls: Vec<String>,
    /// 标签。
    pub(super) tags: Vec<String>,
    /// 文件夹名（无则「未分组」）。
    pub(super) folder: String,
    /// 账户显示名（Wave 8）。
    pub(super) account_label: String,
    /// 更新时间相对展示（Wave 8）。
    pub(super) updated_disp: String,
    /// 到期展示与已过期标记（Wave 8）。
    pub(super) expires_disp: Option<(String, bool)>,
    /// 备注。
    pub(super) notes: String,
    /// TOTP 配置。
    pub(super) totp: Option<TotpConfig>,
    /// 自定义字段（label, 值, 是否隐藏）。
    pub(super) fields: Vec<(String, String, bool)>,
    /// 类型化字段。
    pub(super) kind: KindView,
}

/// 类型化字段快照（嵌套字段名自明：Login=应用提示；Card=支付卡；
/// Identity=身份五件套；SshKey=公私钥/指纹/注释；Env=变量键值对）。
pub(super) enum KindView {
    Login { app_hint: String },
    Card {
        cardholder: String,
        number: String,
        brand: String,
        expiry: String,
        cvv: String,
    },
    Identity {
        full_name: String,
        email: String,
        phone: String,
        address: String,
        document: String,
    },
    Note,
    SshKey {
        public_key: String,
        private_key: String,
        fingerprint: String,
        comment: String,
    },
    Env { vars: Vec<(String, String)> },
}

/// 从保险库按 ID 构建详情快照。
pub(super) fn build(app: &KeyVaultApp, id: &str) -> Option<DetailView> {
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
        urls: item.urls.iter().skip(1).cloned().collect(),
        passkey_urls: item.urls.clone(),
        tags: item.tags.clone(),
        folder: app
            .vault
            .as_ref()
            .and_then(|v| v.folder_name(item.folder_id.as_deref()))
            .map(str::to_owned)
            .unwrap_or_else(|| "未分组".to_owned()),
        account_label: app
            .vault
            .as_ref()
            .and_then(|v| v.accounts.iter().find(|a| a.id == item.account_id))
            .map(|a| a.label.clone())
            .unwrap_or_default(),
        updated_disp: fmt_rel_time(item.updated_at),
        expires_disp: item.expires_at.map(|at| {
            let expired = at <= chrono::Utc::now();
            let disp = if expired {
                "已过期".to_owned()
            } else {
                let days = (at.date_naive() - chrono::Utc::now().date_naive()).num_days();
                format!("{days} 天后到期")
            };
            (disp, expired)
        }),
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

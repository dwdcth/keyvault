//! 编辑弹窗扩容段（Wave 10 Track B）：自定义字段可重复行（P0-3）、多 URL
//! 与逐 URL 匹配模式（P1-1）、数据驱动的类型化表单（P1-5 真实化 + Card /
//! Identity / SshKey 补字段）、文件夹 / 过期日期 / reprompt（P1-6 / P1-3）
//! 与标签建议芯片（P2-21）。
//!
//! 草稿行类型（[`UrlDraft`] / [`FieldDraft`]）也定义在此（编辑行 UI 的领域
//! 形态；`edit.rs` 的 `EditDraft` 持有引用形态以免其突破行数红线）。

use std::collections::BTreeSet;

use cpui::{IconName, Ui};
use keyvault_core::model::{CustomField, FieldKind, SecretString};

use crate::app::KeyVaultApp;
use crate::edit::KindDraft;

// ===== 草稿行类型 =====

/// 多 URL 编辑行草稿（P1-1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlDraft {
    /// URL 文本。
    pub url: String,
    /// 逐 URL 匹配模式（Bitwarden 数码 `0..=5`；`None` = 默认不落库）。
    pub match_mode: Option<u8>,
}

/// 匹配模式下拉选项（value 0..=5 ↔ Bitwarden `UriMatchType`；0 视为默认）。
pub const MATCH_MODE_OPTS: [(u8, &str); 6] = [
    (0, "域名（默认）"),
    (1, "主机名"),
    (2, "前缀"),
    (3, "完全匹配"),
    (4, "正则"),
    (5, "从不"),
];

/// 自定义字段类型选择（下拉用；`Linked` 目标独立承载于 [`FieldDraft::linked`]）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FieldKindSel {
    /// 纯文本。
    #[default]
    Text,
    /// 隐藏文本。
    Hidden,
    /// 布尔。
    Boolean,
    /// 链接字段（引用条目自身属性）。
    Linked,
}

impl FieldKindSel {
    /// 下拉选项表。
    pub const OPTS: [(Self, &str); 4] = [
        (Self::Text, "文本"),
        (Self::Hidden, "隐藏"),
        (Self::Boolean, "布尔"),
        (Self::Linked, "链接"),
    ];
}

/// Bitwarden `LinkedId` 目标（1=用户名 2=密码 3=URI）。
pub const LINKED_TARGETS: [(u32, &str); 3] = [(1, "用户名"), (2, "密码"), (3, "URI")];

/// 可重复自定义字段行草稿（P0-3）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDraft {
    /// 字段名。
    pub label: String,
    /// 文本 / 隐藏字段的值。
    pub value: String,
    /// 布尔字段的值。
    pub boolean: bool,
    /// 字段类型。
    pub kind: FieldKindSel,
    /// `Linked` 目标（缺省 1=用户名）。
    pub linked: u32,
}

impl FieldDraft {
    /// 空白行（「添加字段」追加用）。
    pub fn blank() -> Self {
        Self {
            label: String::new(),
            value: String::new(),
            boolean: false,
            kind: FieldKindSel::Text,
            linked: 1,
        }
    }

    /// 从领域字段构建（按 `effective_kind` 归一还原类型）。
    pub fn from_field(f: &CustomField) -> Self {
        let label = f.label.clone();
        let base = |kind| Self {
            label,
            value: String::new(),
            boolean: false,
            kind,
            linked: 1,
        };
        match f.effective_kind() {
            FieldKind::Boolean => Self {
                boolean: f.value.as_str() == "true",
                ..base(FieldKindSel::Boolean)
            },
            FieldKind::Linked(id) => Self {
                linked: id,
                ..base(FieldKindSel::Linked)
            },
            FieldKind::Hidden => Self {
                value: f.value.as_str().to_owned(),
                ..base(FieldKindSel::Hidden)
            },
            FieldKind::Text => Self {
                value: f.value.as_str().to_owned(),
                ..base(FieldKindSel::Text)
            },
        }
    }

    /// 草稿 → 领域字段（`hidden` 布尔与 `kind` 同步落库，旧读路径兼容）。
    pub fn to_field(&self) -> CustomField {
        match self.kind {
            FieldKindSel::Text => CustomField {
                label: self.label.clone(),
                value: SecretString::new(self.value.clone()),
                hidden: false,
                kind: FieldKind::Text,
            },
            FieldKindSel::Hidden => CustomField {
                label: self.label.clone(),
                value: SecretString::new(self.value.clone()),
                hidden: true,
                kind: FieldKind::Hidden,
            },
            FieldKindSel::Boolean => CustomField {
                label: self.label.clone(),
                value: SecretString::new(if self.boolean { "true" } else { "false" }),
                hidden: false,
                kind: FieldKind::Boolean,
            },
            FieldKindSel::Linked => CustomField {
                label: self.label.clone(),
                value: SecretString::new(String::new()),
                hidden: false,
                kind: FieldKind::Linked(self.linked),
            },
        }
    }
}

// ===== 类型化表单（数据驱动渲染）=====

/// 单行输入样式。
#[derive(Clone, Copy)]
enum RowStyle {
    /// 普通单行。
    Text,
    /// 机密单行（遮蔽 + 显隐）。
    Secret,
    /// 等宽单行（指纹 / 卡号类）。
    Mono,
    /// 多行区（占位文本 + 高度）。
    Area(&'static str, f32),
}

/// 一条类型化表单行（对 `KindDraft` 各 String 字段的借用）。
struct KindRow<'a> {
    label: &'static str,
    value: &'a mut String,
    style: RowStyle,
}

fn text<'a>(l: &'static str, v: &'a mut String) -> KindRow<'a> {
    KindRow { label: l, value: v, style: RowStyle::Text }
}
fn secret<'a>(l: &'static str, v: &'a mut String) -> KindRow<'a> {
    KindRow { label: l, value: v, style: RowStyle::Secret }
}
fn mono<'a>(l: &'static str, v: &'a mut String) -> KindRow<'a> {
    KindRow { label: l, value: v, style: RowStyle::Mono }
}
fn area<'a>(l: &'static str, v: &'a mut String, ph: &'static str, h: f32) -> KindRow<'a> {
    KindRow { label: l, value: v, style: RowStyle::Area(ph, h) }
}

/// 类型化字段区（编辑弹窗「类型」专属字段；`Env` 为整块 textarea）。
pub fn render_kind_fields(app: &mut KeyVaultApp, ui: &mut Ui<'_>, submitted: &mut bool) {
    if let KindDraft::Env { vars } = &mut app.edit_draft.kind_draft {
        super::modals::label_row(ui, "变量", |ui| {
            ui.textarea(vars)
                .placeholder("KEY=VALUE 每行一条")
                .h(120)
                .w_fill()
                .mono();
        });
        return;
    }
    let certificate = &mut app.edit_draft.ssh_certificate;
    let mut rows: Vec<KindRow> = Vec::new();
    match &mut app.edit_draft.kind_draft {
        KindDraft::Login { app_hint } => {
            rows.push(text("应用提示", app_hint));
        }
        KindDraft::Card {
            cardholder,
            number,
            brand,
            expiry_month,
            expiry_year,
            cvv,
            from_month,
            from_year,
        } => {
            rows.push(text("持卡人", cardholder));
            rows.push(secret("卡号", number));
            rows.push(text("卡组织", brand));
            rows.push(mono("有效期月", expiry_month));
            rows.push(mono("有效期年", expiry_year));
            rows.push(secret("安全码", cvv));
            rows.push(mono("起始月", from_month));
            rows.push(mono("起始年", from_year));
        }
        KindDraft::Identity {
            full_name,
            email,
            phone,
            address,
            document,
            title,
            middle_name,
            last_name,
            company,
            ssn,
            username,
            passport_number,
            license_number,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
        } => {
            rows.push(text("称谓", title));
            rows.push(text("全名", full_name));
            rows.push(text("中間名", middle_name));
            rows.push(text("姓", last_name));
            rows.push(text("用户名", username));
            rows.push(text("公司", company));
            rows.push(text("邮箱", email));
            rows.push(text("电话", phone));
            rows.push(secret("社会保障号", ssn));
            rows.push(secret("护照号", passport_number));
            rows.push(secret("驾照号", license_number));
            rows.push(text("地址行 1", address1));
            rows.push(text("地址行 2", address2));
            rows.push(text("地址行 3", address3));
            rows.push(text("城市", city));
            rows.push(text("州 / 省", state));
            rows.push(text("邮编", postal_code));
            rows.push(text("国家", country));
            rows.push(text("通讯地址", address));
            rows.push(text("证件号", document));
        }
        KindDraft::Note => {}
        KindDraft::SshKey { public_key, private_key, key_type, fingerprint, comment } => {
            rows.push(mono("公钥", public_key));
            rows.push(area("私钥", private_key, "-----BEGIN OPENSSH PRIVATE KEY-----", 140.0));
            rows.push(mono("算法", key_type));
            rows.push(mono("指纹", fingerprint));
            rows.push(text("注释", comment));
            rows.push(area("证书", certificate, "OpenSSH 证书 blob（可留空）", 80.0));
        }
        KindDraft::BankAccount {
            bank_name,
            account_type,
            account_number,
            routing_number,
            expiry,
        } => {
            rows.push(text("银行名称", bank_name));
            rows.push(text("账户类型", account_type));
            rows.push(secret("账号", account_number));
            rows.push(mono("路由号 / SWIFT", routing_number));
            rows.push(mono("有效期", expiry));
        }
        KindDraft::DriversLicense {
            full_name,
            number,
            issuing_country,
            expiry_date,
        } => {
            rows.push(text("持证人全名", full_name));
            rows.push(secret("驾照号", number));
            rows.push(text("签发国家 / 地区", issuing_country));
            rows.push(mono("有效期", expiry_date));
        }
        KindDraft::Passport {
            full_name,
            number,
            issuing_country,
            nationality,
            expiry_date,
        } => {
            rows.push(text("持证人全名", full_name));
            rows.push(secret("护照号", number));
            rows.push(text("签发国家", issuing_country));
            rows.push(text("国籍", nationality));
            rows.push(mono("有效期", expiry_date));
        }
        KindDraft::GpgKey { public_pem, private_pem, fingerprint, key_type } => {
            rows.push(area("公钥 Armor", public_pem, "-----BEGIN PGP PUBLIC KEY BLOCK-----", 110.0));
            rows.push(area("私钥 Armor", private_pem, "-----BEGIN PGP PRIVATE KEY BLOCK-----", 110.0));
            rows.push(mono("指纹", fingerprint));
            rows.push(mono("算法与位长", key_type));
        }
        KindDraft::Env { .. } => unreachable!("Env 已在上方整块渲染"),
    }
    for (idx, r) in rows.iter_mut().enumerate() {
        ui.key(("kind_row", idx, r.label), |ui| render_row(ui, r, submitted));
    }
}

/// 渲染单条类型化行（按样式分流）。
fn render_row(ui: &mut Ui<'_>, r: &mut KindRow<'_>, submitted: &mut bool) {
    match r.style {
        RowStyle::Text => super::modals::field(ui, r.label, |ui| {
            *submitted |= ui.text_input(r.value).w_fill().response().submitted();
        }),
        RowStyle::Secret => super::modals::field(ui, r.label, |ui| {
            *submitted |= ui
                .text_input(r.value)
                .password()
                .revealable()
                .mono()
                .w_fill()
                .response()
                .submitted();
        }),
        RowStyle::Mono => super::modals::field(ui, r.label, |ui| {
            *submitted |= ui.text_input(r.value).mono().w_fill().response().submitted();
        }),
        RowStyle::Area(placeholder, h) => super::modals::label_row(ui, r.label, |ui| {
            ui.textarea(r.value).placeholder(placeholder).h(h).w_fill().mono();
        }),
    }
}

/// 编辑弹窗密码行：密码输入 + 一键生成强密码 + 哈希缓存强度徽章（绝不缓存明文）。
pub fn render_password_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, submitted: &mut bool) {
    let mut gen_clicked = false;
    super::modals::field(ui, "密码", |ui| {
        ui.row().w_fill().gap(6).items_center().children(|ui| {
            *submitted |= ui
                .text_input(&mut app.edit_draft.password)
                .password()
                .revealable()
                .w_fill()
                .response()
                .submitted();
            gen_clicked = ui
                .button("")
                .outline()
                .small()
                .icon_only()
                .icon(IconName::Sparkle)
                .tooltip("一键生成强密码")
                .clicked();
        });
    });
    if gen_clicked {
        let primary = keyvault_core::generator::generate_password(&app.gen_pw_opts);
        let generated = match primary {
            Ok(pw) => Ok(pw),
            Err(_) => {
                app.push_toast(
                    crate::toast_state::ToastTone::Info,
                    "已按默认规则生成",
                    "当前生成器配置无效，已临时使用默认强密码规则",
                );
                keyvault_core::generator::generate_password(&Default::default())
            }
        };
        match generated {
            Ok(pw) => {
                app.edit_draft.password = pw;
                if app.edit_draft.editing_id.is_none() {
                    app.edit_draft.password_confirm = app.edit_draft.password.clone();
                }
            }
            Err(e) => app.toast_err("生成失败", e.to_string()),
        }
    }
    let pw_len = app.edit_draft.password.chars().count();
    if pw_len > 0 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        app.edit_draft.password.hash(&mut h);
        let pw_hash = h.finish();
        let score: u8 = ui.local_mut(
            "edit_pw_score_cache",
            || (0_u64, 0_usize, 0_u8),
            |(cached_h, cached_len, cached_score)| {
                if *cached_h != pw_hash || *cached_len != pw_len {
                    *cached_h = pw_hash;
                    *cached_len = pw_len;
                    *cached_score =
                        keyvault_core::generator::zxcvbn_score(&app.edit_draft.password);
                }
                *cached_score
            },
        );
        let (label, tone) = match score {
            0 => ("极弱", cpui::Tone::Danger),
            1 => ("较弱", cpui::Tone::Danger),
            2 => ("一般", cpui::Tone::Warning),
            3 => ("强", cpui::Tone::Success),
            _ => ("极强", cpui::Tone::Success),
        };
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.container(cpui::Style::row().w(96)).children(|_| {});
            ui.badge(format!("强度：{label}")).tone(tone);
            ui.text(format!("{pw_len} 字符")).text_sm().muted();
        });
    }
}

// ===== 多 URL 行（P1-1）=====

/// 多 URL 编辑区（仅登录类显示；增删 + 逐 URL 模式下拉）。
pub fn render_url_rows(app: &mut KeyVaultApp, ui: &mut Ui<'_>, submitted: &mut bool) {
    ui.text("网址（可多条，逐条匹配模式）").text_sm().muted();
    let mut pending_remove: Option<usize> = None;
    let n = app.edit_draft.urls.len();
    for (idx, ud) in app.edit_draft.urls.iter_mut().enumerate() {
        ui.key(("url_row", idx), |ui| {
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                *submitted |= ui
                    .text_input(&mut ud.url)
                    .placeholder("https://")
                    .mono()
                    .w_fill()
                    .response()
                    .submitted();
                let mut mode_val = ud.match_mode.unwrap_or(0);
                if ui.select(&mut mode_val, &MATCH_MODE_OPTS).w(120).changed() {
                    ud.match_mode = (mode_val != 0).then_some(mode_val);
                }
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::Trash)
                    .tooltip("删除该网址")
                    .clicked()
                {
                    pending_remove = Some(idx);
                }
            });
        });
    }
    if ui.button("＋ 添加网址").outline().small().icon(IconName::Plus).clicked() {
        app.edit_draft.urls.push(UrlDraft {
            url: String::new(),
            match_mode: None,
        });
    }
    if let Some(idx) = pending_remove
        && idx < n
    {
        app.edit_draft.urls.remove(idx);
    }
}

// ===== 自定义字段行（P0-3）=====

/// 字段行延迟动作。
enum FieldOp {
    Remove(usize),
    Up(usize),
    Down(usize),
    Add,
}

/// 可重复自定义字段编辑区（类型 / 目标 / 名称 / 值 + 排序与删除）。
pub fn render_field_rows(app: &mut KeyVaultApp, ui: &mut Ui<'_>, submitted: &mut bool) {
    ui.text("自定义字段").text_sm().muted();
    let mut ops: Vec<FieldOp> = Vec::new();
    for (idx, fd) in app.edit_draft.fields.iter_mut().enumerate() {
        ui.key(("field_row", idx), |ui| {
            // 行 1：类型 + Linked 目标 + 名称 + 排序 / 删除。
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.select(&mut fd.kind, &FieldKindSel::OPTS).w(84);
                if fd.kind == FieldKindSel::Linked {
                    ui.key("linked", |ui| {
                        ui.select(&mut fd.linked, &LINKED_TARGETS).w(96);
                    });
                }
                *submitted |= ui
                    .text_input(&mut fd.label)
                    .placeholder("字段名")
                    .w_fill()
                    .response()
                    .submitted();
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::ChevronUp)
                    .tooltip("上移")
                    .clicked()
                {
                    ops.push(FieldOp::Up(idx));
                }
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::ChevronDown)
                    .tooltip("下移")
                    .clicked()
                {
                    ops.push(FieldOp::Down(idx));
                }
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::Trash)
                    .tooltip("删除字段")
                    .clicked()
                {
                    ops.push(FieldOp::Remove(idx));
                }
            });
            // 行 2：值（布尔走开关）。
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.container(cpui::Style::row().w(90)).children(|ui| {
                    ui.text("值").text_sm().muted();
                });
                match fd.kind {
                    FieldKindSel::Boolean => {
                        let bool_label = if fd.boolean { "true" } else { "false" };
                        ui.switch(&mut fd.boolean, bool_label)
                            .changed();
                    }
                    FieldKindSel::Linked => {
                        ui.text("值随链接目标自动填充")
                            .text_sm()
                            .muted()
                            .w_fill();
                    }
                    FieldKindSel::Hidden => {
                        *submitted |= ui
                            .text_input(&mut fd.value)
                            .password()
                            .revealable()
                            .w_fill()
                            .response()
                            .submitted();
                    }
                    FieldKindSel::Text => {
                        *submitted |= ui
                            .text_input(&mut fd.value)
                            .w_fill()
                            .response()
                            .submitted();
                    }
                }
            });
        });
    }
    if ui.button("＋ 添加字段").outline().small().icon(IconName::Plus).clicked() {
        ops.push(FieldOp::Add);
    }
    apply_field_ops(app, ops);
}

/// 退出循环后统一应用字段行动作（避免迭代中变更）。
fn apply_field_ops(app: &mut KeyVaultApp, ops: Vec<FieldOp>) {
    let fields = &mut app.edit_draft.fields;
    for op in ops {
        match op {
            FieldOp::Add => fields.push(FieldDraft::blank()),
            FieldOp::Remove(idx) => {
                if idx < fields.len() {
                    fields.remove(idx);
                }
            }
            FieldOp::Up(idx) => {
                if idx > 0 && idx < fields.len() {
                    fields.swap(idx - 1, idx);
                }
            }
            FieldOp::Down(idx) => {
                if idx + 1 < fields.len() {
                    fields.swap(idx, idx + 1);
                }
            }
        }
    }
}

// ===== 元信息行（P1-6 / P1-3）=====

/// 文件夹 / 过期日期 / reprompt 编辑区。
pub fn render_meta_rows(app: &mut KeyVaultApp, ui: &mut Ui<'_>, submitted: &mut bool) {
    // 文件夹下拉（值 = 文件夹 ID；空串 = 无文件夹）。
    let mut folder_opts: Vec<(String, String)> =
        vec![(String::new(), "无文件夹".to_owned())];
    if let Some(vault) = app.vault.as_ref() {
        for f in &vault.folders {
            let depth = folder_depth(&vault.folders, &f.id, 0);
            folder_opts.push((f.id.clone(), format!("{}{}", "　".repeat(depth), f.name)));
        }
    }
    super::modals::field(ui, "文件夹", |ui| {
        ui.select(&mut app.edit_draft.folder, &folder_opts).w_fill().changed();
    });
    // 过期日期（YYYY-MM-DD 校验提示）。
    let expires_bad = !app.edit_draft.expires.trim().is_empty()
        && crate::edit::parse_expiry(&app.edit_draft.expires).is_none();
    super::modals::field(ui, "过期日期", |ui| {
        *submitted |= ui
            .text_input(&mut app.edit_draft.expires)
            .placeholder("YYYY-MM-DD（留空不过期）")
            .mono()
            .w_fill()
            .response()
            .submitted();
    });
    if expires_bad {
        ui.alert("过期日期格式应为 YYYY-MM-DD（如 2030-12-31）。").warning();
    }
    // reprompt 开关。
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(cpui::Style::row().w(96)).children(|ui| {
            ui.text("主密码重验").text_sm().muted();
        });
        ui.switch(&mut app.edit_draft.reprompt, "查看 / 复制密码与验证码前验证主密码")
            .changed();
    });
}

/// 计算文件夹深度（父链长度；防环：访问过即停）。
pub(crate) fn folder_depth(folders: &[keyvault_core::model::Folder], id: &str, guard: usize) -> usize {
    let Some(f) = folders.iter().find(|f| f.id == id) else {
        return 0;
    };
    match &f.parent_id {
        Some(pid) if pid != id && guard < 64 => 1 + folder_depth(folders, pid, guard + 1),
        _ => 0,
    }
}

// ===== 标签建议芯片（P2-21）=====

/// 未出现在当前输入中的建议标签（前缀优先，最多 8 个）。
pub(crate) fn suggest_tags(input: &str, all_tags: &BTreeSet<String>) -> Vec<String> {
    let used: Vec<String> = input
        .split(',')
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let last = input
        .rsplit(',')
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let mut prefixed: Vec<String> = Vec::new();
    let mut rest: Vec<String> = Vec::new();
    for tag in all_tags {
        if used.contains(&tag.to_lowercase()) {
            continue;
        }
        if last.is_empty() || tag.to_lowercase().starts_with(&last) {
            prefixed.push(tag.clone());
        } else {
            rest.push(tag.clone());
        }
    }
    let mut out = prefixed;
    out.extend(rest);
    out.truncate(8);
    out
}

/// 标签输入下方的建议芯片条（点击追加到输入末尾）。
pub fn render_tag_suggest(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let all_tags: BTreeSet<String> = app
        .vault
        .as_ref()
        .map(|v| {
            v.items
                .iter()
                .filter(|i| !i.deleted)
                .flat_map(|i| i.tags.iter().cloned())
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    if all_tags.is_empty() {
        return;
    }
    let input = app.edit_draft.tags.clone();
    let suggestions = suggest_tags(&input, &all_tags);
    if suggestions.is_empty() {
        return;
    }
    let mut picked: Option<String> = None;
    super::modals::label_row(ui, "常用标签", |ui| {
        ui.flow().gap(6).children(|ui| {
            for tag in &suggestions {
                ui.key(("tag_suggest", tag.as_str()), |ui| {
                    if ui
                        .button(format!("+ {tag}"))
                        .outline()
                        .small()
                        .tooltip("点击追加已有标签")
                        .clicked()
                    {
                        picked = Some(tag.clone());
                    }
                });
            }
        });
    });
    if let Some(tag) = picked {
        let draft = &mut app.edit_draft.tags;
        let sep = if draft.trim_end().is_empty() { "" } else { ", " };
        draft.push_str(sep);
        draft.push_str(&tag);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 标签建议：去重已用、前缀优先、封顶 8。
    #[test]
    fn suggest_tags_filters_and_orders() {
        let all: BTreeSet<String> = ["git", "github", "dev", "ops", "工作"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // 空输入：全量（字典序）。
        assert_eq!(suggest_tags("", &all).len(), 5);
        // 已用标签不再建议；前缀优先。
        let s = suggest_tags("git", &all);
        assert_eq!(s.first().map(String::as_str), Some("github"));
        assert!(!s.iter().any(|t| t == "git"), "已输入标签不应重复建议");
        // 封顶 8。
        let many: BTreeSet<String> = (0..20).map(|i| format!("tag{i:02}")).collect();
        assert_eq!(suggest_tags("", &many).len(), 8);
    }

    /// 字段行类型往返（Linked 目标 / Hidden 兼容位）。
    #[test]
    fn field_draft_roundtrip() {
        let mut d = FieldDraft::blank();
        d.kind = FieldKindSel::Linked;
        d.linked = 2;
        let f = d.to_field();
        assert_eq!(f.kind, FieldKind::Linked(2));
        assert_eq!(FieldDraft::from_field(&f), d);
        d.kind = FieldKindSel::Hidden;
        d.value = "sec".to_owned();
        // 非 Linked 字段往返后 linked 回默认（目标下拉仅 Linked 态有意义）。
        d.linked = 1;
        let f = d.to_field();
        assert!(f.hidden);
        assert_eq!(f.effective_kind(), FieldKind::Hidden);
        assert_eq!(FieldDraft::from_field(&f), d);
    }
}

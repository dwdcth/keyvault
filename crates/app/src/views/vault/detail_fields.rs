//! 详情面板的字段快照与行渲染辅助（Wave 8 自 `detail.rs` 拆出，控行数红线）。
//!
//! 本文件承载：[`DetailView`] / [`KindView`] 快照结构与 [`build`] 聚合，
//! 以及各只读行渲染（标签 / 备注 / 普通行 / 到期行 / 机密行 / 可滚动等宽区）
//! 与安全占位符展开复制。编排与动作（头行 / 密码行 / TOTP / 外部打开）
//! 仍在 `detail.rs`。

use cpui::{IconName, Style, Ui};

use keyvault_core::model::{CustomField, FieldKind, ItemKind, ItemKindTag, TotpConfig, VaultItem, linked_id};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr, tr_dyn};
use crate::theme::fmt_rel_time;
use crate::views::modals_reprompt::{guard, PendingSecret};

/// label 列宽（与表格视图的行布局语义一致）。
pub(super) const LABEL_W: f32 = 84.0;

/// 条目当前是否需要主密码重验（P0-4 公共判定辅助）。
///
/// `true` = 条目开启 `reprompt` 且不在验证宽限期内——敏感出口（复制 /
/// 显隐 / Auto-Type / 批量导出）须先经 `modals_reprompt::guard` 过门控。
/// 供本目录各视图与 `quick_search`（Track 3 接线点）复用。
pub(crate) fn needs_reprompt(app: &KeyVaultApp, item_id: &str) -> bool {
    app.item(Some(item_id)).is_some_and(|it| {
        it.reprompt && !crate::views::modals_reprompt::verified(app, item_id)
    })
}

/// 机密行的显隐态（P0-4）：reprompt 条目走 `(条目, 行标签)` 粒度的行内
/// 局部状态（绝不翻转全局 `vault_reveal_pw`——那会连带露出同条目未过
/// 门控的密码行 / 历史行）；普通条目沿用全局开关。
fn row_visible(app: &KeyVaultApp, d: &DetailView, label: &str) -> bool {
    if d.reprompt {
        crate::views::modals_reprompt::row_revealed(&d.id, label)
    } else {
        app.vault_reveal_pw
    }
}

/// 类型化字段（Login / Card / Identity / SshKey / Env 只读展示）。
pub(super) fn kind_fields(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    match &d.kind {
        KindView::Login { app_hint } => {
            if !app_hint.is_empty() {
                labeled_copy_row(app, ui, d, tr("应用提示"), app_hint, tr("应用提示"));
            }
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(tr("自动输入")).text_sm().muted().w(LABEL_W);
                if ui
                    .button(tr("自动输入 (Auto-Type)"))
                    .outline()
                    .small()
                    .icon(IconName::Key)
                    .tooltip(tr("默认序列：{USERNAME}{TAB}{PASSWORD}{ENTER}"))
                    .clicked()
                    // P0-4：Auto-Type 键入序列含密码 = 明文出口，reprompt
                    // 条目先过门控（验证通过后由 execute 补发触发）。
                    && guard(ui, app, &d.id, d.reprompt, PendingSecret::AutoType)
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
            from_period,
        } => {
            labeled_copy_row(app, ui, d, tr("持卡人"), cardholder, tr("持卡人"));
            secret_row(app, ui, d, "卡号", "卡号", number);
            labeled_copy_row(app, ui, d, tr("卡组织"), brand, tr("卡组织"));
            labeled_copy_row(app, ui, d, tr("有效期"), expiry, tr("有效期"));
            if !from_period.is_empty() {
                labeled_copy_row(app, ui, d, tr("起始期"), from_period, tr("起始期"));
            }
            secret_row(app, ui, d, "安全码", "安全码", cvv);
        }
        KindView::Identity {
            full_name,
            email,
            phone,
            address,
            document,
            extra,
        } => {
            labeled_copy_row(app, ui, d, tr("姓名"), full_name, tr("姓名"));
            labeled_copy_row(app, ui, d, tr("邮箱"), email, tr("邮箱"));
            labeled_copy_row(app, ui, d, tr("电话"), phone, tr("电话"));
            labeled_copy_row(app, ui, d, tr("地址"), address, tr("地址"));
            labeled_copy_row(app, ui, d, tr("证件号"), document, tr("证件号"));
            for r in extra {
                render_kind_row(app, ui, d, r);
            }
        }
        KindView::Note => {
            // 笔记内容由「备注」行承载。
        }
        KindView::SshKey {
            public_key,
            private_key,
            fingerprint,
            comment,
            certificate,
        } => {
            // 公钥（长文本/多行进滚动等宽框，否则行内自动换行 + 复制）。
            if public_key.lines().count() > 3 || public_key.chars().count() > 300 {
                pem_block_row(app, ui, tr("公钥"), tr("SSH 公钥"), public_key);
            } else {
                ui.row().w_fill().gap(10).items_start().children(|ui| {
                    ui.text(tr("公钥")).text_sm().muted().w(LABEL_W);
                    ui.text(public_key).text_sm().mono().w_fill().selectable();
                    if ui.button("").ghost().small().icon_only().icon(IconName::Copy).tooltip(tr("复制公钥")).clicked() {
                        app.copy_secret(public_key, tr("SSH 公钥"));
                    }
                });
            }
            labeled_copy_row(app, ui, d, tr("指纹"), fingerprint, tr("SSH 指纹"));
            if !comment.is_empty() {
                labeled_copy_row(app, ui, d, tr("注释"), comment, tr("密钥注释"));
            }
            secret_row(app, ui, d, "私钥", "SSH 私钥", private_key);
            if !certificate.is_empty() {
                pem_block_row(app, ui, tr("证书"), tr("SSH 证书"), certificate);
            }
        }
        KindView::BankAccount(rows)
        | KindView::DriversLicense(rows)
        | KindView::Passport(rows) => {
            for r in rows {
                render_kind_row(app, ui, d, r);
            }
        }
        KindView::GpgKey { public_pem, private_pem, rows } => {
            for r in rows {
                render_kind_row(app, ui, d, r);
            }
            if !public_pem.is_empty() {
                pem_block_row(app, ui, tr("公钥 Armor"), tr("GPG 公钥"), public_pem);
            }
            secret_row(app, ui, d, "私钥 Armor", "GPG 私钥", private_pem);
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

/// 通用类型化行渲染（机密行走遮蔽 + 复制，普通行走复制）。
fn render_kind_row(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    d: &DetailView,
    r: &KindRowView,
) {
    if r.value.is_empty() {
        return;
    }
    if r.secret {
        secret_row(app, ui, d, r.label, r.label, &r.value);
    } else {
        labeled_copy_row(app, ui, d, tr(r.label), &r.value, tr(r.label));
    }
}

/// 自定义字段展示（按 `effective_kind` 区分 Text / Hidden / Boolean / Linked）。
pub(super) fn custom_fields(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    for (idx, cf) in d.fields.iter().enumerate() {
        ui.key(("field", idx, cf.label.as_str()), |ui| {
            if let CustomFieldMode::Boolean(on) = cf.mode {
                let tone = if on { cpui::Tone::Success } else { cpui::Tone::Neutral };
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text(&cf.label).text_sm().muted().w(LABEL_W);
                    ui.badge(cf.value.as_str()).tone(tone);
                });
                return;
            }
            if cf.secret {
                secret_row(app, ui, d, &cf.label, &cf.label, &cf.value);
            } else {
                labeled_copy_row(app, ui, d, &cf.label, &cf.value, &cf.label);
            }
            if let CustomFieldMode::Linked(target_label) = cf.mode {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.container(Style::row().w(LABEL_W)).children(|_| {});
                    ui.badge(if is_en() { format!("Linked · {}", tr(target_label)) } else { format!("关联 · {target_label}") }).tone(cpui::Tone::Neutral);
                });
            }
        });
    }
}

/// 标签徽章行（支持点击按该标签快速筛选）。
pub(super) fn tags_row(
    ui: &mut Ui<'_>,
    d: &DetailView,
    jump: &mut Option<super::detail::DetailJump>,
) {
    if d.tags.is_empty() {
        return;
    }
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(tr("标签")).text_sm().muted().w(LABEL_W);
        ui.flow().gap(4).children(|ui| {
            for tag in &d.tags {
                ui.key(tag, |ui| {
                    if ui
                        .button(tag.as_str())
                        .outline()
                        .small()
                        .tooltip(tr("按此标签筛选"))
                        .clicked()
                    {
                        *jump = Some(super::detail::DetailJump::Tag(tag.clone()));
                    }
                });
            }
        });
    });
}

/// 备注行：短文本自动换行完整显示；长文本 / 多行 / 笔记类型进入可滚动阅读区（附复制按钮）。
pub(super) fn notes_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, d: &DetailView) {
    if d.notes.is_empty() {
        return;
    }
    let use_scroll = d.tag == ItemKindTag::Note || d.notes.contains('\n') || d.notes.chars().count() > 80;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(tr("备注")).text_sm().muted().w(LABEL_W);
        if use_scroll {
            ui.spacer();
        } else {
            ui.text(&d.notes).text_sm().muted().w_fill().selectable();
        }
        if ui.button("").ghost().small().icon_only().icon(IconName::Copy).tooltip(tr("复制备注")).clicked() {
            app.copy_secret(&d.notes, tr("备注"));
        }
    });
    if use_scroll {
        let t = ui.theme();
        let h = (d.notes.lines().count().max(d.notes.chars().count() / 48 + 1) as f32 * 20.0).clamp(72.0, 260.0);
        let style = Style::column().w_fill().p(10).bg(t.muted).border(1, t.border).rounded(t.radius_sm);
        ui.container(style).children(|ui| {
            ui.scroll().w_fill().h(h).scrollbar_gutter().pr(8).children(|ui| {
                ui.text(&d.notes).text_sm().w_fill().selectable();
            });
        });
    }
}

/// 标题行（含复制按钮）+ 可滚动等宽块（SSH 证书 / GPG 公钥 Armor 用）。
fn pem_block_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, label: &str, copy_label: &str, text: &str) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(LABEL_W);
        ui.spacer();
        if ui.button("").ghost().small().icon_only().icon(IconName::Copy)
            .tooltip(if is_en() { format!("Copy {copy_label}") } else { format!("复制{copy_label}") }).clicked() {
            app.copy_secret(text, copy_label);
        }
    });
    mono_scroll_box(ui, text);
}

/// 「label + 值 + 复制」只读行（长文本/多行自动换行，超过 3 行进滚动区）。
pub(super) fn labeled_copy_row(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    d: &DetailView,
    label: &str,
    value: &str,
    copy_label: &str,
) {
    let gate_placeholder = d.reprompt && value.contains('{');
    let use_scroll = value.lines().count() > 3 || value.chars().count() > 300;
    let is_long = value.contains('\n') || value.chars().count() > 56;
    let mut want_copy = false;
    let tip = if is_en() { format!("Click to copy {copy_label}") } else { format!("点击复制{copy_label}") };
    ui.row().w_fill().gap(10).items_start().children(|ui| {
        ui.text(label).text_sm().muted().w(LABEL_W);
        if use_scroll {
            ui.spacer();
        } else {
            let (_, resp) = ui.container(Style::row().w_fill().px(4).py(1).rounded(4)).children_with_response(|ui| {
                if is_long {
                    ui.text(value).text_sm().mono().w_fill();
                } else {
                    ui.text(value).text_sm().mono().truncate().w_fill();
                }
            });
            ui.tooltip(&resp, &tip);
            if resp.clicked() { want_copy = true; }
        }
        if ui.button("").ghost().small().icon_only().icon(IconName::Copy)
            .tooltip(if is_en() { format!("Copy {copy_label}") } else { format!("复制{copy_label}") }).clicked() {
            want_copy = true;
        }
    });
    if use_scroll {
        mono_scroll_box(ui, value);
    }
    if want_copy
        && (!gate_placeholder
            || guard(ui, app, &d.id, true, PendingSecret::CopyField {
                label: copy_label.to_owned(),
                value: value.to_owned(),
            }))
    {
        copy_expanding(app, value, copy_label, &d.id);
    }
}

/// 「label + 遮蔽值 + 显隐切换 + 复制」机密行（显露且长文本时自动换行）。
pub(super) fn secret_row(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    d: &DetailView,
    label: &str,
    copy_label: &str,
    value: &str,
) {
    let revealed = row_visible(app, d, label);
    let shown: String = if revealed { value.to_owned() } else { mask_secret(value) };
    let use_scroll = revealed && (value.lines().count() > 3 || value.chars().count() > 300);
    let is_long_revealed = revealed && (value.contains('\n') || value.chars().count() > 56);
    let eye = if revealed { IconName::EyeOff } else { IconName::Eye };
    ui.row().w_fill().gap(10).items_start().children(|ui| {
        ui.text(tr_dyn(label).as_ref()).text_sm().muted().w(LABEL_W);
        if use_scroll {
            ui.spacer();
        } else if is_long_revealed {
            ui.text(&shown).text_sm().mono().w_fill();
        } else {
            ui.text(&shown).text_sm().mono().truncate().w_fill();
        }
        if ui.button("").ghost().small().icon_only().icon(eye)
            .tooltip(if revealed { tr("隐藏明文") } else { tr("显示明文") }).clicked()
        {
            if d.reprompt {
                if guard(ui, app, &d.id, true, PendingSecret::RevealRow(label.to_owned())) {
                    crate::views::modals_reprompt::toggle_row_reveal(&d.id, label);
                    if crate::views::modals_reprompt::row_revealed(&d.id, label) {
                        app.arm_reveal_deadline();
                    }
                }
            } else {
                app.set_reveal_pw(!app.vault_reveal_pw);
            }
        }
        if ui.button("").ghost().small().icon_only().icon(IconName::Copy)
            .tooltip(if is_en() { format!("Copy {}", tr_dyn(copy_label)) } else { format!("复制{copy_label}") }).clicked()
            && guard(ui, app, &d.id, d.reprompt, PendingSecret::CopyField {
                label: copy_label.to_owned(),
                value: value.to_owned(),
            })
        {
            copy_expanding(app, value, copy_label, &d.id);
        }
    });
    if use_scroll {
        mono_scroll_box(ui, value);
    }
}

/// 复制带安全占位符的值：值含 `{` 时先 `placeholders::expand` 展开；
/// 展开失败 Toast 提示并回退复制原值（不崩溃、不向 stdout/stderr 打明文）。
///
/// P0-4：`pub(crate)`——`modals_reprompt::execute` 重放 `CopyField`
/// 延迟动作时复用同一展开语义。
pub(crate) fn copy_expanding(app: &mut KeyVaultApp, value: &str, label: &str, item_id: &str) {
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
    let lbl = tr_dyn(label).into_owned();
    match expanded {
        Some(Ok(text)) => app.copy_secret(&text, &lbl),
        Some(Err(())) => {
            app.toast_err(tr("占位符展开失败"), if is_en() { format!("{lbl} contains an unresolved placeholder; copied raw value") } else { format!("{lbl}含无法解析的占位符，已复制原值") });
            app.copy_secret(value, &lbl);
        }
        None => app.copy_secret(value, &lbl),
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
        ui.text(tr("到期时间")).text_sm().muted().w(LABEL_W);
        if expired {
            ui.text(disp).text_sm().text_color(danger);
        } else {
            ui.text(disp).text_sm().muted();
        }
    });
}

/// 可滚动等宽区（Wave 8：已显露的 SSH 私钥等多行或超长单行机密展示）。
fn mono_scroll_box(ui: &mut Ui<'_>, text: &str) {
    let t = ui.theme();
    let est_lines = text.lines().count().max(text.chars().count() / 48 + 1);
    let h = (est_lines as f32 * 18.0).clamp(72.0, 220.0);
    let style = Style::column()
        .w_fill()
        .p(10)
        .bg(t.muted)
        .border(1, t.border)
        .rounded(t.radius_sm);
    ui.container(style).children(|ui| {
        ui.scroll().w_fill().h(h).scrollbar_gutter().pr(8).children(|ui| {
            ui.text(text).text_sm().mono().w_fill().selectable();
        });
    });
}

/// 遮蔽显示：≤16 个圆点；空值显示「（未设置）」。
pub(super) fn mask_secret(value: &str) -> String {
    let n = value.chars().count().min(16);
    if n == 0 {
        tr("（未设置）").to_owned()
    } else {
        "●".repeat(n)
    }
}

/// 环境变量复制用的显示名（`KEY` → `环境变量 KEY`）。
fn key2(key: &str) -> String {
    if is_en() { format!("Env var {key}") } else { format!("环境变量 {key}") }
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
    /// 次要 URL 及其匹配模式（Wave 8 次要 URL + Wave 10 P1-1 模式徽章；
    /// `None` = 默认域名匹配）。
    pub(super) urls: Vec<(String, Option<u8>)>,
    /// Passkey 匹配用 URL 全集（主 + 次）。
    pub(super) passkey_urls: Vec<String>,
    /// 标签。
    pub(super) tags: Vec<String>,
    /// 文件夹 ID（点击筛选用；`None` = 未分组）。
    pub(super) folder_id: Option<String>,
    /// 文件夹名（无则「未分组」）。
    pub(super) folder: String,
    /// 账户 ID（点击筛选用）。
    pub(super) account_id: String,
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
    /// 自定义字段展示快照（P0-3：按 `effective_kind` 解析）。
    pub(super) fields: Vec<CustomFieldView>,
    /// 是否开启主密码重验（P1-3）。
    pub(super) reprompt: bool,
    /// 是否归档态（P1-4）。
    pub(super) archived: bool,
    /// 密码历史（时间展示, 明文；P1-2）。
    pub(super) password_history: Vec<(String, String)>,
    /// 类型化字段。
    pub(super) kind: KindView,
}

/// 自定义字段展示形态。
#[derive(Clone, Copy)]
pub(super) enum CustomFieldMode {
    Plain,
    Boolean(bool),
    Linked(&'static str),
}

/// 自定义字段展示快照。
pub(super) struct CustomFieldView {
    pub(super) label: String,
    pub(super) value: String,
    pub(super) secret: bool,
    pub(super) mode: CustomFieldMode,
}

fn build_custom_field(item: &VaultItem, f: &CustomField) -> CustomFieldView {
    let (label, value, secret, mode) = match f.effective_kind() {
        FieldKind::Boolean => {
            let on = f.value.as_str().eq_ignore_ascii_case("true");
            (f.label.clone(), if on { tr("是") } else { tr("否") }.to_owned(), false, CustomFieldMode::Boolean(on))
        }
        FieldKind::Linked(id) => {
            let (target, resolved, is_secret) = linked_id::resolve_linked_field(item, id);
            let lbl = if f.label.is_empty() { tr(target).to_owned() } else { f.label.clone() };
            (lbl, resolved, is_secret, CustomFieldMode::Linked(target))
        }
        FieldKind::Hidden => (f.label.clone(), f.value.as_str().to_owned(), true, CustomFieldMode::Plain),
        FieldKind::Text => (f.label.clone(), f.value.as_str().to_owned(), false, CustomFieldMode::Plain),
    };
    CustomFieldView { label, value, secret, mode }
}

/// 类型化展示行（Wave 10：新类型与 Identity 扩展字段的通用行形态）。
pub(super) struct KindRowView {
    /// 行标签。
    pub label: &'static str,
    /// 行值。
    pub value: String,
    /// 是否机密（遮蔽 + 显隐 + 复制）。
    pub secret: bool,
}

fn row(label: &'static str, value: &str) -> KindRowView {
    KindRowView { label, value: value.to_owned(), secret: false }
}

fn secret_row_v(label: &'static str, value: &str) -> KindRowView {
    KindRowView { label, value: value.to_owned(), secret: true }
}

/// 类型化字段快照（嵌套字段名自明：Login=应用提示；Card=支付卡；
/// Identity=身份（基础五件套 + 扩展行）；SshKey=公私钥/指纹/注释/证书；
/// Env=变量键值对；Wave 10 新增 BankAccount/DriversLicense/Passport/GpgKey）。
pub(super) enum KindView {
    Login { app_hint: String },
    Card {
        cardholder: String,
        number: String,
        brand: String,
        expiry: String,
        cvv: String,
        /// 起始期展示（`MM / YYYY`；空 = 未填）。
        from_period: String,
    },
    Identity {
        full_name: String,
        email: String,
        phone: String,
        address: String,
        document: String,
        /// 扩展字段行（称谓 / 中間名 / 公司 / SSN / 地址分栏 …）。
        extra: Vec<KindRowView>,
    },
    Note,
    SshKey {
        public_key: String,
        private_key: String,
        fingerprint: String,
        comment: String,
        /// OpenSSH 证书 blob（Wave 10；空 = 无）。
        certificate: String,
    },
    Env { vars: Vec<(String, String)> },
    /// 银行账户（Wave 10）。
    BankAccount(Vec<KindRowView>),
    /// 驾照（Wave 10）。
    DriversLicense(Vec<KindRowView>),
    /// 护照（Wave 10）。
    Passport(Vec<KindRowView>),
    /// GPG 密钥（Wave 10；PEM 单列 + 元数据行）。
    GpgKey {
        public_pem: String,
        private_pem: String,
        rows: Vec<KindRowView>,
    },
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
            from_period: if data.from_month.is_empty() && data.from_year.is_empty() {
                String::new()
            } else {
                format!("{} / {}", data.from_month, data.from_year)
            },
        },
        ItemKind::Identity(data) => KindView::Identity {
            full_name: data.full_name.clone(),
            email: data.email.clone(),
            phone: data.phone.clone(),
            address: data.address.clone(),
            document: data.document.clone(),
            extra: vec![
                row("称谓", &data.title),
                row("中間名", &data.middle_name),
                row("姓", &data.last_name),
                row("用户名", &data.username),
                row("公司", &data.company),
                KindRowView { label: "社会保障号", value: data.ssn.as_str().to_owned(), secret: true },
                KindRowView { label: "护照号", value: data.passport_number.as_str().to_owned(), secret: true },
                KindRowView { label: "驾照号", value: data.license_number.as_str().to_owned(), secret: true },
                row("地址行 1", &data.address1),
                row("地址行 2", &data.address2),
                row("地址行 3", &data.address3),
                row("城市", &data.city),
                row("州 / 省", &data.state),
                row("邮编", &data.postal_code),
                row("国家", &data.country),
            ],
        },
        ItemKind::Note => KindView::Note,
        ItemKind::BankAccount(data) => KindView::BankAccount(vec![
            row("银行名称", &data.bank_name),
            row("账户类型", &data.account_type),
            secret_row_v("账号", data.account_number.as_str()),
            row("路由号 / SWIFT", &data.routing_number),
            row("有效期", &data.expiry),
        ]),
        ItemKind::DriversLicense(data) => KindView::DriversLicense(vec![
            row("持证人全名", &data.full_name),
            secret_row_v("驾照号", data.number.as_str()),
            row("签发国家 / 地区", &data.issuing_country),
            row("有效期", &data.expiry_date),
        ]),
        ItemKind::Passport(data) => KindView::Passport(vec![
            row("持证人全名", &data.full_name),
            secret_row_v("护照号", data.number.as_str()),
            row("签发国家", &data.issuing_country),
            row("国籍", &data.nationality),
            row("有效期", &data.expiry_date),
        ]),
        ItemKind::GpgKey(data) => KindView::GpgKey {
            public_pem: data.public_pem.clone(),
            private_pem: data.private_pem.as_str().to_owned(),
            rows: vec![
                row("指纹", &data.fingerprint),
                row("算法与位长", &data.key_type),
            ],
        },
        ItemKind::SshKey(data) => KindView::SshKey {
            public_key: data.public_key.clone(),
            private_key: data.private_key.as_str().to_owned(),
            fingerprint: data.fingerprint.clone(),
            comment: data.comment.clone(),
            certificate: data.certificate.clone(),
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
        urls: item
            .urls
            .iter()
            .skip(1)
            .map(|u| (u.clone(), item.uri_match_mode(u)))
            .collect(),
        passkey_urls: item.urls.clone(),
        tags: item.tags.clone(),
        folder_id: item.folder_id.clone(),
        folder: app
            .vault
            .as_ref()
            .and_then(|v| v.folder_name(item.folder_id.as_deref()))
            .map(str::to_owned)
            .unwrap_or_else(|| tr("未分组").to_owned()),
        account_id: item.account_id.clone(),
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
                tr("已过期").to_owned()
            } else {
                let days = (at.date_naive() - chrono::Utc::now().date_naive()).num_days();
                if is_en() { if days == 1 { "Expires in 1 day".to_owned() } else { format!("Expires in {days} days") } } else { format!("{days} 天后到期") }
            };
            (disp, expired)
        }),
        notes: item.notes.clone(),
        totp: item.totp.clone(),
        fields: item.fields.iter().map(|f| build_custom_field(item, f)).collect(),
        reprompt: item.reprompt,
        archived: item.is_archived(),
        password_history: item
            .password_history
            .iter()
            .rev()
            .map(|e| (fmt_rel_time(e.changed_at), e.password.as_str().to_owned()))
            .collect(),
        kind,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// P0-4 回归：`needs_reprompt` 判定——开启 reprompt 且不在宽限期 → true；
    /// 未开启 / 宽限期内 → false；条目不存在 → false。
    #[test]
    fn needs_reprompt_reflects_flag_and_grace() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let id = app.vault.as_ref().unwrap().items[0].id.clone();
        assert!(!needs_reprompt(&app, &id), "默认未开 reprompt");
        app.item_mut(&id).unwrap().reprompt = true;
        assert!(needs_reprompt(&app, &id), "开启且未验证 → 需要门控");
        // 宽限期内（verified）→ 免门控。
        crate::views::modals_reprompt::set_verified_for_test(&app, &id);
        assert!(!needs_reprompt(&app, &id), "宽限期内免门控");
        assert!(!needs_reprompt(&app, "no-such-id"), "条目不存在恒 false");
        crate::views::modals_reprompt::clear_on_lock();
    }
}

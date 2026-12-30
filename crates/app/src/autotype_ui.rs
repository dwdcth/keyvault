//! Auto-Type 条目级序列配置 UI 与自定义字段存取（Wave 10 P1-26）。
//!
//! 先例：`url_match.rs` 的 `MODE_FIELD`——条目级行为开关存**自定义字段**，
//! 模型零改动。本模块管理 [`SEQUENCE_FIELD`]（`auto-type-sequence`）字段：
//!
//! - [`item_sequence`]：读取条目自定义序列（`autotype.rs::sequence_for_item`
//!   消费，命中则优先于内置默认序列）；
//! - [`SequenceTemplate`]：下拉模板（默认序列 / 仅密码 / 仅用户名 / 自定义）；
//! - [`render_detail_row`] / [`render_edit_row`]：详情面板 / 编辑弹窗的
//!   下拉 + 自定义序列输入（挂载点见函数文档——主控在 `detail.rs` /
//!   `modals.rs` 各接一行）。
//!
//! 自定义输入的**语法校验**复用 `autotype::parse_sequence`（占位符 / 转义
//! / DELAY 上限检查全部继承，无平行实现）。

use cpui::{IconName, Ui};
use keyvault_core::model::{CustomField, FieldKind, SecretString, VaultItem};

use crate::app::KeyVaultApp;
use crate::i18n::tr;
use crate::views::modals_fields::FieldDraft;

/// 条目级自动输入序列的自定义字段名（先例：`url_match::MODE_FIELD`）。
pub const SEQUENCE_FIELD: &str = "auto-type-sequence";

/// 「仅密码」模板序列。
const SEQ_PASSWORD_ONLY: &str = "{PASSWORD}";
/// 「仅用户名」模板序列。
const SEQ_USERNAME_ONLY: &str = "{USERNAME}";

/// 序列模板（下拉四选项）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequenceTemplate {
    /// 移除字段 → 用引擎内置默认（登录条目 `{USERNAME}{TAB}{PASSWORD}{ENTER}`，
    /// 其余类型 `{PASSWORD}`）。
    Default,
    /// 仅输入密码。
    PasswordOnly,
    /// 仅输入用户名。
    UsernameOnly,
    /// 用户自写序列（经 `autotype::parse_sequence` 校验）。
    Custom,
}

impl SequenceTemplate {
    /// 模板对应的固定序列（`Default` / `Custom` 无固定值 → `None`）。
    fn fixed_sequence(self) -> Option<&'static str> {
        match self {
            Self::PasswordOnly => Some(SEQ_PASSWORD_ONLY),
            Self::UsernameOnly => Some(SEQ_USERNAME_ONLY),
            Self::Default | Self::Custom => None,
        }
    }
}

/// 下拉选项表（文案经 i18n 实时翻译；`tr` 返回 `&'static str` 可直组数组）。
fn template_opts() -> [(SequenceTemplate, &'static str); 4] {
    [
        (SequenceTemplate::Default, tr("默认序列")),
        (SequenceTemplate::PasswordOnly, tr("仅密码")),
        (SequenceTemplate::UsernameOnly, tr("仅用户名")),
        (SequenceTemplate::Custom, tr("自定义")),
    ]
}

/// 读取条目自定义序列（字段存在且非空才算命中）。
pub fn item_sequence(item: &VaultItem) -> Option<String> {
    item.fields
        .iter()
        .find(|f| f.label == SEQUENCE_FIELD)
        .map(|f| f.value.as_str().trim().to_owned())
        .filter(|seq| !seq.is_empty())
}

/// 条目**生效**序列：自定义字段命中则用之；否则按类型回退引擎内置默认
/// （登录条目 `{USERNAME}{TAB}{PASSWORD}{ENTER}`，其余 `{PASSWORD}`）。
/// `autotype.rs::sequence_for_item` 的委托实现（autotype.rs 贴 800 行红线）。
pub fn effective_sequence(item: &VaultItem) -> String {
    item_sequence(item).unwrap_or_else(|| {
        if matches!(item.kind, keyvault_core::model::ItemKind::Login(_)) {
            crate::autotype::default_sequence().to_owned()
        } else {
            "{PASSWORD}".to_owned()
        }
    })
}

/// 当前模板选择（字段值等于某固定模板 → 该模板；否则有值为 `Custom`、
/// 无值为 `Default`——下拉回显用）。
pub fn template_of(item: &VaultItem) -> SequenceTemplate {
    match item_sequence(item).as_deref() {
        None => SequenceTemplate::Default,
        Some(SEQ_PASSWORD_ONLY) => SequenceTemplate::PasswordOnly,
        Some(SEQ_USERNAME_ONLY) => SequenceTemplate::UsernameOnly,
        Some(_) => SequenceTemplate::Custom,
    }
}

/// 应用模板到条目（`Custom` 传自定义序列原文；空自定义等价 `Default`，
/// 即移除字段——空字段没有语义还污染字段列表）。
pub fn apply_template(item: &mut VaultItem, tpl: SequenceTemplate, custom: &str) {
    let seq: Option<&str> = match tpl {
        SequenceTemplate::Default => None,
        SequenceTemplate::Custom => {
            let trimmed = custom.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        fixed => fixed.fixed_sequence(),
    };
    upsert_sequence_field(item, seq);
}

/// 写入 / 移除序列字段（`None` 或空串 → 移除；`Some` → upsert 为 `Text`
/// 字段——序列本身不含机密，只是对机密的引用编排）。
pub fn upsert_sequence_field(item: &mut VaultItem, seq: Option<&str>) {
    let seq = seq.map(str::trim).filter(|s| !s.is_empty());
    if let Some(seq) = seq {
        if let Some(field) = item.fields.iter_mut().find(|f| f.label == SEQUENCE_FIELD) {
            field.value = SecretString::new(seq);
            field.kind = FieldKind::Text;
            field.hidden = false;
        } else {
            item.fields.push(CustomField {
                label: SEQUENCE_FIELD.to_owned(),
                value: SecretString::new(seq),
                hidden: false,
                kind: FieldKind::Text,
            });
        }
    } else {
        item.fields.retain(|f| f.label != SEQUENCE_FIELD);
    }
}

/// 自定义序列语法校验（复用引擎解析器：占位符白名单 / 转义 / DELAY 上限）。
pub fn validate_custom(seq: &str) -> Result<(), String> {
    crate::autotype::parse_sequence(seq).map(|_| ())
}

// ===== 编辑弹窗行（操作 `app.edit_draft.fields` 草稿，随「保存」落库）=====

/// 编辑弹窗的 Auto-Type 序列行。
///
/// **主控挂载点**：`views/modals.rs::render_edit_item` 在
/// `modals_fields::render_field_rows(...)` 之后追加一行：
/// `crate::autotype_ui::render_edit_row(app, ui);`
pub fn render_edit_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut enabled = !app.edit_draft.fields.iter().any(|f| {
        f.label == keyvault_core::autotype_meta::DISABLED_FIELD && {
            let v = f.value.trim();
            v.eq_ignore_ascii_case("true") || v == "1"
        }
    });
    let mut tpl = template_of_drafts(&app.edit_draft.fields);
    let mut changed_tpl: Option<SequenceTemplate> = None;
    let mut enabled_changed = false;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("自动输入序列")).text_sm().muted().w(96);
        let opts = template_opts();
        if ui.select(&mut tpl, &opts).w(120).changed() {
            changed_tpl = Some(tpl);
        }
        if tpl == SequenceTemplate::Custom {
            let draft = ensure_custom_draft(&mut app.edit_draft.fields);
            ui.text_input(&mut draft.value)
                .placeholder("{USERNAME}{TAB}{PASSWORD}{ENTER}")
                .mono()
                .w_fill();
            if validate_custom(&draft.value).is_err() {
                ui.badge(tr("序列模板无效")).danger();
            }
        } else {
            ui.text(current_default_hint()).text_sm().muted().truncate().w_fill();
        }
    });
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(cpui::Style::row().w(96)).children(|_| {});
        if ui.checkbox(&mut enabled, tr("启用此条目的自动输入")).changed() {
            enabled_changed = true;
        }
    });
    if enabled_changed {
        set_enabled_in_drafts(&mut app.edit_draft.fields, enabled);
    }
    if let Some(tpl) = changed_tpl {
        apply_to_drafts(&mut app.edit_draft.fields, tpl);
    }
    render_associations_editor(app, ui);
}

fn set_enabled_in_drafts(fields: &mut Vec<FieldDraft>, enabled: bool) {
    let key = keyvault_core::autotype_meta::DISABLED_FIELD;
    if enabled {
        fields.retain(|f| f.label != key);
    } else if let Some(fd) = fields.iter_mut().find(|f| f.label == key) {
        fd.value = "true".to_owned();
        fd.kind = FIELD_KIND_SEL_TEXT;
    } else {
        fields.push(FieldDraft {
            label: key.to_owned(),
            value: "true".to_owned(),
            boolean: false,
            kind: FIELD_KIND_SEL_TEXT,
            linked: 1,
        });
    }
}

fn render_associations_editor(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let key = keyvault_core::autotype_meta::ASSOCIATIONS_FIELD;
    let raw = app
        .edit_draft
        .fields
        .iter()
        .find(|f| f.label == key)
        .map(|f| f.value.clone())
        .unwrap_or_default();
    let mut assocs = keyvault_core::autotype_meta::associations_from_str(&raw);
    let mut dirty = false;
    let mut remove_idx: Option<usize> = None;

    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("窗口关联规则")).text_sm().muted().w(96);
        if ui.button(tr("添加规则")).outline().small().icon(IconName::Plus).clicked() {
            assocs.push(keyvault_core::autotype_meta::AutoTypeAssociation {
                window: "*".to_owned(),
                sequence: String::new(),
            });
            dirty = true;
        }
        ui.text(tr("支持 * / ? 通配符匹配标题、应用名或 Bundle ID")).text_sm().muted().truncate().w_fill();
    });
    for (idx, assoc) in assocs.iter_mut().enumerate() {
        ui.key(("at_assoc", idx), |ui| {
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.container(cpui::Style::row().w(96)).children(|_| {});
                if ui.text_input(&mut assoc.window).placeholder("*GitHub*").w(160).changed() {
                    dirty = true;
                }
                if ui.text_input(&mut assoc.sequence).placeholder(tr("留空则用默认序列")).mono().w_fill().changed() {
                    dirty = true;
                }
                if ui.button("").ghost().small().icon_only().icon(IconName::Trash).tooltip(tr("删除规则")).clicked() {
                    remove_idx = Some(idx);
                }
            });
        });
    }
    if let Some(i) = remove_idx
        && i < assocs.len()
    {
        assocs.remove(i);
        dirty = true;
    }
    if dirty {
        if assocs.is_empty() {
            app.edit_draft.fields.retain(|f| f.label != key);
        } else if let Ok(json) = serde_json::to_string(&assocs) {
            if let Some(fd) = app.edit_draft.fields.iter_mut().find(|f| f.label == key) {
                fd.value = json;
                fd.kind = FIELD_KIND_SEL_TEXT;
            } else {
                app.edit_draft.fields.push(FieldDraft {
                    label: key.to_owned(),
                    value: json,
                    boolean: false,
                    kind: FIELD_KIND_SEL_TEXT,
                    linked: 1,
                });
            }
        }
    }
}

/// 草稿字段表上的模板回显（与 [`template_of`] 同语义，作用于 FieldDraft）。
///
/// P1-7：`SEQUENCE_FIELD` 行**存在但值为空**视为 `Custom`（apply_to_drafts
/// 的 Custom 分支会确保一行空占位供文本框绑定）——修复选 Custom 后下一帧
/// 被回弹成 Default（空值过滤掉了占位行）。
fn template_of_drafts(fields: &[FieldDraft]) -> SequenceTemplate {
    let Some(field) = fields.iter().find(|f| f.label == SEQUENCE_FIELD) else {
        return SequenceTemplate::Default;
    };
    match field.value.trim() {
        SEQ_PASSWORD_ONLY => SequenceTemplate::PasswordOnly,
        SEQ_USERNAME_ONLY => SequenceTemplate::UsernameOnly,
        _ => SequenceTemplate::Custom,
    }
}

/// 应用模板到草稿字段表（Custom 先确保占位行存在，供文本框绑定）。
fn apply_to_drafts(fields: &mut Vec<FieldDraft>, tpl: SequenceTemplate) {
    match tpl.fixed_sequence() {
        Some(seq) => {
            if let Some(fd) = fields.iter_mut().find(|f| f.label == SEQUENCE_FIELD) {
                fd.value = seq.to_owned();
                fd.kind = FIELD_KIND_SEL_TEXT;
            } else {
                fields.push(FieldDraft {
                    label: SEQUENCE_FIELD.to_owned(),
                    value: seq.to_owned(),
                    boolean: false,
                    kind: FIELD_KIND_SEL_TEXT,
                    linked: 1,
                });
            }
        }
        None => {
            if tpl == SequenceTemplate::Default {
                fields.retain(|f| f.label != SEQUENCE_FIELD);
            } else {
                // Custom：确保有一行可绑定的草稿（空值；空值落库时会被
                // `upsert_sequence_field` 移除，不产生空字段污染）。
                ensure_custom_draft(fields);
            }
        }
    }
}

/// FieldDraft 文本类型（`FieldKindSel::Text` 的短别名，压缩行宽）。
const FIELD_KIND_SEL_TEXT: crate::views::modals_fields::FieldKindSel =
    crate::views::modals_fields::FieldKindSel::Text;

/// 确保草稿表存在序列行（Custom 模板文本框绑定目标），返回其可变引用。
fn ensure_custom_draft(fields: &mut Vec<FieldDraft>) -> &mut FieldDraft {
    if !fields.iter().any(|f| f.label == SEQUENCE_FIELD) {
        fields.push(FieldDraft {
            label: SEQUENCE_FIELD.to_owned(),
            value: String::new(),
            boolean: false,
            kind: FIELD_KIND_SEL_TEXT,
            linked: 1,
        });
    }
    let idx = fields
        .iter()
        .position(|f| f.label == SEQUENCE_FIELD)
        .expect("刚确保存在");
    &mut fields[idx]
}

// ===== 详情面板行（直接读写条目 + 立即保存）=====

/// 详情面板的 Auto-Type 序列行。
///
/// **主控挂载点**：`views/vault/detail.rs::render` 在 `custom_fields(...)`
/// 之后追加一行：`crate::autotype_ui::render_detail_row(app, ui, &d.id);`
///
/// 固定模板（默认 / 仅密码 / 仅用户名）切换即写库（同收藏星先例）；
/// 自定义序列经「保存序列」按钮显式落库（避免逐键重加密保存），草稿经
/// `ui.local_mut` 跨帧承载（同一 parent 层读改回写，遵守作用域铁律）。
pub fn render_detail_row(app: &mut KeyVaultApp, ui: &mut Ui<'_>, item_id: &str) {
    let Some(item) = app.item(Some(item_id)) else {
        return;
    };
    let seeded = item_sequence(item).unwrap_or_default();
    let persisted_tpl = template_of(item);
    let is_login = matches!(item.kind, keyvault_core::model::ItemKind::Login(_));
    let at_enabled = keyvault_core::autotype_meta::is_enabled(item);
    let assoc_count = keyvault_core::autotype_meta::associations(item).len();

    // 自定义草稿（local 读出 → 行内绑定 → 行外回写；与 quick_search 同模式）。
    let local_key = format!("autotype_seq_custom_{item_id}");
    // P1-7：**选中的模板**同样显式保存在 UI 局部状态（首次按条目库值初始
    // 化）——选 `Custom` 后、点「保存序列」前不落库，下拉不再每帧从库值
    // 回弹成旧模板。
    let tpl_key = format!("autotype_seq_tpl_{item_id}");
    let mut tpl: SequenceTemplate =
        ui.local_mut(tpl_key.as_str(), move || persisted_tpl, |s| *s);
    let mut custom_draft = ui.local_mut(local_key.as_str(), move || seeded, |s| s.clone());
    let mut changed_tpl: Option<SequenceTemplate> = None;
    let mut save_custom: Option<String> = None;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("自动输入序列")).text_sm().muted().w(96);
        let opts = template_opts();
        if ui.select(&mut tpl, &opts).w(120).changed() {
            changed_tpl = Some(tpl);
        }
        if !at_enabled {
            ui.badge(tr("已禁用")).danger();
        }
        if assoc_count > 0 {
            let label = if crate::i18n::is_en() {
                format!("{assoc_count} rules")
            } else {
                format!("{assoc_count} 条规则")
            };
            ui.badge(label).primary();
        }
        if tpl == SequenceTemplate::Custom {
            ui.text_input(&mut custom_draft)
                .placeholder("{USERNAME}{TAB}{PASSWORD}{ENTER}")
                .mono()
                .w_fill();
            if validate_custom(&custom_draft).is_err() {
                ui.badge(tr("序列模板无效")).danger();
            }
            if ui
                .button(tr("保存序列"))
                .outline()
                .small()
                .icon(IconName::Check)
                .clicked()
                && validate_custom(&custom_draft).is_ok()
                && !custom_draft.trim().is_empty()
            {
                save_custom = Some(custom_draft.trim().to_owned());
            }
        } else {
            ui.text(current_default_hint_for(is_login)).text_sm().muted().truncate().w_fill();
        }
    });
    if let Some(tpl) = changed_tpl.filter(|t| *t != SequenceTemplate::Custom) {
        if let Some(item) = app.item_mut(item_id) {
            apply_template(item, tpl, "");
        }
        match app.save_vault() {
            Ok(()) => app.toast_ok(tr("序列已保存"), template_toast_body(tpl)),
            Err(e) => app.toast_err(tr("保存失败"), e.to_string()),
        }
    }
    if let Some(seq) = save_custom {
        if let Some(item) = app.item_mut(item_id) {
            apply_template(item, SequenceTemplate::Custom, &seq);
        }
        match app.save_vault() {
            Ok(()) => app.toast_ok(tr("序列已保存"), seq),
            Err(e) => app.toast_err(tr("保存失败"), e.to_string()),
        }
    }
    // 非 Custom 展示模式下把 local 草稿同步为库内现值（防切回 Custom 时
    // 输入框残留旧草稿），再回写 local（逐帧持久于 local，不触库）。
    if tpl != SequenceTemplate::Custom {
        custom_draft = app.item(Some(item_id)).and_then(item_sequence).unwrap_or_default();
    }
    ui.local_mut(local_key.as_str(), String::new, move |s| *s = custom_draft);
    // 选中的模板跨帧回写（Custom 未保存期间保持选中态）。
    ui.local_mut(tpl_key.as_str(), || SequenceTemplate::Default, |s| *s = tpl);
}

/// 详情行 toast 副标题。
fn template_toast_body(tpl: SequenceTemplate) -> String {
    match tpl {
        SequenceTemplate::Default => "已恢复引擎默认序列".to_owned(),
        SequenceTemplate::PasswordOnly => SEQ_PASSWORD_ONLY.to_owned(),
        SequenceTemplate::UsernameOnly => SEQ_USERNAME_ONLY.to_owned(),
        SequenceTemplate::Custom => String::new(),
    }
}

/// 当前默认序列提示（编辑弹窗用：不区分条目类型的通用文案）。
fn current_default_hint() -> &'static str {
    "登录条目默认 {USERNAME}{TAB}{PASSWORD}{ENTER}，其余类型 {PASSWORD}"
}

/// 详情面板默认序列提示（按条目类型）。
fn current_default_hint_for(is_login: bool) -> &'static str {
    if is_login {
        "{USERNAME}{TAB}{PASSWORD}{ENTER}"
    } else {
        "{PASSWORD}"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use keyvault_core::model::LoginData;

    fn make_item(fields: Vec<CustomField>) -> VaultItem {
        let at = Utc::now();
        VaultItem {
            id: "i1".to_owned(),
            account_id: "a1".to_owned(),
            name: "GitHub".to_owned(),
            username: "alice".to_owned(),
            password: SecretString::new("s3cr3t"),
            urls: vec!["https://github.com".to_owned()],
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields,
            attachments: Vec::new(),
            kind: keyvault_core::model::ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: at,
            updated_at: at,
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    fn field(label: &str, value: &str) -> CustomField {
        CustomField {
            label: label.to_owned(),
            value: SecretString::new(value),
            hidden: false,
            kind: FieldKind::Text,
        }
    }

    /// 模板应用 → 字段读取 → 回显模板 三向往返。
    #[test]
    fn template_roundtrip() {
        let mut item = make_item(vec![]);
        assert_eq!(template_of(&item), SequenceTemplate::Default);
        assert_eq!(item_sequence(&item), None);

        apply_template(&mut item, SequenceTemplate::PasswordOnly, "");
        assert_eq!(item_sequence(&item).as_deref(), Some("{PASSWORD}"));
        assert_eq!(template_of(&item), SequenceTemplate::PasswordOnly);

        apply_template(&mut item, SequenceTemplate::UsernameOnly, "");
        assert_eq!(template_of(&item), SequenceTemplate::UsernameOnly);

        apply_template(&mut item, SequenceTemplate::Custom, "{USERNAME}{ENTER}");
        assert_eq!(template_of(&item), SequenceTemplate::Custom);
        assert_eq!(item_sequence(&item).as_deref(), Some("{USERNAME}{ENTER}"));

        apply_template(&mut item, SequenceTemplate::Default, "");
        assert_eq!(item_sequence(&item), None, "Default 必须移除字段");
        assert_eq!(template_of(&item), SequenceTemplate::Default);
    }

    /// 空自定义 = Default（移除）；字段类型恒 Text 且 hidden=false。
    #[test]
    fn empty_custom_removes_and_kind_is_text() {
        let mut item = make_item(vec![field(SEQUENCE_FIELD, "  ")]);
        assert_eq!(item_sequence(&item), None, "空白值字段视为无序列");
        apply_template(&mut item, SequenceTemplate::Custom, "   ");
        assert!(item.fields.iter().all(|f| f.label != SEQUENCE_FIELD));

        apply_template(&mut item, SequenceTemplate::Custom, "{PASSWORD}{DELAY 100}");
        let f = item.fields.iter().find(|f| f.label == SEQUENCE_FIELD).expect("字段");
        assert_eq!(f.effective_kind(), FieldKind::Text);
        assert!(!f.hidden);
    }

    /// upsert 幂等：重复写不产生重复字段；移除后再写正常。
    #[test]
    fn upsert_is_idempotent() {
        let mut item = make_item(vec![]);
        upsert_sequence_field(&mut item, Some("{PASSWORD}"));
        upsert_sequence_field(&mut item, Some("{USERNAME}"));
        let count = item.fields.iter().filter(|f| f.label == SEQUENCE_FIELD).count();
        assert_eq!(count, 1, "upsert 不得重复追加");
        assert_eq!(item_sequence(&item).as_deref(), Some("{USERNAME}"));
        upsert_sequence_field(&mut item, None);
        assert!(item.fields.iter().all(|f| f.label != SEQUENCE_FIELD));
    }

    /// 自定义序列可被引擎解析器接受（与 autotype.rs 的集成锚点）。
    #[test]
    fn custom_sequence_parses_with_engine() {
        assert!(validate_custom("{USERNAME}{TAB}{PASSWORD}{DELAY 250}{ENTER}").is_ok());
        assert!(validate_custom("{UNKNOWN}").is_err());
        assert!(validate_custom("bad}").is_err());
    }

    /// 生效序列回退链：自定义字段优先 → 登录默认 → 非登录 `{PASSWORD}`
    ///（`autotype.rs::sequence_for_item` 的委托语义锚点）。
    #[test]
    fn effective_sequence_fallback_chain() {
        let mut item = make_item(vec![]);
        assert_eq!(
            effective_sequence(&item),
            "{USERNAME}{TAB}{PASSWORD}{ENTER}",
            "登录条目默认序列"
        );
        item.kind = keyvault_core::model::ItemKind::Note;
        assert_eq!(effective_sequence(&item), "{PASSWORD}", "非登录回退仅密码");
        item.fields = vec![field(SEQUENCE_FIELD, "{USERNAME}{ENTER}")];
        assert_eq!(effective_sequence(&item), "{USERNAME}{ENTER}", "自定义字段最高优先");
    }

    /// 草稿（编辑弹窗）侧模板往返：FieldDraft 表 upsert / 回显 / Default 移除。
    #[test]
    fn draft_template_roundtrip() {
        let mut fields: Vec<FieldDraft> = Vec::new();
        assert_eq!(template_of_drafts(&fields), SequenceTemplate::Default);
        apply_to_drafts(&mut fields, SequenceTemplate::PasswordOnly);
        assert_eq!(template_of_drafts(&fields), SequenceTemplate::PasswordOnly);
        assert_eq!(fields[0].label, SEQUENCE_FIELD);
        // Custom：确保占位行并绑定。
        apply_to_drafts(&mut fields, SequenceTemplate::Custom);
        let fd = ensure_custom_draft(&mut fields);
        fd.value = "{CLEARFIELD}{USERNAME}".to_owned();
        assert_eq!(template_of_drafts(&fields), SequenceTemplate::Custom);
        apply_to_drafts(&mut fields, SequenceTemplate::Default);
        assert!(fields.is_empty(), "Default 移除序列草稿行");
    }

    /// P1-7 回归：Custom 选中后占位行为**空值**——回显必须仍是 `Custom`
    ///（此前空值被过滤回 `Default`，下拉每帧回弹、Custom 永远选不中）。
    #[test]
    fn draft_custom_placeholder_row_keeps_custom_selected() {
        let mut fields: Vec<FieldDraft> = Vec::new();
        apply_to_drafts(&mut fields, SequenceTemplate::Custom);
        // 占位行存在且值为空（用户尚未输入）。
        let fd = ensure_custom_draft(&mut fields);
        assert!(fd.value.is_empty());
        assert_eq!(
            template_of_drafts(&fields),
            SequenceTemplate::Custom,
            "空占位行必须回显 Custom，不得回弹 Default"
        );
        // 逐帧重算（模拟下一帧渲染）同样保持 Custom。
        assert_eq!(template_of_drafts(&fields), SequenceTemplate::Custom);
    }

    /// 结构体字段完备性锚（防止 model 新增字段后测试构造遗漏）。
    #[test]
    fn item_fixture_is_complete() {
        let item = make_item(vec![]);
        assert_eq!(item.password_history.len(), 0);
        assert!(!item.deleted);
    }
}

//! 自定义过滤方案（Wave 10 Track B P1-10）：把密码库当前的搜索词 / 类型 /
//! 收藏 / 回收站 / 文件夹 / 标签 / 账户 / Passkey / TOTP / 体检维度 / 排序
//! 组合保存为命名方案，一键切换。
//!
//! 持久化：配置目录下独立 `filter_presets.json`（`AppConfig` 在
//! `core/config.rs` 归 Track C / 主控，本轮不加字段——如需并入 cfg 请收口时
//! 迁移）。跨作用域共享（工具栏下拉与顶层管理弹窗不在同一 `ui.local`
//! parent）沿用 `modals_reprompt` 的 thread_local 缓存模式，按需懒加载。

use std::cell::RefCell;
use std::path::PathBuf;

use cpui::{IconName, Ui};
use serde::{Deserialize, Serialize};

use crate::app::{KeyVaultApp, ToastTone};
use crate::i18n::{is_en, tr};

/// 管理弹窗 dialog key。
pub(crate) const DIALOG_ID: &str = "preset_manage";

/// 一套过滤方案（全部维度；`kind` / `sort_key` / `wt_filter` 为字符串键，
/// 手改 JSON 出错时回退默认而非整文件失效）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterPreset {
    /// 方案名。
    pub name: String,
    /// 搜索词（可含 `is:archived` 等限定语法）。
    #[serde(default)]
    pub query: String,
    /// 类型（ItemKindTag serde 名：`"all"` / `"login"` / …）。
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub favorites_only: bool,
    #[serde(default)]
    pub show_trash: bool,
    /// 文件夹 ID（空 = 全部）。
    #[serde(default)]
    pub folder: String,
    /// 标签（空 = 全部）。
    #[serde(default)]
    pub tag: String,
    /// 账户 ID（空 = 全部）。
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub passkey_only: bool,
    #[serde(default)]
    pub totp_only: bool,
    /// Watchtower 体检维度 key（`"weak"` 等；空 = 不限）。
    #[serde(default)]
    pub wt_filter: String,
    /// 排序键（`"updated"` 等，见 `vault_sort::SortKey`）。
    #[serde(default = "default_sort")]
    pub sort_key: String,
    /// 降序。
    #[serde(default = "default_true")]
    pub sort_desc: bool,
}

fn default_kind() -> String {
    "all".to_owned()
}
fn default_sort() -> String {
    "updated".to_owned()
}
fn default_true() -> bool {
    true
}

/// 应用方案时需要回写工具栏 local 的部分（`apply` 返回）。
pub(crate) struct PresetLocal {
    /// 标签。
    pub tag: String,
    /// 账户 ID。
    pub account: String,
    /// 仅 Passkey。
    pub passkey_only: bool,
    /// 仅 TOTP。
    pub totp_only: bool,
    /// 体检维度 key。
    pub wt_filter: String,
    /// 排序键。
    pub sort_key: String,
    /// 降序。
    pub sort_desc: bool,
}

// 方案缓存（thread_local；按需懒加载，保存即刷新）。
thread_local! {
    static PRESETS: RefCell<Option<Vec<FilterPreset>>> = const { RefCell::new(None) };
}

/// 方案文件路径（与 config.toml 同目录）。
fn presets_path(app: &KeyVaultApp) -> PathBuf {
    app.cfg_path.with_file_name("filter_presets.json")
}

/// 全部方案（懒加载；文件缺失 / 解析失败 → 空）。
pub(crate) fn list(app: &KeyVaultApp) -> Vec<FilterPreset> {
    PRESETS.with(|c| {
        if c.borrow().is_none() {
            *c.borrow_mut() = Some(load_from(&presets_path(app)));
        }
        c.borrow().clone().unwrap_or_default()
    })
}

/// 从文件加载（纯函数，供测试）。
fn load_from(path: &std::path::Path) -> Vec<FilterPreset> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// 保存列表到文件并刷新缓存（纯写函数，供测试与 UI 共用）。
fn save_to(path: &std::path::Path, presets: &[FilterPreset]) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(presets)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    // 原子写：先临时文件再重命名，避免半截 JSON。
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)
}

/// 保存整套方案（UI 调用；刷新缓存 + Toast）。
fn store_all(app: &mut KeyVaultApp, presets: Vec<FilterPreset>) {
    let path = presets_path(app);
    match save_to(&path, &presets) {
        Ok(()) => {
            PRESETS.with(|c| *c.borrow_mut() = Some(presets));
            app.toast_ok(tr("过滤方案已保存"), path.display().to_string());
        }
        Err(e) => app.toast_err(tr("方案保存失败"), e.to_string()),
    }
}

/// 追加 / 同名覆盖一套方案。
fn upsert(app: &mut KeyVaultApp, preset: FilterPreset) {
    let mut all = list(app);
    match all.iter().position(|p| p.name == preset.name) {
        Some(idx) => all[idx] = preset,
        None => all.push(preset),
    }
    store_all(app, all);
}

/// 删除同名方案。
fn remove(app: &mut KeyVaultApp, name: &str) {
    let mut all = list(app);
    all.retain(|p| p.name != name);
    store_all(app, all);
}

/// 当前过滤组合快照（`query` 由调用方传入——工具栏持有 app.vault_search）。
#[allow(clippy::too_many_arguments)]
pub(crate) fn snapshot(
    app: &KeyVaultApp,
    query: &str,
    tag: &str,
    account: &str,
    passkey_only: bool,
    totp_only: bool,
    wt_filter: &str,
    sort_key: &str,
    sort_desc: bool,
    name: &str,
) -> FilterPreset {
    FilterPreset {
        name: name.trim().to_owned(),
        query: query.to_owned(),
        kind: kind_key(app.vault_filter_kind),
        favorites_only: app.vault_favorites_only,
        show_trash: app.vault_show_trash,
        folder: app.vault_folder.clone().unwrap_or_default(),
        tag: tag.to_owned(),
        account: account.to_owned(),
        passkey_only,
        totp_only,
        wt_filter: wt_filter.to_owned(),
        sort_key: sort_key.to_owned(),
        sort_desc,
    }
}

/// 应用方案：app 侧字段立即写入，工具栏 local 部分经返回值回写。
pub(crate) fn apply(app: &mut KeyVaultApp, p: &FilterPreset) -> PresetLocal {
    app.vault_search = p.query.clone();
    app.vault_filter_kind = parse_kind(&p.kind);
    app.vault_favorites_only = p.favorites_only;
    app.vault_show_trash = p.show_trash;
    app.vault_folder = (!p.folder.is_empty()).then(|| p.folder.clone());
    PresetLocal {
        tag: p.tag.clone(),
        account: p.account.clone(),
        passkey_only: p.passkey_only,
        totp_only: p.totp_only,
        wt_filter: p.wt_filter.clone(),
        sort_key: p.sort_key.clone(),
        sort_desc: p.sort_desc,
    }
}

/// ItemKindTag ↔ serde 字符串键（默认 `all`；未知回退 `all`）。
fn kind_key(kind: keyvault_core::model::ItemKindTag) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "all".to_owned())
}

fn parse_kind(key: &str) -> keyvault_core::model::ItemKindTag {
    serde_json::from_value(serde_json::Value::String(key.to_owned())).unwrap_or_default()
}

/// 管理弹窗（`modals::render_all` 每帧声明；打开由工具栏按钮触发）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    ui.dialog(DIALOG_ID).title(tr("过滤方案")).children(|ui| {
        let presets = list(app);
        let mut apply_idx: Option<usize> = None;
        let mut remove_idx: Option<usize> = None;
        if presets.is_empty() {
            ui.text(tr("尚无保存的方案：设置好过滤组合后在此命名保存。"))
                .text_sm()
                .muted();
        } else {
            ui.scroll().w_fill().h(320.0).scrollbar_gutter().pr(10).gap(8).children(|ui| {
                for (idx, p) in presets.iter().enumerate() {
                    ui.key(("preset_row", idx, p.name.as_str()), |ui| {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.badge(p.name.as_str()).primary();
                            ui.text(summarize(p)).text_sm().muted().truncate().w_fill();
                            if ui.button("").ghost().small().icon_only().icon(IconName::Check)
                                .tooltip(tr("应用该方案")).clicked() {
                                apply_idx = Some(idx);
                            }
                            if ui.button("").ghost().small().icon_only().icon(IconName::Trash)
                                .tooltip(tr("删除该方案")).clicked() {
                                remove_idx = Some(idx);
                            }
                        });
                    });
                }
            });
            ui.separator();
        }
        // 保存当前过滤为新方案。
        // P0-2：`preset_new_name` 的读取与回写 / 清空必须在**同一层**（dialog
        // children）——此前的 `.clear()` 写在 `ui.row()` 闭包内层，落到 row
        // 自己的局部槽，读取处永远看不到（保存后输入框不清空）。
        let mut new_name: String = ui.local("preset_new_name", String::new);
        let mut saved_preset = false;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text_input(&mut new_name)
                .placeholder(tr("新方案名称"))
                .w_fill();
            if ui.button(tr("保存当前过滤")).primary().small().icon(IconName::Save).clicked() {
                // snapshot 所需的工具栏局部状态由 thread_local 寄存
                //（工具栏每帧刷新，见 vault_toolbar）。
                let reg = CURRENT.with(|c| c.borrow().clone());
                if new_name.trim().is_empty() {
                    app.push_toast(ToastTone::Warning, tr("请填写方案名称"), tr("名称不能为空"));
                } else {
                    let preset = snapshot(
                        app,
                        &reg.query,
                        &reg.tag,
                        &reg.account,
                        reg.passkey_only,
                        reg.totp_only,
                        &reg.wt_filter,
                        &reg.sort_key,
                        reg.sort_desc,
                        &new_name,
                    );
                    upsert(app, preset);
                    saved_preset = true;
                }
            }
            if ui.button(tr("关闭")).outline().small().clicked() {
                ui.close_dialog(DIALOG_ID);
            }
        });
        // 同层收口：保存成功清空输入；每帧回写编辑中的名称（克隆语义）。
        if saved_preset {
            new_name.clear();
        }
        ui.local_mut("preset_new_name", String::new, |s| *s = new_name.clone());
        if let Some(idx) = apply_idx
            && let Some(p) = list(app).get(idx).cloned() {
                let local = apply(app, &p);
                let applied = AppliedLocal {
                    tag: local.tag,
                    account: local.account,
                    passkey_only: local.passkey_only,
                    totp_only: local.totp_only,
                    wt_filter: local.wt_filter,
                    sort_key: local.sort_key,
                    sort_desc: local.sort_desc,
                };
                CURRENT.with(|c| {
                    let mut reg = c.borrow_mut();
                    reg.tag = applied.tag.clone();
                    reg.account = applied.account.clone();
                    reg.passkey_only = applied.passkey_only;
                    reg.totp_only = applied.totp_only;
                    reg.wt_filter = applied.wt_filter.clone();
                    reg.sort_key = applied.sort_key.clone();
                    reg.sort_desc = applied.sort_desc;
                });
                set_pending_apply(applied);
                app.toast_ok(tr("已应用方案"), p.name.clone());
                ui.close_dialog(DIALOG_ID);
        }
        if let Some(idx) = remove_idx
            && let Some(name) = list(app).get(idx).map(|p| p.name.clone()) {
                remove(app, &name);
        }
    });
}

/// 工具栏局部过滤寄存（保存方案时快照用；`vault_toolbar` 每帧刷新）。
#[derive(Debug, Clone)]
pub(crate) struct ToolbarReg {
    /// 搜索词（含限定语法）。
    pub query: String,
    /// 标签。
    pub tag: String,
    /// 账户 ID。
    pub account: String,
    /// 仅 Passkey。
    pub passkey_only: bool,
    /// 仅 TOTP。
    pub totp_only: bool,
    /// 体检维度 key。
    pub wt_filter: String,
    /// 排序键。
    pub sort_key: String,
    /// 降序。
    pub sort_desc: bool,
}

impl Default for ToolbarReg {
    fn default() -> Self {
        Self {
            query: String::new(),
            tag: String::new(),
            account: String::new(),
            passkey_only: false,
            totp_only: false,
            wt_filter: String::new(),
            sort_key: "updated".to_owned(),
            sort_desc: true,
        }
    }
}

/// 弹窗内点击「应用」后待写回工具栏 `vault_filter_local` 的 7 个筛选字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AppliedLocal {
    /// 标签。
    pub tag: String,
    /// 账户 ID。
    pub account: String,
    /// 仅 Passkey。
    pub passkey_only: bool,
    /// 仅 TOTP。
    pub totp_only: bool,
    /// 体检维度 key。
    pub wt_filter: String,
    /// 排序键。
    pub sort_key: String,
    /// 降序。
    pub sort_desc: bool,
}

thread_local! {
    /// 工具栏局部过滤寄存（跨作用域：工具栏写、方案弹窗读）。
    pub(crate) static CURRENT: RefCell<ToolbarReg> = RefCell::new(ToolbarReg::default());
    /// 弹窗内点击「应用」后的待回写载荷（跨作用域：方案弹窗写、工具栏消费）。
    static PENDING_APPLY: RefCell<Option<AppliedLocal>> = const { RefCell::new(None) };
}

/// 写入待应用载荷（弹窗内 Apply 路径与单测复用）。
fn set_pending_apply(applied: AppliedLocal) {
    PENDING_APPLY.with(|p| *p.borrow_mut() = Some(applied));
}

/// 消费弹窗内点击「应用」后待写回工具栏 `vault_filter_local` 的 7 个字段。
pub(crate) fn take_pending_apply() -> Option<AppliedLocal> {
    PENDING_APPLY.with(|p| p.borrow_mut().take())
}

/// 方案摘要（一行展示过滤维度）。
fn summarize(p: &FilterPreset) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !p.query.is_empty() {
        parts.push(if is_en() { format!("\"{}\"", p.query) } else { format!("「{}」", p.query) });
    }
    if p.kind != "all" {
        parts.push(p.kind.clone());
    }
    if p.favorites_only {
        parts.push(tr("收藏").to_owned());
    }
    if p.show_trash {
        parts.push(tr("回收站").to_owned());
    }
    if !p.tag.is_empty() {
        parts.push(if is_en() { format!("tag={}", p.tag) } else { format!("标签={}", p.tag) });
    }
    if !p.wt_filter.is_empty() {
        parts.push(if is_en() { format!("check={}", p.wt_filter) } else { format!("体检={}", p.wt_filter) });
    }
    let arrow = if p.sort_desc { "↓" } else { "↑" };
    parts.push(if is_en() { format!("sort={}{arrow}", p.sort_key) } else { format!("排序={}{arrow}", p.sort_key) });
    parts.join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(name: &str) -> FilterPreset {
        FilterPreset {
            name: name.to_owned(),
            query: "is:archived type:login".to_owned(),
            kind: "login".to_owned(),
            favorites_only: true,
            show_trash: false,
            folder: "f-1".to_owned(),
            tag: "dev".to_owned(),
            account: String::new(),
            passkey_only: false,
            totp_only: true,
            wt_filter: "weak".to_owned(),
            sort_key: "name".to_owned(),
            sort_desc: false,
        }
    }

    /// JSON 往返 + 未知字段缺省回退。
    #[test]
    fn json_roundtrip_and_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("presets.json");
        save_to(&path, &[sample("工作台")]).expect("save");
        let loaded = load_from(&path);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0], sample("工作台"));
        // 手改残缺 JSON（缺字段）→ serde 默认值而非整体失败。
        std::fs::write(&path, r#"[{"name":"极简","query":"git"}]"#).expect("write");
        let partial = load_from(&path);
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].name, "极简");
        assert_eq!(partial[0].kind, "all");
        assert!(partial[0].sort_desc, "排序默认降序");
        assert_eq!(partial[0].sort_key, "updated");
        // 非法文件 → 空。
        std::fs::write(&path, "not json").expect("write");
        assert!(load_from(&path).is_empty());
        assert!(load_from(&dir.path().join("missing.json")).is_empty());
    }

    /// kind 键往返（默认 all）。
    #[test]
    fn kind_key_roundtrip() {
        use keyvault_core::model::ItemKindTag;
        assert_eq!(kind_key(ItemKindTag::Login), "login");
        assert_eq!(parse_kind("login"), ItemKindTag::Login);
        assert_eq!(parse_kind("bankaccount"), ItemKindTag::BankAccount);
        assert_eq!(parse_kind("nonsense"), ItemKindTag::All);
    }

    /// 弹窗内 Apply 待回写槽：写入后首次 `take_pending_apply()` 返回 `Some`，
    /// 再次消费返回 `None`。
    #[test]
    fn pending_apply_is_consumed_once() {
        let _ = take_pending_apply();
        let expected = AppliedLocal {
            tag: "dev".to_owned(),
            account: "acct-1".to_owned(),
            passkey_only: true,
            totp_only: false,
            wt_filter: "weak".to_owned(),
            sort_key: "name".to_owned(),
            sort_desc: false,
        };
        set_pending_apply(expected.clone());
        assert_eq!(take_pending_apply(), Some(expected));
        assert_eq!(take_pending_apply(), None);
    }
}

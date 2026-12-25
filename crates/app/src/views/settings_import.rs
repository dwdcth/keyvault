//! 设置页「多源导入」卡片（Wave 7）：Bitwarden JSON / 1Password CSV /
//! Chrome CSV / Firefox CSV → 合并到主账户。
//!
//! 纪律：
//! - 4 个文件选择器结果在 `render()` 顶部**每帧无条件**轮询（任何按钮
//!   分支之外，key 冻结为 `pick_import_*` 四个）；
//! - 文件夹按名称去重复用主库已有 id（与 `keyvault-cli import` 行为一致；
//!   CLI 与 app 各持一份实现，注意两侧行为同步）；
//! - 全程不 panic：读文件 / 解析 / 保存任一失败 Toast 报错；
//! - 锁定态（`app.locked` 或无保险库）导入按钮禁用。

use std::collections::HashMap;
use std::path::Path;

use cpui::{FileDialog, IconName, Ui};
use keyvault_core::importers::{self, ImportResult};
use keyvault_core::model::Vault;

use crate::app::KeyVaultApp;
use crate::theme::card_style;

/// 全部导入来源（顺序即卡片展示顺序）。
const SOURCES: [Source; 4] = [
    Source::Bitwarden,
    Source::OnePassword,
    Source::Chrome,
    Source::Firefox,
];

/// 一个导入来源：选择器 key / 按钮文案 / 文件过滤器一一对应。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Bitwarden,
    OnePassword,
    Chrome,
    Firefox,
}

impl Source {
    /// 文件选择器 key（顶部无条件轮询的四个 key，冻结勿改）。
    const fn dialog_key(self) -> &'static str {
        match self {
            Source::Bitwarden => "pick_import_bw_json",
            Source::OnePassword => "pick_import_1p_csv",
            Source::Chrome => "pick_import_chrome_csv",
            Source::Firefox => "pick_import_firefox_csv",
        }
    }

    /// 来源名称（Toast 汇总用）。
    const fn name(self) -> &'static str {
        match self {
            Source::Bitwarden => "Bitwarden",
            Source::OnePassword => "1Password",
            Source::Chrome => "Chrome",
            Source::Firefox => "Firefox",
        }
    }

    /// 行内说明。
    const fn hint(self) -> &'static str {
        match self {
            Source::Bitwarden => "未加密 JSON 导出（客户端「导出 → JSON」）",
            Source::OnePassword => "CSV 导出（Title,Url,Username,Password,Notes）",
            Source::Chrome => "密码 CSV 导出（name,url,username,password）",
            Source::Firefox => "密码 CSV 导出（url,username,password）",
        }
    }

    /// 文件选择器标题。
    const fn dialog_title(self) -> &'static str {
        match self {
            Source::Bitwarden => "选择 Bitwarden JSON 导出文件",
            Source::OnePassword => "选择 1Password CSV 导出文件",
            Source::Chrome => "选择 Chrome 密码 CSV 导出文件",
            Source::Firefox => "选择 Firefox 密码 CSV 导出文件",
        }
    }

    /// 文件过滤器（名称, 扩展名）。
    const fn filter(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Source::Bitwarden => ("JSON 文件", &["json"]),
            Source::OnePassword | Source::Chrome | Source::Firefox => ("CSV 文件", &["csv"]),
        }
    }
}

/// 多源导入卡片渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框轮询（每帧、无条件、任何按钮分支之前）=====
    poll_file_dialogs(app, ui);

    let t = ui.theme();
    let card = card_style(&t);
    let locked = app.locked || app.vault.is_none();
    // 点击收集（卡片闭包外派发，见下方 show_file_dialog）。
    let mut picked: Option<Source> = None;
    ui.container(card).children(|ui| {
        ui.heading("从其他密码管理器导入");
        ui.text("选择对应产品的导出文件，条目与文件夹将合并到主账户（文件夹按名称去重，不产生重复）。")
            .text_sm()
            .muted();

        for source in SOURCES {
            ui.key(source.dialog_key(), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    // Wave 8：来源名定宽标签列（对齐各行动作按钮，不再随
                    // 名称长短抖动）。
                    ui.container(cpui::Style::row().w(110).items_center()).children(|ui| {
                        ui.text(source.name()).text_sm().muted();
                    });
                    ui.text(source.hint())
                        .text_sm()
                        .muted()
                        .truncate()
                        .w_fill();
                    let mut btn = ui
                        .button("导入")
                        .outline()
                        .small()
                        .icon(IconName::Download);
                    if locked {
                        btn = btn.disabled(true).tooltip("需先解锁保险库");
                    }
                    if btn.clicked() {
                        picked = Some(source);
                    }
                });
            });
        }

        if locked {
            ui.text("保险库未解锁：解锁后即可导入。").text_sm().muted();
        }
    });

    // 收集到的点击 → 打开文件选择器（下一帧由 poll_file_dialogs 接收结果）。
    if let Some(source) = picked {
        let (filter_name, extensions) = source.filter();
        ui.show_file_dialog(
            source.dialog_key(),
            FileDialog::open_file()
                .title(source.dialog_title())
                .filter(filter_name, extensions),
        );
    }
}

/// 四个选择器的结果轮询：收到路径即执行导入（失败 Toast，绝不 panic）。
fn poll_file_dialogs(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    for source in SOURCES {
        if let Some(paths) = ui.file_dialog_result(source.dialog_key())
            && let Some(path) = paths.first().cloned()
        {
            import_from(app, source, &path);
        }
    }
}

/// 读取导出文件并合并到主账户（读文件 / 解析 / 保存失败均 Toast 报错）。
fn import_from(app: &mut KeyVaultApp, source: Source, path: &Path) {
    let Some(account_id) = app
        .vault
        .as_ref()
        .and_then(|v| v.primary_account().map(|acc| acc.id.clone()))
    else {
        app.toast_err("导入失败", "保险库未解锁或没有任何账户");
        return;
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            app.toast_err("导入失败", format!("读取 {} 出错：{e}", path.display()));
            return;
        }
    };
    let result = match run_importer(source, &text, &account_id) {
        Ok(result) => result,
        Err(e) => {
            app.toast_err("导入失败", format!("解析 {} 导出出错：{e}", source.name()));
            return;
        }
    };
    let Some(vault) = app.vault.as_mut() else {
        app.toast_err("导入失败", "保险库未解锁");
        return;
    };
    let (items, folders) = merge_into(vault, result);
    if let Err(e) = app.save_vault() {
        app.toast_err("导入失败", format!("保存保险库出错：{e}"));
        return;
    }
    app.refresh_watchtower();
    app.toast_ok(
        "导入完成",
        format!("新增 {items} 条条目、{folders} 个文件夹（来源 {}）", source.name()),
    );
}

/// 按来源调对应导入器（`account_id` = 主账户，导入条目直接归一）。
fn run_importer(source: Source, text: &str, account_id: &str) -> Result<ImportResult, keyvault_core::CoreError> {
    Ok(match source {
        Source::Bitwarden => importers::import_bitwarden_json(text, account_id)?,
        Source::OnePassword => importers::import_1password_csv(text, account_id)?,
        Source::Chrome => importers::import_chrome_csv(text, account_id)?,
        Source::Firefox => importers::import_firefox_csv(text, account_id)?,
    })
}

/// 把导入结果合并进主保险库，返回 `(新增条目数, 新增文件夹数)`。
///
/// 文件夹去重规则（与 `crates/cli/src/import_cmd.rs::merge_into` 保持一致）：
/// 按 `name` 精确比较，主库已有同名 folder 时复用其 id，导入条目的
/// `folder_id` 经「旧 id → 最终 id」映射改写；全新名称的 folder 保留导入器
/// 给的新 UUID 追加。
fn merge_into(vault: &mut Vault, result: ImportResult) -> (usize, usize) {
    // 名称 → 最终 id（先登记主库已有 folder）。
    let mut by_name: HashMap<String, String> = vault
        .folders
        .iter()
        .map(|f| (f.name.clone(), f.id.clone()))
        .collect();
    // 导入结果内 folder id → 复用 / 新建后的最终 id。
    let mut remap: HashMap<String, String> = HashMap::new();
    let mut new_folders = 0_usize;
    for folder in result.folders {
        if let Some(existing) = by_name.get(&folder.name).cloned() {
            remap.insert(folder.id, existing);
        } else {
            remap.insert(folder.id.clone(), folder.id.clone());
            by_name.insert(folder.name.clone(), folder.id.clone());
            vault.folders.push(folder);
            new_folders += 1;
        }
    }
    // 条目 folder_id 改写后追加（account_id 已在导入时归一为主账户）。
    let items = result.items.len();
    for mut item in result.items {
        item.folder_id = item.folder_id.as_ref().and_then(|old| remap.get(old).cloned());
        vault.items.push(item);
    }
    (items, new_folders)
}

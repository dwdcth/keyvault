//! 设置页「多源导入」卡片：Bitwarden JSON / 1Password CSV /
//! Chrome CSV / Firefox CSV → 合并到主账户；灾备恢复入口（Wave 10 P1-19：
//! 从 `.kvbak` 加密备份恢复 / 导入 KeyVault JSON，经预览后覆盖或另存新库）
//! 与「导出登录 CSV」入口（P2-14，明文风险二次确认）。
//!
//! 纪律：
//! - 全部文件选择器结果在 `render()` 顶部**每帧无条件**轮询（任何按钮
//!   分支之外，key 冻结为 `pick_import_*` / `pick_restore_kvbak` /
//!   `pick_import_kvjson` / `pick_save_restored` / `pick_export_csv`）；
//! - 文件夹按名称去重复用主库已有 id（与 `keyvault-cli import` 行为一致；
//!   CLI 与 app 各持一份实现，注意两侧行为同步）；
//! - 全程不 panic：读文件 / 解析 / 保存任一失败 Toast 报错；
//! - 锁定态（`app.locked` 或无保险库）导入按钮禁用。

#[path = "settings_import_1pux.rs"]
mod onepux;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cpui::{FileDialog, IconName, Ui};
use keyvault_core::importers::{self, ImportResult};
use keyvault_core::model::Vault;
use zeroize::Zeroizing;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::card_style;

/// 一个导入来源的静态描述（数据驱动表：选择器 key / 文案 / 过滤器 / 导入
/// 函数一一对应；Wave 10 Track D 起扩展为 11 家，enum + match 臂改 const 表）。
struct SourceSpec {
    /// 文件选择器 key（顶部无条件轮询，冻结勿改既有 4 个）。
    key: &'static str,
    /// 来源名称（行标签 + Toast 汇总）。
    name: &'static str,
    /// 行内说明。
    hint: &'static str,
    /// 文件选择器标题。
    title: &'static str,
    /// 文件过滤器（名称, 扩展名列表）。
    filter: (&'static str, &'static [&'static str]),
    /// 导入函数（`text, account_id` → 条目 + 文件夹）。
    run: fn(&str, &str) -> Result<ImportResult, keyvault_core::CoreError>,
}

/// 全部导入来源（顺序即卡片展示顺序；Wave 10 Track D 新增 7 家）。
const SOURCES: [SourceSpec; 11] = [
    SourceSpec {
        key: "pick_import_bw_json",
        name: "Bitwarden",
        hint: "未加密 JSON 导出（客户端「导出 → JSON」）",
        title: "选择 Bitwarden JSON 导出文件",
        filter: ("JSON 文件", &["json"]),
        run: importers::import_bitwarden_json,
    },
    SourceSpec {
        key: "pick_import_1p_csv",
        name: "1Password",
        hint: "CSV 导出（Title,Url,Username,Password,Notes）",
        title: "选择 1Password CSV 导出文件",
        filter: ("CSV 文件", &["csv"]),
        run: importers::import_1password_csv,
    },
    SourceSpec {
        key: "pick_import_chrome_csv",
        name: "Chrome",
        hint: "密码 CSV 导出（name,url,username,password）",
        title: "选择 Chrome 密码 CSV 导出文件",
        filter: ("CSV 文件", &["csv"]),
        run: importers::import_chrome_csv,
    },
    SourceSpec {
        key: "pick_import_firefox_csv",
        name: "Firefox",
        hint: "密码 CSV 导出（url,username,password）",
        title: "选择 Firefox 密码 CSV 导出文件",
        filter: ("CSV 文件", &["csv"]),
        run: importers::import_firefox_csv,
    },
    SourceSpec {
        key: "pick_import_lastpass_csv",
        name: "LastPass",
        hint: "CSV 导出（url,username,password,extra,name,grouping[,totp]）",
        title: "选择 LastPass CSV 导出文件",
        filter: ("CSV 文件", &["csv"]),
        run: importers::import_lastpass_csv,
    },
    SourceSpec {
        key: "pick_import_dashlane",
        name: "Dashlane",
        hint: "CSV 或 JSON 导出（自动识别格式）",
        title: "选择 Dashlane 导出文件",
        filter: ("导出文件", &["csv", "json"]),
        run: importers::import_dashlane,
    },
    SourceSpec {
        key: "pick_import_enpass_json",
        name: "Enpass",
        hint: "JSON 导出（items + folders，未加密）",
        title: "选择 Enpass JSON 导出文件",
        filter: ("JSON 文件", &["json"]),
        run: importers::import_enpass_json,
    },
    SourceSpec {
        key: "pick_import_keeper",
        name: "Keeper",
        hint: "CSV 或 JSON 导出（自动识别格式）",
        title: "选择 Keeper 导出文件",
        filter: ("导出文件", &["csv", "json"]),
        run: importers::import_keeper,
    },
    SourceSpec {
        key: "pick_import_nordpass_csv",
        name: "NordPass",
        hint: "CSV 导出（name,url,username,password,note[,totp]）",
        title: "选择 NordPass CSV 导出文件",
        filter: ("CSV 文件", &["csv"]),
        run: importers::import_nordpass_csv,
    },
    SourceSpec {
        key: "pick_import_protonpass",
        name: "Proton Pass",
        hint: "CSV 或 JSON 导出（自动识别格式）",
        title: "选择 Proton Pass 导出文件",
        filter: ("导出文件", &["csv", "json"]),
        run: importers::import_protonpass,
    },
    SourceSpec {
        key: "pick_import_safari_csv",
        name: "Safari",
        hint: "macOS 密码 CSV 导出（Title,URL,Username,Password）",
        title: "选择 Safari 密码 CSV 导出文件",
        filter: ("CSV 文件", &["csv"]),
        run: importers::import_safari_csv,
    },
];

/// 多源导入卡片渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框轮询（每帧、无条件、任何按钮分支之前）=====
    poll_file_dialogs(app, ui);
    onepux::poll_file_dialog(app, ui);
    poll_restore_dialogs(app, ui);
    super::settings_pass_import::poll_file_dialog(app, ui);

    let t = ui.theme();
    let card = card_style(&t);
    let locked = app.locked || app.vault.is_none();
    // 点击收集（卡片闭包外派发，见下方 show_file_dialog）。
    let mut picked: Option<&'static SourceSpec> = None;
    let mut picked_1pux = false;
    ui.container(card).children(|ui| {
        ui.heading(tr("从其他密码管理器导入"));
        ui.text(tr("选择对应产品的导出文件，条目与文件夹将合并到主账户（文件夹按名称去重，不产生重复）。"))
            .text_sm()
            .muted();

        for source in &SOURCES {
            ui.key(source.key, |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    // Wave 8：来源名定宽标签列（对齐各行动作按钮，不再随
                    // 名称长短抖动）。
                    ui.container(cpui::Style::row().w(110).items_center()).children(|ui| {
                        ui.text(source.name).text_sm().muted();
                    });
                    ui.text(tr(source.hint))
                        .text_sm()
                        .muted()
                        .truncate()
                        .w_fill();
                    let mut btn = ui
                        .button(tr("导入"))
                        .outline()
                        .small()
                        .icon(IconName::Download);
                    if locked {
                        btn = btn.disabled(true).tooltip(tr("需先解锁保险库"));
                    }
                    if btn.clicked() {
                        picked = Some(source);
                    }
                });
            });
        }
        if onepux::render_row(ui, locked) {
            picked_1pux = true;
        }

        if locked {
            ui.text(tr("保险库未解锁：解锁后即可导入。")).text_sm().muted();
        }
    });

    // 收集到的点击 → 打开文件选择器（下一帧由 poll_file_dialogs 接收结果）。
    if let Some(source) = picked {
        let (filter_name, extensions) = source.filter;
        ui.show_file_dialog(
            source.key,
            FileDialog::open_file()
                .title(tr(source.title))
                .filter(tr(filter_name), extensions),
        );
    }
    if picked_1pux {
        onepux::open_dialog(ui);
    }

    // ===== 灾备恢复 + CSV 导出（Wave 10）=====
    render_restore(app, ui);
    super::settings_pass_import::render(app, ui);
    csv::render(app, ui);
}

/// 各来源选择器的结果轮询：收到路径即执行导入（失败 Toast，绝不 panic）。
fn poll_file_dialogs(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    for source in &SOURCES {
        if let Some(paths) = ui.file_dialog_result(source.key)
            && let Some(path) = paths.first().cloned()
        {
            import_from(app, source, &path);
        }
    }
}

/// 读取导出文件并合并到主账户（读文件 / 解析 / 保存失败均 Toast 报错）。
fn import_from(app: &mut KeyVaultApp, source: &'static SourceSpec, path: &Path) {
    let Some(account_id) = app
        .vault
        .as_ref()
        .and_then(|v| v.primary_account().map(|acc| acc.id.clone()))
    else {
        app.toast_err(tr("导入失败"), tr("保险库未解锁或没有任何账户"));
        return;
    };
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) => {
            app.toast_err(tr("导入失败"), if is_en() { format!("Failed to read {}: {e}", path.display()) } else { format!("读取 {} 出错：{e}", path.display()) });
            return;
        }
    };
    let result = match (source.run)(&text, &account_id) {
        Ok(result) => result,
        Err(e) => {
            app.toast_err(tr("导入失败"), if is_en() { format!("Failed to parse {} export: {e}", source.name) } else { format!("解析 {} 导出出错：{e}", source.name) });
            return;
        }
    };
    let Some(vault) = app.vault.as_mut() else {
        app.toast_err(tr("导入失败"), tr("保险库未解锁"));
        return;
    };
    let (items, folders) = merge_into(vault, result);
    if let Err(e) = app.save_vault() {
        app.toast_err(tr("导入失败"), if is_en() { format!("Failed to save vault: {e}") } else { format!("保存保险库出错：{e}") });
        return;
    }
    app.refresh_watchtower();
    app.toast_ok(
        tr("导入完成"),
        if is_en() {
            format!("Added {items} items and {folders} folders (source: {})", source.name)
        } else {
            format!("新增 {items} 条条目、{folders} 个文件夹（来源 {}）", source.name)
        },
    );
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

// ============================ P1-19：灾备恢复 ============================

/// 恢复来源形态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreKind {
    /// `.kvbak` 加密备份（`export::import_backup`，需口令）。
    EncryptedBackup,
    /// KeyVault 明文 JSON（`export::import_json`）。
    PlainJson,
}

impl RestoreKind {
    const fn label(self) -> &'static str {
        match self {
            Self::EncryptedBackup => "加密备份（.kvbak）",
            Self::PlainJson => "KeyVault JSON",
        }
    }
}

/// 恢复流程跨帧状态（`ui.local_mut("restore_draft")` 承载）。
///
/// P1-6 加固：`epoch` 绑定 `app.lock_epoch`（锁定即整稿清空，口令与解析
/// 结果不跨会话驻留）；口令字段 `Zeroizing`（Drop 擦除）；预览保险库用
/// `Arc` 承载——视图每帧克隆草稿不再深拷贝整座 Vault。
#[derive(Clone, Default)]
struct RestoreDraft {
    /// 当前阶段。
    stage: RestoreStage,
    /// 备份口令输入（Drop 擦除）。
    password: Zeroizing<String>,
    /// 另存新库的主密码输入（Drop 擦除）。
    new_password: Zeroizing<String>,
    /// 草稿创建 / 最近确认时的锁定纪元（不一致即整稿作废）。
    epoch: u64,
}

/// 恢复阶段。
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Default)]
enum RestoreStage {
    /// 空闲。
    #[default]
    Idle,
    /// 已选文件，等待输入口令（JSON 导入直接跳 Preview）。
    Password {
        /// 备份 / JSON 文件路径。
        path: PathBuf,
        /// 来源形态。
        kind: RestoreKind,
    },
    /// 已解析，预览条目数，等待选择「覆盖当前」或「另存新库」
    /// （`Arc` 避免每帧深拷贝；消费时经 [`vault_from_arc`] 取回所有权）。
    Preview {
        /// 解析出的保险库。
        vault: Arc<Vault>,
        /// 来源形态。
        kind: RestoreKind,
    },
}

/// 从 `Arc` 取回保险库所有权（独占时零拷贝，仍有共享引用时克隆）。
fn vault_from_arc(arc: Arc<Vault>) -> Vault {
    Arc::try_unwrap(arc).unwrap_or_else(|shared| (*shared).clone())
}

/// 恢复 / 导出相关文件对话框 key（render 顶部无条件轮询）。
const PICK_RESTORE_KVBAK: &str = "pick_restore_kvbak";
const PICK_IMPORT_KVJSON: &str = "pick_import_kvjson";
const PICK_SAVE_RESTORED: &str = "pick_save_restored";
const PICK_EXPORT_CSV: &str = "pick_export_csv";

/// 恢复与另存对话框轮询（与 poll_file_dialogs 同纪律：任何分支之外）。
fn poll_restore_dialogs(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // P1-6：草稿纪元绑定（render_restore 首行同样校验——双保险）。
    let epoch = app.lock_epoch;
    if let Some(paths) = ui.file_dialog_result(PICK_RESTORE_KVBAK)
        && let Some(path) = paths.first().cloned()
    {
        ui.local_mut("restore_draft", RestoreDraft::default, |s| {
            s.stage = RestoreStage::Password {
                path,
                kind: RestoreKind::EncryptedBackup,
            };
            s.password = Zeroizing::default();
            s.new_password = Zeroizing::default();
            s.epoch = epoch;
        });
    }
    if let Some(paths) = ui.file_dialog_result(PICK_IMPORT_KVJSON)
        && let Some(path) = paths.first().cloned()
    {
        // JSON 无口令：读取解析后直接进预览。
        match std::fs::read_to_string(&path) {
            Ok(text) => match keyvault_core::export::import_json(&text) {
                Ok(vault) => {
                    ui.local_mut("restore_draft", RestoreDraft::default, |s| {
                        s.stage = RestoreStage::Preview {
                            vault: Arc::new(vault),
                            kind: RestoreKind::PlainJson,
                        };
                        s.new_password = Zeroizing::default();
                        s.epoch = epoch;
                    });
                }
                Err(e) => app.toast_err(tr("导入失败"), if is_en() { format!("Failed to parse KeyVault JSON: {e}") } else { format!("解析 KeyVault JSON 出错：{e}") }),
            },
            Err(e) => app.toast_err(tr("导入失败"), if is_en() { format!("Failed to read {}: {e}", path.display()) } else { format!("读取 {} 出错：{e}", path.display()) }),
        }
    }
    if let Some(paths) = ui.file_dialog_result(PICK_SAVE_RESTORED)
        && let Some(target) = paths.first().cloned()
    {
        let draft = ui.local_mut("restore_draft", RestoreDraft::default, |s| s.clone());
        let RestoreStage::Preview { vault, .. } = &draft.stage else {
            app.toast_err(tr("另存失败"), tr("恢复预览已失效，请重新选择备份文件"));
            return;
        };
        if draft.new_password.chars().count() < 8 {
            app.toast_err(tr("新库主密码过短"), tr("至少 8 个字符后再另存"));
            return;
        }
        match keyvault_core::store::create(&target, &draft.new_password, vault.as_ref()) {
            Ok(_file) => app.toast_ok(
                tr("已另存为新库"),
                if is_en() {
                    format!("Restored vault written to {} (select it on the startup screen after restart)", target.display())
                } else {
                    format!("恢复的保险库已写入 {}（重启后在启动页选择打开）", target.display())
                },
            ),
            Err(e) => app.toast_err(tr("另存失败"), e.to_string()),
        }
    }
}

/// 灾备恢复卡片：入口按钮 → 口令 → 预览 → 覆盖（二次确认）/ 另存。
fn render_restore(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut draft = ui.local_mut("restore_draft", RestoreDraft::default, |s| s.clone());
    // 覆盖确认武装位（P1-6：覆盖属不可逆操作，首击装填、再击执行）。
    let mut overwrite_armed: bool = ui.local_mut("restore_overwrite_armed", || false, |v| *v);
    // P1-6：锁定纪元失效 → 整稿作废（口令与解析结果不跨锁定会话驻留），
    // 覆盖武装位一并解除。
    if draft.epoch != app.lock_epoch {
        draft = RestoreDraft {
            epoch: app.lock_epoch,
            ..RestoreDraft::default()
        };
        overwrite_armed = false;
    }
    let mut want_pick_kvbak = false;
    let mut want_pick_json = false;
    let mut want_decrypt = false;
    let mut want_cancel = false;
    let mut want_overwrite = false;
    let mut want_pick_target = false;
    let mut disarm_overwrite = false;

    ui.container(card).children(|ui| {
        ui.heading(tr("灾备恢复"));
        ui.text(tr("从 `.kvbak` 加密备份或 KeyVault JSON 导出恢复保险库：先解密预览条目数量，再选择覆盖当前保险库或另存为新 `.kvlt` 文件。"))
        .text_sm()
        .muted();

        match &draft.stage {
            RestoreStage::Idle => {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if ui
                        .button(tr("从 .kvbak 恢复"))
                        .outline()
                        .small()
                        .icon(IconName::Upload)
                        .clicked()
                    {
                        want_pick_kvbak = true;
                    }
                    if ui
                        .button(tr("导入 KeyVault JSON"))
                        .outline()
                        .small()
                        .icon(IconName::Upload)
                        .clicked()
                    {
                        want_pick_json = true;
                    }
                    ui.text(tr("恢复不会自动合并条目；覆盖前请先自行备份当前库。"))
                        .text_sm()
                        .muted()
                        .w_fill()
                        .truncate();
                });
            }
            RestoreStage::Password { path, kind } => {
                ui.text(format_args!("{} {}", tr(kind.label()), path.display()))
                    .text_sm()
                    .mono()
                    .truncate()
                    .w_fill();
                if *kind == RestoreKind::EncryptedBackup {
                    let mut submitted = false;
                    ui.column().gap(4).children(|ui| {
                        ui.text(tr("备份口令")).text_sm().muted();
                        submitted |= ui
                            .text_input(&mut draft.password)
                            .password()
                            .revealable()
                            .placeholder(tr("创建备份时设置的口令"))
                            .w_fill()
                            .response()
                            .submitted();
                    });
                    let ready = !draft.password.is_empty();
                    ui.row().gap(8).items_center().children(|ui| {
                        let mut btn = ui.button(tr("解密预览")).primary().small().icon(IconName::Search);
                        if !ready {
                            btn = btn.disabled(true);
                        }
                        if btn.clicked() || (submitted && ready) {
                            want_decrypt = true;
                        }
                        if ui.button(tr("取消")).ghost().small().clicked() {
                            want_cancel = true;
                        }
                    });
                }
            }
            RestoreStage::Preview { vault, kind } => {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.badge(tr("已解析")).success();
                    ui.text(if is_en() {
                        format!(
                            "Source {}: {} items · {} folders · {} accounts",
                            tr(kind.label()), vault.items.len(), vault.folders.len(), vault.accounts.len()
                        )
                    } else {
                        format!(
                            "来源 {}：{} 条条目 · {} 个文件夹 · {} 个账户",
                            kind.label(), vault.items.len(), vault.folders.len(), vault.accounts.len()
                        )
                    })
                    .text_sm()
                    .muted()
                    .w_fill()
                    .truncate();
                });
                // 覆盖当前保险库（要求已解锁；P1-6 二次确认）。
                let can_overwrite = !app.locked && app.vault.is_some();
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if overwrite_armed {
                        // 武装态：红色确认 + 撤销。
                        let mut btn = ui
                            .button(tr("确认覆盖（不可撤销）"))
                            .danger()
                            .small()
                            .icon(IconName::Upload);
                        if !can_overwrite {
                            btn = btn.disabled(true).tooltip(tr("需先解锁当前保险库"));
                        }
                        if btn.clicked() {
                            want_overwrite = true;
                        }
                        if ui.button(tr("取消覆盖")).ghost().small().clicked() {
                            disarm_overwrite = true;
                        }
                        ui.text(tr("旧库条目将被完全替换，且无法从应用内撤销"))
                            .text_sm()
                            .muted()
                            .w_fill()
                            .truncate();
                    } else {
                        let mut btn = ui
                            .button(tr("覆盖当前保险库"))
                            .danger()
                            .small()
                            .icon(IconName::Upload);
                        if !can_overwrite {
                            btn = btn.disabled(true).tooltip(tr("需先解锁当前保险库"));
                        }
                        if btn.clicked() {
                            // 首击只装填警示，不执行。
                            overwrite_armed = true;
                            app.toast_err(
                                tr("覆盖需二次确认"),
                                tr("覆盖会用备份完全替换当前保险库；再次点击「确认覆盖」执行"),
                            );
                        }
                        if ui.button(tr("另存为新库…")).outline().small().icon(IconName::Save).clicked() {
                            want_pick_target = true;
                        }
                        if ui.button(tr("取消")).ghost().small().clicked() {
                            want_cancel = true;
                        }
                    }
                });
                // 另存新库需要新主密码。
                ui.column().gap(4).children(|ui| {
                    ui.text(tr("新库主密码（另存时使用，至少 8 位）")).text_sm().muted();
                    ui.text_input(&mut draft.new_password)
                        .password()
                        .revealable()
                        .placeholder(tr("新 .kvlt 文件的主密码"))
                        .w_fill();
                });
            }
        }
    });

    // ===== 闭包外统一派发（只改本地 draft，末尾单次写回）=====
    if want_pick_kvbak {
        ui.show_file_dialog(
            PICK_RESTORE_KVBAK,
            FileDialog::open_file()
                .title(tr("选择 .kvbak 加密备份文件"))
                .filter(tr("KeyVault 备份"), &["kvbak"]),
        );
    }
    if want_pick_json {
        ui.show_file_dialog(
            PICK_IMPORT_KVJSON,
            FileDialog::open_file()
                .title(tr("选择 KeyVault JSON 导出文件"))
                .filter(tr("JSON 文件"), &["json"]),
        );
    }
    if want_decrypt
        && let RestoreStage::Password { path, .. } = draft.stage.clone()
    {
        match std::fs::read_to_string(&path) {
            Ok(text) => match keyvault_core::export::import_backup(&text, &draft.password) {
                Ok(vault) => {
                    // 预填新库口令为备份口令（可改；Zeroizing 原地换新即擦除旧值）。
                    draft.new_password = draft.password.clone();
                    draft.stage = RestoreStage::Preview {
                        vault: Arc::new(vault),
                        kind: RestoreKind::EncryptedBackup,
                    };
                }
                Err(keyvault_core::CoreError::BadPassword) => {
                    app.toast_err(tr("口令不正确"), tr("备份口令错误或文件已损坏"));
                }
                Err(e) => app.toast_err(tr("恢复失败"), e.to_string()),
            },
            Err(e) => app.toast_err(tr("恢复失败"), if is_en() { format!("Failed to read {}: {e}", path.display()) } else { format!("读取 {} 出错：{e}", path.display()) }),
        }
    }
    if want_cancel {
        draft = RestoreDraft {
            epoch: app.lock_epoch,
            ..RestoreDraft::default()
        };
        disarm_overwrite = true;
    }
    if want_overwrite
        && let RestoreStage::Preview { vault, .. } = draft.stage.clone()
    {
        let restored = vault_from_arc(vault);
        let previous = app.vault.replace(restored);
        if let Err(e) = app.save_vault() {
            // P1-6：保存失败回滚——恢复旧保险库（选中态随旧库保持有效）。
            app.vault = previous;
            app.toast_err(tr("覆盖失败"), if is_en() { format!("{e}; rolled back to the previous vault with no data loss") } else { format!("{e}；已回滚到覆盖前的保险库，未产生数据损失") });
        } else {
            app.refresh_watchtower();
            // 清理指向旧库条目的残留选中 / 下钻状态。
            app.vault_selected = None;
            app.vault_folder = None;
            app.wt_focus = None;
            draft = RestoreDraft {
                epoch: app.lock_epoch,
                ..RestoreDraft::default()
            };
            disarm_overwrite = true;
            app.toast_ok(
                tr("已覆盖当前保险库"),
                tr("建议立即检查关键条目并重新导出一次备份"),
            );
        }
    }
    if want_pick_target {
        // 新库主密码校验后打开另存对话框（结果由 PICK_SAVE_RESTORED 轮询消费）。
        if draft.new_password.chars().count() < 8 {
            app.toast_err(tr("新库主密码过短"), tr("至少 8 个字符后再另存"));
        } else {
            ui.show_file_dialog(
                PICK_SAVE_RESTORED,
                FileDialog::save_file()
                    .title(tr("另存恢复的保险库"))
                    .filter(tr("KeyVault 保险库"), &["kvlt"])
                    .file_name("restored.kvlt"),
            );
        }
    }
    // 武装位回写（覆盖确认 / 取消 / 完成后统一解除）。
    ui.local_mut("restore_overwrite_armed", || false, |v| {
        *v = !disarm_overwrite && overwrite_armed
    });
    // 单次写回：口令 / 新口令输入与阶段变化跨帧保留。
    ui.local_mut("restore_draft", RestoreDraft::default, |s| *s = draft);
}
// CSV 导出卡拆分至子模块（行数红线；P2-14 明文风险二次确认 + 0600 权限）。
#[path = "settings_import_csv.rs"]
mod csv;

// 内联测试拆分至独立文件（行数红线；#[path] 挂载，use super::* 语义不变）。
#[cfg(test)]
#[path = "settings_import_tests.rs"]
mod tests;

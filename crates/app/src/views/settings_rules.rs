//! 设置页「URL 规则」与「自动备份策略」卡片（Wave 5.6）：Blocked URIs 黑名单、
//! URL Overrides 覆盖规则、自动快照策略 + 备份列表一键恢复。
//!
//! 纪律（照 `settings_service.rs` 样板）：
//! - 跨帧状态全部经 `ui.local_mut("settings_rules_local")`（[`RulesLocal`]）
//!   局部承载，**严禁**向 app.rs 增加字段；
//! - 配置改动 changed 即写 `app.cfg.*` 并 `app.save_cfg()`（不走页头草稿流：
//!   规则 / 备份策略与监听生命周期一样，改了就该生效）；
//! - `pick_backup_dir` 文件对话框结果在 `render()` 顶部**每帧无条件**轮询；
//! - 循环渲染的交互控件包 `ui.key(稳定 ID, ...)`，删除动作循环外统一派发
//!   （避免与列表迭代的不可变借用交叉）；
//! - 备份列表读目录（每项一次 stat）按 10 秒节流缓存 + 目录变化即时重列。

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cpui::{FileDialog, IconName, Style, Ui};
use keyvault_core::backup::BackupInfo;
use keyvault_core::config::UrlOverride;

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::theme::{card_style, fmt_bytes, fmt_rel_time};

/// 备份列表重列节流间隔。
const LIST_INTERVAL: Duration = Duration::from_secs(10);

/// 异步列表回报交接槽（后台 worker → UI 线程下一帧取用）：
/// `(目录 display 形态, 列表)`。
static BACKUP_LIST_READY: Mutex<Option<(String, Vec<BackupInfo>)>> = Mutex::new(None);

/// `app_run.rs` 的 `AppMsg::BackupListReady` 臂接线点（唯一消费者是本模块）。
///
/// 派发异步扫描时把目标目录记入槽内（见 [`spawn_list_backups`]）；回报
/// 到达时原目录带出，渲染帧据此决定是否采纳（目录已再变则丢弃重列）。
pub fn on_backup_list_ready(list: Vec<BackupInfo>) {
    let mut slot = BACKUP_LIST_READY.lock().unwrap_or_else(|e| e.into_inner());
    let dir = slot.as_ref().map(|(dir, _)| dir.clone()).unwrap_or_default();
    *slot = Some((dir, list));
}

/// 卡片跨帧局部状态（`ui.local_mut` 承载；三卡共用一份）。
#[derive(Debug, Clone, Default)]
struct RulesLocal {
    // ===== Blocked URIs =====
    /// 新增黑名单地址输入草稿。
    new_uri: String,
    // ===== URL Overrides =====
    /// 新增规则：匹配模式草稿。
    new_pattern: String,
    /// 新增规则：改写模板草稿。
    new_template: String,
    // ===== 备份恢复确认 =====
    /// 待恢复备份（`None` = 无确认弹窗打开）。
    pending_restore: Option<PathBuf>,
    // ===== 备份目录草稿（失焦 / 回车才提交，见 backup_dir_row）=====
    /// 备份目录输入草稿（首帧从 cfg 载入）。
    dir_draft: String,
    /// 草稿是否已从 cfg 载入（一次性）。
    dir_loaded: bool,
    // ===== 备份列表缓存 =====
    /// 最近列取的备份列表。
    backups: Vec<BackupInfo>,
    /// 列表对应的目录（display 形态；变了即重列）。
    backups_dir: String,
    /// 最近列取时刻（None / 超 10s 重列）。
    backups_at: Option<Instant>,
    /// 异步重列进行中（防逐帧重复派发；回报到达后清除）。
    backups_listing: bool,
}

/// 渲染入口（`settings.rs` 挂载；壳层已包 `ui.scroll`）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 局部状态：读克隆 → 渲染期间就地改写 → 末尾写回（跨帧持久）。
    let mut local: RulesLocal =
        ui.local_mut("settings_rules_local", RulesLocal::default, |s| s.clone());

    // ===== 文件对话框轮询（每帧、无条件、任何按钮分支之前）=====
    // 「浏览」选中的备份目录走统一提交路径（写 cfg + 失效缓存 + 异步重列）。
    if let Some(paths) = ui.file_dialog_result("pick_backup_dir")
        && let Some(p) = paths.first()
    {
        local.dir_draft = p.to_string_lossy().into_owned();
        commit_backup_dir(app, &mut local, ui);
    }

    // ===== 卡 0：远端端到端加密同步（WebDAV / 同步文件夹）=====
    crate::remote_sync_ui::render_card(app, ui);

    // ===== 卡 1：Blocked URIs 黑名单 =====
    render_blocked_uris(app, ui, &mut local);

    // ===== 卡 2：URL Overrides =====
    render_overrides(app, ui, &mut local);

    // ===== 卡 3：自动备份策略 + 备份列表 =====
    render_backup_policy(app, ui, &mut local);

    // 写回局部状态。
    ui.local_mut("settings_rules_local", RulesLocal::default, |s| *s = local);
}

/// 备份目录解析：`cfg.backup.dir` 空 = 保险库文件同目录下的 `backups/`。
fn resolve_backup_dir(app: &KeyVaultApp) -> PathBuf {
    let custom = PathBuf::from(&app.cfg.backup.dir);
    if !custom.as_os_str().is_empty() {
        return custom;
    }
    let parent = app
        .vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join("backups")
}

/// 卡 1：Blocked URIs 黑名单（列表 + 删除 + 底部添加输入框）。
///
/// 语义见 `core::url_match::is_blocked`：完整 URL 精确相等，或模式域名及其
/// 子域（裸 host 同理）——命中的页面浏览器桥接永不自动填充。
fn render_blocked_uris(app: &mut KeyVaultApp, ui: &mut Ui<'_>, local: &mut RulesLocal) {
    let t = ui.theme();
    let card = card_style(&t);
    // 延迟收集（循环借用交叉规避）：删除序号 / 添加动作。
    let mut remove_uri: Option<usize> = None;
    let mut add_uri = false;
    ui.container(card).children(|ui| {
        ui.heading(tr("Blocked URIs（站点黑名单）"));
        ui.text(tr("命中黑名单的页面，浏览器桥接永不自动填充（完整 URL 相等，或模式域名及其子域）。"))
            .text_sm()
            .muted();

        if app.cfg.url_rules.blocked_uris.is_empty() {
            // 空态引导。
            ui.text(tr("尚无黑名单条目；在下方输入站点地址添加。")).text_sm().muted();
        } else {
            // 列表：禁用图标 + URI（mono）+ 删除（icon_only）。
            for (idx, uri) in app.cfg.url_rules.blocked_uris.iter().enumerate() {
                let mut remove = false;
                ui.key((idx, uri.as_str()), |ui| {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        ui.icon(IconName::Ban).size(14);
                        ui.text(uri.as_str()).text_sm().mono().truncate().w_fill();
                        if ui
                            .button("")
                            .danger()
                            .small()
                            .icon(IconName::Trash)
                            .icon_only()
                            .tooltip(tr("移出黑名单"))
                            .clicked()
                        {
                            remove = true;
                        }
                    });
                });
                if remove {
                    remove_uri = Some(idx);
                }
            }
        }

        // 添加：输入框（回车提交）+ 按钮。
        form_row(ui, tr("添加地址"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if ui
                    .text_input(&mut local.new_uri)
                    .placeholder(tr("example.com 或 https://example.com/login"))
                    .mono()
                    .w_fill()
                    .response()
                    .submitted()
                {
                    add_uri = true;
                }
                if ui.button(tr("添加")).outline().small().icon(IconName::Plus).clicked() {
                    add_uri = true;
                }
            });
        });
    });

    // ===== 循环外统一派发 =====
    if let Some(idx) = remove_uri
        && idx < app.cfg.url_rules.blocked_uris.len()
    {
        let removed = app.cfg.url_rules.blocked_uris.remove(idx);
        app.save_cfg();
        app.toast_ok(tr("已移出黑名单"), removed);
    }
    if add_uri {
        let uri = local.new_uri.trim().to_owned();
        if uri.is_empty() {
            app.toast_err(tr("请输入地址"), tr("形如 example.com 或 https://example.com/login"));
        } else if app.cfg.url_rules.blocked_uris.iter().any(|u| u == &uri) {
            app.toast_err(tr("已在黑名单中"), if is_en() { format!("\"{uri}\" is already listed") } else { format!("「{uri}」无需重复添加") });
        } else {
            app.cfg.url_rules.blocked_uris.push(uri.clone());
            app.save_cfg();
            local.new_uri.clear();
            app.toast_ok(tr("已加入黑名单"), if is_en() { format!("Pages matching \"{uri}\" will not autofill") } else { format!("命中「{uri}」的页面不再自动填充") });
        }
    }
}

/// 卡 2：URL Overrides（匹配模式 → 改写模板两列 + 删除 + 添加表单）。
///
/// 模板占位符见 `core::url_match::apply_override` / `config.rs` 注释：
/// `{url}` `{scheme}` `{host}` `{port}` `{path}` `{query}`；首个命中的规则生效
/// （`resolve_override`），模式按 BaseDomain 语义匹配。
fn render_overrides(app: &mut KeyVaultApp, ui: &mut Ui<'_>, local: &mut RulesLocal) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut remove_override: Option<usize> = None;
    let mut add_rule = false;
    ui.container(card).children(|ui| {
        ui.heading(tr("URL Overrides（链接改写）"));
        ui.text(tr("命中匹配模式的链接，外部打开前按模板改写；首个命中的规则生效。"))
            .text_sm()
            .muted();

        if app.cfg.url_rules.url_overrides.is_empty() {
            ui.text(tr("尚无覆盖规则；在下方添加（模式 → 模板）。")).text_sm().muted();
        } else {
            // 列表：模式 + 模板两列（mono）+ 删除。
            for (idx, o) in app.cfg.url_rules.url_overrides.iter().enumerate() {
                let mut remove = false;
                ui.key((idx, o.pattern.as_str()), |ui| {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        ui.text(o.pattern.as_str())
                            .text_sm()
                            .mono()
                            .truncate()
                            .w_fill();
                        ui.text("→").text_sm().muted();
                        ui.text(o.template.as_str())
                            .text_sm()
                            .mono()
                            .truncate()
                            .w_fill();
                        if ui
                            .button("")
                            .danger()
                            .small()
                            .icon(IconName::Trash)
                            .icon_only()
                            .tooltip(tr("删除规则"))
                            .clicked()
                        {
                            remove = true;
                        }
                    });
                });
                if remove {
                    remove_override = Some(idx);
                }
            }
        }

        // 模板语法提示（照 config.rs:73 与 apply_override 契约）。
        ui.text(tr("模板占位符：{url} {scheme} {host} {port} {path} {query}；{path} 空路径补 \"/\"、{query} 带 \"?\" 前缀；未知占位原样保留。"))
        .text_sm()
        .muted();

        // 添加表单：模式输入（回车不提交，转去填模板）+ 模板输入（回车提交）+ 按钮。
        form_row(ui, tr("匹配模式"), |ui| {
            ui.text_input(&mut local.new_pattern)
                .placeholder("https://internal.example.com")
                .mono()
                .w_fill();
        });
        form_row(ui, tr("改写模板"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if ui
                    .text_input(&mut local.new_template)
                    .placeholder("https://internal.example.com:8443{path}{query}")
                    .mono()
                    .w_fill()
                    .response()
                    .submitted()
                {
                    add_rule = true;
                }
                if ui.button(tr("添加规则")).outline().small().icon(IconName::Plus).clicked() {
                    add_rule = true;
                }
            });
        });
    });

    // ===== 循环外统一派发 =====
    if let Some(idx) = remove_override
        && idx < app.cfg.url_rules.url_overrides.len()
    {
        let o = app.cfg.url_rules.url_overrides.remove(idx);
        app.save_cfg();
        app.toast_ok(tr("已删除规则"), format!("{} → {}", o.pattern, o.template));
    }
    if add_rule {
        let pattern = local.new_pattern.trim().to_owned();
        let template = local.new_template.trim().to_owned();
        if pattern.is_empty() || template.is_empty() {
            app.toast_err(tr("请填写模式与模板"), tr("两项都不能为空"));
        } else if app
            .cfg
            .url_rules
            .url_overrides
            .iter()
            .any(|o| o.pattern == pattern)
        {
            app.toast_err(tr("规则已存在"), if is_en() { format!("A rule already exists for \"{pattern}\"") } else { format!("「{pattern}」已有一条规则") });
        } else {
            app.cfg
                .url_rules
                .url_overrides
                .push(UrlOverride { pattern: pattern.clone(), template: template.clone() });
            app.save_cfg();
            local.new_pattern.clear();
            local.new_template.clear();
            app.toast_ok(tr("已添加规则"), format!("{pattern} → {template}"));
        }
    }
}

/// 卡 3：自动备份策略（开关 / 间隔 / 保留份数 / 目录）+ 备份列表（节流缓存）
/// + 立即备份 + 恢复二次确认弹窗。
///
/// 自动快照由 keyvaultd 心跳（`daemon::tasks`，60 秒一拍）按
/// `backup::due_for_snapshot` 判定执行；本卡片只负责策略落盘与手动操作。
fn render_backup_policy(app: &mut KeyVaultApp, ui: &mut Ui<'_>, local: &mut RulesLocal) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut open_dir_picker = false;
    let mut snapshot_now = false;
    let mut commit_dir = false;
    let mut restore_clicked: Option<PathBuf> = None;

    // ===== 备份目录草稿一次性载入（cfg → 草稿）=====
    if !local.dir_loaded {
        local.dir_loaded = true;
        local.dir_draft = app.cfg.backup.dir.clone();
    }

    // ===== 异步列表回报交接（上一帧之后到达的 BackupListReady）=====
    let ready = {
        let mut slot = BACKUP_LIST_READY.lock().unwrap_or_else(|e| e.into_inner());
        slot.take()
    };
    if let Some((dir, list)) = ready {
        local.backups_listing = false;
        local.backups_at = Some(Instant::now());
        // 仅当列表仍属于当前目录时采纳（目录已再变则丢弃，下方会重新派发）。
        if local.backups_dir == dir {
            local.backups = list;
        }
    }

    // 目录解析 + 过期重列判定（目录变了或超时节流）→ UiBus 异步扫描。
    let backup_dir = resolve_backup_dir(app);
    let dir_disp = backup_dir.display().to_string();
    if (local.backups_dir != dir_disp
        || local.backups_at.is_none_or(|at| at.elapsed() > LIST_INTERVAL))
        && !local.backups_listing
    {
        local.backups_dir = dir_disp.clone();
        local.backups_listing = true;
        spawn_list_backups(app, &backup_dir, &dir_disp);
    }

    ui.container(card).children(|ui| {
        ui.heading(tr("自动备份策略"));
        ui.text(tr("定期把保险库文件字节复制为快照（keyvault-<时间>.kvlt.bak），按保留份数自动轮换；定时执行者是后台服务 keyvaultd（见上方「后台服务」卡片）。"))
        .text_sm()
        .muted();

        // 启用开关：changed 即持久化。
        form_row(ui, tr("自动快照"), |ui| {
            if ui
                .switch(&mut app.cfg.backup.auto_enabled, tr("启用定期自动快照"))
                .changed()
            {
                app.save_cfg();
            }
        });

        // 快照间隔（字符串桥接 u32；对齐 due_for_snapshot 的 interval_hours 语义：0 = 关闭）。
        let mut interval_val = app.cfg.backup.interval_hours.to_string();
        let mut interval_opts: Vec<(String, String)> = [
            (0_u32, "关闭"),
            (1, "每小时"),
            (6, "每 6 小时"),
            (12, "每 12 小时"),
            (24, "每天"),
            (48, "每 2 天"),
            (168, "每周"),
        ]
        .iter()
        .map(|(v, l)| (v.to_string(), tr(l).to_owned()))
        .collect();
        if !matches!(app.cfg.backup.interval_hours, 0 | 1 | 6 | 12 | 24 | 48 | 168) {
            let h = app.cfg.backup.interval_hours;
            interval_opts.push((
                h.to_string(),
                if is_en() { format!("Every {h} hours") } else { format!("每 {h} 小时") },
            ));
        }
        form_row(ui, tr("快照间隔"), |ui| {
            if ui.select(&mut interval_val, &interval_opts).w(150).changed()
                && let Ok(v) = interval_val.parse::<u32>()
            {
                app.cfg.backup.interval_hours = v;
                app.save_cfg();
            }
        });

        // 保留份数（对齐 snapshot 的 keep 轮换上限；0 视为 1）。
        let mut keep_val = app.cfg.backup.keep.to_string();
        let mut keep_opts: Vec<(String, String)> = [
            (2_u32, "保留 2 份"),
            (3, "保留 3 份"),
            (5, "保留 5 份"),
            (10, "保留 10 份"),
            (20, "保留 20 份"),
            (50, "保留 50 份"),
        ]
        .iter()
        .map(|(v, l)| (v.to_string(), tr(l).to_owned()))
        .collect();
        if !matches!(app.cfg.backup.keep, 2 | 3 | 5 | 10 | 20 | 50) {
            let k = app.cfg.backup.keep;
            keep_opts.push((keep_val.clone(), if is_en() { format!("Keep {k}") } else { format!("保留 {k} 份") }));
        }
        form_row(ui, tr("保留份数"), |ui| {
            if ui.select(&mut keep_val, &keep_opts).w(150).changed()
                && let Ok(v) = keep_val.parse::<u32>()
            {
                app.cfg.backup.keep = v.max(1);
                app.save_cfg();
            }
        });

        // 备份目录：Wave 8 起草稿化——失焦 / 回车才提交（写 cfg + 异步重列），
        // 停止每键 save_cfg / list_backups（每次按键一次目录扫描 + 落盘）。
        // 「浏览」选择器结果在 render() 顶部走同一提交路径。
        let dir_dirty = local.dir_loaded && local.dir_draft != app.cfg.backup.dir;
        form_row(ui, tr("备份目录"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let dir_resp = ui
                    .text_input(&mut local.dir_draft)
                    .placeholder(tr("空 = 默认位置（保险库同目录 backups/）"))
                    .mono()
                    .w_fill()
                    .response();
                if dir_resp.submitted() || dir_resp.lost_focus() {
                    commit_dir = true;
                }
                if ui.button(tr("浏览")).outline().small().icon(IconName::FolderOpen).clicked() {
                    open_dir_picker = true;
                }
            });
        });
        if dir_dirty && !commit_dir {
            ui.text(tr("目录已修改，失焦或回车后生效。"))
                .text_sm()
                .muted();
        }
        ui.text(if is_en() { format!("Current directory: {dir_disp}") } else { format!("当前目录：{dir_disp}") })
            .text_sm()
            .muted()
            .mono()
            .truncate();

        // 手动快照。
        form_row(ui, tr("手动备份"), |ui| {
            if ui.button(tr("立即备份")).primary().small().icon(IconName::Save).clicked() {
                snapshot_now = true;
            }
        });

        // 备份列表（缓存快照；新 → 旧）：文件名 / 时间 / 大小 / 恢复。
        if local.backups.is_empty() {
            ui.text(tr("目录中暂无备份文件。")).text_sm().muted();
        } else {
            ui.text(if is_en() { format!("{} backups (newest → oldest)", local.backups.len()) } else { format!("现有备份 {} 份（新 → 旧）", local.backups.len()) })
                .text_sm()
                .muted();
            for b in &local.backups {
                let mut restore = false;
                ui.key(b.path.as_os_str(), |ui| {
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        let name = b
                            .path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        ui.text(name).text_sm().mono().truncate();
                        ui.text(match &b.at {
                            Some(at) => fmt_rel_time(*at),
                            None => "—".to_owned(),
                        })
                        .text_sm()
                        .muted();
                        ui.text(fmt_bytes(b.size_bytes)).text_sm().mono().muted();
                        // 弹性空隙：把「恢复」按钮推到行尾。
                        ui.container(Style::row().w_fill()).children(|_| {});
                        if ui
                            .button(tr("恢复"))
                            .outline()
                            .small()
                            .icon(IconName::RotateCcw)
                            .tooltip(tr("用这份备份覆盖当前保险库文件"))
                            .clicked()
                        {
                            restore = true;
                        }
                    });
                });
                if restore {
                    restore_clicked = Some(b.path.clone());
                }
            }
        }
    });

    // ===== 派发：目录选择器 / 立即备份 =====
    if open_dir_picker {
        ui.show_file_dialog("pick_backup_dir", FileDialog::open_folder().title(tr("选择备份目录")));
    }
    if commit_dir {
        commit_backup_dir(app, local, ui);
    }
    if snapshot_now {
        let dir = resolve_backup_dir(app);
        match keyvault_core::backup::snapshot(
            &app.vault_path,
            &dir,
            app.cfg.backup.keep,
            chrono::Utc::now(),
        ) {
            Ok(target) => {
                app.toast_ok(tr("已创建备份"), target.display().to_string());
                // 立即异步重列（不等节流；目录扫描移出 UI 线程）。
                local.backups_dir = dir.display().to_string();
                local.backups_listing = true;
                spawn_list_backups(app, &dir, &dir.display().to_string());
            }
            Err(e) => app.toast_err(tr("备份失败"), e.to_string()),
        }
    }

    // ===== 恢复二次确认弹窗 =====
    // 触发：列表「恢复」点击 → `pending_restore` 置位（有目标且未开弹窗才 open）。
    if let Some(p) = restore_clicked {
        local.pending_restore = Some(p);
    }
    if local.pending_restore.is_some() && !ui.is_dialog_open("rules_restore_confirm") {
        ui.open_dialog("rules_restore_confirm");
    }
    // 声明（每帧无条件；无目标时 children 直接返回，弹窗不绘制内容）。
    let mut restore_confirmed = false;
    let mut restore_cancel = false;
    ui.dialog("rules_restore_confirm").title(tr("恢复备份")).children(|ui| {
        let Some(path) = local.pending_restore.clone() else {
            return;
        };
        let danger = ui.theme().danger;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        ui.text(if is_en() {
            format!("Overwrite the current vault file with backup \"{name}\" (atomic replace; unsaved changes will be lost).")
        } else {
            format!("将用备份「{name}」覆盖当前保险库文件（原子替换；未保存的改动会丢失）。")
        })
            .text_color(danger);
        ui.text(tr("恢复后请重新解锁保险库（或重启应用）以载入恢复的数据。"))
            .text_sm()
            .muted();
        ui.row().gap(8).children(|ui| {
            if ui.button(tr("确认恢复")).danger().icon(IconName::RotateCcw).clicked() {
                restore_confirmed = true;
            }
            if ui.button(tr("取消")).outline().clicked() {
                restore_cancel = true;
            }
        });
    });
    if restore_cancel {
        local.pending_restore = None;
        ui.close_dialog("rules_restore_confirm");
    }
    if restore_confirmed {
        let path = local.pending_restore.take();
        if ui.is_dialog_open("rules_restore_confirm") {
            ui.close_dialog("rules_restore_confirm");
        }
        if let Some(path) = path {
            match keyvault_core::backup::restore(&path, &app.vault_path) {
                Ok(()) => {
                    // Wave 8：恢复成功立即锁定——保险库文件已被旧备份原子
                    // 替换，内存中的明文保险库 / 主密码与磁盘内容不再对应，
                    // 必须丢弃并要求重新解锁，防止「看着新数据、写回旧状态」。
                    app.lock_now();
                    app.toast_ok(
                        tr("备份已恢复"),
                        if is_en() {
                            format!("Overwrote {}; please unlock the vault again to load the restored data", app.vault_path.display())
                        } else {
                            format!("已覆盖 {}；请重新解锁保险库载入恢复的数据", app.vault_path.display())
                        },
                    );
                }
                Err(e) => app.toast_err(tr("恢复失败"), e.to_string()),
            }
        }
    }
    // 遮罩 / Esc 关闭后的状态清理（须在声明之后询问）。
    if ui.dialog_dismissed("rules_restore_confirm") {
        local.pending_restore = None;
    }
}

/// 表单行：固定宽 156 标签列 + 填充控件区（与 settings.rs 同规范）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

/// 提交备份目录草稿：无变化时 no-op；有变化时写 cfg + 落盘 + 失效列表
/// 缓存并派发异步重列（`ui` 参数仅为与 render 闭包签名对齐，便于复用）。
fn commit_backup_dir(app: &mut KeyVaultApp, local: &mut RulesLocal, _ui: &mut Ui<'_>) {
    let dir = local.dir_draft.trim().to_owned();
    if dir == app.cfg.backup.dir.trim() {
        return;
    }
    app.cfg.backup.dir = dir;
    app.save_cfg();
    local.backups_dir.clear();
    local.backups_at = None;
    local.backups_listing = false;
}

/// UiBus 后台扫描备份目录（每份备份一次 stat，移出 UI 线程）；
/// 回报经 `AppMsg::BackupListReady` → [`on_backup_list_ready`] → 下一帧采纳。
fn spawn_list_backups(app: &KeyVaultApp, dir: &Path, dir_disp: &str) {
    let Some(bus) = app.bus.clone() else {
        return;
    };
    // 记录本次扫描归属目录（回报到达时带出比对）。
    {
        let mut slot = BACKUP_LIST_READY.lock().unwrap_or_else(|e| e.into_inner());
        *slot = Some((dir_disp.to_owned(), Vec::new()));
    }
    let dir = dir.to_path_buf();
    bus.spawn(move |bus| {
        let list = keyvault_core::backup::list_backups(&dir);
        bus.send(crate::bus::AppMsg::BackupListReady(list));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 交接槽：记录目录 → 回报列表 → 带出同一目录（render 据此采纳）。
    #[test]
    fn backup_list_handoff_keeps_dir() {
        // 模拟 spawn_list_backups 记录目录。
        {
            let mut slot = BACKUP_LIST_READY.lock().unwrap();
            *slot = Some(("/tmp/backups".to_owned(), Vec::new()));
        }
        let info = BackupInfo {
            path: PathBuf::from("/tmp/backups/keyvault-x.kvlt.bak"),
            size_bytes: 42,
            at: None,
        };
        on_backup_list_ready(vec![info]);
        let taken = BACKUP_LIST_READY.lock().unwrap().take();
        let (dir, list) = taken.expect("回报后槽内必须有值");
        assert_eq!(dir, "/tmp/backups", "回报必须带回派发时的目录");
        assert_eq!(list.len(), 1);
        // 取出后槽为空（一次性消费）。
        assert!(BACKUP_LIST_READY.lock().unwrap().is_none());
    }
}
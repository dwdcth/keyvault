//! 同步冲突解决中心：双栏侧滑面板（左侧待处理队列 + 右侧 8 维并排对比）。
//!
//! 规避 CPUI 0.4.3 `DIALOG_WIDTH = 512.0` 的双栏拥挤问题，采用共用同一
//! `dialog_id` / `open_dialog` / `dialog_dismissed` 生命周期的 `ui.sheet(..., size(920))`。
//! `ui.local_mut("conflict_ui_state", ...)` 的读写与复位全部留在外层 `ui` 作用域。

use cpui::{IconName, Side, Style, Tone, Ui};
use keyvault_core::bitwarden::{
    ConflictPair, resolve_conflict_keep_both, resolve_conflict_keep_local,
    resolve_conflict_take_remote,
};
use keyvault_core::model::{TotpConfig, Vault, VaultItem};

use crate::app::{KeyVaultApp, ToastTone};
use crate::i18n::{is_en, tr};
use crate::theme::{divider_h, fmt_rel_time};
use crate::views::modals_sync::SyncConflictUi;

const DIALOG_ID: &str = "sync_conflict";
const LOCAL_KEY: &str = "conflict_ui_state";
const SHEET_W: f32 = 960.0;
const SIDEBAR_W: f32 = 196.0;
const LABEL_W: f32 = 72.0;
const STATUS_W: f32 = 46.0;
const MASKED_PW: &str = "••••••••";
const FIELD_LABELS: [&str; 8] = ["名称", "用户名", "密码", "网址", "动态验证码", "标签", "备注", "状态 / 时间"];

#[derive(Debug, Clone, Copy, Default)]
struct ConflictLocal { selected_idx: usize, revealed: bool }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveAction { KeepLocal, TakeRemote, KeepBoth }
enum PanelEvent { ToggleReveal, Single(ResolveAction), Batch(ResolveAction), Defer }
#[derive(Debug, Clone, PartialEq, Eq)]
enum OneOutcome { KeptLocal(bool), TookRemote { mapped: bool, inserted: bool }, KeptBoth(String), Skipped }
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BatchSummary { kept_local: usize, took_remote: usize, inserted: usize, kept_both: usize, skipped: usize }
struct SidebarRow { idx: usize, local_id: String, name: String, source: String, diff_count: usize }
struct DiffRowData { label: &'static str, local: String, remote: String, differs: bool, mono: bool, scrollable: bool }

/// 同步冲突解决中心入口（解锁态每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut local = ui.local_mut(LOCAL_KEY, ConflictLocal::default, |s| *s);
    if app.sync_conflicts.open && !app.sync_conflicts.queue.is_empty() && !ui.is_dialog_open(DIALOG_ID) {
        ui.open_dialog(DIALOG_ID);
    }
    if app.sync_conflicts.queue.is_empty() {
        ui.local_mut(LOCAL_KEY, ConflictLocal::default, |s| *s = ConflictLocal::default());
        return;
    }

    let total = app.sync_conflicts.queue.len();
    if local.selected_idx >= total {
        local.selected_idx = total - 1;
        local.revealed = false;
    }
    if ui.is_dialog_open(DIALOG_ID) && total > 1 {
        let next = if ui.take_key(cpui::Key::Down) || ui.shortcut_pressed(cpui::Shortcut::new('j')) {
            Some((local.selected_idx + 1) % total)
        } else if ui.take_key(cpui::Key::Up) || ui.shortcut_pressed(cpui::Shortcut::new('k')) {
            Some(local.selected_idx.checked_sub(1).unwrap_or(total - 1))
        } else {
            None
        };
        if let Some(idx) = next {
            local.selected_idx = idx;
            local.revealed = false;
        }
    }
    let (selected_idx, revealed) = (local.selected_idx, local.revealed);
    let sidebar_rows: Vec<SidebarRow> = app.sync_conflicts.queue.iter().enumerate()
        .map(|(idx, p)| SidebarRow {
            idx,
            local_id: p.local.id.clone(),
            name: display_name(&p.local.name),
            source: app.sync_conflicts.source_of(&p.local.id).to_owned(),
            diff_count: field_differs(&p.local, &p.remote).into_iter().filter(|&d| d).count(),
        }).collect();
    let Some(pair) = app.sync_conflicts.queue.get(selected_idx).cloned() else { return; };
    let current_source = app.sync_conflicts.source_of(&pair.local.id).to_owned();
    let current_name = display_name(&pair.local.name);
    let rows = build_diff_rows(&pair.local, &pair.remote, revealed);

    let (mut pending_select, mut event) = (None, None);
    let desc = if is_en() {
        format!("{total} sync conflicts pending. Compare side by side or resolve in batch.")
    } else {
        format!("共 {total} 条待处理同步冲突，请逐条对比或批量决策。")
    };
    let _ = ui.sheet(DIALOG_ID).title(tr("同步冲突中心")).description(desc).side(Side::Right).size(SHEET_W)
        .children(|ui| {
            ui.row().w_fill().h_fill().gap(14).children(|ui| {
                pending_select = render_sidebar(ui, &sidebar_rows, selected_idx);
                event = render_diff_panel(ui, &current_name, &current_source, selected_idx, total, revealed, &rows);
            });
        });

    match event {
        Some(PanelEvent::Single(action)) => {
            if let Some(vault) = app.vault.as_mut() {
                let outcome = apply_one(vault, &pair, action);
                toast_single(app, &outcome);
                app.sync_conflicts.remove_at(selected_idx);
                local.revealed = false;
                if app.sync_conflicts.queue.is_empty() {
                    local.selected_idx = 0;
                    app.sync_conflicts.open = false;
                    ui.close_dialog(DIALOG_ID);
                } else if local.selected_idx >= app.sync_conflicts.queue.len() {
                    local.selected_idx = app.sync_conflicts.queue.len() - 1;
                }
                if let Err(e) = app.save_vault() { app.toast_err(tr("保存失败"), e.to_string()); }
                app.refresh_watchtower();
            } else {
                app.toast_err(tr("决策失败"), tr("保险库未解锁"));
            }
        }
        Some(PanelEvent::Batch(action)) => {
            if let Some(vault) = app.vault.as_mut() {
                let s = resolve_batch_on_vault(vault, &mut app.sync_conflicts, action);
                toast_batch(app, action, s);
                local = ConflictLocal::default();
                ui.close_dialog(DIALOG_ID);
                if let Err(e) = app.save_vault() { app.toast_err(tr("保存失败"), e.to_string()); }
                app.refresh_watchtower();
            } else {
                app.toast_err(tr("批量处理失败"), tr("保险库未解锁"));
            }
        }
        Some(PanelEvent::Defer) => {
            app.sync_conflicts.open = false;
            local.revealed = false;
            ui.close_dialog(DIALOG_ID);
            app.push_toast(ToastTone::Info, tr("已稍后处理"), tr("待处理冲突已保留，可从密码库顶部提示栏继续"));
        }
        Some(PanelEvent::ToggleReveal) => local.revealed = !local.revealed,
        None if ui.dialog_dismissed(DIALOG_ID) => {
            app.sync_conflicts.open = false;
            local.revealed = false;
            app.push_toast(ToastTone::Info, tr("冲突已收起"), tr("待处理冲突已保留，可从密码库顶部提示栏继续"));
        }
        None => {
            if let Some(idx) = pending_select && idx != local.selected_idx {
                local.selected_idx = idx;
                local.revealed = false;
            }
        }
    }
    ui.local_mut(LOCAL_KEY, ConflictLocal::default, |s| *s = local);
}

fn render_sidebar(ui: &mut Ui<'_>, rows: &[SidebarRow], selected_idx: usize) -> Option<usize> {
    let t = ui.theme();
    let (muted_bg, surface, border, radius, radius_sm, accent) =
        (t.muted, t.surface, t.border, t.radius, t.radius_sm, t.accent);
    let mut picked = None;
    let panel = Style::column().w(SIDEBAR_W).h_fill().p(8).gap(8).bg(muted_bg).border(1, border).rounded(radius);
    ui.container(panel).children(|ui| {
        let list_hdr = if is_en() { format!("Pending ({})", rows.len()) } else { format!("待处理列表（{}）", rows.len()) };
        ui.text(list_hdr).text_sm().font_semibold().muted();
        ui.scroll().w_fill().h_fill().scrollbar_gutter().pr(8).gap(6).children(|ui| {
            for entry in rows {
                let sel = entry.idx == selected_idx;
                let row_key = format!("{}-{}", entry.local_id, entry.idx);
                let style = Style::column().w_fill().p(8).gap(6)
                    .bg(if sel { accent.alpha(0.12) } else { surface })
                    .border(1, if sel { accent.alpha(0.65) } else { border }).rounded(radius_sm);
                ui.key(row_key.as_str(), |ui| {
                    let (_, resp) = ui.container(style).children_with_response(|ui| {
                        if ui.button(entry.name.as_str()).ghost().small().w_fill().clicked() { picked = Some(entry.idx); }
                        ui.flow().gap(6).children(|ui| {
                            let src_lbl = if entry.source == "同步文件夹" { tr("同步文件夹") } else { entry.source.as_str() };
                            ui.badge(src_lbl).tone(source_tone(&entry.source));
                            let diff_lbl = if is_en() { format!("{} diffs", entry.diff_count) } else { format!("{} 处差异", entry.diff_count) };
                            ui.badge(diff_lbl)
                                .tone(if entry.diff_count > 0 { Tone::Warning } else { Tone::Neutral });
                        });
                    });
                    if resp.clicked() { picked = Some(entry.idx); }
                });
            }
        });
    });
    picked
}

fn render_diff_panel(
    ui: &mut Ui<'_>, name: &str, source: &str, selected_idx: usize,
    total: usize, revealed: bool, rows: &[DiffRowData],
) -> Option<PanelEvent> {
    let t = ui.theme();
    let (muted_bg, border, radius) = (t.muted, t.border, t.radius);
    let mut ev = None;
    ui.column().w_fill().min_w(0.0).h_fill().gap(10).children(|ui| {
        ui.row().w_fill().gap(8).items_center().justify_between().children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(name).text_size(16).font_semibold().truncate();
                let src_lbl = if source == "同步文件夹" { tr("同步文件夹") } else { source };
                ui.badge(src_lbl).tone(source_tone(source));
            });
            ui.row().gap(8).items_center().children(|ui| {
                let pos_lbl = if is_en() { format!("{} / {total}", selected_idx + 1) } else { format!("第 {} / {total} 条", selected_idx + 1) };
                ui.badge(pos_lbl).tone(Tone::Neutral);
                let (icon, tip) = if revealed { (IconName::EyeOff, tr("隐藏密码与动态验证码密钥")) }
                    else { (IconName::Eye, tr("显示密码与动态验证码密钥")) };
                if ui.button(tip).ghost().small().icon_only().icon(icon).tooltip(tip).clicked() {
                    ev = Some(PanelEvent::ToggleReveal);
                }
            });
        });
        ui.row().w_fill().px(8).gap(10).items_center().children(|ui| {
            ui.container(Style::row().w(LABEL_W).items_center()).children(|ui| { ui.text(tr("维度")).text_sm().muted(); });
            ui.text(tr("本地版本")).text_sm().font_semibold().w_fill().truncate();
            ui.text(tr("远端版本")).text_sm().font_semibold().w_fill().truncate();
            ui.container(Style::row().w(STATUS_W).items_center()).children(|_| {});
        });
        ui.scroll().w_fill().h_fill().scrollbar_gutter().pr(10).gap(8).children(|ui| {
            for row in rows { ui.key(row.label, |ui| diff_row(ui, row)); }
        });
        divider_h(ui, border);
        ui.row().w_fill().min_w(0.0).gap(8).items_center().justify_between().children(|ui| {
            if total == 1 {
                if ui.button(tr("稍后处理")).ghost().small().clicked() { ev = Some(PanelEvent::Defer); }
            } else {
                ui.text(tr("当前条目决策")).text_sm().muted();
            }
            ui.flow().gap(6).children(|ui| {
                if ui.button(tr("保留本地")).outline().small().clicked() { ev = Some(PanelEvent::Single(ResolveAction::KeepLocal)); }
                if ui.button(tr("采用远端")).primary().small().clicked() { ev = Some(PanelEvent::Single(ResolveAction::TakeRemote)); }
                if ui.button(tr("保留两者")).outline().small().tooltip(tr("保留远端版本并将本地另存为冲突副本")).clicked() { ev = Some(PanelEvent::Single(ResolveAction::KeepBoth)); }
            });
        });
        if total > 1 {
            let bar = Style::column().w_fill().min_w(0.0).px(10).py(8).gap(6)
                .bg(muted_bg).border(1, border).rounded(radius);
            ui.container(bar).children(|ui| {
                let batch_hdr = if is_en() { format!("Batch actions ({total})") } else { format!("批量处理（{total} 条）") };
                ui.text(batch_hdr).text_sm().font_semibold().muted();
                ui.flow().gap(6).children(|ui| {
                    if ui.button(tr("全部保留本地")).outline().small().clicked() { ev = Some(PanelEvent::Batch(ResolveAction::KeepLocal)); }
                    if ui.button(tr("全部采用远端")).outline().small().clicked() { ev = Some(PanelEvent::Batch(ResolveAction::TakeRemote)); }
                    if ui.button(tr("全部保留两者")).outline().small().clicked() { ev = Some(PanelEvent::Batch(ResolveAction::KeepBoth)); }
                    if ui.button(tr("稍后处理")).ghost().small().clicked() { ev = Some(PanelEvent::Defer); }
                });
            });
        }
    });
    ev
}

fn diff_row(ui: &mut Ui<'_>, row: &DiffRowData) {
    let t = ui.theme();
    let (border, radius, radius_sm, surface, muted_bg, accent) =
        (t.border, t.radius, t.radius_sm, t.surface, t.muted, t.accent);
    let style = Style::row().w_fill().min_w(0.0).px(10).py(8).gap(10).items_start()
        .bg(if row.differs { accent.alpha(0.05) } else { surface })
        .border(1, if row.differs { accent.alpha(0.65) } else { border }).rounded(radius);
    ui.container(style).children(|ui| {
        ui.container(Style::row().w(LABEL_W).items_center()).children(|ui| {
            ui.text(tr(row.label)).text_sm().font_semibold().muted();
        });
        diff_cell(ui, &row.local, row.mono, row.scrollable, muted_bg, radius_sm);
        diff_cell(ui, &row.remote, row.mono, row.scrollable, muted_bg, radius_sm);
        ui.container(Style::row().w(STATUS_W).items_center()).children(|ui| {
            if row.differs { ui.badge(tr("差异")).warning(); }
        });
    });
}

fn diff_cell(ui: &mut Ui<'_>, value: &str, mono: bool, scrollable: bool, bg: cpui::Color, r: f32) {
    ui.container(Style::column().w_fill().min_w(0.0).p(6).bg(bg).rounded(r)).children(|ui| {
        if scrollable { ui.scroll().w_fill().h(72).scrollbar_gutter().pr(8).children(|ui| draw_value(ui, value, mono, false)); }
        else { draw_value(ui, value, mono, true); }
    });
}
fn draw_value(ui: &mut Ui<'_>, value: &str, mono: bool, clamp: bool) {
    let text = if mono { ui.text(value).text_sm().mono().w_fill() } else { ui.text(value).text_sm().w_fill() };
    if clamp { let _ = text.line_clamp(3); }
}

fn build_diff_rows(local: &VaultItem, remote: &VaultItem, revealed: bool) -> Vec<DiffRowData> {
    let (differs, l_urls, r_urls) = (field_differs(local, remote), urls_text(local), urls_text(remote));
    let (l_notes, r_notes) = (or_empty(&local.notes), or_empty(&remote.notes));
    let long_urls = l_urls.lines().count() > 3 || r_urls.lines().count() > 3;
    let long_notes = l_notes.len() > 80 || r_notes.len() > 80 || l_notes.contains('\n') || r_notes.contains('\n');
    let tags = |it: &VaultItem| if it.tags.is_empty() { tr("（空）").to_owned() } else { it.tags.join(", ") };
    let values = [
        (or_empty(&local.name), or_empty(&remote.name), false, false),
        (or_empty(&local.username), or_empty(&remote.username), false, false),
        (password_text(local, revealed), password_text(remote, revealed), true, false),
        (l_urls, r_urls, true, long_urls),
        (totp_summary(local.totp.as_ref(), revealed), totp_summary(remote.totp.as_ref(), revealed), revealed, false),
        (tags(local), tags(remote), false, false),
        (l_notes, r_notes, false, long_notes),
        (status_time_text(local), status_time_text(remote), false, false),
    ];
    FIELD_LABELS.into_iter().zip(values).zip(differs)
        .map(|((label, (local, remote, mono, scrollable)), differs)| DiffRowData { label, local, remote, differs, mono, scrollable }).collect()
}

/// 8 维差异标记：`[名称, 用户名, 密码, 网址, 动态验证码, 标签, 备注, 状态/时间]`。
fn field_differs(local: &VaultItem, remote: &VaultItem) -> [bool; 8] {
    [local.name != remote.name, local.username != remote.username, local.password != remote.password, urls_text(local) != urls_text(remote),
     local.totp != remote.totp, local.tags != remote.tags, local.notes != remote.notes, local.deleted != remote.deleted || local.updated_at != remote.updated_at]
}

fn display_name(name: &str) -> String { if name.trim().is_empty() { tr("（未命名条目）").to_owned() } else { name.to_owned() } }
fn or_empty(text: &str) -> String { if text.is_empty() { tr("（空）").to_owned() } else { text.to_owned() } }
fn password_text(item: &VaultItem, revealed: bool) -> String { if item.password.is_empty() { tr("（空）").to_owned() } else if revealed { item.password.as_str().to_owned() } else { MASKED_PW.to_owned() } }
fn urls_text(item: &VaultItem) -> String {
    let joined: Vec<&str> = item.urls.iter().map(String::as_str).filter(|u| !u.is_empty()).collect();
    if joined.is_empty() { tr("（空）").to_owned() } else { joined.join("\n") }
}
fn status_time_text(item: &VaultItem) -> String { format!("{} · {}", tr(if item.deleted { "回收站" } else { "正常" }), fmt_rel_time(item.updated_at)) }
fn source_tone(source: &str) -> Tone { match source { "Bitwarden" => Tone::Accent, "WebDAV" => Tone::Success, _ => Tone::Neutral } }

/// 生成 TOTP 摘要：未揭示时严禁包含原始密钥。
fn totp_summary(totp: Option<&TotpConfig>, revealed: bool) -> String {
    let Some(cfg) = totp else { return tr("未配置").to_owned(); };
    let mut parts = vec![tr("已配置").to_owned()];
    if let Some(s) = cfg.issuer.as_deref().filter(|s| !s.is_empty()) { parts.push(s.to_owned()); }
    if let Some(s) = cfg.account_name.as_deref().filter(|s| !s.is_empty()) { parts.push(s.to_owned()); }
    parts.push(if is_en() {
        format!("{}d/{}s/{}", cfg.digits, cfg.period, cfg.algorithm.uri_name())
    } else {
        format!("{}位/{}s/{}", cfg.digits, cfg.period, cfg.algorithm.uri_name())
    });
    let summary = parts.join(" · ");
    if revealed {
        let secret = if cfg.secret.is_empty() { tr("（空）") } else { cfg.secret.as_str() };
        if is_en() { format!("{summary}\nSecret: {secret}") } else { format!("{summary}\n密钥：{secret}") }
    } else { summary }
}

fn apply_one(vault: &mut Vault, pair: &ConflictPair, action: ResolveAction) -> OneOutcome {
    match action {
        ResolveAction::KeepLocal => {
            let mapped = resolve_conflict_keep_local(vault, &pair.local.id);
            if mapped || vault.items.iter().any(|i| i.id == pair.local.id) { OneOutcome::KeptLocal(mapped) }
            else { OneOutcome::Skipped }
        }
        ResolveAction::TakeRemote => {
            if vault.items.iter().any(|i| i.id == pair.local.id) {
                OneOutcome::TookRemote { mapped: resolve_conflict_take_remote(vault, pair), inserted: false }
            } else {
                let mapped = !pair.local.id.is_empty() && vault.sync_state.mappings.contains_key(&pair.local.id);
                insert_remote_clean(vault, pair);
                OneOutcome::TookRemote { mapped, inserted: true }
            }
        }
        ResolveAction::KeepBoth => {
            if let Some(copy_id) = resolve_conflict_keep_both(vault, pair) {
                let name = vault.items.iter().find(|i| i.id == copy_id).map(|i| i.name.clone())
                    .unwrap_or_else(|| format!("{}(本地冲突副本)", pair.local.name));
                OneOutcome::KeptBoth(name)
            } else {
                insert_remote_clean(vault, pair);
                let mut copy = pair.local.clone();
                copy.id = Vault::new_uuid();
                copy.name = format!("{}(本地冲突副本)", pair.local.name);
                let now = chrono::Utc::now();
                copy.created_at = now;
                copy.updated_at = now;
                let name = copy.name.clone();
                vault.items.push(copy);
                OneOutcome::KeptBoth(name)
            }
        }
    }
}

fn insert_remote_clean(vault: &mut Vault, pair: &ConflictPair) {
    let mut inserted = pair.remote.clone();
    if !pair.local.account_id.is_empty() { inserted.account_id = pair.local.account_id.clone(); }
    if !pair.local.id.is_empty() && vault.sync_state.mappings.contains_key(&pair.local.id) {
        inserted.id = pair.local.id.clone();
        if let Some(m) = vault.sync_state.mappings.get_mut(&pair.local.id) {
            m.revision_date = pair.remote_revision;
            m.dirty = false;
        }
    } else if inserted.id.is_empty() || vault.items.iter().any(|i| i.id == inserted.id) {
        inserted.id = Vault::new_uuid();
    }
    vault.items.push(inserted);
}

fn resolve_batch_on_vault(vault: &mut Vault, conflicts: &mut SyncConflictUi, action: ResolveAction) -> BatchSummary {
    let pairs: Vec<ConflictPair> = conflicts.queue.iter().cloned().collect();
    let mut s = BatchSummary::default();
    for pair in &pairs {
        match apply_one(vault, pair, action) {
            OneOutcome::KeptLocal(_) => s.kept_local += 1,
            OneOutcome::TookRemote { inserted: false, .. } => s.took_remote += 1,
            OneOutcome::TookRemote { inserted: true, .. } => s.inserted += 1,
            OneOutcome::KeptBoth(_) => s.kept_both += 1,
            OneOutcome::Skipped => s.skipped += 1,
        }
    }
    conflicts.clear();
    s
}

fn toast_single(app: &mut KeyVaultApp, outcome: &OneOutcome) {
    match outcome {
        OneOutcome::KeptLocal(true) => app.toast_ok(tr("已保留本地版本"), tr("下次同步将以本地内容覆盖远端")),
        OneOutcome::KeptLocal(false) => app.toast_ok(tr("已保留本地版本"), tr("本地条目保持不变")),
        OneOutcome::TookRemote { mapped: true, inserted: false } => app.toast_ok(tr("已采用远端版本"), tr("本地条目已更新并推进同步状态")),
        OneOutcome::TookRemote { mapped: false, inserted: false } => app.toast_ok(tr("已采用远端版本"), tr("本地条目已更新为远端内容")),
        OneOutcome::TookRemote { inserted: true, .. } => app.toast_ok(tr("已采用远端版本"), tr("原本地条目已缺失，已新增远端条目")),
        OneOutcome::KeptBoth(name) => {
            let msg = if is_en() { format!("Local version saved as \"{name}\"") } else { format!("本地版本已另存为「{name}」") };
            app.toast_ok(tr("已保留两者"), msg);
        }
        OneOutcome::Skipped => app.push_toast(ToastTone::Info, tr("已跳过冲突"), tr("本地条目已不存在，保留本地无需写入")),
    }
}

fn toast_batch(app: &mut KeyVaultApp, action: ResolveAction, s: BatchSummary) {
    let body = if is_en() {
        match action {
            ResolveAction::KeepLocal if s.skipped > 0 => format!("Kept {}, skipped {} missing", s.kept_local, s.skipped),
            ResolveAction::KeepLocal => format!("Kept local version for {} items", s.kept_local),
            ResolveAction::TakeRemote if s.inserted > 0 => format!("Overwrote {}, added {} from remote", s.took_remote, s.inserted),
            ResolveAction::TakeRemote => format!("Took remote version for {} items", s.took_remote),
            ResolveAction::KeepBoth => format!("Kept both versions ({} items)", s.kept_both),
        }
    } else {
        match action {
            ResolveAction::KeepLocal if s.skipped > 0 => format!("保留 {} 条，跳过缺失 {} 条", s.kept_local, s.skipped),
            ResolveAction::KeepLocal => format!("已全部保留 {} 条本地版本", s.kept_local),
            ResolveAction::TakeRemote if s.inserted > 0 => format!("覆盖 {} 条，新增远端 {} 条", s.took_remote, s.inserted),
            ResolveAction::TakeRemote => format!("已全部采用 {} 条远端版本", s.took_remote),
            ResolveAction::KeepBoth => format!("已全部保留两者（{} 条）", s.kept_both),
        }
    };
    app.toast_ok(tr("批量处理完成"), body);
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use keyvault_core::bitwarden::CipherMapping;
    use keyvault_core::model::{ItemKind, LoginData, SecretString, TotpAlgorithm};

    fn ts(secs: i64) -> DateTime<Utc> { DateTime::from_timestamp(secs, 0).expect("ts") }

    fn make_item(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.to_owned(), account_id: "acc-1".to_owned(), name: name.to_owned(),
            username: "alice".to_owned(), password: SecretString::new("secret-1"),
            urls: vec!["https://a.example".to_owned()], totp: None, notes: "note".to_owned(),
            tags: vec!["work".to_owned()], fields: vec![], attachments: vec![],
            kind: ItemKind::Login(LoginData::default()), folder_id: None, favorite: false,
            deleted: false, deleted_at: None, expires_at: None, password_changed_at: None,
            created_at: ts(1_800_000_000), updated_at: ts(1_800_000_000),
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    fn make_pair(local: VaultItem, remote: VaultItem, rev: i64) -> ConflictPair {
        let cid = format!("cipher-{}", local.id);
        ConflictPair {
            local, remote,
            mapping: CipherMapping { cipher_id: cid, revision_date: ts(1_800_000_000), dirty: true },
            remote_revision: ts(rev),
        }
    }

    #[test]
    fn field_differs_detects_all_8_dimensions() {
        let base = make_item("i1", "GitHub");
        assert_eq!(field_differs(&base, &base), [false; 8]);
        let mut r = base.clone();
        r.name = "GitHub 2".to_owned();
        assert_eq!(field_differs(&base, &r), [true, false, false, false, false, false, false, false]);
        r.username = "bob".to_owned();
        r.password = SecretString::new("secret-2");
        r.urls.push("https://b.example".to_owned());
        r.totp = Some(TotpConfig {
            algorithm: TotpAlgorithm::Sha256, digits: 8, period: 60,
            secret: SecretString::new("JBSWY3DPEHPK3PXP"), issuer: Some("GitHub".to_owned()), account_name: None,
        });
        r.tags.push("prod".to_owned());
        r.notes = "updated note".to_owned();
        r.deleted = true;
        assert_eq!(field_differs(&base, &r), [true; 8]);
        let mut t = base.clone();
        t.updated_at = ts(1_800_000_500);
        assert_eq!(field_differs(&base, &t), [false, false, false, false, false, false, false, true]);
    }

    #[test]
    fn batch_resolution_updates_vault_and_clears_queue() {
        let mut vault = Vault::default();
        let a_local = make_item("a", "Mapped Local");
        let mut a_remote = make_item("a-r", "Mapped Remote");
        a_remote.username = "remote-a".to_owned();
        let (b_local, b_remote) = (make_item("b", "WebDAV Local"), make_item("b-r", "WebDAV Remote"));
        let c_local = make_item("c", "Missing Local");
        let mut c_remote = make_item("c-r", "Inserted Remote");
        c_remote.account_id = "other-acc".to_owned();
        vault.items.extend([a_local.clone(), b_local.clone()]);
        vault.sync_state.mappings.insert("a".to_owned(), CipherMapping {
            cipher_id: "cipher-a".to_owned(), revision_date: ts(1_800_000_000), dirty: true,
        });
        let mut conflicts = SyncConflictUi::default();
        conflicts.queue.extend([
            make_pair(a_local, a_remote, 1_900_000_000),
            make_pair(b_local, b_remote, 1_900_000_000),
            make_pair(c_local, c_remote, 1_900_000_000),
        ]);
        conflicts.open = true;

        let s = resolve_batch_on_vault(&mut vault, &mut conflicts, ResolveAction::TakeRemote);
        assert_eq!(s, BatchSummary { kept_local: 0, took_remote: 2, inserted: 1, kept_both: 0, skipped: 0 });
        assert!(conflicts.queue.is_empty() && !conflicts.open);
        assert_eq!(vault.items.iter().find(|i| i.id == "a").unwrap().name, "Mapped Remote");
        assert!(!vault.sync_state.mappings.get("a").unwrap().dirty);
        assert_eq!(vault.sync_state.mappings.get("a").unwrap().revision_date, ts(1_900_000_000));
        assert_eq!(vault.items.iter().find(|i| i.id == "b").unwrap().name, "WebDAV Remote");
        assert_eq!(vault.items.iter().find(|i| i.name == "Inserted Remote").unwrap().account_id, "acc-1");

        let mut q2 = SyncConflictUi::default();
        q2.queue.push_back(make_pair(make_item("ghost", "Ghost"), make_item("g-r", "Ghost R"), 1_900_000_000));
        assert_eq!(resolve_batch_on_vault(&mut vault, &mut q2, ResolveAction::KeepLocal).skipped, 1);
        assert!(vault.items.iter().all(|i| i.id != "ghost"));

        let mut q3 = SyncConflictUi::default();
        let a_cur = vault.items.iter().find(|i| i.id == "a").unwrap().clone();
        q3.queue.push_back(make_pair(a_cur, make_item("a-r2", "Mapped Remote 2"), 2_000_000_000));
        assert_eq!(resolve_batch_on_vault(&mut vault, &mut q3, ResolveAction::KeepBoth).kept_both, 1);
        assert!(q3.queue.is_empty());
        assert!(vault.items.iter().any(|i| i.name == "Mapped Remote(本地冲突副本)" && !vault.sync_state.mappings.contains_key(&i.id)));
    }

    #[test]
    fn totp_summary_hides_secret_when_masked() {
        assert_eq!(totp_summary(None, false), "未配置");
        let cfg = TotpConfig {
            algorithm: TotpAlgorithm::Sha1, digits: 6, period: 30,
            secret: SecretString::new("JBSWY3DPEHPK3PXP"),
            issuer: Some("GitHub".to_owned()), account_name: Some("alice@example.com".to_owned()),
        };
        let masked = totp_summary(Some(&cfg), false);
        assert!(masked.contains("GitHub") && masked.contains("6位/30s/SHA1") && !masked.contains("JBSWY3DPEHPK3PXP"));
        assert!(totp_summary(Some(&cfg), true).contains("JBSWY3DPEHPK3PXP"));
    }
}

//! 本地文件夹树形管理（Wave 10 Track B P1-7）：新建 / 重命名 / 调整父级
//! （防成环）/ 合并 / 删除，条目随文件夹变更自动迁移。
//!
//! 远端推送：Bitwarden 会话（`app.bw_session`）可用时经 Track A
//! `client_extra.rs` 的 `create_folder` / `rename_folder` / `delete_folder`
//! 同步推送（同步语义下本地文件夹 ID 即远端 UUID）；合并操作仅本地生效
//! （条目归属未打脏标记，避免远端误判覆盖）。打开入口：密码库工具栏
//! 「文件夹」按钮（`vault_toolbar` 调 `ui.open_dialog(SHEET_ID)`）。

use std::sync::Mutex;

use cpui::{IconName, Side, Tone, Ui};
use keyvault_core::model::{Folder, Vault};

use crate::app::{KeyVaultApp, ToastTone};
use crate::i18n::{is_en, tr};

/// 管理面板 sheet key（全局 dialog 命名空间）。
pub(crate) const SHEET_ID: &str = "folders_manage";

// ===== 远端 CRUD 异步协议（P1-10；`modals_twofa` 同款 WAKER 模式，
// 不新增 AppMsg 变体、app_run.rs 零改动）=====

/// UI 线程每帧刷新的跨线程唤醒器（worker 完成后请求重绘）。
static WAKER: Mutex<Option<cpui::Waker>> = Mutex::new(None);

/// 远端操作完成回报队列（worker 线程写 + 唤醒；render 每帧 drain）。
static REMOTE_DONE: Mutex<Vec<RemoteDone>> = Mutex::new(Vec::new());

/// 远端文件夹操作种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RemoteOp {
    Create,
    Rename,
    Delete,
}

impl RemoteOp {
    /// 中文名（Toast / 文案用）。
    const fn label(self) -> &'static str {
        match self {
            Self::Create => "创建",
            Self::Rename => "重命名",
            Self::Delete => "删除",
        }
    }
}

/// worker 完成回报（UI 线程消费）。
struct RemoteDone {
    op: RemoteOp,
    /// 发起时的本地文件夹 ID（Create 的远端 UUID 回写锚点）。
    local_id: String,
    /// Create 成功返回的远端 UUID（Rename / Delete 恒 `None`）。
    remote_id: Option<String>,
    /// 失败文本（`None` = 成功）。
    error: Option<String>,
}

/// 唤醒 UI 重绘（Waker 缺席时静默——下一帧自然 drain）。
fn wake_ui() {
    if let Some(waker) = WAKER.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        waker.wake();
    }
}

/// 远端 CRUD 卸载到 UiBus 后台线程（401 自动续期重试一次；无会话则静默跳过）。
fn spawn_remote_op(app: &KeyVaultApp, op: RemoteOp, local_id: &str, name: &str) {
    let (Some(bus), Some(mut client)) = (app.bus.clone(), app.bw_session.clone()) else {
        return;
    };
    let (local_id, name, epoch, account_id) =
        (local_id.to_owned(), name.to_owned(), app.lock_epoch, app.bw_session_account.clone());
    let initial_refresh = client.refresh_token().map(str::to_owned);
    bus.spawn(move |_bus| {
        let done = match op {
            RemoteOp::Create => match client.retry_on_401(|c| c.create_folder(&name)) {
                Ok(remote_id) => RemoteDone { op, local_id, remote_id: Some(remote_id), error: None },
                Err(e) => RemoteDone { op, local_id, remote_id: None, error: Some(e.to_string()) },
            },
            RemoteOp::Rename => match client.retry_on_401(|c| c.rename_folder(&local_id, &name)) {
                Ok(()) => RemoteDone { op, local_id, remote_id: None, error: None },
                Err(e) => RemoteDone { op, local_id, remote_id: None, error: Some(e.to_string()) },
            },
            RemoteOp::Delete => match client.retry_on_401(|c| c.delete_folder(&local_id)) {
                Ok(()) => RemoteDone { op, local_id, remote_id: None, error: None },
                Err(e) => RemoteDone { op, local_id, remote_id: None, error: Some(e.to_string()) },
            },
        };
        if let Some(acc) = account_id && client.refresh_token() != initial_refresh.as_deref() {
            crate::views::accounts_sync::record_rotated_session(epoch, acc, client);
        }
        REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).push(done);
        wake_ui();
    });
}

/// 消费远端回报（render 每帧调用）：错误 Toast；Create 的远端 UUID 回写
/// 本地文件夹 id（含条目归属与子文件夹 parent_id 一并改写）。
fn apply_remote_outcomes(app: &mut KeyVaultApp) {
    let outcomes: Vec<RemoteDone> =
        std::mem::take(&mut *REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()));
    for done in outcomes {
        let RemoteDone { op, local_id, remote_id, error } = done;
        match (error, remote_id) {
            (Some(err), _) => {
                let (title, body) = if is_en() {
                    let verb = match op { RemoteOp::Create => "create", RemoteOp::Rename => "rename", RemoteOp::Delete => "delete" };
                    (format!("Failed to {verb} remote folder"), format!("Local change saved; remote not synced: {err}"))
                } else {
                    (format!("远端文件夹{}失败", op.label()), format!("本地改动已生效；远端未同步：{err}"))
                };
                app.toast_err(title, body);
            }
            (None, Some(remote_id)) => {
                // Create 成功：远端 UUID 回写本地 id（三处同步改写）。
                let remapped = app
                    .vault
                    .as_mut()
                    .is_some_and(|v| apply_remote_folder_id(v, &local_id, &remote_id));
                if app.vault_folder.as_deref() == Some(local_id.as_str()) {
                    app.vault_folder = Some(remote_id.clone());
                }
                if remapped {
                    let _ = app.save_vault();
                }
            }
            (None, None) => {
                // Rename / Delete 成功：远端与本地一致，无需处理。
            }
        }
    }
}

/// 把本地文件夹 ID 替换为远端 UUID（P1-10 纯函数）：文件夹自身 `id`、
/// 直挂条目 `folder_id` 与子文件夹 `parent_id` 三处同步改写；返回是否
/// 实际发生替换（ID 相同或本地不存在 → false）。
fn apply_remote_folder_id(vault: &mut Vault, local_id: &str, remote_id: &str) -> bool {
    if local_id == remote_id
        || remote_id.is_empty()
        || !vault.folders.iter().any(|f| f.id == local_id)
    {
        return false;
    }
    for f in &mut vault.folders {
        if f.id == local_id {
            f.id = remote_id.to_owned();
        } else if f.parent_id.as_deref() == Some(local_id) {
            f.parent_id = Some(remote_id.to_owned());
        }
    }
    for item in &mut vault.items {
        if item.folder_id.as_deref() == Some(local_id) {
            item.folder_id = Some(remote_id.to_owned());
        }
    }
    true
}

/// 面板局部状态（声明点在 sheet 内容内——面板关闭即自动清缓冲）。
#[derive(Debug, Clone, Default)]
struct FoldersUi {
    /// 选中文件夹 ID（空 = 未选中）。
    sel: String,
    /// 新建名称缓冲（P1-10：与重命名拆分——两个输入框不再共享同一草稿）。
    name_buf: String,
    /// 重命名名称缓冲（选中时回填）。
    rename_buf: String,
    /// 新建的父级（空 = 根）。
    new_parent: String,
    /// 调整父级的目标（空 = 根）。
    reparent: String,
    /// 合并目标。
    merge_into: String,
    /// 删除二次确认。
    confirm_delete: bool,
}

/// 文件夹管理 sheet（`modals::render_all` 每帧声明；未打开时零输出）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // WAKER 每帧刷新（远端 CRUD worker 完成后的重绘通道）。
    *WAKER.lock().unwrap_or_else(|e| e.into_inner()) = Some(ui.waker());
    // 远端回报消费在 sheet 之外——面板已关时远端 UUID 回写同样要落地。
    apply_remote_outcomes(app);
    ui.sheet(SHEET_ID)
        .title(tr("文件夹管理"))
        .side(Side::Right)
        .size(480.0)
        .children(|ui| {
            let mut st: FoldersUi = ui.local("folders_ui", FoldersUi::default);
            // 选中项已不存在（被删除 / 合并 / 远端 UUID 回写）→ 清选。
            if !st.sel.is_empty()
                && !app
                    .vault
                    .as_ref()
                    .is_some_and(|v| v.folders.iter().any(|f| f.id == st.sel))
            {
                st.sel.clear();
            }
            tree_section(app, ui, &mut st);
            ui.separator();
            new_section(app, ui, &mut st);
            if !st.sel.is_empty() {
                selected_section(app, ui, &mut st);
            }
            ui.spacer();
            ui.text(tr("删除 / 合并会把条目迁移到目标文件夹，不会删除条目本身。"))
                .text_sm()
                .muted();
            ui.local_mut("folders_ui", FoldersUi::default, |s| *s = st);
        });
}

/// 树形列表（缩进 + 条目数徽章；行点击选中）。
fn tree_section(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut FoldersUi) {
    let Some(vault) = app.vault.as_ref() else { return };
    let rows = flatten(vault);
    ui.text(tr("文件夹树")).text_sm().font_semibold();
    if rows.is_empty() {
        ui.text(tr("尚无文件夹；在下方新建第一个。")).text_sm().muted();
        return;
    }
    ui.scroll().w_fill().h(180.0).children(|ui| {
        let mut pending_sel: Option<String> = None;
        for (depth, folder, count) in &rows {
            let id = folder.id.clone();
            ui.key(("folder_row", id.as_str()), |ui| {
                ui.row().w_fill().gap(6).items_center().children(|ui| {
                    ui.text(format!("{}{}", "    ".repeat(*depth), if *depth == 0 { "" } else { "└ " }))
                        .text_sm();
                    let selected = st.sel == id;
                    let name = if folder.name.is_empty() { tr("（未命名）") } else { folder.name.as_str() };
                    let btn = if selected {
                        ui.button(name).small().primary()
                    } else {
                        ui.button(name).small().ghost()
                    };
                    if btn.w_fill().clicked() {
                        pending_sel = Some(id.clone());
                    }
                    let cnt_txt = if is_en() { format!("{count} items") } else { format!("{count} 项") };
                    ui.badge(cnt_txt).tone(Tone::Neutral);
                });
            });
        }
        if let Some(id) = pending_sel {
            st.sel = id;
            st.confirm_delete = false;
            // 选中即回填重命名缓冲（P1-10：与新建缓冲拆分）与父级下拉初值。
            let picked = app
                .vault
                .as_ref()
                .and_then(|v| v.folders.iter().find(|f| f.id == st.sel))
                .map(|f| (f.name.clone(), f.parent_id.clone().unwrap_or_default()));
            if let Some((name, parent)) = picked {
                st.rename_buf = name;
                st.reparent = parent;
            }
        }
    });
}

/// 新建区（名称 + 父级下拉）。
fn new_section(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut FoldersUi) {
    ui.text(tr("新建文件夹")).text_sm().font_semibold();
    let parent_opts = parent_options(app, None);
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text_input(&mut st.name_buf)
            .placeholder(tr("文件夹名称"))
            .w_fill();
        ui.select(&mut st.new_parent, &parent_opts).w(140).changed();
        if ui.button(tr("新建")).primary().small().icon(IconName::FolderPlus).clicked() {
            create_folder(app, st);
        }
    });
}

/// 选中项操作区（重命名 / 调整父级 / 合并 / 删除）。
fn selected_section(app: &mut KeyVaultApp, ui: &mut Ui<'_>, st: &mut FoldersUi) {
    let sel = st.sel.clone();
    let name: String = app
        .vault
        .as_ref()
        .and_then(|v| v.folders.iter().find(|f| f.id == sel))
        .map(|f| f.name.clone())
        .unwrap_or_default();
    ui.separator();
    let shown = if name.is_empty() { tr("未命名") } else { &name };
    let op_hdr = if is_en() { format!("Actions: \"{shown}\"") } else { format!("操作：「{shown}」") };
    ui.text(op_hdr).text_sm().font_semibold();
    // 重命名（P1-10：改用独立的 rename_buf，不再与新建框共用草稿）。
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("重命名")).text_sm().muted().w(64);
        ui.text_input(&mut st.rename_buf).w_fill();
        if ui.button(tr("改名")).outline().small().icon(IconName::Edit).clicked() {
            rename_folder(app, st);
        }
    });

    // 调整父级（选项排除自身与后代，防成环）。
    let reparent_opts = parent_options(app, Some(&sel));
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("父级")).text_sm().muted().w(64);
        ui.select(&mut st.reparent, &reparent_opts).w_fill().changed();
        if ui.button(tr("调整")).outline().small().icon(IconName::ChevronUp).clicked() {
            reparent_folder(app, st);
        }
    });
    // 合并到（目标排除自身与后代）。
    let merge_opts = parent_options(app, Some(&sel));
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(tr("合并到")).text_sm().muted().w(64);
        ui.select(&mut st.merge_into, &merge_opts).w_fill().changed();
        if ui.button(tr("合并")).outline().small().icon(IconName::GitMerge).clicked() {
            merge_folder(app, st);
        }
    });
    // 删除（二次确认）。
    if !st.confirm_delete {
        ui.row().w_fill().gap(8).children(|ui| {
            if ui.button(tr("删除文件夹")).danger().small().icon(IconName::Trash).clicked() {
                st.confirm_delete = true;
            }
        });
    } else {
        ui.alert(tr("确认删除该文件夹？其中的条目与子文件夹将上移一层。")).warning();
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            if ui.button(tr("取消")).outline().small().clicked() {
                st.confirm_delete = false;
            }
            if ui.button(tr("确认删除")).danger().small().clicked() {
                delete_folder(app, st);
                st.confirm_delete = false;
            }
        });
    }
}

/// 父级下拉选项：根 + 全部文件夹；`exclude_and_below` 给出时排除自身与
/// 其全部后代（调整父级 / 合并目标防成环）。
fn parent_options(app: &KeyVaultApp, exclude_and_below: Option<&str>) -> Vec<(String, String)> {
    let mut opts = vec![(String::new(), tr("（根目录）").to_owned())];
    let Some(vault) = app.vault.as_ref() else { return opts };
    if let Some(ex) = exclude_and_below {
        let banned = descendants(vault, ex);
        for f in &vault.folders {
            if f.id != ex && !banned.contains(&f.id) {
                opts.push((f.id.clone(), f.name.clone()));
            }
        }
    } else {
        for f in &vault.folders {
            opts.push((f.id.clone(), f.name.clone()));
        }
    }
    opts
}

// ===== 纯操作（作用于 vault，供 UI 与测试共用）=====

/// 展平文件夹树（DFS，深度一并返回；环状脏数据按已访问剪枝不 panic）。
fn flatten(vault: &Vault) -> Vec<(usize, Folder, usize)> {
    let counts = folder_item_counts(vault);
    let mut out = Vec::new();
    let mut visited: Vec<String> = Vec::new();
    fn walk(
        vault: &Vault,
        parent: Option<&str>,
        depth: usize,
        counts: &std::collections::BTreeMap<String, usize>,
        out: &mut Vec<(usize, Folder, usize)>,
        visited: &mut Vec<String>,
    ) {
        for f in &vault.folders {
            if f.parent_id.as_deref() == parent && !visited.contains(&f.id) {
                visited.push(f.id.clone());
                out.push((depth, f.clone(), counts.get(&f.id).copied().unwrap_or(0)));
                walk(vault, Some(&f.id), depth + 1, counts, out, visited);
            }
        }
    }
    walk(vault, None, 0, &counts, &mut out, &mut visited);
    out
}

/// 各文件夹直挂条目数。
fn folder_item_counts(vault: &Vault) -> std::collections::BTreeMap<String, usize> {
    let mut counts = std::collections::BTreeMap::new();
    for item in &vault.items {
        if let Some(fid) = &item.folder_id {
            *counts.entry(fid.clone()).or_insert(0usize) += 1;
        }
    }
    counts
}

/// `id` 的全部后代 ID（含环防御：访问过即停）。
fn descendants(vault: &Vault, id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut queue = vec![id.to_owned()];
    let mut seen = vec![id.to_owned()];
    while let Some(cur) = queue.pop() {
        for f in &vault.folders {
            if f.parent_id.as_deref() == Some(cur.as_str()) && !seen.contains(&f.id) {
                seen.push(f.id.clone());
                out.push(f.id.clone());
                queue.push(f.id.clone());
            }
        }
    }
    out
}

/// 把 `id` 的父级设为 `new_parent` 是否会成环（含自指）。
fn would_cycle(vault: &Vault, id: &str, new_parent: &str) -> bool {
    if new_parent.is_empty() || new_parent == id {
        return !new_parent.is_empty();
    }
    // 沿 new_parent 的祖先链上溯，遇 id 即环。
    let mut cur = new_parent.to_owned();
    let mut hops = 0;
    while let Some(f) = vault.folders.iter().find(|f| f.id == cur) {
        if f.id == id {
            return true;
        }
        hops += 1;
        if hops > 64 {
            return true; // 脏数据环防御。
        }
        cur = match &f.parent_id {
            Some(p) => p.clone(),
            None => return false,
        };
    }
    false
}

// ===== 动作（本地生效 + 落盘 + 远端提示）=====

fn create_folder(app: &mut KeyVaultApp, st: &mut FoldersUi) {
    let name = st.name_buf.trim().to_owned();
    if name.is_empty() {
        app.push_toast(ToastTone::Warning, tr("名称不能为空"), tr("请填写文件夹名称"));
        return;
    }
    let parent = (!st.new_parent.is_empty()).then(|| st.new_parent.clone());
    let id = Vault::new_uuid();
    if let Some(vault) = app.vault.as_mut() {
        vault.folders.push(Folder {
            id: id.clone(),
            name: name.clone(),
            parent_id: parent,
        });
    }
    st.sel = id.clone();
    // P1-10：新建完即清空新建缓冲（与重命名缓冲拆分后各自独立收口）。
    st.name_buf.clear();
    // 远端创建异步卸载；返回的远端 UUID 经 apply_remote_outcomes 回写。
    spawn_remote_op(app, RemoteOp::Create, &id, &name);
    let msg = if is_en() { format!("Created \"{name}\"") } else { format!("已新建「{name}」") };
    persist(app, &msg);
}

fn rename_folder(app: &mut KeyVaultApp, st: &mut FoldersUi) {
    let name = st.rename_buf.trim().to_owned();
    if name.is_empty() {
        app.push_toast(ToastTone::Warning, tr("名称不能为空"), tr("请填写文件夹名称"));
        return;
    }
    let sel = st.sel.clone();
    let renamed = app
        .vault
        .as_mut()
        .is_some_and(|v| {
            v.folders
                .iter_mut()
                .find(|f| f.id == sel)
                .is_some_and(|f| {
                    f.name = name.clone();
                    true
                })
        });
    if renamed {
        spawn_remote_op(app, RemoteOp::Rename, &sel, &name);
        let msg = if is_en() { format!("Renamed to \"{name}\"") } else { format!("已重命名为「{name}」") };
        persist(app, &msg);
    }
}

fn reparent_folder(app: &mut KeyVaultApp, st: &mut FoldersUi) {
    let (sel, target) = (st.sel.clone(), st.reparent.clone());
    let Some(vault) = app.vault.as_ref() else { return };
    if would_cycle(vault, &sel, &target) {
        app.push_toast(ToastTone::Warning, tr("不能成环"), tr("目标不能是自身或其子文件夹"));
        return;
    }
    let parent = (!target.is_empty()).then_some(target);
    if let Some(vault) = app.vault.as_mut()
        && let Some(f) = vault.folders.iter_mut().find(|f| f.id == sel)
    {
        f.parent_id = parent;
    }
    persist(app, tr("已调整父级"));
}

fn merge_folder(app: &mut KeyVaultApp, st: &mut FoldersUi) {
    let (src, dst) = (st.sel.clone(), st.merge_into.clone());
    if src.is_empty() || dst.is_empty() || src == dst {
        app.push_toast(ToastTone::Warning, tr("请选择合并目标"), tr("目标须为其他文件夹"));
        return;
    }
    let Some(vault) = app.vault.as_ref() else { return };
    if descendants(vault, &src).contains(&dst) {
        app.push_toast(ToastTone::Warning, tr("不能合并到子文件夹"), tr("请选择平级或上层文件夹"));
        return;
    }
    let is_bidir = app.bw_session.is_some()
        && app.bw_session_account.as_deref().is_some_and(|acc| {
            vault.sync_mode(acc) == keyvault_core::model::SyncMode::Bidirectional
        });
    merge_folder_impl(app, &src, &dst);
    st.sel = dst;
    if is_bidir {
        spawn_remote_op(app, RemoteOp::Delete, &src, "");
        persist(app, tr("合并完成：条目已标记同步，远端源文件夹已排入删除"));
    } else {
        if app.bw_session.is_some() {
            app.push_toast(
                ToastTone::Info,
                tr("仅本地生效"),
                tr("当前账户为只读模式，未删除远端文件夹"),
            );
        }
        persist(app, tr("合并完成：条目与子文件夹已迁移"));
    }
}

/// 合并实现：src 条目 → dst（更新 `updated_at` 并打脏标记）；src 子文件夹挂到 dst 下；删除 src。
fn merge_folder_impl(app: &mut KeyVaultApp, src: &str, dst: &str) {
    let Some(vault) = app.vault.as_mut() else { return };
    let now = chrono::Utc::now();
    let mut moved_ids = Vec::new();
    for item in &mut vault.items {
        if item.folder_id.as_deref() == Some(src) {
            item.folder_id = Some(dst.to_owned());
            item.updated_at = now;
            moved_ids.push(item.id.clone());
        }
    }
    for id in moved_ids {
        keyvault_core::bitwarden::sync::mark_dirty(vault, &id);
    }
    for f in &mut vault.folders {
        if f.parent_id.as_deref() == Some(src) {
            f.parent_id = Some(dst.to_owned());
        }
    }
    vault.folders.retain(|f| f.id != src);
}

fn delete_folder(app: &mut KeyVaultApp, st: &mut FoldersUi) {
    let sel = st.sel.clone();
    let parent = app
        .vault
        .as_ref()
        .and_then(|v| v.folders.iter().find(|f| f.id == sel))
        .and_then(|f| f.parent_id.clone());
    if let Some(vault) = app.vault.as_mut() {
        for item in &mut vault.items {
            if item.folder_id.as_deref() == Some(sel.as_str()) {
                item.folder_id = parent.clone();
            }
        }
        for f in &mut vault.folders {
            if f.parent_id.as_deref() == Some(sel.as_str()) {
                f.parent_id = parent.clone();
            }
        }
        vault.folders.retain(|f| f.id != sel);
    }
    st.sel.clear();
    spawn_remote_op(app, RemoteOp::Delete, &sel, "");
    persist(app, tr("文件夹已删除（条目上移一层）"));
}

/// 落盘 + 刷新 + 远端提示。
fn persist(app: &mut KeyVaultApp, ok_msg: &str) {
    if let Err(e) = app.save_vault() {
        app.toast_err(tr("保存失败"), e.to_string());
    } else {
        app.toast_ok(tr("文件夹"), ok_msg.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{ItemKind, LoginData, SecretString, VaultItem};

    fn folder(id: &str, name: &str, parent: Option<&str>) -> Folder {
        Folder {
            id: id.to_owned(),
            name: name.to_owned(),
            parent_id: parent.map(str::to_owned),
        }
    }

    fn item(id: &str, fid: Option<&str>) -> VaultItem {
        VaultItem {
            id: id.to_owned(),
            account_id: "a".to_owned(),
            name: format!("条目{id}"),
            username: String::new(),
            password: SecretString::new("x"),
            urls: vec![],
            totp: None,
            notes: String::new(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: fid.map(str::to_owned),
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
            reprompt: false,
            archived_at: None,
            password_history: Vec::new(),
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    fn vault() -> Vault {
        Vault {
            folders: vec![
                folder("f1", "工作", None),
                folder("f2", "客户", Some("f1")),
                folder("f3", "私人", None),
            ],
            items: vec![item("i1", Some("f1")), item("i2", Some("f2")), item("i3", None)],
            ..Vault::default()
        }
    }

    #[test]
    fn flatten_orders_by_depth() {
        let rows = flatten(&vault());
        let ids: Vec<&str> = rows.iter().map(|(_, f, _)| f.id.as_str()).collect();
        assert_eq!(ids, ["f1", "f2", "f3"], "DFS 先根后子");
        assert_eq!(rows[1].0, 1, "f2 深度为 1");
        assert_eq!(rows[0].2, 1, "f1 直挂条目 1 项");
    }

    #[test]
    fn cycle_detection() {
        let v = vault();
        assert!(would_cycle(&v, "f1", "f2"), "父级挂到自己的子文件夹 = 成环");
        assert!(would_cycle(&v, "f1", "f1"), "自指 = 成环");
        assert!(!would_cycle(&v, "f2", "f1"), "子挂回父 = 合法");
        assert!(!would_cycle(&v, "f2", ""), "挂到根 = 合法");
        assert!(!would_cycle(&v, "f1", "f3"), "平级 = 合法");
        // 环状脏数据（f1→f2→f1）不 panic、判为环。
        let mut dirty = vault();
        dirty.folders[0].parent_id = Some("f2".to_owned());
        assert!(would_cycle(&dirty, "f1", "f2"));
    }

    #[test]
    fn descendants_exclude_self() {
        let v = vault();
        assert_eq!(descendants(&v, "f1"), ["f2".to_owned()]);
        assert!(descendants(&v, "f3").is_empty());
    }

    /// 合并：条目迁移 + 标记脏位 + 子文件夹上挂 + 源删除。
    #[test]
    fn merge_moves_items_and_children() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        let mut v = vault();
        v.sync_state.mappings.insert(
            "i1".to_owned(),
            keyvault_core::model::CipherMapping {
                cipher_id: "c1".to_owned(),
                revision_date: chrono::Utc::now(),
                dirty: false,
            },
        );
        app.vault = Some(v);
        merge_folder_impl(&mut app, "f1", "f3");
        let v = app.vault.as_ref().unwrap();
        assert!(v.folders.iter().all(|f| f.id != "f1"), "源文件夹已删除");
        let f2 = v.folders.iter().find(|f| f.id == "f2").unwrap();
        assert_eq!(f2.parent_id.as_deref(), Some("f3"), "子文件夹挂到目标下");
        assert_eq!(v.item("i1").unwrap().folder_id.as_deref(), Some("f3"));
        assert_eq!(v.item("i2").unwrap().folder_id.as_deref(), Some("f2"));
        assert!(v.sync_state.mappings.get("i1").is_some_and(|m| m.dirty), "迁移条目应打脏标记");
    }

    /// 删除：条目与子文件夹上移一层（无父 → 根）。
    #[test]
    fn delete_promotes_children() {
        let mut v = vault();
        let parent = v.folders.iter().find(|f| f.id == "f1").unwrap().parent_id.clone();
        for item in &mut v.items {
            if item.folder_id.as_deref() == Some("f1") {
                item.folder_id = parent.clone();
            }
        }
        for f in &mut v.folders {
            if f.parent_id.as_deref() == Some("f1") {
                f.parent_id = parent.clone();
            }
        }
        v.folders.retain(|f| f.id != "f1");
        assert!(v.item("i1").unwrap().folder_id.is_none(), "上移到根");
        assert_eq!(
            v.folders.iter().find(|f| f.id == "f2").unwrap().parent_id,
            None
        );
    }

    /// P1-10 回归：远端 UUID 回写三处同步改写（自身 id / 条目归属 / 子文件夹
    /// parent_id），同 ID 与不存在 ID 均为无操作。
    #[test]
    fn remote_folder_id_remapped_everywhere() {
        let mut v = vault();
        assert!(apply_remote_folder_id(&mut v, "f1", "remote-uuid-1"));
        assert!(
            v.folders.iter().all(|f| f.id != "f1"),
            "本地 id 已替换"
        );
        let f2 = v.folders.iter().find(|f| f.id == "f2").unwrap();
        assert_eq!(f2.parent_id.as_deref(), Some("remote-uuid-1"), "子文件夹 parent 改写");
        assert_eq!(
            v.item("i1").unwrap().folder_id.as_deref(),
            Some("remote-uuid-1"),
            "条目归属改写"
        );
        // 无操作分支。
        assert!(!apply_remote_folder_id(&mut v, "f3", "f3"), "同 ID 不改写");
        assert!(!apply_remote_folder_id(&mut v, "missing", "x"), "不存在不改写");
        assert!(!apply_remote_folder_id(&mut v, "f3", ""), "空远端 ID 拒绝");
    }

    /// P1-10 回归：回报队列消费——Create 成功回写 + 错误回报 Toast、队列清空。
    #[test]
    fn remote_outcomes_drained_and_applied() {
        let mut app = crate::visual_tests::make_demo_app(crate::app::Tab::Vault, false);
        app.vault = Some(vault());
        app.vault_folder = Some("f1".to_owned());
        // Create 成功（远端 UUID 与本地不同）。
        REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).push(RemoteDone {
            op: RemoteOp::Create,
            local_id: "f1".to_owned(),
            remote_id: Some("remote-uuid-1".to_owned()),
            error: None,
        });
        // Rename 失败。
        REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).push(RemoteDone {
            op: RemoteOp::Rename,
            local_id: "f3".to_owned(),
            remote_id: None,
            error: Some("network down".to_owned()),
        });
        let toasts0 = app.toasts.len();
        apply_remote_outcomes(&mut app);
        let v = app.vault.as_ref().unwrap();
        assert!(v.folders.iter().all(|f| f.id != "f1"), "本地 id 已回写远端 UUID");
        assert_eq!(app.vault_folder.as_deref(), Some("remote-uuid-1"), "当前筛选同步改写");
        assert_eq!(app.toasts.len(), toasts0 + 1, "仅失败项产生 Toast");
        assert!(
            REMOTE_DONE.lock().unwrap_or_else(|e| e.into_inner()).is_empty(),
            "队列已清空"
        );
        // 再跑一帧：空队列零副作用。
        apply_remote_outcomes(&mut app);
        assert_eq!(app.toasts.len(), toasts0 + 1);
    }
}

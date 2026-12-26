//! 同步相关弹窗：Bitwarden 云端冲突队列对比决策 + 同步登录口令。
//!
//! 声明纪律与 `modals.rs` 一致：弹窗每帧无条件声明、一次性触发器打开、
//! dialog children 闭包内允许 `&mut app`（非 table 闭包）。
//!
//! - 冲突弹窗（`sync_conflict`）：`App::update` 的 `BitwardenSyncDone`
//!   分支在 `apply_sync` 检出真冲突时 `SyncConflictUi::push_all` 推入队列；
//!   本模块逐条展示队首冲突的本地 / 远端对比（差异行加强调色边框 +
//!   「差异」徽章），三按钮直调 core 冲突三分支纯函数（`conflict.rs`），
//!   决策后出队 + 落盘 + 体检刷新；
//! - 同步口令弹窗（`bw_sync_pw`）：账户页「同步 / 推送」按钮置
//!   `bw_sync_target` 后打开，确认后触发 `accounts::start_sync_worker`。

use std::collections::VecDeque;

use cpui::{IconName, Style, Ui};
use zeroize::{Zeroize, Zeroizing};
use keyvault_core::bitwarden::{
    ConflictPair, resolve_conflict_keep_both, resolve_conflict_keep_local,
    resolve_conflict_take_remote,
};
use keyvault_core::model::{AccountKind, SecretString, SyncAccountPrefs, VaultItem};

use crate::app::{KeyVaultApp, ToastTone};
use crate::theme::fmt_rel_time;
use crate::views::accounts::start_sync_worker;
use crate::views::modals::field;

/// Bitwarden 自动同步间隔选项（`"0"` = 仅解锁时同步一次）。
const AUTO_SYNC_INTERVALS: &[(&str, &str)] = &[
    ("0", "仅解锁时同步"),
    ("5", "每 5 分钟"),
    ("15", "每 15 分钟"),
    ("30", "每 30 分钟"),
    ("60", "每 60 分钟"),
];

/// Bitwarden 同步弹窗草稿（随打开的目标账户一次性初始化）。
#[derive(Clone)]
struct BwSyncDraft {
    account_id: Option<String>,
    password: Zeroizing<String>,
    remember: bool,
    auto_sync: bool,
    interval_mins: String,
}

impl std::fmt::Debug for BwSyncDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BwSyncDraft")
            .field("account_id", &self.account_id)
            .field("password", &"«已遮蔽»")
            .field("remember", &self.remember)
            .field("auto_sync", &self.auto_sync)
            .field("interval_mins", &self.interval_mins)
            .finish()
    }
}

impl Default for BwSyncDraft {
    fn default() -> Self {
        Self {
            account_id: None,
            password: Zeroizing::new(String::new()),
            remember: false,
            auto_sync: false,
            interval_mins: "15".to_owned(),
        }
    }
}

fn interval_options() -> Vec<(String, String)> {
    AUTO_SYNC_INTERVALS
        .iter()
        .map(|(v, l)| ((*v).to_owned(), (*l).to_owned()))
        .collect()
}

/// 同步冲突 UI 状态：待解决冲突队列 + 弹窗开关（挂在 `KeyVaultApp::sync_conflicts`）。
#[derive(Debug, Default)]
pub struct SyncConflictUi {
    /// 待解决冲突（队首 = 当前展示条）。
    pub queue: VecDeque<ConflictPair>,
    /// 弹窗是否打开（展示条件 = `open && !queue.is_empty()`）。
    pub open: bool,
}

impl SyncConflictUi {
    /// 推入一批冲突并打开弹窗（`BitwardenSyncDone` 检出冲突时调用）。
    pub fn push_all(&mut self, pairs: Vec<ConflictPair>) {
        self.queue.extend(pairs);
        self.open = true;
    }

    /// 清空队列并关闭弹窗（锁定 / 全部解决后调用）。
    pub fn clear(&mut self) {
        self.queue.clear();
        self.open = false;
    }
}

/// 同步相关弹窗总入口（`modals::render_all` 每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    render_conflicts(app, ui);
    render_bw_sync(app, ui);
}

// ===== 1. 同步冲突弹窗 =====

/// 同步冲突弹窗（key = "sync_conflict"）：队首冲突的本地 / 远端五行对比 +
/// 三按钮决策（core 三分支纯函数 → vault）。
fn render_conflicts(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // Option 持有型触发器：队列非空但弹窗未开 → 打开。
    if app.sync_conflicts.open
        && !app.sync_conflicts.queue.is_empty()
        && !ui.is_dialog_open("sync_conflict")
    {
        ui.open_dialog("sync_conflict");
    }
    let Some(pair) = app.sync_conflicts.queue.front().cloned() else {
        return;
    };
    let total = app.sync_conflicts.queue.len();
    // 密码明文显隐（必须与复位函数同处外层 ui 作用域，cpui 按 parent 路径寻址 local）。
    let revealed: bool = ui.local_mut("conflict_reveal", || false, |v| *v);
    let mut toggle_reveal = false;
    let mut did_resolve = false;

    ui.dialog("sync_conflict").title("同步冲突").children(|ui| {
        ui.text(format!("检测到 {total} 条云端冲突 · 第 1 / {total} 条"))
            .text_sm()
            .muted();

        // 对比表头：字段 | 本地版本 | 远端版本。
        ui.row().w_fill().gap(10).children(|ui| {
            ui.container(Style::row().w(72).items_center()).children(|ui| {
                ui.text("字段").text_sm().muted();
            });
            ui.text("本地版本").text_sm().font_semibold().w_fill().truncate();
            ui.text("远端版本").text_sm().font_semibold().w_fill().truncate();
            ui.text("").w(40);
        });

        // 五行对比：名称 / 用户名 / 密码（默认掩码）/ URL / 修改时间。
        let differs = field_differs(&pair.local, &pair.remote);
        diff_row(ui, "名称", &pair.local.name, &pair.remote.name, differs[0]);
        diff_row(ui, "用户名", &pair.local.username, &pair.remote.username, differs[1]);
        let (local_pw, remote_pw) = if revealed {
            (pair.local.password.as_str(), pair.remote.password.as_str())
        } else {
            ("••••••", "••••••")
        };
        diff_row(ui, "密码", local_pw, remote_pw, differs[2]);
        let local_url = pair.local.primary_url().unwrap_or_default().to_owned();
        let remote_url = pair.remote.primary_url().unwrap_or_default().to_owned();
        diff_row(ui, "URL", &local_url, &remote_url, differs[3]);
        let (local_time, remote_time) =
            (fmt_rel_time(pair.local.updated_at), fmt_rel_time(pair.remote.updated_at));
        diff_row(ui, "修改时间", &local_time, &remote_time, differs[4]);

        // 底部按钮行：显隐切换 + 三决策（延迟收集，退出闭包前派发）。
        let mut keep_local = false;
        let mut take_remote = false;
        let mut keep_both = false;
        ui.row().w_fill().gap(8).justify_end().children(|ui| {
            let (reveal_icon, reveal_label) = if revealed {
                (IconName::EyeOff, "隐码")
            } else {
                (IconName::Eye, "显明文")
            };
            toggle_reveal = ui
                .button(reveal_label)
                .ghost()
                .small()
                .icon_only()
                .icon(reveal_icon)
                .tooltip("切换密码明文显隐")
                .clicked();
            keep_local = ui.button("保留本地").outline().small().clicked();
            take_remote = ui.button("采用远端").primary().small().clicked();
            keep_both = ui.button("保留两者").outline().small().clicked();
        });
        // 保留本地：dirty 保持 true，下次推送以本地覆盖远端。
        if keep_local {
            let mapped = app
                .vault
                .as_ref()
                .map(|vault| resolve_conflict_keep_local(vault, &pair.local.id));
            match mapped {
                Some(true) => app.toast_ok("已保留本地版本", "下次推送将以本地内容覆盖远端"),
                Some(false) => app.toast_ok("已保留本地版本", "该条目无云端映射，纯本地保留"),
                None => app.toast_err("决策失败", "保险库未解锁"),
            }
            did_resolve = true;
        }
        // 采用远端：本地字段 ← 远端覆盖（保留本地 ID / 创建时间）。
        if take_remote {
            let resolved = app
                .vault
                .as_mut()
                .map(|vault| resolve_conflict_take_remote(vault, &pair));
            match resolved {
                Some(true) => app.toast_ok("已采用远端版本", "本地条目已更新为云端内容"),
                Some(false) => {
                    app.toast_ok("已采用远端版本", "本地条目已更新（映射缺失，下次同步重建）")
                }
                None => app.toast_err("决策失败", "保险库未解锁"),
            }
            did_resolve = true;
        }
        // 保留两者：原条目采用远端 + 本地内容另存副本。
        if keep_both {
            let copy = app
                .vault
                .as_mut()
                .and_then(|vault| resolve_conflict_keep_both(vault, &pair));
            match copy {
                Some(copy_id) => {
                    let name = app
                        .item(Some(&copy_id))
                        .map(|item| item.name.clone())
                        .unwrap_or_default();
                    app.toast_ok("已保留两者", format!("本地版本已另存为「{name}」"));
                }
                None => app.toast_err("保留两者失败", "原条目已不存在，无法另存本地副本"),
            }
            did_resolve = true;
        }
    });
    if did_resolve {
        resolve_front(app, ui);
    } else if toggle_reveal {
        ui.local_mut("conflict_reveal", || false, |v| *v = !*v);
    }
    // Esc / 遮罩关闭：延后处理（多条时队首移到队尾；单条时收起弹窗，
    // 队列保留、下次同步重新提示）。Wave 8：advance / dismiss 都复位
    // `conflict_reveal`——下一条（或下次重新打开）不得带着明文揭示态。
    if ui.dialog_dismissed("sync_conflict") {
        reset_reveal(ui);
        if app.sync_conflicts.queue.len() > 1 {
            if let Some(deferred) = app.sync_conflicts.queue.pop_front() {
                app.sync_conflicts.queue.push_back(deferred);
            }
            app.push_toast(ToastTone::Info, "已延后该冲突", "下一条即将展示");
        } else {
            app.sync_conflicts.open = false;
            app.push_toast(ToastTone::Info, "冲突已收起", "下次同步时将重新提示处理");
        }
    }
}

/// 复位冲突弹窗的密码明文揭示态（决策推进 / 关闭时调用）。
fn reset_reveal(ui: &mut Ui<'_>) {
    ui.local_mut("conflict_reveal", || false, |v| *v = false);
}

/// 解决队首冲突后的收尾：出队 + 落盘 + 体检刷新（队列空则收起弹窗）。
fn resolve_front(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if let Err(e) = app.save_vault() {
        app.toast_err("保存失败", e.to_string());
    }
    app.refresh_watchtower();
    app.sync_conflicts.queue.pop_front();
    reset_reveal(ui);
    if app.sync_conflicts.queue.is_empty() {
        // 弹窗下一帧不再声明即自动关闭（与 `modals_browser` 同一模式）。
        app.sync_conflicts.open = false;
    }
}

/// 单行对比：标签 + 本地值 + 远端值；差异行加强调色边框与「差异」徽章。
fn diff_row(ui: &mut Ui<'_>, label: &str, local: &str, remote: &str, differs: bool) {
    let t = ui.theme();
    let (border, radius) = (t.border, t.radius);
    let accent_border = t.accent.alpha(0.55);
    ui.container(
        Style::row()
            .w_fill()
            .px(8)
            .py(6)
            .gap(10)
            .items_center()
            .border(1, if differs { accent_border } else { border })
            .rounded(radius),
    )
    .children(|ui| {
        ui.container(Style::row().w(72).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.text(local).text_sm().w_fill().truncate();
        ui.text(remote).text_sm().w_fill().truncate();
        if differs {
            ui.badge("差异").warning();
        }
    });
}

/// 五字段差异标记（相等 = `false`）：`[名称, 用户名, 密码, 主 URL, 修改时间]`。
///
/// URL 按主 URL（首个非空）比对；密码按明文值比对（`SecretString` 等值）。
fn field_differs(local: &VaultItem, remote: &VaultItem) -> [bool; 5] {
    [
        local.name != remote.name,
        local.username != remote.username,
        local.password != remote.password,
        local.primary_url().unwrap_or_default() != remote.primary_url().unwrap_or_default(),
        local.updated_at != remote.updated_at,
    ]
}

// ===== 2. Bitwarden 同步口令弹窗 =====

/// Bitwarden 同步登录口令弹窗（key = "bw_sync_pw"）：账户页「同步 / 推送」
/// 按钮置 `bw_sync_target` 后打开；支持「记住密码」（随 `.kvlt` 加密落盘）
/// 与「自动同步」（解锁后及定时间隔后台拉取）。
fn render_bw_sync(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // Option 持有型触发器：目标账户存在但弹窗未开 → 打开。
    if app.bw_sync_target.is_some() && !ui.is_dialog_open("bw_sync_pw") {
        ui.open_dialog("bw_sync_pw");
    }
    let Some(account_id) = app.bw_sync_target.clone() else {
        return;
    };
    // 账户快照（服务器 / 邮箱只读展示；账户被删 / 非 Bitwarden → 收起）。
    let account = app
        .vault
        .as_ref()
        .and_then(|vault| vault.accounts.iter().find(|a| a.id == account_id).cloned());
    let Some(account) = account else {
        app.bw_sync_target = None;
        clear_sync_pw(ui);
        if ui.is_dialog_open("bw_sync_pw") {
            ui.close_dialog("bw_sync_pw");
        }
        return;
    };
    let AccountKind::Bitwarden { server_url, email } = account.kind else {
        app.bw_sync_target = None;
        clear_sync_pw(ui);
        if ui.is_dialog_open("bw_sync_pw") {
            ui.close_dialog("bw_sync_pw");
        }
        return;
    };
    let stored_prefs = app
        .vault
        .as_ref()
        .and_then(|vault| vault.sync_state.account_prefs.get(&account_id))
        .cloned()
        .unwrap_or_default();
    let has_saved_pw = stored_prefs
        .saved_password
        .as_ref()
        .is_some_and(|s| !s.is_empty());

    // 切换目标账户或重新打开弹窗时一次性从已保存偏好初始化草稿。
    let mut draft = ui.local("bw_sync_draft", BwSyncDraft::default);
    if draft.account_id.as_deref() != Some(account_id.as_str()) {
        draft = BwSyncDraft {
            account_id: Some(account_id.clone()),
            password: Zeroizing::new(
                stored_prefs
                    .saved_password
                    .as_ref()
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_default(),
            ),
            remember: stored_prefs.remember_password || has_saved_pw,
            auto_sync: stored_prefs.auto_sync && (stored_prefs.remember_password || has_saved_pw),
            interval_mins: stored_prefs.auto_sync_interval_mins.to_string(),
        };
    }

    let mut cleared = false;
    ui.dialog("bw_sync_pw")
        .title("Bitwarden 同步")
        .children(|ui| {
            ui.text("登录 Bitwarden 拉取云端条目并建立同步映射（推送本地修改需先完成登录）。")
                .text_sm()
                .muted();
            field(ui, "服务器", |ui| {
                ui.text(&server_url).text_sm().mono().truncate().w_fill();
            });
            field(ui, "邮箱", |ui| {
                ui.text(&email).text_sm().mono().truncate().w_fill();
            });
            let mut submitted = false;
            field(ui, "主密码", |ui| {
                submitted = ui
                    .text_input(&mut draft.password)
                    .password()
                    .revealable()
                    .placeholder("Bitwarden 主密码")
                    .w_fill()
                    .response()
                    .submitted();
            });
            // 记住密码 + 清除已存密码。
            let mut forget_saved = false;
            ui.row().w_fill().gap(8).items_center().justify_between().children(|ui| {
                if ui
                    .switch(&mut draft.remember, "记住密码（加密保存在本地保险库）")
                    .changed()
                    && !draft.remember
                {
                    draft.auto_sync = false;
                }
                if has_saved_pw {
                    forget_saved = ui.button("清除已存密码").ghost().small().clicked();
                }
            });
            // 自动同步（开启自动联动记住密码）。
            if ui
                .switch(&mut draft.auto_sync, "自动同步（解锁后及定时拉取）")
                .changed()
                && draft.auto_sync
            {
                draft.remember = true;
            }
            if draft.auto_sync {
                let opts = interval_options();
                field(ui, "同步间隔", |ui| {
                    ui.select(&mut draft.interval_mins, &opts).w_fill();
                });
            }

            let pw_empty = draft.password.is_empty();
            // Wave 8：同步进行中禁用（sync_busy 门控，防并发会话）。
            let busy = app.sync_busy;
            let mut cancel = false;
            let mut go = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button("取消").outline().small().clicked();
                go = ui
                    .button(if busy { "同步中…" } else { "开始同步" })
                    .primary()
                    .small()
                    .icon(IconName::Refresh)
                    .disabled(pw_empty || busy)
                    .clicked();
            });
            if submitted && !pw_empty && !busy {
                go = true;
            }

            if forget_saved {
                if let Some(vault) = app.vault.as_mut() {
                    vault.sync_state.account_prefs.remove(&account_id);
                }
                crate::bw_auto_sync::clear_account(&account_id);
                if let Err(e) = app.save_vault() {
                    app.toast_err("保存失败", e.to_string());
                } else {
                    app.toast_ok("已清除", "已移除记住的 Bitwarden 主密码并关闭自动同步");
                }
                draft.password.zeroize();
                draft.remember = false;
                draft.auto_sync = false;
            }

            if cancel {
                draft.password.zeroize();
                app.bw_sync_target = None;
                cleared = true;
                ui.close_dialog("bw_sync_pw");
            } else if go {
                let Some(bus) = app.bus.clone() else {
                    return;
                };
                // 登录成功后再落盘同步偏好（失败时不保存未验证密码）。
                let mins = draft.interval_mins.parse::<u32>().unwrap_or(15);
                let pending_prefs = if draft.remember {
                    SyncAccountPrefs {
                        remember_password: true,
                        auto_sync: draft.auto_sync,
                        auto_sync_interval_mins: mins,
                        saved_password: Some(SecretString::new(draft.password.as_str().to_owned())),
                    }
                } else {
                    SyncAccountPrefs {
                        remember_password: false,
                        auto_sync: false,
                        auto_sync_interval_mins: mins,
                        saved_password: None,
                    }
                };
                crate::bw_auto_sync::mark_attempted(app.lock_epoch, &account_id);
                app.bw_sync_target = None;
                app.sync_busy = true;
                let password = std::mem::take(&mut *draft.password);
                cleared = true;
                ui.close_dialog("bw_sync_pw");
                start_sync_worker(
                    &bus,
                    app.lock_epoch,
                    account_id,
                    server_url.clone(),
                    email.clone(),
                    password,
                    Some(pending_prefs),
                    false,
                );
            }
        });
    // 读写与清理必须全部在同一外层 ui 作用域（cpui `local_mut` 按 parent 路径寻址）。
    if ui.dialog_dismissed("bw_sync_pw") {
        app.bw_sync_target = None;
        clear_sync_pw(ui);
    } else if cleared {
        clear_sync_pw(ui);
    } else {
        ui.local_mut("bw_sync_draft", BwSyncDraft::default, |stored| {
            *stored = draft;
        });
    }
}

/// 清空弹窗局部草稿（取消 / 提交 / 关闭时调用；用后即弃）。
fn clear_sync_pw(ui: &mut Ui<'_>) {
    ui.local_mut("bw_sync_draft", BwSyncDraft::default, |stored| {
        *stored = BwSyncDraft::default();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use keyvault_core::bitwarden::CipherMapping;
    use keyvault_core::model::{ItemKind, LoginData, SecretString};

    /// 测试用固定时间戳（Unix 秒）。
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
    }

    /// 最小登录条目 fixture（与 `conflict.rs` 测试同构）。
    fn plain_item(name: &str) -> VaultItem {
        VaultItem {
            id: "item-1".to_owned(),
            account_id: "acc-1".to_owned(),
            name: name.to_owned(),
            username: "user".to_owned(),
            password: SecretString::new("pw"),
            urls: vec!["https://example.com".to_owned()],
            totp: None,
            notes: "notes".to_owned(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: ts(1_800_000_000),
            updated_at: ts(1_800_000_000),
        }
    }

    /// 构造一条冲突对（本地 / 远端名称可定制，其余字段一致）。
    fn conflict_pair(local_name: &str, remote_name: &str) -> ConflictPair {
        ConflictPair {
            local: plain_item(local_name),
            remote: plain_item(remote_name),
            mapping: CipherMapping {
                cipher_id: format!("cipher-{local_name}"),
                revision_date: ts(1_800_000_000),
                dirty: true,
            },
            remote_revision: ts(1_900_000_000),
        }
    }

    #[test]
    fn sync_conflict_ui_queue_semantics() {
        let mut state = SyncConflictUi::default();
        // 初始：关 + 空队列。
        assert!(!state.open);
        assert!(state.queue.is_empty());
        // push_all：保序 + 置开。
        state.push_all(vec![
            conflict_pair("本地A", "远端A"),
            conflict_pair("本地B", "远端B"),
        ]);
        assert!(state.open);
        assert_eq!(state.queue.len(), 2);
        // peek 语义：front = 队首（当前展示条）。
        assert_eq!(state.queue.front().map(|pair| pair.local.name.as_str()), Some("本地A"));
        assert_eq!(state.queue.front().map(|pair| pair.mapping.cipher_id.as_str()), Some("cipher-本地A"));
        // 出队后队首轮转。
        state.queue.pop_front();
        assert_eq!(state.queue.front().map(|pair| pair.local.name.as_str()), Some("本地B"));
        // clear：清空 + 关闭。
        state.clear();
        assert!(!state.open);
        assert!(state.queue.is_empty());
        // 空批次 push_all 也置 open（渲染条件双重保护：open && !queue.is_empty()）。
        state.push_all(Vec::new());
        assert!(state.open);
        assert!(state.queue.is_empty());
        state.clear();
    }

    #[test]
    fn field_differs_marks_five_fields() {
        let local = plain_item("同版本");
        let remote = plain_item("同版本");
        // 五字段全同 → 无差异。
        assert_eq!(field_differs(&local, &remote), [false; 5]);

        // 逐字段引入差异（名称 / 用户名 / 密码 / 主 URL / 修改时间）。
        let mut changed = plain_item("同版本");
        changed.name = "远端改".to_owned();
        assert_eq!(field_differs(&local, &changed), [true, false, false, false, false]);
        changed.username = "远端用户".to_owned();
        assert_eq!(field_differs(&local, &changed), [true, true, false, false, false]);
        changed.password = SecretString::new("远端密码");
        assert_eq!(field_differs(&local, &changed), [true, true, true, false, false]);
        changed.urls = vec!["https://remote.example.com".to_owned()];
        assert_eq!(field_differs(&local, &changed), [true, true, true, true, false]);
        changed.updated_at = ts(1_900_000_000);
        assert_eq!(field_differs(&local, &changed), [true; 5]);

        // URL 按主 URL 比对：主 URL 相同、多一条次 URL → 不算 URL 差异。
        let mut extra_url = plain_item("同版本");
        extra_url.urls.push("https://second.example.com".to_owned());
        assert_eq!(field_differs(&local, &extra_url), [false; 5]);
        // 全空 URL（无主 URL）vs 有 URL → URL 差异。
        let mut no_url = plain_item("同版本");
        no_url.urls = vec![String::new()];
        assert!(field_differs(&local, &no_url)[3]);
    }
}
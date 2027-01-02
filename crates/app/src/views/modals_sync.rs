//! 同步相关弹窗：冲突对比队列委托 `modals_conflict` + Bitwarden 同步登录口令。
//!
//! 声明纪律与 `modals.rs` 一致：弹窗每帧无条件声明、一次性触发器打开、
//! dialog children 闭包内允许 `&mut app`（非 table 闭包）。
//!
//! - 冲突队列状态（[`SyncConflictUi`]）：`App::update` 与 `remote_sync_ui`
//!   检出真冲突时经 `push_all` / `push_tagged` 推入队列，渲染委托
//!   [`crate::views::modals_conflict::render`]；
//! - 同步口令弹窗（`bw_sync_pw`）：账户页「同步 / 推送」按钮置
//!   `bw_sync_target` 后打开，确认后触发 `accounts::start_sync_worker`。

use std::collections::{BTreeMap, VecDeque};

use cpui::{IconName, Ui};
use zeroize::{Zeroize, Zeroizing};
use keyvault_core::bitwarden::ConflictPair;
use keyvault_core::model::{AccountKind, SecretString, SyncAccountPrefs};

use crate::app::KeyVaultApp;
use crate::i18n::tr;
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
    bidirectional: bool,
    interval_mins: String,
}

impl std::fmt::Debug for BwSyncDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BwSyncDraft")
            .field("account_id", &self.account_id)
            .field("password", &"«已遮蔽»")
            .field("remember", &self.remember)
            .field("auto_sync", &self.auto_sync)
            .field("bidirectional", &self.bidirectional)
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
            bidirectional: false,
            interval_mins: "15".to_owned(),
        }
    }
}

fn interval_options() -> Vec<(String, String)> {
    AUTO_SYNC_INTERVALS
        .iter()
        .map(|(v, l)| ((*v).to_owned(), tr(l).to_owned()))
        .collect()
}

/// 同步冲突 UI 状态：待解决冲突队列 + 来源标签 + 弹窗开关（挂在 `KeyVaultApp::sync_conflicts`）。
#[derive(Debug, Default)]
pub struct SyncConflictUi {
    /// 待解决冲突（队首 = 当前展示条）。
    pub queue: VecDeque<ConflictPair>,
    /// 冲突来源标签（按 `pair.local.id` 索引，如 `"Bitwarden"` / `"WebDAV"` / `"同步文件夹"`）。
    pub sources: BTreeMap<String, String>,
    /// 弹窗是否打开（展示条件 = `open && !queue.is_empty()`）。
    pub open: bool,
}

impl SyncConflictUi {
    /// 推入一批冲突并打开弹窗（`BitwardenSyncDone` 检出冲突时调用）。
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn push_all(&mut self, pairs: Vec<ConflictPair>) {
        self.push_tagged("Bitwarden", pairs);
        self.open = true;
    }

    /// 推入带来源标签的去重冲突（按 `(local.id, mapping.cipher_id)` 去重）；
    /// 仅当实际新增至少一条冲突时自动打开弹窗。
    pub fn push_tagged(&mut self, source: &str, pairs: Vec<ConflictPair>) {
        let mut added = false;
        for pair in pairs {
            let exists = self.queue.iter().any(|existing| {
                existing.local.id == pair.local.id
                    && existing.mapping.cipher_id == pair.mapping.cipher_id
            });
            if !exists {
                self.sources
                    .insert(pair.local.id.clone(), source.to_owned());
                self.queue.push_back(pair);
                added = true;
            }
        }
        if added {
            self.open = true;
        }
    }

    /// 查询条目冲突来源标签（缺省回退 `"Bitwarden"`）。
    pub fn source_of(&self, local_id: &str) -> &str {
        self.sources
            .get(local_id)
            .map(String::as_str)
            .unwrap_or("Bitwarden")
    }

    /// 移除指定下标冲突并清理无引用来源标签；队列为空时收起弹窗。
    pub fn remove_at(&mut self, idx: usize) {
        if let Some(removed) = self.queue.remove(idx)
            && !self.queue.iter().any(|p| p.local.id == removed.local.id)
        {
            self.sources.remove(&removed.local.id);
        }
        if self.queue.is_empty() {
            self.open = false;
        }
    }

    /// 清空队列并关闭弹窗（锁定 / 全部解决后调用）。
    pub fn clear(&mut self) {
        self.queue.clear();
        self.sources.clear();
        self.open = false;
    }
}

/// 同步相关弹窗总入口（`modals::render_all` 每帧调用）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    crate::views::modals_conflict::render(app, ui);
    render_bw_sync(app, ui);
    // Bitwarden 两步验证弹窗（Wave 10 P0-1：worker 回调经全局 WAKER 唤醒，
    // 状态自持，不依赖 app）。
    crate::views::modals_twofa::render(ui);
    crate::views::modals_auth_request::render(app, ui);
}

// ===== Bitwarden 同步口令弹窗 =====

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

    // 切换目标账户或重新打开弹窗时一次性从已保存偏好与账户同步方向初始化草稿。
    let stored_mode = app
        .vault
        .as_ref()
        .map_or(keyvault_core::model::SyncMode::ReadOnly, |v| {
            v.sync_mode(&account_id)
        });
    let mut draft = ui.local("bw_sync_draft", BwSyncDraft::default);
    if draft.account_id.as_deref() != Some(account_id.as_str()) {
        let remember = stored_prefs.remember_password || has_saved_pw;
        let auto_sync = stored_prefs.auto_sync && remember;
        draft = BwSyncDraft {
            account_id: Some(account_id.clone()),
            password: Zeroizing::new(
                stored_prefs
                    .saved_password
                    .as_ref()
                    .map(|s| s.as_str().to_owned())
                    .unwrap_or_default(),
            ),
            remember,
            auto_sync,
            bidirectional: stored_mode == keyvault_core::model::SyncMode::Bidirectional,
            interval_mins: stored_prefs.auto_sync_interval_mins.to_string(),
        };
    }

    let mut cleared = false;
    ui.dialog("bw_sync_pw")
        .title(tr("Bitwarden 同步"))
        .children(|ui| {
            let mut submitted = false;
            let mut forget_saved = false;
            ui.scroll().w_fill().h(300.0).scrollbar_gutter().pr(10).gap(10).children(|ui| {
                ui.text(tr("登录 Bitwarden 拉取云端条目并建立同步映射（推送本地修改需先完成登录）。"))
                    .text_sm()
                    .muted();
                field(ui, tr("服务器"), |ui| {
                    ui.text(&server_url).text_sm().mono().truncate().w_fill();
                });
                field(ui, tr("邮箱"), |ui| {
                    ui.text(&email).text_sm().mono().truncate().w_fill();
                });
                field(ui, tr("主密码"), |ui| {
                    submitted = ui
                        .text_input(&mut draft.password)
                        .password()
                        .revealable()
                        .placeholder(tr("Bitwarden 主密码"))
                        .w_fill()
                        .response()
                        .submitted();
                });
                // 同步方向（单向只读 / 双向全库同步），与账户卡片开关保持一致。
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(tr("同步方向")).text_sm().muted();
                    let ro_btn = ui.button(tr("单向（只读）")).small();
                    let ro_hit = if !draft.bidirectional { ro_btn.primary().clicked() } else { ro_btn.outline().clicked() };
                    if ro_hit { draft.bidirectional = false; }
                    let bi_btn = ui.button(tr("双向同步")).small();
                    let bi_hit = if draft.bidirectional { bi_btn.primary().clicked() } else { bi_btn.outline().clicked() };
                    if bi_hit { draft.bidirectional = true; }
                });
                ui.text(tr(if draft.bidirectional {
                    "拉取云端并将本软件全部未删除密码同步到该账户。"
                } else {
                    "仅从云端拉取到本软件，不向该账户推送任何条目。"
                }))
                .text_sm()
                .muted();
                // 记住密码 + 清除已存密码。
                ui.row().w_fill().gap(8).items_center().justify_between().children(|ui| {
                    if ui
                        .switch(&mut draft.remember, tr("记住密码（加密保存在本地保险库）"))
                        .changed()
                        && !draft.remember
                    {
                        draft.auto_sync = false;
                    }
                    if has_saved_pw {
                        forget_saved = ui.button(tr("清除已存密码")).ghost().small().clicked();
                    }
                });
                // 自动同步（开启自动联动记住密码）。
                if ui
                    .switch(&mut draft.auto_sync, tr("自动同步（解锁后及定时触发）"))
                    .changed()
                    && draft.auto_sync
                {
                    draft.remember = true;
                }
                if draft.auto_sync {
                    let opts = interval_options();
                    field(ui, tr("同步间隔"), |ui| {
                        ui.select(&mut draft.interval_mins, &opts).w_fill();
                    });
                }
            });

            let pw_empty = draft.password.is_empty();
            // Wave 8：同步进行中禁用（sync_busy 门控，防并发会话）。
            let busy = app.sync_busy;
            let mut cancel = false;
            let mut go = false;
            ui.row().w_fill().gap(8).justify_end().children(|ui| {
                cancel = ui.button(tr("取消")).outline().small().clicked();
                go = ui
                    .button(tr(if busy { "同步中…" } else { "开始同步" }))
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
                    app.toast_err(tr("保存失败"), e.to_string());
                } else {
                    app.toast_ok(tr("已清除"), tr("已移除记住的 Bitwarden 主密码并关闭自动同步"));
                }
                draft.password.zeroize();
                draft.remember = false;
                draft.auto_sync = false;
                draft.bidirectional = false;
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
                // 点击「开始同步」即刻落盘同步方向、偏好与记住的密码（无论后续网络错误或密码错误均保留，
                // 用户可随时编辑或点击「清除已存密码」移除）；worker 传 None 防竞态覆盖。
                let mins = draft.interval_mins.parse::<u32>().unwrap_or(15);
                let mode = if draft.bidirectional {
                    keyvault_core::model::SyncMode::Bidirectional
                } else {
                    keyvault_core::model::SyncMode::ReadOnly
                };
                if let Some(vault) = app.vault.as_mut() {
                    vault.set_sync_mode(&account_id, mode);
                    if draft.remember {
                        let prev_refresh = vault
                            .sync_state
                            .account_prefs
                            .get(&account_id)
                            .and_then(|p| p.bw_refresh_token.clone());
                        vault.sync_state.account_prefs.insert(
                            account_id.clone(),
                            SyncAccountPrefs {
                                remember_password: true,
                                auto_sync: draft.auto_sync,
                                auto_sync_interval_mins: mins,
                                bidirectional: draft.auto_sync && draft.bidirectional,
                                saved_password: Some(SecretString::new(
                                    draft.password.as_str().to_owned(),
                                )),
                                bw_refresh_token: prev_refresh,
                            },
                        );
                    } else {
                        vault.sync_state.account_prefs.remove(&account_id);
                    }
                }
                if let Err(e) = app.save_vault() {
                    app.toast_err(tr("保存失败"), e.to_string());
                }
                crate::bw_auto_sync::mark_attempted(app.lock_epoch, &account_id);
                app.bw_sync_target = None;
                app.sync_busy = true;
                let password = SecretString::new(std::mem::take(&mut *draft.password));
                cleared = true;
                ui.close_dialog("bw_sync_pw");
                start_sync_worker(
                    &bus,
                    app.lock_epoch,
                    account_id,
                    server_url.clone(),
                    email.clone(),
                    password,
                    None,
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
    use keyvault_core::model::{ItemKind, LoginData, SecretString, VaultItem};

    /// 测试用固定时间戳（Unix 秒）。
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
    }

    /// 最小登录条目 fixture（与 `conflict.rs` 测试同构）。
    fn plain_item(id: &str, name: &str) -> VaultItem {
        VaultItem {
            id: id.to_owned(),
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
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        custom_icon: None,
        }
    }

    /// 构造一条冲突对（本地 / 远端名称可定制，其余字段一致）。
    fn conflict_pair(id: &str, local_name: &str, remote_name: &str) -> ConflictPair {
        ConflictPair {
            local: plain_item(id, local_name),
            remote: plain_item(id, remote_name),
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
        // push_all：保序 + 置开 + 默认 Bitwarden 来源。
        state.push_all(vec![
            conflict_pair("item-a", "本地A", "远端A"),
            conflict_pair("item-b", "本地B", "远端B"),
        ]);
        assert!(state.open);
        assert_eq!(state.queue.len(), 2);
        assert_eq!(state.source_of("item-a"), "Bitwarden");
        assert_eq!(state.source_of("missing"), "Bitwarden");
        // push_tagged：去重 + 标记来源。
        state.push_tagged(
            "WebDAV",
            vec![
                conflict_pair("item-a", "本地A", "远端A"),
                conflict_pair("item-c", "本地C", "远端C"),
            ],
        );
        assert_eq!(state.queue.len(), 3);
        assert_eq!(state.source_of("item-c"), "WebDAV");
        // remove_at 清理来源标签，队空时自动收起。
        state.remove_at(0);
        assert_eq!(state.queue.len(), 2);
        assert!(!state.sources.contains_key("item-a"));
        assert_eq!(state.queue.front().map(|p| p.local.name.as_str()), Some("本地B"));
        // clear：清空队列与来源 + 关闭。
        state.clear();
        assert!(!state.open);
        assert!(state.queue.is_empty());
        assert!(state.sources.is_empty());
        // 空批次 push_all 也置 open（渲染条件双重保护：open && !queue.is_empty()）。
        state.push_all(Vec::new());
        assert!(state.open);
        assert!(state.queue.is_empty());
        state.clear();
        // 空批次 push_tagged 不强行打开弹窗。
        state.push_tagged("WebDAV", Vec::new());
        assert!(!state.open);
    }
}
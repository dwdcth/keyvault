//! 安全发送页：本地加密临时分享草稿的列表、空态与新建表单 + 云端发送卡
//! + 文件发送卡（Wave 10 P1-21：hideEmail 透传与文件 Send）。
//!
//! 本页只管理保险库内的 `sends` 草稿（即存即用）；云端动作（拉取列表 /
//! 上传草稿 / 编辑 / 删除 / 文件上传）由 `sends_cloud.rs` 承担（Bitwarden
//! 会话登录后可用）。交互纪律：循环控件一律 `ui.key(条目ID)` 包裹，操作经
//! `pending_*` 收集、在循环外统一派发；每次保险库变更后立即 `save_vault`
//! 落盘；文件对话框结果在 `render()` 顶部无条件轮询（cpui 铁律）。

use std::collections::BTreeMap;
use std::path::PathBuf;

use cpui::{FileDialog, IconName, Style, Ui};
use keyvault_core::model::{SecretString, SendItem, Vault};
use zeroize::Zeroizing;

use crate::app::KeyVaultApp;
use crate::edit::SendDraft;
use crate::i18n::{is_en, tr};
use crate::theme::{card_style, empty_state};
use crate::views::sends_cloud::{dispatch_upload, render_cloud_card};

/// 一条发送草稿的渲染快照（渲染前构造，循环内只读；云端行复用，见
/// `sends_cloud.rs`）。
pub(crate) struct SendRow {
    /// 条目 ID。
    pub(crate) id: String,
    /// 名称。
    pub(crate) name: String,
    /// 附注。
    pub(crate) notes: String,
    /// 已访问次数。
    pub(crate) accessed: u32,
    /// 最大访问次数（`None` = 不限）。
    pub(crate) max_accesses: Option<u32>,
    /// 到期时间展示文案（如「24 小时后到期」）。
    pub(crate) expires_disp: Option<String>,
    /// 是否已过期。
    pub(crate) expired: bool,
    /// 是否停用。
    pub(crate) disabled: bool,
}

/// 从领域对象构造渲染快照（云端发送行同构复用）。
pub(crate) fn into_row(send: &SendItem) -> SendRow {
    let (expired, expires_disp) = match send.expires_at {
        Some(at) => {
            let now = chrono::Utc::now();
            let expired = at <= now;
            let disp = if expired {
                tr("已过期").to_owned()
            } else {
                // 剩余时长人性化展示（未到期时 fmt_rel_time 会钳到「刚刚」，不适用）。
                let hours = (at - now).num_hours().max(1);
                if hours >= 24 {
                    let days = hours / 24;
                    if is_en() { format!("Expires in {days}d") } else { format!("{days} 天后到期") }
                } else if is_en() {
                    format!("Expires in {hours}h")
                } else {
                    format!("{hours} 小时后到期")
                }
            };
            (expired, Some(disp))
        }
        None => (false, None),
    };
    SendRow {
        id: send.id.clone(),
        name: send.name.clone(),
        notes: send.notes.clone(),
        accessed: send.accessed,
        max_accesses: send.max_accesses,
        expires_disp,
        expired,
        disabled: send.disabled,
    }
}

/// 安全发送页渲染：顶部说明 + 列表卡（或空态）+ 新建表单卡。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件 Send 选择器结果轮询（每帧无条件、任何 if 之外——cpui 铁律）=====
    let picked_paths = ui.file_dialog_result("sends_pick_file").map(|p| p.to_vec());
    if let Some(paths) = picked_paths
        && let Some(picked) = paths.first()
    {
        let mut form = ui.local("sends_file_form", SendFileForm::default);
        form.path = Some(picked.clone());
        if form.name.trim().is_empty()
            && let Some(name) = picked.file_name()
        {
            form.name = name.to_string_lossy().into_owned();
        }
        ui.local_mut("sends_file_form", SendFileForm::default, |stored| *stored = form);
    }

    // ===== P1-6 作用域收敛：跨卡片共享的局部状态统一在 render 外层读写 =====
    // `sends_hide_map` 此前的写入点在「新建表单卡」容器闭包内层、读取点在
    // render 体——cpui `ui.local` 按容器 parent 分槽，两处永不相见，
    // hideEmail 上传恒为 false（邮箱泄漏）。现读写都收在 render 外层。
    let mut hide_map: BTreeMap<String, bool> =
        ui.local("sends_hide_map", BTreeMap::<String, bool>::new);
    // 页头「新建发送」一次性聚焦标志：shell 头部与本页不在同一 ui.parent
    // 层级，经 thread_local 桥接（同 `modals_presets::CURRENT` 先例）。
    let focus_new = take_focus_new();

    ui.alert(tr("本地草稿即存即用；登录 Bitwarden 后可上传云端、生成分享链接。")).primary();

    // 渲染快照：循环内不借用保险库可变引用。
    let rows: Vec<SendRow> = app
        .vault
        .as_ref()
        .map(|v| v.sends.iter().map(into_row).collect())
        .unwrap_or_default();
    // Wave 8：云端发送动作进行中 → 行内云端按钮禁用（不与同步 / HIBP 互斥）。
    let sends_busy = app.sends_busy;

    if rows.is_empty() {
        empty_state(
            ui,
            IconName::Send,
            tr("还没有发送草稿"),
            tr("在下方创建一条加密临时分享草稿"),
        );
    } else {
        let mut pending_copy: Option<String> = None;
        let mut pending_upload: Option<String> = None;
        let mut pending_toggle: Option<String> = None;
        let mut pending_delete: Option<String> = None;
        let t = ui.theme();
        let card = card_style(&t);
        ui.container(card).children(|ui| {
            // Wave 8：左分组标题 + 计数徽标（相邻展示，不再两端分离）。
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.heading(tr("发送草稿"));
                let count_text = if is_en() { format!("{} items", rows.len()) } else { format!("{} 条", rows.len()) };
                ui.badge(count_text).primary();
                ui.container(Style::row().w_fill()).children(|_| {});
            });
            for row in &rows {
                let mut copy = false;
                let mut upload = false;
                let mut toggle = false;
                let mut delete = false;
                ui.key(&row.id, |ui| {
                    render_row(row, ui, sends_busy, &mut copy, &mut upload, &mut toggle, &mut delete);
                });
                if copy {
                    pending_copy = Some(row.id.clone());
                }
                if upload {
                    pending_upload = Some(row.id.clone());
                }
                if toggle {
                    pending_toggle = Some(row.id.clone());
                }
                if delete {
                    pending_delete = Some(row.id.clone());
                }
            }
        });

        // ===== 删除二次确认弹窗（Wave 8）=====
        let mut confirm_target: Option<String> =
            ui.local_mut("sends_confirm_local", Option::default, |t| t.clone());
        if let Some(id) = pending_delete.as_ref() {
            confirm_target = Some(id.clone());
        }
        if confirm_target.is_some() && !ui.is_dialog_open("sends_delete_confirm") {
            ui.open_dialog("sends_delete_confirm");
        }
        let mut confirmed = false;
        let mut cancelled = false;
        ui.dialog("sends_delete_confirm").title(tr("删除发送草稿")).children(|ui| {
            let danger = ui.theme().danger;
            ui.text(tr("删除后该草稿将无法分享（云端已上传的 Send 不受影响，可在云端卡删除）。"))
                .text_color(danger);
            ui.row().gap(8).children(|ui| {
                if ui.button(tr("确认删除")).danger().icon(IconName::Trash).clicked() {
                    confirmed = true;
                }
                if ui.button(tr("取消")).outline().clicked() {
                    cancelled = true;
                }
            });
        });
        if cancelled {
            confirm_target = None;
            ui.close_dialog("sends_delete_confirm");
        }
        if confirmed {
            let target = confirm_target.take();
            if ui.is_dialog_open("sends_delete_confirm") {
                ui.close_dialog("sends_delete_confirm");
            }
            if let Some(id) = target {
                pending_delete = Some(id);
            }
        } else {
            // 未确认 → 丢弃删除意图（其余动作照常）。
            pending_delete = None;
        }
        if ui.dialog_dismissed("sends_delete_confirm") {
            confirm_target = None;
            pending_delete = None;
        }
        ui.local_mut("sends_confirm_local", Option::default, |t| *t = confirm_target);

        // ===== 循环外统一派发（此处才可变借用保险库）=====
        // hideEmail 按草稿 id 从 render 外层作用域的映射读取（P1-6：与
        // 新建表单卡的写入同槽）。
        let pending_upload_with_flag =
            pending_upload.map(|id| (id.clone(), hide_map.get(&id).copied().unwrap_or(false)));
        dispatch(app, pending_copy, pending_upload_with_flag, pending_toggle, pending_delete);
    }

    // 云端发送卡（Bitwarden 会话登录后可拉取 / 上传 / 编辑 / 删除；见 sends_cloud.rs）。
    render_cloud_card(app, ui);

    // 文件发送卡（Wave 10 P1-21：本地文件直传云端文件 Send）。
    render_file_send(app, ui);

    // 新建表单卡（始终展示；hide_map 经参数传递、聚焦标志同帧生效）。
    render_new_form(app, ui, &mut hide_map, focus_new);

    // P1-6：hide_map 回写——与读取处完全同层（render 体），创建草稿时的
    // insert 经可变参数传入后在此落回同一局部槽。
    ui.local_mut("sends_hide_map", BTreeMap::<String, bool>::new, |stored| {
        *stored = hide_map;
    });
}

thread_local! {
    /// 页头「新建发送」一次性聚焦标志（shell.rs 置位；`ui.local` 的 parent
    /// 作用域在 shell 头部与 sends 表单卡之间不一致，跨作用域走 thread_local）。
    static FOCUS_NEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// 页头「新建发送」按钮置位一次性聚焦标志（`shell.rs` 调用）。
pub fn queue_focus_new() {
    FOCUS_NEW.with(|f| f.set(true));
}

/// 消费聚焦标志（`sends::render` 每帧取一次；true 仅返回一次）。
fn take_focus_new() -> bool {
    FOCUS_NEW.with(|f| f.replace(false))
}

/// 循环外派发：复制 / 停启用切换 / 删除。
fn dispatch(
    app: &mut KeyVaultApp,
    pending_copy: Option<String>,
    pending_upload: Option<(String, bool)>,
    pending_toggle: Option<String>,
    pending_delete: Option<String>,
) {
    if let Some((id, hide_email)) = pending_upload {
        // 云端上传（会话 / 模式回退由 `dispatch_upload` 决定；hideEmail 透传）。
        dispatch_upload(app, id, hide_email);
    }
    if let Some(id) = pending_copy {
        let found = app
            .vault
            .as_ref()
            .and_then(|v| v.sends.iter().find(|s| s.id == id))
            .map(|s| (s.name.clone(), s.text.as_str().to_owned()));
        if let Some((_name, text)) = found {
            app.copy_secret(&text, tr("发送内容"));
        }
    }
    if let Some(id) = pending_toggle {
        let toggled = app.vault.as_mut().and_then(|v| {
            v.sends
                .iter_mut()
                .find(|s| s.id == id)
                .map(|s| {
                    s.disabled = !s.disabled;
                    s.disabled
                })
        });
        if let Some(disabled) = toggled {
            let _ = app.save_vault();
            app.toast_ok(
                if disabled { tr("已停用") } else { tr("已启用") },
                if disabled {
                    tr("该发送草稿已停用，不再计入分享")
                } else {
                    tr("该发送草稿已重新启用")
                },
            );
        }
    }
    if let Some(id) = pending_delete {
        if let Some(v) = app.vault.as_mut() { v.sends.retain(|s| s.id != id) }
        let _ = app.save_vault();
        app.toast_ok(tr("已删除"), tr("发送草稿已移除"));
    }
}

/// 单条发送草稿行：图标 + 名称/状态徽章 + 附注 + 行内操作按钮。
fn render_row(
    row: &SendRow,
    ui: &mut Ui<'_>,
    busy: bool,
    copy: &mut bool,
    upload: &mut bool,
    toggle: &mut bool,
    delete: &mut bool,
) {
    let t = ui.theme();
    let accent = t.accent;
    let danger = t.danger;
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.icon(IconName::Send).size(16).text_color(accent);
        ui.column().w_fill().gap(3).children(|ui| {
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text(&row.name).text_sm().font_semibold().truncate();
                let access_disp = match row.max_accesses {
                    Some(max) if is_en() => format!("Used {}/{max}", row.accessed),
                    Some(max) => format!("已用 {}/{max}", row.accessed),
                    None if is_en() => format!("Used {}", row.accessed),
                    None => format!("已用 {}", row.accessed),
                };
                ui.badge(access_disp).primary();
                if row.disabled {
                    ui.badge(tr("已停用")).warning();
                }
                if row.expired {
                    ui.text(tr("已过期")).text_sm().text_color(danger);
                } else if let Some(disp) = &row.expires_disp {
                    ui.text(disp).text_sm().muted();
                }
            });
            ui.text(&row.notes).text_sm().muted().truncate();
        });
        ui.row().gap(2).items_center().children(|ui| {
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Copy)
                .icon_only()
                .tooltip(tr("复制正文"))
                .clicked()
            {
                *copy = true;
            }
            let mut upload_btn = ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Upload)
                .icon_only()
                .tooltip(if busy {
                    tr("云端操作进行中…")
                } else {
                    tr("上传云端（生成分享链接）")
                });
            if busy {
                upload_btn = upload_btn.disabled(true);
            }
            if upload_btn.clicked() {
                *upload = true;
            }
            let (lock_icon, lock_tip) = if row.disabled {
                (IconName::Unlock, tr("启用"))
            } else {
                (IconName::Lock, tr("停用"))
            };
            if ui
                .button("")
                .ghost()
                .small()
                .icon(lock_icon)
                .icon_only()
                .tooltip(lock_tip)
                .clicked()
            {
                *toggle = true;
            }
            if ui
                .button("")
                .ghost()
                .small()
                .icon(IconName::Trash)
                .icon_only()
                .tooltip(tr("删除"))
                .clicked()
            {
                *delete = true;
            }
        });
    });
}

/// 新建发送草稿表单卡（名称 / 正文 / 口令 / 有效天数 / 最大访问）。
///
/// P1-6：`hide_map` 与 `focus_new` 经参数传入——读写都发生在 `render` 外层
/// 作用域（本卡容器闭包内的 `ui.local` 槽与外层不同 parent，不再自行读写）。
fn render_new_form(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    hide_map: &mut BTreeMap<String, bool>,
    focus_new: bool,
) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut hide_email = ui.local("sends_hide_email_form", || false);
    ui.container(card).children(|ui| {
        ui.heading(tr("新建发送草稿"));

        // 页头「新建发送」的一次性聚焦标志（shell.rs 置位、render 顶层消费）。
        form_row(ui, tr("名称"), |ui| {
            let mut name_input = ui
                .text_input(&mut app.send_draft.name)
                .placeholder(tr("分享名称"))
                .w_fill();
            if focus_new {
                name_input = name_input.autofocus();
            }
            drop(name_input);
        });

        form_row(ui, tr("正文"), |ui| {
            ui.textarea(&mut app.send_draft.text)
                .placeholder(tr("分享正文（保存在本地加密保险库）"))
                .h(120)
                .w_fill();
        });

        // 附注（Wave 8）：SendDraft 无 notes 字段（edit.rs 归 Track B），本地
        // 草稿经 `ui.local_mut` 承载，创建时并入 SendItem.notes。
        let mut notes_draft: String =
            ui.local_mut("sends_notes_draft", String::new, |t| t.clone());
        form_row(ui, tr("附注"), |ui| {
            ui.text_input(&mut notes_draft)
                .placeholder(tr("附注（可选，展示在草稿列表）"))
                .w_fill();
        });
        ui.local_mut("sends_notes_draft", String::new, |t| *t = notes_draft);

        form_row(ui, tr("口令"), |ui| {
            ui.text_input(&mut app.send_draft.password)
                .password()
                .revealable()
                .placeholder(tr("额外口令（可留空）"))
                .w_fill();
        });

        // 有效天数：u32 局部桥接 slider（1..=7）。
        let mut days = app.send_draft.expires_days.max(1);
        form_row(ui, tr("有效天数"), |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut days, 1..=7).w(220).value_tooltip().changed() {
                    app.send_draft.expires_days = days;
                }
                let d = app.send_draft.expires_days.max(1);
                let dt = if is_en() { if d == 1 { "1 day".to_owned() } else { format!("{d} days") } } else { format!("{d} 天") };
                ui.text(dt).text_sm().muted();
            });
        });

        // 最大访问次数：u32 局部桥接 slider（1..=10）。
        let mut max_accesses = app.send_draft.max_accesses.max(1);
        form_row(ui, tr("最大访问"), |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut max_accesses, 1..=10).w(220).value_tooltip().changed() {
                    app.send_draft.max_accesses = max_accesses;
                }
                let m = app.send_draft.max_accesses.max(1);
                ui.text(if is_en() { format!("{m} max") } else { format!("{m} 次") })
                    .text_sm()
                    .muted();
            });
        });

        // hideEmail（Wave 10 P1-21）：表单级开关，创建草稿时随 id 落位到
        // 外层作用域映射，上传云端时透传（云端列表不回读该位——模型冻结
        // 无字段）。P1-6：读取在函数体层，回写见容器闭包之后（同层配对）。
        form_row(ui, tr("隐私"), |ui| {
            ui.switch(&mut hide_email, tr("隐藏我的邮箱（接收方不可见）"));
        });

        // 创建按钮（名称或正文为空时禁用）。
        let can_create =
            !app.send_draft.name.trim().is_empty() && !app.send_draft.text.trim().is_empty();
        let mut create = false;
        ui.row().w_fill().justify_end().children(|ui| {
            create = ui
                .button(tr("创建草稿"))
                .primary()
                .small()
                .icon(IconName::Plus)
                .disabled(!can_create)
                .clicked();
        });
        if create {
            let notes: String = ui.local_mut("sends_notes_draft", String::new, std::mem::take);
            let id = create_send(app, &notes);
            hide_map.insert(id, hide_email);
        }
    });
    // 表单级 hideEmail 开关回写（与函数体层的读取同 parent）。
    ui.local_mut("sends_hide_email_form", || false, |t| *t = hide_email);
}

/// 表单行：固定宽 88 标签列 + 填充控件区（全站统一布局节奏）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.container(Style::row().w(88).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

/// 从草稿创建 `SendItem`、清空表单并落盘；返回草稿 id（供 hideEmail 映射挂靠）。
fn create_send(app: &mut KeyVaultApp, notes: &str) -> String {
    let now = chrono::Utc::now();
    let days = app.send_draft.expires_days.max(1) as i64;
    let id = Vault::new_uuid();
    let item = SendItem {
        id: id.clone(),
        name: app.send_draft.name.trim().to_owned(),
        text: SecretString::new(app.send_draft.text.trim()),
        mime: "text/plain".to_owned(),
        notes: notes.trim().to_owned(),
        password: (!app.send_draft.password.is_empty())
            .then(|| SecretString::new(app.send_draft.password.trim())),
        max_accesses: Some(app.send_draft.max_accesses.max(1)),
        accessed: 0,
        expires_at: Some(now + chrono::Duration::days(days)),
        created_at: now,
        disabled: false,
    };
    if let Some(vault) = app.vault.as_mut() {
        vault.sends.push(item);
    }
    app.send_draft = SendDraft::default();
    let _ = app.save_vault();
    app.toast_ok(tr("草稿已创建"), tr("发送草稿已保存到本地保险库"));
    id
}

// ===== 文件发送卡（Wave 10 P1-21） =====

/// 文件发送表单草稿（`ui.local` 承载；口令 `Zeroizing` 遮蔽 Debug）。
#[derive(Clone)]
pub(crate) struct SendFileForm {
    /// 已选文件路径。
    pub(crate) path: Option<PathBuf>,
    /// 分享名称（默认取文件名）。
    pub(crate) name: String,
    /// 附注。
    pub(crate) notes: String,
    /// 额外口令。
    pub(crate) password: Zeroizing<String>,
    /// 有效天数。
    pub(crate) days: u32,
    /// 最大访问次数。
    pub(crate) max_accesses: u32,
    /// hideEmail。
    pub(crate) hide_email: bool,
}

impl std::fmt::Debug for SendFileForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendFileForm")
            .field("path", &self.path)
            .field("name", &self.name)
            .field("notes", &self.notes)
            .field("password", &"«已遮蔽»")
            .field("days", &self.days)
            .field("max_accesses", &self.max_accesses)
            .field("hide_email", &self.hide_email)
            .finish()
    }
}

impl Default for SendFileForm {
    fn default() -> Self {
        Self {
            path: None,
            name: String::new(),
            notes: String::new(),
            password: Zeroizing::new(String::new()),
            days: 7,
            max_accesses: 5,
            hide_email: false,
        }
    }
}

/// 文件发送卡：选择本地文件 → 登录会话下直传云端文件 Send（v2 + multipart
/// 在 `sends_cloud::dispatch_file_upload`），返回分享链接（仅创建端可得）。
fn render_file_send(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    let busy = app.sends_busy;
    let mut form = ui.local("sends_file_form", SendFileForm::default);
    ui.container(card).children(|ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.heading(tr("文件发送"));
            ui.badge("Bitwarden Send File").primary();
        });
        ui.text(tr("文件以 Send key 端到端加密直传 Bitwarden 云端（服务器不可见明文）；分享链接仅创建端可得。"))
            .text_sm()
            .muted();

        form_row(ui, tr("文件"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                let shown = form
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| tr("未选择文件").to_owned());
                ui.text(shown).text_sm().mono().truncate().w_fill();
                if ui.button(tr("选择文件…")).outline().small().clicked() {
                    ui.show_file_dialog(
                        "sends_pick_file",
                        FileDialog::open_file().title(tr("选择要分享的文件")),
                    );
                }
            });
        });
        form_row(ui, tr("名称"), |ui| {
            ui.text_input(&mut form.name)
                .placeholder(tr("分享名称（默认文件名）"))
                .w_fill();
        });
        form_row(ui, tr("附注"), |ui| {
            ui.text_input(&mut form.notes)
                .placeholder(tr("附注（可选）"))
                .w_fill();
        });
        form_row(ui, tr("口令"), |ui| {
            ui.text_input(&mut form.password)
                .password()
                .revealable()
                .placeholder(tr("额外口令（可留空，接收方需输入）"))
                .w_fill();
        });
        let mut days = form.days.max(1);
        form_row(ui, tr("有效天数"), |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut days, 1..=30).w(220).value_tooltip().changed() {
                    form.days = days;
                }
                let d = form.days.max(1);
                let dt = if is_en() { if d == 1 { "1 day".to_owned() } else { format!("{d} days") } } else { format!("{d} 天") };
                ui.text(dt).text_sm().muted();
            });
        });
        let mut max_accesses = form.max_accesses.max(1);
        form_row(ui, tr("最大访问"), |ui| {
            ui.row().gap(10).items_center().children(|ui| {
                if ui.slider(&mut max_accesses, 1..=10).w(220).value_tooltip().changed() {
                    form.max_accesses = max_accesses;
                }
                let m = form.max_accesses.max(1);
                ui.text(if is_en() { format!("{m} max") } else { format!("{m} 次") }).text_sm().muted();
            });
        });
        form_row(ui, tr("隐私"), |ui| {
            ui.switch(&mut form.hide_email, tr("隐藏我的邮箱（hideEmail）"));
        });

        // P0-3：口令随表单端到端透传（Track 1 后端已支持：Send key 加密上传
        // 顶层 `password`；空口令不传该字段，清空口令走 remove-password）。
        let can_upload = form.path.is_some() && !form.name.trim().is_empty();
        let mut go = false;
        ui.row().w_fill().justify_end().children(|ui| {
            go = ui
                .button(if busy { tr("上传中…") } else { tr("上传文件到云端") })
                .primary()
                .small()
                .icon(IconName::Upload)
                .disabled(!can_upload || busy)
                .clicked();
        });
        if go {
            let snapshot = form.clone();
            crate::views::sends_cloud::dispatch_file_upload(app, snapshot);
        }
    });
    ui.local_mut("sends_file_form", SendFileForm::default, |stored| *stored = form);
}
#[cfg(test)]
mod tests {
    use super::*;

    /// P0-3 回归：文件 Send 表单口令字段（`Zeroizing`）随表单快照透传——
    /// 端到端加密由 Track 1 后端承载（UI 不再有禁用 / 降级分支）。
    #[test]
    fn file_send_form_carries_password_for_dispatch() {
        let mut form = SendFileForm::default();
        assert!(form.password.is_empty(), "默认无口令");
        form.password = Zeroizing::new("share-pw".to_owned());
        // dispatch_file_upload 的快照路径读 `form.clone()`（Clone 派生）——
        // 口令字段类型即透传载体，非空口令不会被表单层丢弃。
        let snapshot = form.clone();
        assert_eq!(snapshot.password.as_str(), "share-pw");
    }

    /// P1-6 回归：页头「新建发送」聚焦标志一次性消费。
    #[test]
    fn focus_new_flag_consumed_once() {
        assert!(!take_focus_new(), "无置位时恒 false");
        queue_focus_new();
        assert!(take_focus_new(), "置位后首次消费返回 true");
        assert!(!take_focus_new(), "第二次消费已清零");
    }
}

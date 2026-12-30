//! 视图层：每页一个纯渲染模块 `pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>)`。
//!
//! 铁律：
//! - `ui.table(...).show(...)` 闭包内**严禁**直接 `&mut app`：闭包外声明 `pending_*`
//!   延迟收集，退出 `.show()` 后统一执行。
//! - 所有循环渲染出的交互控件必须包 `ui.key(stable_id, |ui| ...)`。
//! - `ui.file_dialog_result("key")` 必须在页面 `render()` 顶部每帧无条件轮询。
//! - `ui.dialog` 打开用一次性 bool 触发器（置 false 后调 `ui.open_dialog(...)`）。
//! - 借用冲突规避：先 `let t = ui.theme();` 提取颜色值再调 `ui.text(...)`。

pub mod accounts;
pub mod accounts_sync;
pub mod daemon_vault;
pub mod generator;
pub mod generator_relay;
pub mod generator_username;
pub mod keyboard;
pub mod lock;
pub mod modals;
pub mod modals_account_edit;
pub mod modals_auth_request;
pub mod modals_browser;
pub mod modals_conflict;
pub mod modals_fields;
pub mod modals_folders;
pub mod modals_hotkeys;
pub mod modals_kdbx;
pub mod modals_presets;
pub mod modals_reprompt;
pub mod modals_ssh;
pub mod modals_sync;
pub mod modals_twofa;
pub mod quick_search;
pub mod sends;
pub mod sends_cloud;
pub mod settings;
pub mod settings_browser;
pub mod settings_crypto;
pub mod settings_desktop;
pub mod settings_dev;
pub mod settings_gpg;
pub mod settings_import;
pub mod settings_pass_import;
pub mod settings_rules;
pub mod settings_security;
pub mod settings_service;
pub mod totp;
pub mod totp_ring;
pub mod vault;
pub mod watchtower;
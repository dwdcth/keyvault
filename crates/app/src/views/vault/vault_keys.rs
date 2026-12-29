//! 密码库列表页的键盘导航与条目快捷操作（模态打开或文本输入聚焦时自动让位）。

use cpui::{Key, Shortcut, Ui};

use crate::app::KeyVaultApp;
use crate::views::keyboard::{any_modal_open, step_selection};
use crate::views::modals_reprompt::{guard, PendingSecret};

use super::pagination::{self, PageState};
use super::row_actions::{self, RowAction};
use super::detail;

/// 处理密码库列表键盘快捷键；`text_editing = true` 时不抢占输入焦点。
pub(super) fn handle(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    all_ids: &[&str],
    page_state: &mut PageState,
    bulk_sel: &mut Vec<String>,
    text_editing: bool,
) {
    if any_modal_open(ui) || text_editing {
        return;
    }

    // 上 / 下选中（支持 j / k 并自动跨页）。
    let delta: isize = if ui.key_pressed(Key::Up) || ui.shortcut_pressed(Shortcut::new('k')) {
        -1
    } else if ui.key_pressed(Key::Down) || ui.shortcut_pressed(Shortcut::new('j')) {
        1
    } else {
        0
    };
    if delta != 0
        && let Some((next_id, next_page)) = step_selection(
            all_ids,
            app.vault_selected.as_deref(),
            page_state.page,
            page_state.page_size,
            delta,
        )
    {
        if app.vault_selected.as_deref() != Some(next_id.as_str()) {
            app.vault_reveal_pw = false;
        }
        app.vault_selected = Some(next_id);
        page_state.page = next_page;
        return;
    }

    // 翻页（PgUp / PgDn 或 [ / ]）。
    let pages = pagination::total_pages(all_ids.len(), page_state.page_size);
    if ui.key_pressed(Key::PageUp) || ui.shortcut_pressed(Shortcut::new('[')) {
        page_state.page = page_state.page.saturating_sub(1);
        return;
    }
    if ui.key_pressed(Key::PageDown) || ui.shortcut_pressed(Shortcut::new(']')) {
        page_state.page = (page_state.page + 1).min(pages.saturating_sub(1));
        return;
    }

    // 选中条目快捷操作（仅对当前可见列表内的条目生效，全部严格沿用 reprompt 门控）。
    if let Some(id) = app.vault_selected.clone()
        && all_ids.contains(&id.as_str())
        && let Some((deleted, reprompt, has_user, has_pw, totp, primary_url)) = app.item(Some(&id)).map(|it| {
            (
                it.deleted,
                it.reprompt,
                !it.username.is_empty(),
                !it.password.as_str().is_empty(),
                it.totp.clone(),
                it.primary_url().map(str::to_owned),
            )
        })
    {
        if (ui.key_pressed(Key::Enter) && !deleted) || ui.shortcut_pressed(Shortcut::command('e')) {
            row_actions::dispatch(app, ui, RowAction::Edit { id, reprompt }, bulk_sel);
            return;
        }
        if ui.shortcut_pressed(Shortcut::command('c').shift()) {
            if has_pw {
                row_actions::dispatch(app, ui, RowAction::CopyPassword { id, reprompt }, bulk_sel);
            } else {
                app.toast_err("无密码", "该条目未填写密码");
            }
            return;
        }
        if ui.shortcut_pressed(Shortcut::command('u').shift()) {
            if has_user {
                row_actions::dispatch(app, ui, RowAction::CopyUsername(id), bulk_sel);
            } else {
                app.toast_err("无用户名", "该条目未填写用户名");
            }
            return;
        }
        if ui.shortcut_pressed(Shortcut::command('t').shift()) {
            if let Some(cfg) = totp {
                if guard(ui, app, &id, reprompt, PendingSecret::CopyTotp) {
                    let now = chrono::Utc::now().timestamp().max(0) as u64;
                    let code = keyvault_core::totp::code(&cfg, now);
                    app.copy_secret(&code, "动态验证码");
                }
            } else {
                app.toast_err("无动态验证码", "该条目未配置 TOTP");
            }
            return;
        }
        if ui.shortcut_pressed(Shortcut::command('o')) {
            if let Some(url) = primary_url {
                detail::open_url(app, &url);
            } else {
                app.toast_err("无网址", "该条目未配置网址");
            }
            return;
        }
        if ui.shortcut_pressed(Shortcut::command('d')) {
            if guard(ui, app, &id, reprompt, PendingSecret::DuplicateItem) {
                row_actions::open_duplicate(app, &id);
            }
            return;
        }
        if ui.key_pressed(Key::Delete) {
            app.modal_confirm_delete = Some(id);
            return;
        }
    }

    // Esc 分层收起：先清多选，再关闭详情栏。
    if ui.key_pressed(Key::Escape) {
        if !bulk_sel.is_empty() {
            bulk_sel.clear();
        } else if app.vault_selected.is_some() {
            app.vault_selected = None;
        }
    }
}

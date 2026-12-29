//! 标签芯片 / 胶囊编辑器与前缀替换补全（Wave C Track C4 / P2-21）。
//!
//! 经 `#[path = "modals_tags.rs"]` 挂载于 `modals_fields`，保持 `modals_fields.rs`
//! 低于 800 行红线，同时与 `app.edit_draft.tags`（逗号分隔字符串）实时双向同步。

use std::collections::BTreeSet;

use cpui::{IconName, Key, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::tr;

/// 解析逗号分隔的标签串，保序并按小写去重。
pub(crate) fn parse_tags(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for part in raw.split([',', '，']) {
        let trimmed = part.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_lowercase()) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// 将标签切片回写为逗号分隔字符串（与 `edit.rs` / `is_dirty` 格式一致）。
fn join_tags(tags: &[String]) -> String {
    tags.join(", ")
}

/// 向标签列表追加一个标签（忽略空串与大小写重复）。
fn push_unique_tag(tags: &mut Vec<String>, raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_lowercase();
    if tags.iter().any(|t| t.to_lowercase() == lower) {
        return false;
    }
    tags.push(trimmed.to_owned());
    true
}

/// 计算点击建议标签后的最终 `app.edit_draft.tags`（前缀替换而非盲目拼接）。
///
/// - `pending_input` 非空：视为尚未提交的单个草稿标签，调用方清空 `pending_input`，
///   本函数仅把 `chosen` 去重追加到 `current_tags`（如 `"work"` + `"gi"` + 点 `github` → `"work, github"`）；
/// - `pending_input` 为空且 `current_tags` 末尾为未完成的 `chosen` 前缀（且不与完整已有标签重名）：
///   直接用 `chosen` 替换该末尾片段（如 `"work, gi"` + 点 `github` → `"work, github"`）。
pub(crate) fn apply_tag_suggestion(
    current_tags: &str,
    pending_input: &str,
    chosen: &str,
    all_tags: &BTreeSet<String>,
) -> String {
    if !pending_input.trim().is_empty() {
        let mut tags = parse_tags(current_tags);
        push_unique_tag(&mut tags, chosen);
        return join_tags(&tags);
    }
    let chosen_lower = chosen.trim().to_lowercase();
    let mut raw_parts: Vec<String> = current_tags
        .split([',', '，'])
        .map(|s| s.trim().to_owned())
        .collect();
    if let Some(last) = raw_parts.last() {
        let last_lc = last.to_lowercase();
        let is_known_exact = all_tags.iter().any(|t| t.to_lowercase() == last_lc);
        if !last_lc.is_empty()
            && last_lc != chosen_lower
            && chosen_lower.starts_with(&last_lc)
            && !is_known_exact
        {
            raw_parts.pop();
        }
    }
    let mut tags = Vec::new();
    for p in raw_parts {
        push_unique_tag(&mut tags, &p);
    }
    push_unique_tag(&mut tags, chosen);
    join_tags(&tags)
}

/// 未出现在当前已选集合中的建议标签（前缀优先，最多 8 个）。
pub(crate) fn suggest_tags(input: &str, all_tags: &BTreeSet<String>) -> Vec<String> {
    let used: Vec<String> = input
        .split([',', '，'])
        .map(|t| t.trim().to_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    let last = input
        .rsplit([',', '，'])
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let mut prefixed = Vec::new();
    let mut rest = Vec::new();
    for tag in all_tags {
        let tag_lc = tag.to_lowercase();
        if used.contains(&tag_lc) {
            continue;
        }
        if last.is_empty() || tag_lc.starts_with(&last) {
            prefixed.push(tag.clone());
        } else {
            rest.push(tag.clone());
        }
    }
    prefixed.extend(rest);
    prefixed.truncate(8);
    prefixed
}

/// 针对已提交标签 + 当前待输入标签文本计算建议列表（最多 8 个）。
fn suggest_tags_with_pending(
    committed: &[String],
    pending: &str,
    all_tags: &BTreeSet<String>,
) -> Vec<String> {
    let used: BTreeSet<String> = committed.iter().map(|t| t.to_lowercase()).collect();
    let prefix = pending.trim().to_lowercase();
    let mut prefixed = Vec::new();
    let mut rest = Vec::new();
    for tag in all_tags {
        let tag_lc = tag.to_lowercase();
        if used.contains(&tag_lc) {
            continue;
        }
        if prefix.is_empty() || tag_lc.starts_with(&prefix) {
            prefixed.push(tag.clone());
        } else {
            rest.push(tag.clone());
        }
    }
    prefixed.extend(rest);
    prefixed.truncate(8);
    prefixed
}

/// 渲染可移除标签胶囊条 + 单标签输入框 + 前缀替换建议芯片。
pub fn render_tag_suggest(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let all_tags: BTreeSet<String> = app
        .vault
        .as_ref()
        .map(|v| {
            v.items
                .iter()
                .filter(|i| !i.deleted)
                .flat_map(|i| i.tags.iter().cloned())
                .collect()
        })
        .unwrap_or_default();

    let mut committed = parse_tags(&app.edit_draft.tags);
    let (mut pending, was_focused, was_empty): (String, bool, bool) = ui.local_mut(
        "tag_pill_state",
        || (String::new(), false, true),
        |s| s.clone(),
    );

    // 1) 已提交标签胶囊（点击移除）。
    let mut remove_idx: Option<usize> = None;
    if !committed.is_empty() {
        crate::views::modals::label_row(ui, tr("已选标签"), |ui| {
            ui.flow().gap(6).children(|ui| {
                for (idx, tag) in committed.iter().enumerate() {
                    ui.key(("tag_pill", tag.as_str()), |ui| {
                        if ui
                            .button(format!("#{tag} ×"))
                            .outline()
                            .small()
                            .tooltip(tr("点击移除该标签"))
                            .clicked()
                        {
                            remove_idx = Some(idx);
                        }
                    });
                }
            });
        });
    }
    if let Some(idx) = remove_idx
        && idx < committed.len()
    {
        committed.remove(idx);
        app.edit_draft.tags = join_tags(&committed);
    }

    // 2) 单标签输入（Enter / 逗号提交，空框按 Backspace 移除末尾标签）。
    let mut pop_last = false;
    if was_focused
        && was_empty
        && pending.is_empty()
        && ui.is_dialog_open("edit_item")
        && ui.take_key(Key::Backspace)
    {
        pop_last = true;
    }
    let mut submitted = false;
    let mut add_clicked = false;
    let mut now_focused = false;
    crate::views::modals::label_row(ui, tr("添加标签"), |ui| {
        ui.row().w_fill().gap(6).items_center().children(|ui| {
            let resp = ui
                .text_input(&mut pending)
                .placeholder(tr("输入单个标签，Enter 或逗号添加"))
                .w_fill()
                .response();
            now_focused = resp.focused();
            submitted = resp.submitted();
            add_clicked = ui
                .button(tr("添加"))
                .outline()
                .small()
                .icon(IconName::Plus)
                .disabled(pending.trim().is_empty())
                .clicked();
        });
    });

    if pop_last && !committed.is_empty() {
        committed.pop();
        app.edit_draft.tags = join_tags(&committed);
    }

    if pending.contains(',') || pending.contains('，') {
        let ends_comma = pending.ends_with(',') || pending.ends_with('，');
        let mut parts: Vec<&str> = pending.split([',', '，']).collect();
        let tail = if ends_comma { "" } else { parts.pop().unwrap_or_default() };
        let mut changed = false;
        for part in parts {
            changed |= push_unique_tag(&mut committed, part);
        }
        if changed {
            app.edit_draft.tags = join_tags(&committed);
        }
        pending = tail.trim_start().to_owned();
    } else if submitted || add_clicked {
        if push_unique_tag(&mut committed, &pending) {
            app.edit_draft.tags = join_tags(&committed);
        }
        pending.clear();
    }

    // 3) 常用标签建议（点击前缀替换）。
    let suggestions = if !pending.trim().is_empty() {
        suggest_tags_with_pending(&committed, &pending, &all_tags)
    } else {
        suggest_tags(&app.edit_draft.tags, &all_tags)
    };
    let mut picked: Option<String> = None;
    if !suggestions.is_empty() {
        crate::views::modals::label_row(ui, tr("常用标签"), |ui| {
            ui.flow().gap(6).children(|ui| {
                for tag in &suggestions {
                    ui.key(("tag_suggest", tag.as_str()), |ui| {
                        if ui
                            .button(format!("+ {tag}"))
                            .outline()
                            .small()
                            .tooltip(tr("点击选用标签（自动替换当前输入前缀）"))
                            .clicked()
                        {
                            picked = Some(tag.clone());
                        }
                    });
                }
            });
        });
    }
    if let Some(tag) = picked {
        let updated = apply_tag_suggestion(&app.edit_draft.tags, &pending, &tag, &all_tags);
        app.edit_draft.tags = updated;
        pending.clear();
    }

    let now_empty = pending.is_empty();
    ui.local_mut(
        "tag_pill_state",
        || (String::new(), false, true),
        |s| *s = (pending, now_focused, now_empty),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggest_tags_filters_and_orders() {
        let all: BTreeSet<String> = ["git", "github", "dev", "ops", "工作"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(suggest_tags("", &all).len(), 5);
        let s = suggest_tags("git", &all);
        assert_eq!(s.first().map(String::as_str), Some("github"));
        assert!(!s.iter().any(|t| t == "git"));
        let many: BTreeSet<String> = (0..20).map(|i| format!("tag{i:02}")).collect();
        assert_eq!(suggest_tags("", &many).len(), 8);
    }

    #[test]
    fn apply_tag_suggestion_replaces_prefix_instead_of_appending() {
        let all: BTreeSet<String> = ["git", "github", "work", "dev"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        // 单标签输入框有前缀 "gi"：直接清空 pending 并添加 "github"，不留下 "gi"。
        assert_eq!(apply_tag_suggestion("work", "gi", "github", &all), "work, github");
        // 主文本框末尾为未完成的 "gi"：替换 "gi" 为 "github"。
        assert_eq!(apply_tag_suggestion("work, gi", "", "github", &all), "work, github");
        assert_eq!(apply_tag_suggestion("gi", "", "github", &all), "github");
        // 主文本框末尾已是完整已知标签 "git"：保留 "git" 并追加 "github"。
        assert_eq!(apply_tag_suggestion("work, git", "", "github", &all), "work, git, github");
    }

    #[test]
    fn parse_tags_deduplicates_case_insensitively() {
        assert_eq!(parse_tags("Work, dev，work,  "), vec!["Work", "dev"]);
    }
}

//! 搜索过滤框实时自动补全条：前缀补全（`user:` / `tag:` / `has:`…）与
//! 动态值补全（标签 / 文件夹 / 账户 / 用户名 / 域名 / 布尔与类型枚举）。
//!
//! 纯函数 `suggestions` / `apply_suggestion` 可直接单测；渲染层只放一条
//! 紧凑 `ui.flow` 胶囊条（最多 8 条），不遮挡条目表格。

use std::collections::BTreeSet;

use cpui::{IconName, Ui};
use keyvault_core::model::Vault;

use crate::app::KeyVaultApp;

/// 单次展示的最大候选条数。
const MAX_SUGGESTIONS: usize = 8;

/// 全部支持的过滤前缀及简短中文说明。
const PREFIXES: &[(&str, &str)] = &[
    ("user:", "用户名"),
    ("site:", "网址/域名"),
    ("url:", "完整 URL"),
    ("name:", "名称"),
    ("note:", "备注"),
    ("tag:", "标签"),
    ("folder:", "文件夹"),
    ("account:", "账户"),
    ("type:", "类型"),
    ("has:", "包含属性"),
    ("is:", "状态"),
];

/// `type:` 预设候选值。
const TYPE_VALUES: &[(&str, &str)] = &[
    ("login", "登录"),
    ("card", "支付卡"),
    ("identity", "身份"),
    ("note", "笔记"),
    ("ssh", "SSH 密钥"),
    ("env", "环境变量"),
    ("all", "全部"),
];

/// `has:` 预设候选值。
const HAS_VALUES: &[(&str, &str)] = &[
    ("totp", "动态验证码"),
    ("passkey", "通行密钥"),
    ("attachment", "附件"),
];

/// `is:` 预设候选值。
const IS_VALUES: &[(&str, &str)] = &[("fav", "收藏"), ("trash", "回收站")];

/// 一条补全候选。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Suggestion {
    /// 替换当前最后一个 token 的文本（前缀补全以 `:` 结尾；值补全不带尾随空格）。
    pub(super) token: String,
    /// 简短中文说明（用于胶囊副文本或 tooltip）。
    pub(super) hint: String,
    /// 是否已完成整个条件（`true` → 替换后追加空格便于继续输入 AND 条件）。
    pub(super) complete: bool,
}

/// 渲染搜索框下方的实时补全胶囊条（无匹配或末尾为空白时零输出）。
pub(super) fn render_bar(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let items = app
        .vault
        .as_ref()
        .map(|v| suggestions(v, &app.vault_search))
        .unwrap_or_default();
    if items.is_empty() {
        return;
    }

    let mut picked: Option<(String, bool)> = None;
    ui.row().w_fill().gap(6).items_center().children(|ui| {
        let muted = ui.theme().muted_foreground;
        ui.icon(IconName::Sparkle).size(13).text_color(muted);
        ui.text("补全").text_sm().muted();
        ui.flow().gap(6).children(|ui| {
            for cand in &items {
                ui.key(&cand.token, |ui| {
                    let label = if cand.hint.is_empty() {
                        cand.token.clone()
                    } else {
                        format!("{} ({})", cand.token, cand.hint)
                    };
                    if ui
                        .button(label)
                        .ghost()
                        .small()
                        .tooltip("点击填入过滤条件")
                        .clicked()
                    {
                        picked = Some((cand.token.clone(), cand.complete));
                    }
                });
            }
        });
    });

    if let Some((token, complete)) = picked {
        app.vault_search = apply_suggestion(&app.vault_search, &token, complete);
    }
}

/// 返回末尾 token 的起始字节索引（UTF-8 安全，兼容全角空格 `\u{3000}` 等多字节空白）。
fn last_token_start(query: &str) -> usize {
    query.rfind(char::is_whitespace).map_or(0, |i| {
        i + query[i..].chars().next().map_or(1, char::len_utf8)
    })
}

/// 提取末尾正在输入的 token（末尾为空白或整体为空时返回 `None`）。
fn active_token(query: &str) -> Option<&str> {
    if query.is_empty() || query.ends_with(char::is_whitespace) {
        return None;
    }
    let idx = last_token_start(query);
    let tok = &query[idx..];
    (!tok.is_empty()).then_some(tok)
}

/// 若值包含空白，则用双引号包裹（对齐 `search_query::parse` 引号语义）。
fn format_value(prefix: &str, value: &str) -> String {
    if value.contains(char::is_whitespace) {
        format!("{prefix}\"{value}\"")
    } else {
        format!("{prefix}{value}")
    }
}

/// 生成最多 [`MAX_SUGGESTIONS`] 条过滤自动补全候选。
pub(super) fn suggestions(vault: &Vault, query: &str) -> Vec<Suggestion> {
    let Some(tok) = active_token(query) else {
        return Vec::new();
    };
    let mut out = Vec::new();

    if let Some(colon) = tok.find(':') {
        let prefix_raw = &tok[..=colon];
        let prefix = prefix_raw.to_ascii_lowercase();
        let partial = tok[colon + 1..]
            .trim_start_matches('"')
            .to_lowercase();

        match prefix.as_str() {
            "type:" | "kind:" => push_static(&mut out, prefix_raw, TYPE_VALUES, &partial),
            "has:" => push_static(&mut out, prefix_raw, HAS_VALUES, &partial),
            "is:" => push_static(&mut out, prefix_raw, IS_VALUES, &partial),
            "tag:" => {
                let mut set = BTreeSet::new();
                for item in &vault.items {
                    for tag in &item.tags {
                        if contains_ci(tag, &partial) {
                            set.insert(tag.as_str());
                        }
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "标签");
            }
            "folder:" => {
                let mut set = BTreeSet::new();
                for folder in &vault.folders {
                    if contains_ci(&folder.name, &partial) {
                        set.insert(folder.name.as_str());
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "文件夹");
            }
            "account:" => {
                let mut set = BTreeSet::new();
                for account in &vault.accounts {
                    if contains_ci(&account.label, &partial) {
                        set.insert(account.label.as_str());
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "账户");
            }
            "user:" | "username:" => {
                let mut set = BTreeSet::new();
                for item in &vault.items {
                    if !item.username.is_empty() && contains_ci(&item.username, &partial) {
                        set.insert(item.username.as_str());
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "用户");
            }
            "url:" | "site:" | "domain:" => {
                let mut set = BTreeSet::new();
                for item in &vault.items {
                    for url in &item.urls {
                        let host = extract_host(url);
                        if !host.is_empty() && contains_ci(host, &partial) {
                            set.insert(host);
                        }
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "站点");
            }
            _ => {}
        }
    } else {
        let needle = tok.to_lowercase();
        for (prefix, hint) in PREFIXES {
            if prefix.starts_with(&needle) {
                out.push(Suggestion {
                    token: (*prefix).to_owned(),
                    hint: (*hint).to_owned(),
                    complete: false,
                });
                if out.len() >= MAX_SUGGESTIONS {
                    break;
                }
            }
        }
    }

    out.truncate(MAX_SUGGESTIONS);
    out
}

/// 用选中的补全文本替换末尾 token（完整条件补尾随空格）。
pub(super) fn apply_suggestion(query: &str, token: &str, complete: bool) -> String {
    let head_len = last_token_start(query);
    let mut out = String::with_capacity(head_len + token.len() + 1);
    out.push_str(&query[..head_len]);
    out.push_str(token);
    if complete {
        out.push(' ');
    }
    out
}

fn push_static(out: &mut Vec<Suggestion>, prefix: &str, table: &[(&str, &str)], partial: &str) {
    for (val, hint) in table {
        if partial.is_empty() || val.starts_with(partial) || hint.contains(partial) {
            out.push(Suggestion {
                token: format!("{prefix}{val}"),
                hint: (*hint).to_owned(),
                complete: true,
            });
        }
    }
}

fn push_dynamic(
    out: &mut Vec<Suggestion>,
    prefix: &str,
    values: BTreeSet<&str>,
    hint: &str,
) {
    for val in values.into_iter().take(MAX_SUGGESTIONS) {
        out.push(Suggestion {
            token: format_value(prefix, val),
            hint: hint.to_owned(),
            complete: true,
        });
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    needle.is_empty() || haystack.to_lowercase().contains(needle)
}

fn extract_host(url: &str) -> &str {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or(url.trim());
    stripped.split('/').next().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_and_value_suggestions_work() {
        let vault = crate::demo::demo_vault();

        // 无冒号前缀补全。
        let pref = suggestions(&vault, "ha");
        assert_eq!(pref.len(), 1);
        assert_eq!(pref[0].token, "has:");
        assert!(!pref[0].complete);

        // 末尾有空格时不弹出补全。
        assert!(suggestions(&vault, "has:totp ").is_empty());

        // 枚举值补全。
        let has_opts = suggestions(&vault, "has:p");
        assert_eq!(has_opts.len(), 1);
        assert_eq!(has_opts[0].token, "has:passkey");
        assert!(has_opts[0].complete);

        // 多词场景只补全末尾 token 并保留前序条件。
        let applied = apply_suggestion("is:fav has:p", "has:passkey", true);
        assert_eq!(applied, "is:fav has:passkey ");

        // 动态标签补全。
        let tag_opts = suggestions(&vault, "tag:");
        assert!(!tag_opts.is_empty());
        assert!(tag_opts.iter().all(|c| c.token.starts_with("tag:")));

        // 前缀补全不加尾随空格，方便立刻继续选值。
        assert_eq!(apply_suggestion("ha", "has:", false), "has:");

        // 中文全角空格（多字节 UTF-8 空白）不得触发切片 panic。
        let fw = suggestions(&vault, "is:fav\u{3000}has:p");
        assert_eq!(fw.len(), 1);
        assert_eq!(fw[0].token, "has:passkey");
        assert_eq!(
            apply_suggestion("is:fav\u{3000}has:p", "has:passkey", true),
            "is:fav\u{3000}has:passkey "
        );
    }
}

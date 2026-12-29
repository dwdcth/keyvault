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

/// 全部支持的过滤前缀及简短中文说明（Wave 10 增 email / field / attachment）。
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
    ("email:", "邮箱"),
    ("field:", "自定义字段"),
    ("attachment:", "附件名"),
    ("password:", "密码"),
    ("card-number:", "卡号"),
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
    ("bank", "银行账户"),
    ("license", "驾照"),
    ("passport", "护照"),
    ("gpg", "GPG 密钥"),
    ("all", "全部"),
];

/// `has:` 预设候选值。
const HAS_VALUES: &[(&str, &str)] = &[
    ("totp", "动态验证码"),
    ("passkey", "通行密钥"),
    ("attachment", "附件"),
];

/// `is:` 预设候选值（Wave 10 增 archived / reprompt）。
const IS_VALUES: &[(&str, &str)] = &[
    ("fav", "收藏"),
    ("trash", "回收站"),
    ("archived", "归档"),
    ("reprompt", "主密码重验"),
];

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

/// 为当前搜索框文本生成补全候选（无保险库时返回空）。
pub(super) fn suggestions_for(app: &KeyVaultApp) -> Vec<Suggestion> {
    app.vault
        .as_ref()
        .map(|v| suggestions(v, &app.vault_search))
        .unwrap_or_default()
}

/// 渲染搜索框下方的实时补全胶囊条（无匹配或末尾为空白时零输出）。
pub(super) fn render_bar(
    app: &mut KeyVaultApp,
    ui: &mut Ui<'_>,
    items: &[Suggestion],
    active_idx: usize,
) {
    if items.is_empty() {
        return;
    }
    let active_idx = active_idx.min(items.len() - 1);

    let mut picked: Option<(String, bool)> = None;
    ui.row().w_fill().gap(6).items_center().children(|ui| {
        let muted = ui.theme().muted_foreground;
        ui.icon(IconName::Sparkle).size(13).text_color(muted);
        ui.text("补全").text_sm().muted();
        ui.flow().gap(6).children(|ui| {
            for (idx, cand) in items.iter().enumerate() {
                let is_active = idx == active_idx;
                ui.key(&cand.token, |ui| {
                    let base = if cand.hint.is_empty() {
                        cand.token.clone()
                    } else {
                        format!("{} ({})", cand.token, cand.hint)
                    };
                    let label = if is_active {
                        format!("⇥ {base}")
                    } else {
                        base
                    };
                    let tip = if is_active {
                        "按 ↑/↓ 切换，Tab 或点击填入过滤条件"
                    } else {
                        "点击填入过滤条件（↑/↓ 可切换高亮项）"
                    };
                    let btn = if is_active {
                        ui.button(label).primary().small()
                    } else {
                        ui.button(label).outline().small()
                    };
                    if btn.tooltip(tip).clicked() {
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

/// 引号感知扫描末尾正在输入的 token 起始字节索引（UTF-8 安全，兼容全角空格）。
///
/// 引号内的空白不截断 token（如 `folder:"My Work`）；引号外以空白结尾时返回 `None`。
fn scan_last_token(query: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut token_start: Option<usize> = None;
    let mut ended_with_ws = false;

    for (idx, ch) in query.char_indices() {
        if escaped {
            escaped = false;
            ended_with_ws = false;
            token_start.get_or_insert(idx);
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            ended_with_ws = false;
            token_start.get_or_insert(idx);
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            ended_with_ws = false;
            token_start.get_or_insert(idx);
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            token_start = None;
            ended_with_ws = true;
        } else {
            ended_with_ws = false;
            token_start.get_or_insert(idx);
        }
    }

    if ended_with_ws { None } else { token_start }
}

/// 提取末尾正在输入的 token（末尾为空白且不在引号内，或整体为空时返回 `None`）。
fn active_token(query: &str) -> Option<&str> {
    let idx = scan_last_token(query)?;
    let tok = &query[idx..];
    (!tok.is_empty()).then_some(tok)
}

/// 若值包含空白或双引号，则转义内嵌 `"` 并用双引号包裹（对齐 `search_query::parse` 引号语义）。
fn format_value(prefix: &str, value: &str) -> String {
    if value.contains(char::is_whitespace) || value.contains('"') {
        let escaped = value.replace('"', "\\\"");
        format!("{prefix}\"{escaped}\"")
    } else {
        format!("{prefix}{value}")
    }
}

/// 生成最多 [`MAX_SUGGESTIONS`] 条过滤自动补全候选。
pub(super) fn suggestions(vault: &Vault, query: &str) -> Vec<Suggestion> {
    let Some(tok) = active_token(query) else {
        return Vec::new();
    };
    let (neg_sign, body) = match tok.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", tok),
    };
    let mut out = Vec::new();

    if let Some(colon) = body.find(':') {
        let raw_prefix = &body[..=colon];
        let prefix = raw_prefix.to_ascii_lowercase();
        let out_prefix = format!("{neg_sign}{raw_prefix}");
        let prefix_raw = out_prefix.as_str();
        let partial_raw = &body[colon + 1..];
        let partial = if let Some(rest) = partial_raw.strip_prefix('"') {
            rest.replace("\\\"", "\"").to_lowercase()
        } else {
            partial_raw.to_lowercase()
        };

        match prefix.as_str() {
            "type:" | "kind:" => push_static(&mut out, prefix_raw, TYPE_VALUES, &partial),
            "has:" => push_static(&mut out, prefix_raw, HAS_VALUES, &partial),
            "is:" => push_static(&mut out, prefix_raw, IS_VALUES, &partial),
            "tag:" => {
                let mut set = BTreeSet::new();
                for item in vault.items.iter().filter(|i| !i.deleted) {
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
                for item in vault.items.iter().filter(|i| !i.deleted) {
                    if !item.username.is_empty() && contains_ci(&item.username, &partial) {
                        set.insert(item.username.as_str());
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "用户");
            }
            "url:" | "site:" | "domain:" => {
                let mut set = BTreeSet::new();
                for item in vault.items.iter().filter(|i| !i.deleted) {
                    for url in &item.urls {
                        let host = extract_host(url);
                        if !host.is_empty() && contains_ci(host, &partial) {
                            set.insert(host);
                        }
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "站点");
            }
            "field:" | "field_name:" => {
                let mut set = BTreeSet::new();
                for item in vault.items.iter().filter(|i| !i.deleted) {
                    for f in &item.fields {
                        if !f.label.is_empty() && contains_ci(&f.label, &partial) {
                            set.insert(f.label.as_str());
                        }
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "字段名");
            }
            "attachment:" | "file:" => {
                let mut set = BTreeSet::new();
                for item in vault.items.iter().filter(|i| !i.deleted) {
                    for a in &item.attachments {
                        if !a.name.is_empty() && contains_ci(&a.name, &partial) {
                            set.insert(a.name.as_str());
                        }
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "附件");
            }
            "email:" => {
                let mut set = BTreeSet::new();
                for item in vault.items.iter().filter(|i| !i.deleted) {
                    if item.username.contains('@') && contains_ci(&item.username, &partial) {
                        set.insert(item.username.as_str());
                    }
                }
                push_dynamic(&mut out, prefix_raw, set, "邮箱");
            }
            _ => {}
        }
    } else {
        let needle = body.to_lowercase();
        let negated = !neg_sign.is_empty();
        for (prefix, hint) in PREFIXES {
            if prefix.starts_with(&needle) {
                out.push(Suggestion {
                    token: format!("{neg_sign}{prefix}"),
                    hint: if negated { format!("排除{hint}") } else { (*hint).to_owned() },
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
    let head_len = scan_last_token(query).unwrap_or(query.len());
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
    let trimmed = url.trim();
    let has_ci_prefix = |s: &str, prefix: &str| {
        s.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    };
    if has_ci_prefix(trimmed, "passkey:") || has_ci_prefix(trimmed, "otpauth:") {
        return "";
    }
    let stripped = if has_ci_prefix(trimmed, "https://") {
        &trimmed[8..]
    } else if has_ci_prefix(trimmed, "http://") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = stripped.split(['/', '?', '#']).next().unwrap_or_default();
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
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

    #[test]
    fn quote_aware_tokens_and_escaping() {
        let mut vault = Vault::default();
        vault.folders.push(keyvault_core::model::Folder {
            id: "f1".to_owned(),
            name: "My Work".to_owned(),
            parent_id: None,
        });
        vault.folders.push(keyvault_core::model::Folder {
            id: "f2".to_owned(),
            name: "VIP \"Prod\"".to_owned(),
            parent_id: None,
        });

        assert_eq!(active_token("is:fav folder:\"My Work"), Some("folder:\"My Work"));
        let opts = suggestions(&vault, "is:fav folder:\"My Work");
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].token, "folder:\"My Work\"");
        assert_eq!(
            apply_suggestion("is:fav folder:\"My Work", &opts[0].token, true),
            "is:fav folder:\"My Work\" "
        );
        assert_eq!(format_value("folder:", "VIP \"Prod\""), "folder:\"VIP \\\"Prod\\\"\"");
        assert_eq!(active_token("is:fav folder:\"My Work\" "), None);
    }

    /// Wave 10：新限定词的前缀 / 值补全。
    #[test]
    fn wave10_limiters_complete() {
        let vault = crate::demo::demo_vault();
        // 前缀补全覆盖 email / field / attachment。
        assert_eq!(suggestions(&vault, "em")[0].token, "email:");
        assert_eq!(suggestions(&vault, "fie")[0].token, "field:");
        assert_eq!(suggestions(&vault, "att")[0].token, "attachment:");
        // is: 新值（归档 / 主密码重验）。
        let arch = suggestions(&vault, "is:arch");
        assert_eq!(arch.len(), 1);
        assert_eq!(arch[0].token, "is:archived");
        let rep = suggestions(&vault, "is:rep");
        assert_eq!(rep.len(), 1);
        assert_eq!(rep[0].token, "is:reprompt");
    }

    #[test]
    fn skips_deleted_items_and_cleans_hosts() {
        let mut vault = crate::demo::demo_vault();
        vault.items.clear();
        let mut alive = crate::demo::demo_vault().items[0].clone();
        alive.deleted = false;
        alive.username = "alive-user".to_owned();
        alive.tags = vec!["alive-tag".to_owned()];
        alive.urls = vec![
            "HTTPS://user:pass@Sub.Example.com:8443/path?q=1#frag".to_owned(),
            "passkey://github.com/cred".to_owned(),
            "OTPAUTH://totp/GitHub:alice?secret=AAA".to_owned(),
        ];
        let mut trashed = alive.clone();
        trashed.id = "trash-1".to_owned();
        trashed.deleted = true;
        trashed.username = "ghost-user".to_owned();
        trashed.tags = vec!["ghost-tag".to_owned()];
        trashed.urls = vec!["https://ghost.example.net/login".to_owned()];
        vault.items.push(alive);
        vault.items.push(trashed);

        assert!(suggestions(&vault, "tag:ghost").is_empty());
        assert!(suggestions(&vault, "user:ghost").is_empty());
        assert!(suggestions(&vault, "site:ghost").is_empty());
        let urls = suggestions(&vault, "site:");
        assert_eq!(urls.len(), 1);
        assert_eq!(urls[0].token, "site:Sub.Example.com:8443");
        assert_eq!(extract_host("http://example.com?a=1"), "example.com");
        assert_eq!(extract_host("https://example.com#top"), "example.com");
        assert_eq!(extract_host("PASSKEY:abc"), "");
        assert_eq!(extract_host("otpauth://totp/x"), "");
    }

    #[test]
    fn password_card_types_and_negation_completion() {
        let mut vault = crate::demo::demo_vault();
        vault.items.clear();
        let mut item = crate::demo::demo_vault().items[0].clone();
        item.deleted = false;
        item.fields = vec![keyvault_core::model::CustomField {
            label: "API Key".to_owned(),
            value: keyvault_core::model::SecretString::new("x"),
            hidden: true,
            kind: Default::default(),
        }];
        vault.items.push(item);

        // 新增前缀 password: / card-number:。
        assert!(suggestions(&vault, "pa").iter().any(|c| c.token == "password:"));
        assert_eq!(suggestions(&vault, "card")[0].token, "card-number:");

        // 新增类型值 bank / license / passport / gpg。
        for (q, expected) in [
            ("type:ba", "type:bank"),
            ("type:li", "type:license"),
            ("type:pas", "type:passport"),
            ("type:gp", "type:gpg"),
        ] {
            let opts = suggestions(&vault, q);
            assert_eq!(opts.len(), 1, "{q}");
            assert_eq!(opts[0].token, expected, "{q}");
        }

        // `-` 否定前缀与值补全。
        let neg_pref = suggestions(&vault, "git -ty");
        assert_eq!(neg_pref.len(), 1);
        assert_eq!(neg_pref[0].token, "-type:");
        assert!(!neg_pref[0].complete);
        assert_eq!(apply_suggestion("git -ty", &neg_pref[0].token, false), "git -type:");

        let neg_field = suggestions(&vault, "-field:");
        assert_eq!(neg_field.len(), 1);
        assert_eq!(neg_field[0].token, "-field:\"API Key\"");
        assert!(neg_field[0].complete);

        let neg_is = suggestions(&vault, "git -is:ar");
        assert_eq!(neg_is.len(), 1);
        assert_eq!(neg_is[0].token, "-is:archived");
        assert_eq!(apply_suggestion("git -is:ar", &neg_is[0].token, true), "git -is:archived ");
    }
}

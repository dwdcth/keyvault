//! `watchtower` 子命令：安全体检报告（8 类发现 + 总分；人读与 `--json`）。

use keyvault_core::watchtower::{self, Check, WatchtowerOptions};
use keyvault_core::Vault;
use serde_json::{json, Map, Value};

use crate::ctx::{json_pretty, CliCtx, CliError};
use crate::WatchtowerCmd;

/// 8 类检查（顺序即报告输出顺序；`mcp` 的 watchtower_summary 复用）。
pub const ALL_CHECKS: [Check; 8] = [
    Check::WeakPassword,
    Check::DuplicatePassword,
    Check::MissingTfa,
    Check::InsecureUrl,
    Check::ExpiringSoon,
    Check::DuplicateItem,
    Check::Incomplete,
    Check::Compromised,
];

/// dispatch `watchtower` 子命令，返回待打印文本。
pub fn dispatch(ctx: &CliCtx, cmd: &WatchtowerCmd) -> Result<String, CliError> {
    match cmd {
        WatchtowerCmd::Scan { json } => scan(ctx, *json),
    }
}

/// 安全体检：默认离线选项（不含 HIBP 在线查询）。
fn scan(ctx: &CliCtx, json: bool) -> Result<String, CliError> {
    let vault = ctx.unlock()?;
    if json {
        return json_pretty(&report_json(&vault));
    }
    let report = watchtower::scan(&vault.items, &WatchtowerOptions::default());
    let mut out = format!(
        "安全体检：得分 {}/100（100 最佳），共 {} 项发现\n",
        report.score,
        report.findings.len()
    );
    if report.findings.is_empty() {
        out.push_str("未发现安全问题。\n");
        return Ok(out);
    }
    for check in ALL_CHECKS {
        let count = report.count(check);
        if count == 0 {
            continue;
        }
        let items: Vec<String> = report
            .affected_ids(check)
            .iter()
            .map(|id| format!("{}（{id}）", item_name(&vault, id)))
            .collect();
        out.push_str(&format!(
            "  {}：{} 项 — {}\n",
            check.label(),
            count,
            items.join("，")
        ));
    }
    out.push_str("发现明细：\n");
    for f in &report.findings {
        out.push_str(&format!(
            "  [{}] {}（{}）：{}\n",
            f.check.label(),
            item_name(&vault, &f.item_id),
            f.item_id,
            f.detail
        ));
    }
    Ok(out)
}

/// 体检报告的 JSON 形态（`--json` 与 MCP `watchtower_summary` 共用）。
pub fn report_json(vault: &Vault) -> Value {
    let report = watchtower::scan(&vault.items, &WatchtowerOptions::default());
    let mut by_check = Map::new();
    for check in ALL_CHECKS {
        by_check.insert(check.label().to_owned(), json!(report.count(check)));
    }
    let findings: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "check": f.check.label(),
                "item_id": f.item_id,
                "item_name": item_name(vault, &f.item_id),
                "detail": f.detail,
            })
        })
        .collect();
    json!({
        "score": report.score,
        "total_findings": report.findings.len(),
        "by_check": Value::Object(by_check),
        "findings": findings,
    })
}

/// 条目 ID → 名称（未知 ID 显示占位）。
fn item_name(vault: &Vault, id: &str) -> String {
    vault
        .item(id)
        .map(|item| item.name.clone())
        .unwrap_or_else(|| "（未知条目）".to_owned())
}

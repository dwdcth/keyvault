//! MCP stdio Server（JSON-RPC 2.0，**行分隔 JSON**：每行一个请求对象）。
//!
//! - [`handle_request`]：行级纯函数（返回 `None` = 通知不回包）——全部协议
//!   测试直接喂行、断言回包字符串，不需要真起进程；
//! - [`serve_stdio`]：stdin 逐行读 → stdout 写回（stdout 保持纯 JSON-RPC；
//!   启动期校验失败走 stderr 由 `main` 统一转单行 `[错误] …` + 退出码 1）。
//!
//! 方法面：`initialize` / `notifications/*`（不回包）/ `ping`（回 `{}`）/
//! `tools/list` / `tools/call`；工具 `vault_search` / `vault_get_metadata` /
//! `gen_password` / `watchtower_summary`。默认输出不含密码明文，顶层
//! `--allow-secrets`（经 [`CliCtx::allow_secrets`]）才在 `vault_get_metadata`
//! 放行。未知方法 → JSON-RPC error `-32601`；params 非法 → `-32602`；
//! 行不是合法 JSON → `-32700`；请求结构不合法 → `-32600`。工具执行期错误
//! （条目不存在 / 保险库打开失败等）按 MCP 语义回 `result.isError = true`。

use std::io::{self, BufRead, Write};

use keyvault_core::generator::{self, PasswordOptions};
use keyvault_core::search::{self, SearchFilter};
use keyvault_core::totp;
use serde_json::{json, Map, Value};

use crate::ctx::{kind_key, CliCtx, CliError};
use crate::watchtower_cmd;

/// MCP 协议版本。
pub const PROTOCOL_VERSION: &str = "2024-11-05";
/// serverInfo.name。
pub const SERVER_NAME: &str = "keyvault-cli";

/// stdio 主循环：逐行读请求 → 逐行写响应。
pub fn serve_stdio(ctx: &CliCtx) -> Result<(), CliError> {
    // 启动即校验一次（坏密码 / 文件缺失立刻失败，客户端不会半路踩坑）。
    ctx.unlock()?;
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if let Some(response) = handle_request(ctx, &line) {
            writeln!(out, "{response}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// 行级处理器：一行请求 → 一行响应（`None` = 通知或空行，不回包）。
pub fn handle_request(ctx: &CliCtx, line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let value: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => return Some(error_response(Value::Null, -32700, "Parse error：行不是合法 JSON")),
    };
    let Some(obj) = value.as_object() else {
        return Some(error_response(
            Value::Null,
            -32600,
            "Invalid Request：请求必须是 JSON 对象",
        ));
    };
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        // 有 id 的畸形请求回 -32600；无 id 按通知丢弃。
        return obj
            .get("id")
            .map(|id| error_response(id.clone(), -32600, "Invalid Request：缺少 method 字段"));
    };
    // 通知（notifications/*）一律不回包。
    if method.starts_with("notifications/") {
        return None;
    }
    // 其余无 id 消息同样按通知处理。
    let id = obj.get("id")?.clone();
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    Some(dispatch_method(ctx, id, method, params))
}

/// 方法分发（id 已确定存在）。
fn dispatch_method(ctx: &CliCtx, id: Value, method: &str, params: Value) -> String {
    match method {
        "initialize" => ok_response(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION")},
            }),
        ),
        "ping" => ok_response(id, json!({})),
        "tools/list" => ok_response(id, json!({"tools": tools_def()})),
        "tools/call" => handle_tool_call(ctx, id, params),
        _ => error_response(id, -32601, &format!("Method not found：未知方法 {method}")),
    }
}

/// `tools/call` 分发：参数形状非法 → `-32602`；执行错误 → `isError` 工具结果。
fn handle_tool_call(ctx: &CliCtx, id: Value, params: Value) -> String {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, -32602, "Invalid params：tools/call 需要 params.name（字符串）");
    };
    // arguments 缺省（或 null）按空对象处理；显式非对象 → -32602。
    let empty = Map::new();
    let args = match params.get("arguments") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(obj)) => obj,
        Some(_) => {
            return error_response(id, -32602, "Invalid params：arguments 必须是对象");
        }
    };
    match name {
        "vault_search" => {
            let Some(query) = args.get("query").and_then(Value::as_str) else {
                return error_response(id, -32602, "Invalid params：vault_search 需要 arguments.query（字符串）");
            };
            finish(id, vault_search(ctx, query))
        }
        "vault_get_metadata" => {
            let Some(item_id) = args.get("id").and_then(Value::as_str) else {
                return error_response(id, -32602, "Invalid params：vault_get_metadata 需要 arguments.id（字符串）");
            };
            finish(id, vault_get_metadata(ctx, item_id))
        }
        "gen_password" => {
            let Some(length) = parse_length(args) else {
                return error_response(id, -32602, "Invalid params：length 需为 1..=128 的整数（可省略，默认 20）");
            };
            finish(id, gen_password(length))
        }
        "watchtower_summary" => {
            finish(id, ctx.unlock().map(|vault| watchtower_cmd::report_json(&vault)))
        }
        _ => error_response(id, -32602, &format!("Invalid params：未知工具 {name}")),
    }
}

/// 工具执行结果 → MCP 工具结果信封。
fn finish(id: Value, result: Result<Value, CliError>) -> String {
    match result {
        Ok(payload) => tool_ok(id, payload),
        Err(e) => tool_err(id, &e.to_string()),
    }
}

// ===== 工具实现 =====

/// `vault_search{query}`：条目概要列表（永不含密码）。
fn vault_search(ctx: &CliCtx, query: &str) -> Result<Value, CliError> {
    let vault = ctx.unlock()?;
    let filter = SearchFilter {
        query: query.to_owned(),
        ..SearchFilter::default()
    };
    let items = search::filter_items(&vault.items, &filter);
    let arr: Vec<Value> = items
        .iter()
        .map(|item| {
            json!({
                "id": item.id,
                "name": item.name,
                "username": item.username,
                "kind": kind_key(item.kind_tag()),
                "urls": item.urls,
            })
        })
        .collect();
    Ok(json!({"query": query, "count": arr.len(), "items": arr}))
}

/// `vault_get_metadata{id}`：条目元数据；`--allow-secrets` 才附密码与 TOTP 密钥。
fn vault_get_metadata(ctx: &CliCtx, item_id: &str) -> Result<Value, CliError> {
    let vault = ctx.unlock()?;
    let item = vault
        .items
        .iter()
        .find(|item| item.id == item_id)
        .ok_or_else(|| CliError::Message(format!("未找到条目：{item_id}")))?;
    let mut value = json!({
        "id": item.id,
        "name": item.name,
        "username": item.username,
        "kind": kind_key(item.kind_tag()),
        "urls": item.urls,
        "tags": item.tags,
        "favorite": item.favorite,
        "deleted": item.deleted,
        "created_at": item.created_at.to_rfc3339(),
        "updated_at": item.updated_at.to_rfc3339(),
    });
    if ctx.allow_secrets {
        value["password"] = json!(item.password.as_str());
        if let Some(cfg) = &item.totp {
            value["totp_secret"] = json!(cfg.secret.as_str());
            value["totp_otpauth"] = json!(totp::to_otpauth_url(cfg));
        }
    }
    Ok(value)
}

/// `gen_password{length?}`：生成结果直接输出（不算库内机密）。
fn gen_password(length: usize) -> Result<Value, CliError> {
    let opts = PasswordOptions {
        length,
        ..PasswordOptions::default()
    };
    let password = generator::generate_password(&opts)?;
    let bits = generator::password_entropy_bits(&opts);
    let (label, _) = generator::entropy_label(bits);
    Ok(json!({
        "length": length,
        "password": password,
        "entropy_bits": (bits * 10.0).round() / 10.0,
        "strength": label,
    }))
}

/// length 参数：缺省 20；须为 1..=128 整数。
fn parse_length(args: &Map<String, Value>) -> Option<usize> {
    match args.get("length") {
        None | Some(Value::Null) => Some(20),
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=128).contains(n))
            .map(|n| n as usize),
    }
}

/// `tools/list` 的四个工具定义。
fn tools_def() -> Value {
    json!([
        {
            "name": "vault_search",
            "description": "按关键词搜索保险库条目（名称 / 用户名 / URL 模糊匹配），返回条目概要（不含密码）",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "搜索关键词（按空白拆词，AND 语义）"}
                },
                "required": ["query"]
            }
        },
        {
            "name": "vault_get_metadata",
            "description": "按条目 ID 读取条目元数据（名称 / 用户名 / URL / 标签等；默认不含密码明文）",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "条目 UUID（可先经 vault_search 检索）"}
                },
                "required": ["id"]
            }
        },
        {
            "name": "gen_password",
            "description": "生成随机强密码（四类字符全开、排除易混字符）",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "length": {"type": "integer", "minimum": 1, "maximum": 128, "description": "密码长度（默认 20）"}
                }
            }
        },
        {
            "name": "watchtower_summary",
            "description": "保险库安全体检：8 类发现统计与 0..=100 健康分",
            "inputSchema": {"type": "object", "properties": {}}
        }
    ])
}

// ===== JSON-RPC 2.0 信封 =====

/// 成功响应。
fn ok_response(id: Value, result: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

/// 错误响应。
fn error_response(id: Value, code: i32, message: &str) -> String {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}).to_string()
}

/// 工具成功结果（载荷 JSON 作为 text 内容）。
fn tool_ok(id: Value, payload: Value) -> String {
    ok_response(
        id,
        json!({"content": [{"type": "text", "text": payload.to_string()}]}),
    )
}

/// 工具执行错误（JSON-RPC 层成功，`isError = true`）。
fn tool_err(id: Value, message: &str) -> String {
    ok_response(
        id,
        json!({"content": [{"type": "text", "text": message}], "isError": true}),
    )
}

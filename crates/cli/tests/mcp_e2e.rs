//! MCP Server 集成测试（命令面测试见 `cli_e2e.rs`；共享底稿见 `common/`）。
//!
//! 覆盖 `mcp serve` 契约：行级 JSON-RPC 2.0 信封（initialize / 通知不回包 /
//! ping / tools/list / 错误码 -32700·-32601·-32602）、tools/call 四工具、
//! 默认禁止密码明文（`--allow-secrets` 才放行）、真进程 stdio 往返。

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use keyvault_cli::ctx::CliCtx;
use keyvault_cli::mcp;
use keyvault_core::store;
use serde_json::{json, Value};
use tempfile::TempDir;

mod common;

use common::*;

fn mcp_call(ctx: &CliCtx, line: &str) -> Value {
    parse_json(&mcp::handle_request(ctx, line).expect("请求应回包"))
}

fn mcp_text(ctx: &CliCtx, line: &str) -> String {
    mcp_call(ctx, line)["result"]["content"][0]["text"]
        .as_str()
        .expect("工具结果应含 text")
        .to_owned()
}

// ===== mcp serve 行级 JSON-RPC =====

#[test]
fn mcp_protocol_envelope_and_tools_list() {
    let (_dir, ctx) = setup();
    // initialize → 2024-11-05 + capabilities + serverInfo
    let v = mcp_call(
        &ctx,
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    );
    assert_eq!(v["jsonrpc"], "2.0");
    assert_eq!(v["id"], 1);
    assert_eq!(v["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(v["result"]["serverInfo"]["name"], "keyvault-cli");
    assert!(v["result"]["serverInfo"]["version"].is_string());
    assert!(v["result"]["capabilities"]["tools"].is_object());

    // 通知（无 id）与空行不回包
    assert!(mcp::handle_request(&ctx, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).is_none());
    assert!(mcp::handle_request(&ctx, "   ").is_none());

    // ping → {}（字符串 id 原样回显）
    let v = mcp_call(&ctx, r#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#);
    assert_eq!(v["id"], "abc");
    assert_eq!(v["result"], json!({}));

    // tools/list：四个工具的 name / description / inputSchema
    let v = mcp_call(&ctx, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    let tools = v["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for expected in ["vault_search", "vault_get_metadata", "gen_password", "watchtower_summary"] {
        assert!(names.contains(&expected), "缺工具 {expected}");
    }
    assert_eq!(names.len(), 4);
    assert!(tools.iter().all(|t| t["description"].is_string() && t["inputSchema"].is_object()));

    // 未知方法 → -32601；非法 JSON → -32700（id null）
    let v = mcp_call(&ctx, r#"{"jsonrpc":"2.0","id":3,"method":"no/such-method"}"#);
    assert_eq!(v["error"]["code"], -32601);
    assert_eq!(v["id"], 3);
    let v = mcp_call(&ctx, "not-json");
    assert_eq!(v["error"]["code"], -32700);
    assert!(v["id"].is_null());
}

#[test]
fn mcp_tools_call_default_hides_secrets() {
    let (_dir, ctx) = setup();
    // vault_search：概要列表、不含密码明文
    let text = mcp_text(
        &ctx,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"git"}}}"#,
    );
    let payload = parse_json(&text);
    assert_eq!(payload["count"], 1);
    assert_eq!(payload["items"][0]["name"], "GitHub");
    assert!(!text.contains(PW), "不得含密码明文：{text}");

    // vault_get_metadata：默认无 password / totp_secret 字段
    let text = mcp_text(
        &ctx,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_get_metadata","arguments":{"id":"item-github"}}}"#,
    );
    let payload = parse_json(&text);
    assert_eq!(payload["name"], "GitHub");
    assert!(payload.get("password").is_none(), "{text}");
    assert!(!text.contains(TOTP_SECRET), "{text}");

    // 参数非法 → -32602（缺 query / 未知工具 / length 越界 / 类型错 / arguments 非对象）
    for line in [
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vault_search","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"gen_password","arguments":{"length":0}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"gen_password","arguments":{"length":"x"}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"watchtower_summary","arguments":"not-object"}}"#,
    ] {
        assert_eq!(mcp_call(&ctx, line)["error"]["code"], -32602, "{line}");
    }
    // arguments 缺省按空对象（无参工具可直接调）
    let v = mcp_call(&ctx, r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"watchtower_summary"}}"#);
    assert!(v["error"].is_null() && v["result"]["content"].is_array(), "{v}");

    // 条目不存在 → isError 工具错误（非 JSON-RPC error）
    let v = mcp_call(&ctx, r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"vault_get_metadata","arguments":{"id":"no-such-id"}}}"#);
    assert!(v["error"].is_null() && v["result"]["isError"] == true, "{v}");

    // gen_password：缺省 20 位；显式 8 位
    let payload = parse_json(&mcp_text(&ctx, r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"gen_password","arguments":{}}}"#));
    assert_eq!(payload["password"].as_str().unwrap().chars().count(), 20);
    assert!(payload["strength"].is_string());
    let payload = parse_json(&mcp_text(&ctx, r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"gen_password","arguments":{"length":8}}}"#));
    assert_eq!(payload["password"].as_str().unwrap().len(), 8);

    // watchtower_summary
    let payload = parse_json(&mcp_text(&ctx, r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"watchtower_summary","arguments":{}}}"#));
    assert!(payload["score"].as_u64().unwrap() < 100);
    assert_eq!(payload["by_check"].as_object().unwrap().len(), 8);
}

#[test]
fn mcp_allow_secrets_reveals_password() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("v.kvlt");
    store::create(&path, MASTER, &sample_vault()).unwrap();
    let ctx = CliCtx::resolve(path, Some(MASTER), true).unwrap();
    let payload = parse_json(&mcp_text(
        &ctx,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"vault_get_metadata","arguments":{"id":"item-github"}}}"#,
    ));
    assert_eq!(payload["password"], PW);
    assert_eq!(payload["totp_secret"], TOTP_SECRET);
    // vault_search 即便 --allow-secrets 也不返回密码（该工具本就无此字段）
    let text = mcp_text(
        &ctx,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"git"}}}"#,
    );
    assert!(!text.contains(PW), "{text}");
}

// ===== mcp serve 真进程 stdio 往返（行分隔 JSON）=====

#[test]
fn mcp_serve_process_stdio_roundtrip() {
    let (dir, _ctx) = setup();
    let mut child = Command::new(env!("CARGO_BIN_EXE_keyvault-cli"))
        .arg("--vault")
        .arg(dir.path().join("vault.kvlt"))
        .arg("--password")
        .arg(MASTER)
        .args(["mcp", "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn keyvault-cli");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let notification = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let search = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vault_search","arguments":{"query":"git"}}}"#;
        writeln!(stdin, "{initialize}").unwrap();
        writeln!(stdin, "{notification}").unwrap(); // 通知不回包
        writeln!(stdin, "{search}").unwrap();
        stdin.flush().unwrap();
    }
    drop(child.stdin.take()); // EOF → 服务端优雅退出

    let lines: Vec<String> = BufReader::new(child.stdout.take().expect("stdout"))
        .lines()
        .map(|l| l.expect("读行"))
        .collect();
    let status = child.wait().expect("wait");
    assert!(status.success(), "serve 应正常退出：{status}");
    assert_eq!(lines.len(), 2, "请求各回一行、通知不回包：{lines:?}");
    let init = parse_json(&lines[0]);
    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    let search = parse_json(&lines[1]);
    let text = search["result"]["content"][0]["text"].as_str().expect("text");
    assert_eq!(parse_json(text)["items"][0]["name"], "GitHub");
    assert!(!lines[1].contains(PW), "默认不得回密码明文：{lines:?}");
}

//! # KeyVault CLI（`keyvault-cli`）
//!
//! 命令行入口 + MCP Server（stdio JSON-RPC 2.0，零重依赖手写实现）。
//!
//! ## 冻结契约：子命令面（clap derive，实现者保持 CLI 表面不变）
//!
//! ```text
//! keyvault-cli [全局选项] <COMMAND>
//!   --vault <PATH>      保险库文件（默认 keyvault_core::store::vault_default_path()）
//!   --password <STR>    主密码（缺省读环境变量 KEYVAULT_PASSWORD；再缺省时命令报错退出）
//!
//! vault status                                  保险库存在性 / 条目统计 / 账户列表
//! vault list [--json]                           全部存活条目（id/名称/用户名/类型/更新时间）
//! vault search <QUERY> [--json]                 名称 / 用户名 / URL 模糊匹配
//! vault get <ID-OR-NAME> [--allow-secrets]      条目详情；密码/TOTP 密钥默认遮蔽（•••）
//!                                               --allow-secrets 才输出明文
//! vault totp <ID-OR-NAME>                       当前 TOTP 验证码（明文；本命令语义即取码）
//!
//! gen password [--length 20] [--upper/--lower/--digits/--symbols] [--exclude-ambiguous]
//! gen passphrase [--words 6] [--sep -] [--no-capitalize]
//! gen pin [--length 6] [--no-repeats]
//! gen ssh [--comment keyvault]                  生成结果直接输出（生成器输出不算库内机密）
//!
//! watchtower scan [--json]                      安全体检：8 类发现 + 总分
//!
//! kdbx import <FILE> [--kdbx-password <STR>]    导入 .kdbx 条目并入本地保险库后保存
//! kdbx export <FILE> --account <ID>             把指定账户条目导出为 .kdbx4
//!                                               （kdbx 口令同 --password 主密码语义，见各命令 --help）
//!
//! browser-host install|uninstall|status         Native Messaging 清单（复用 browser-bridge
//!                                               manifest 模块；host 二进制定位：当前可执行
//!                                               文件同目录的 keyvault-browser-host）
//!
//! env list                                       全部环境变量条目（id/名称/变量数，Wave 4）
//! env export <ID-OR-NAME> [--out <FILE>]         导出 .env 文本（缺省 stdout）
//! env run <ID-OR-NAME> -- <CMD> [ARGS…]          以条目变量注入子进程运行（明文不落盘，
//!                                               stdio 透传，退出码透传）
//!
//! mcp serve [--allow-secrets]                   stdio JSON-RPC 2.0 MCP Server：
//!                                               方法 initialize / notifications/initialized /
//!                                               ping / tools/list / tools/call；
//!                                               工具 vault_search / vault_get_metadata /
//!                                               gen_password / watchtower_summary
//!                                               （默认不含密码明文；--allow-secrets 才放行）
//! ```
//!
//! 退出码：0 成功；1 运行错误（错误信息走 stderr，单行 `[错误] …`）；
//! 2 参数错误（clap 自带）。
//!
//! ## 模块布局（实现者按此拆分，单文件 ≤ 600 行）
//!
//! - `main.rs`：clap 定义 + dispatch（薄）；
//! - `ctx.rs`：`CliCtx`（vault 路径 / 密码来源 / secrets 策略 / 打开与解锁）；
//! - `vault_cmd.rs` / `gen_cmd.rs` / `watchtower_cmd.rs` / `kdbx_cmd.rs` /
//!   `host_cmd.rs`：各命令实现（输出人读文本；`--json` 走 serde_json）；
//! - `mcp.rs`：MCP stdio 服务（`serve_stdio(ctx)` 主循环 + 可单测的
//!   `handle_request(ctx, &str) -> Option<String>` 行级处理器）。
//!
//! ## 测试纪律（tempfile，绝不触碰真实 ~/.local/share 保险库）
//!
//! `tests/cli_e2e.rs`：tempdir 内 `store::create` 造库 → 经 `Cli::try_parse_from`
//! 断言解析 / 直接调用命令函数断言输出：status/list/search/get（默认遮蔽 +
//! --allow-secrets 明文）/totp/gen 全家族/watchtower scan/kdbx import→export 往返 /
//! browser-host status（HOME 指 tempdir）/ mcp serve 行级 JSON-RPC（initialize →
//! tools/list → tools/call vault_search / gen_password / watchtower_summary，
//! 断言 JSON-RPC 2.0 信封与默认无密码明文）。
//!
//! ## 实现说明（Wave 2 子代理 C）
//!
//! clap 定义与 dispatch 位于库目标 `src/lib.rs`（`keyvault_cli::run`），使集成
//! 测试无需真实进程即可调用 `Cli::try_parse_from` 与各命令函数；本文件仅做
//! 解析 + 退出码（0 成功 / 1 运行错误 / 2 参数错误由 clap 自带）。

use clap::Parser;

use keyvault_cli::{run, Cli};

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(&cli) {
        eprintln!("[错误] {e}");
        std::process::exit(1);
    }
}

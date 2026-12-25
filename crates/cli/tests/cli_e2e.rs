//! CLI 命令集成测试（MCP 协议测试见 `mcp_e2e.rs`；共享底稿见 `common/`）。
//!
//! 覆盖 `src/main.rs` 契约清单的命令面：解析面 / 密码来源与错误路径 /
//! vault status·list·search·get（默认遮蔽 + --allow-secrets 明文）·totp /
//! gen 全家族 / watchtower scan / kdbx import→export 往返 / browser-host
//! （home 指 tempdir，不碰真实 HOME）。

use std::fs;

use clap::Parser;
use keyvault_cli::ctx::CliCtx;
use keyvault_cli::{gen_cmd, host_cmd, kdbx_cmd, vault_cmd, watchtower_cmd};
use keyvault_cli::{Cli, Commands, GenCmd, HostCmd, KdbxCmd, McpCmd, VaultCmd, WatchtowerCmd};
use keyvault_core::{store, totp, TotpConfig};
use serde_json::json;
use tempfile::TempDir;

mod common;

use common::*;

fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from(args).expect("解析失败")
}

fn get_out(ctx: &CliCtx, id: &str, allow: bool) -> String {
    vault_cmd::dispatch(
        ctx,
        &VaultCmd::Get {
            id_or_name: id.into(),
            allow_secrets: allow,
        },
    )
    .unwrap()
}

// ===== 解析面 =====

#[test]
fn parse_surface_matches_contract() {
    let cli = parse(&[
        "keyvault-cli", "--vault", "/tmp/v.kvlt", "--password", "p",
        "vault", "get", "GitHub", "--allow-secrets",
    ]);
    assert_eq!(cli.vault.as_deref(), Some(std::path::Path::new("/tmp/v.kvlt")));
    assert_eq!(cli.password.as_deref(), Some("p"));
    assert!(matches!(
        cli.command,
        Commands::Vault {
            cmd: VaultCmd::Get {
                ref id_or_name,
                allow_secrets: true
            }
        } if id_or_name == "GitHub"
    ));
    // 全局选项允许出现在子命令之后
    assert!(matches!(
        parse(&["keyvault-cli", "vault", "list", "--json", "--vault", "x"]).command,
        Commands::Vault { cmd: VaultCmd::List { json: true } }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "gen", "pin", "--no-repeats", "--length", "8"]).command,
        Commands::Gen { cmd: GenCmd::Pin { length: 8, no_repeats: true } }
    ));
    // 字符类开关缺省 None；--symbols=false 显式关闭
    assert!(matches!(
        parse(&["keyvault-cli", "gen", "password", "--length", "32", "--symbols=false"]).command,
        Commands::Gen {
            cmd: GenCmd::Password { length: 32, symbols: Some(false), .. }
        }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "browser-host", "status"]).command,
        Commands::BrowserHost { cmd: HostCmd::Status }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "mcp", "serve", "--allow-secrets"]).command,
        Commands::Mcp { cmd: McpCmd::Serve { allow_secrets: true } }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "kdbx", "export", "out.kdbx", "--account", "acc-1"]).command,
        Commands::Kdbx { cmd: KdbxCmd::Export { .. } }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "kdbx", "import", "in.kdbx", "--kdbx-password", "k"]).command,
        Commands::Kdbx { cmd: KdbxCmd::Import { .. } }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "watchtower", "scan", "--json"]).command,
        Commands::Watchtower { cmd: WatchtowerCmd::Scan { json: true } }
    ));
    // 未知命令 / 缺子命令 → 参数错误（clap 退出码 2）
    assert!(Cli::try_parse_from(["keyvault-cli", "不存在"]).is_err());
    assert!(Cli::try_parse_from(["keyvault-cli"]).is_err());
}

// ===== 密码来源与错误路径（含 run dispatch 冒烟）=====

#[test]
fn password_source_and_error_paths() {
    let (dir, _ctx) = setup();
    let vault_path = dir.path().join("vault.kvlt");

    assert!(CliCtx::resolve(vault_path.clone(), Some(MASTER), false).is_ok());
    // 空串视同未提供；环境变量缺省时 → 单行错误提示环境变量
    if std::env::var_os("KEYVAULT_PASSWORD").is_none() {
        for password in [None, Some("")] {
            let err = CliCtx::resolve(vault_path.clone(), password, false).unwrap_err();
            assert!(err.to_string().contains("KEYVAULT_PASSWORD"), "实际：{err}");
        }
    }
    // 错误密码 → BadPassword
    let ctx = CliCtx::resolve(vault_path.clone(), Some("wrong-password"), false).unwrap();
    let err = vault_cmd::dispatch(&ctx, &VaultCmd::List { json: false }).unwrap_err();
    assert!(err.to_string().contains("主密码不正确"), "实际：{err}");
    // 保险库文件不存在
    let ctx = CliCtx::resolve(dir.path().join("none.kvlt"), Some(MASTER), false).unwrap();
    let err = vault_cmd::dispatch(&ctx, &VaultCmd::Status).unwrap_err();
    assert!(err.to_string().contains("保险库文件不存在"), "实际：{err}");

    // run() dispatch：gen 不需要密码；vault 无密码 → 运行错误
    keyvault_cli::run(&parse(&["keyvault-cli", "gen", "pin", "--length", "4"]))
        .expect("gen 不应需要主密码");
    let cli = parse(&["keyvault-cli", "vault", "list"]);
    if std::env::var_os("KEYVAULT_PASSWORD").is_none() {
        assert!(keyvault_cli::run(&cli).is_err());
    }
}

// ===== vault status / list / search =====

#[test]
fn vault_status_list_search() {
    let (dir, ctx) = setup();
    let out = vault_cmd::dispatch(&ctx, &VaultCmd::Status).unwrap();
    assert!(out.contains(dir.path().join("vault.kvlt").display().to_string().as_str()));
    assert!(out.contains("3 存活") && out.contains("1 回收站"), "{out}");
    assert!(out.contains("acc-local") && out.contains("本地保险库"), "{out}");

    let text = vault_cmd::dispatch(&ctx, &VaultCmd::List { json: false }).unwrap();
    for name in ["GitHub", "旧论坛", "服务器密钥", "item-github"] {
        assert!(text.contains(name), "list 应含 {name}：\n{text}");
    }
    assert!(!text.contains("已删除笔记"), "回收站条目不应出现：\n{text}");
    let json = vault_cmd::dispatch(&ctx, &VaultCmd::List { json: true }).unwrap();
    assert_eq!(parse_json(&json).as_array().unwrap().len(), 3);

    let search = |query: &str, json: bool| {
        vault_cmd::dispatch(
            &ctx,
            &VaultCmd::Search {
                query: query.into(),
                json,
            },
        )
        .unwrap()
    };
    let text = search("git", false);
    assert!(text.contains("GitHub") && !text.contains("旧论坛"), "{text}");
    let v = parse_json(&search("git", true));
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["name"], "GitHub");
    assert_eq!(v[0]["kind"], "login");
    assert!(search("zzz-不存在", false).contains("（无匹配条目）"));
    assert_eq!(parse_json(&search("zzz-不存在", true)), json!([]));
}

// ===== vault get：默认遮蔽 + --allow-secrets 明文 =====

#[test]
fn vault_get_masks_secrets_by_default() {
    let (_dir, ctx) = setup();
    let out = get_out(&ctx, "GitHub", false);
    assert!(out.contains("•••（18 位）"), "密码应按长度遮蔽：\n{out}");
    assert!(out.contains("•••（32 位）"), "TOTP 密钥应遮蔽：\n{out}");
    assert!(!out.contains(PW) && !out.contains(TOTP_SECRET), "{out}");
    assert!(out.contains("dev@example.com") && out.contains("https://github.com"), "{out}");
    assert!(out.contains("已配置"), "{out}");

    let out = get_out(&ctx, "GitHub", true);
    assert!(out.contains(PW) && out.contains(TOTP_SECRET), "{out}");
    // 按 ID 同样命中
    assert!(get_out(&ctx, "item-github", false).contains("•••（18 位）"));

    // SSH 条目：公钥可见、私钥默认遮蔽 / --allow-secrets 明文
    let out = get_out(&ctx, "服务器密钥", false);
    assert!(out.contains("SHA256:testfp"), "{out}");
    assert!(out.contains("ssh-ed25519 AAAAC3NzaC1lZDI1test"), "{out}");
    assert!(!out.contains("PrIvAtEtest"), "{out}");
    assert!(get_out(&ctx, "服务器密钥", true).contains("PrIvAtEtest"));

    // 未找到
    let err = vault_cmd::dispatch(
        &ctx,
        &VaultCmd::Get {
            id_or_name: "不存在".into(),
            allow_secrets: false,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("未找到"), "实际：{err}");
}

// ===== vault totp =====

#[test]
fn vault_totp_outputs_current_code() {
    let (_dir, ctx) = setup();
    let before = now_unix();
    let out = vault_cmd::dispatch(
        &ctx,
        &VaultCmd::Totp {
            id_or_name: "GitHub".into(),
        },
    )
    .unwrap();
    let after = now_unix();
    let code = out.trim();
    assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()), "应 6 位数字：{out}");
    let config: TotpConfig = serde_json::from_value(json!({
        "algorithm": "sha1", "digits": 6, "period": 30,
        "secret": TOTP_SECRET, "issuer": null, "account_name": null,
    }))
    .unwrap();
    assert!(
        code == totp::code(&config, before) || code == totp::code(&config, after),
        "验证码与 core 计算不一致：{code}"
    );
    let err = vault_cmd::dispatch(
        &ctx,
        &VaultCmd::Totp {
            id_or_name: "旧论坛".into(),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("未配置 TOTP"), "实际：{err}");
}

// ===== gen 全家族 =====

#[test]
fn gen_family_outputs_generated_values() {
    let password = gen_cmd::dispatch(&GenCmd::Password {
        length: 20,
        upper: None,
        lower: None,
        digits: None,
        symbols: None,
        exclude_ambiguous: None,
    })
    .unwrap();
    assert_eq!(password.chars().count(), 20);
    assert!(password.chars().any(|c| c.is_ascii_uppercase()));
    assert!(password.chars().any(|c| c.is_ascii_lowercase()));
    assert!(password.chars().any(|c| c.is_ascii_digit()));
    assert!(password.chars().any(|c| !c.is_alphanumeric()));

    let no_symbols = gen_cmd::dispatch(&GenCmd::Password {
        length: 32,
        upper: None,
        lower: None,
        digits: None,
        symbols: Some(false),
        exclude_ambiguous: Some(false),
    })
    .unwrap();
    assert_eq!(no_symbols.chars().count(), 32);
    assert!(no_symbols.chars().all(|c| c.is_alphanumeric()), "{no_symbols}");

    let passphrase = gen_cmd::dispatch(&GenCmd::Passphrase {
        words: 4,
        sep: ".".into(),
        no_capitalize: true,
    })
    .unwrap();
    assert_eq!(passphrase.matches('.').count(), 3, "{passphrase}");
    assert!(!passphrase.chars().any(|c| c.is_ascii_uppercase()), "{passphrase}");

    let pin = gen_cmd::dispatch(&GenCmd::Pin { length: 8, no_repeats: true }).unwrap();
    let mut unique: Vec<char> = pin.chars().collect();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), 8, "no-repeats 应各位互异：{pin}");

    let ssh = gen_cmd::dispatch(&GenCmd::Ssh { comment: "keyvault".into() }).unwrap();
    for fragment in ["ssh-ed25519", "SHA256:", "BEGIN OPENSSH PRIVATE KEY", "keyvault"] {
        assert!(ssh.contains(fragment), "{ssh}");
    }
}

// ===== watchtower scan =====

#[test]
fn watchtower_scan_reports_findings() {
    let (_dir, ctx) = setup();
    let text = watchtower_cmd::dispatch(&ctx, &WatchtowerCmd::Scan { json: false }).unwrap();
    assert!(text.contains("得分") && text.contains("旧论坛"), "{text}");

    let v = parse_json(&watchtower_cmd::dispatch(&ctx, &WatchtowerCmd::Scan { json: true }).unwrap());
    assert!(v["score"].as_u64().unwrap() < 100, "含弱密码应 < 100");
    let total = v["total_findings"].as_u64().unwrap();
    assert!(total >= 3, "弱密码 + 未开2FA + 不安全链接至少 3 项");
    let by_check = v["by_check"].as_object().unwrap();
    assert_eq!(by_check.len(), 8, "by_check 应覆盖 8 类");
    assert!(by_check["弱密码"].as_u64().unwrap() >= 1);
    assert!(by_check["未开2FA"].as_u64().unwrap() >= 1);
    assert!(by_check["不安全链接"].as_u64().unwrap() >= 1);
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len() as u64, total);
    assert!(findings.iter().all(|f| f["item_id"].is_string() && f["detail"].is_string()));
}

// ===== kdbx import → export 往返 =====

#[test]
fn kdbx_export_then_import_roundtrip() {
    let (dir, ctx) = setup();
    let kdbx_file = dir.path().join("export.kdbx");

    let out = kdbx_cmd::dispatch(
        &ctx,
        &KdbxCmd::Export {
            file: kdbx_file.clone(),
            account: "acc-local".into(),
        },
    )
    .unwrap();
    assert!(kdbx_file.is_file() && out.contains("已导出 4 条条目"), "{out}");

    // 未知账户 → 报错
    let err = kdbx_cmd::dispatch(
        &ctx,
        &KdbxCmd::Export {
            file: dir.path().join("x.kdbx"),
            account: "acc-不存在".into(),
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("账户不存在"), "实际：{err}");

    // 新保险库导入（kdbx 口令缺省回退主密码）
    let dir2 = TempDir::new().unwrap();
    let mut vault2 = sample_vault();
    vault2.items.clear();
    let vault2_path = dir2.path().join("vault2.kvlt");
    store::create(&vault2_path, MASTER, &vault2).unwrap();
    let ctx2 = CliCtx::resolve(vault2_path, Some(MASTER), false).unwrap();
    let out = kdbx_cmd::dispatch(
        &ctx2,
        &KdbxCmd::Import {
            file: kdbx_file.clone(),
            kdbx_password: None,
        },
    )
    .unwrap();
    assert!(out.contains("导入 4 条条目"), "{out}");

    // 条目并入（回收站条目保持 deleted，不进 list）
    let json = vault_cmd::dispatch(&ctx2, &VaultCmd::List { json: true }).unwrap();
    let arr = parse_json(&json).as_array().unwrap().clone();
    assert_eq!(arr.len(), 3, "3 存活条目应导入：{json}");
    for name in ["GitHub", "服务器密钥"] {
        assert!(arr.iter().any(|i| i["name"] == name), "应含 {name}：{json}");
    }
    // TOTP 幸存：按名称取码
    let out = vault_cmd::dispatch(
        &ctx2,
        &VaultCmd::Totp {
            id_or_name: "GitHub".into(),
        },
    )
    .unwrap();
    assert!(out.trim().len() == 6, "导入条目应可取 TOTP：{out}");

    // 导入不存在的文件 → 报错
    let err = kdbx_cmd::dispatch(
        &ctx2,
        &KdbxCmd::Import {
            file: dir2.path().join("nope.kdbx"),
            kdbx_password: None,
        },
    )
    .unwrap_err();
    assert!(!err.to_string().is_empty());
}

// ===== browser-host（home 指 tempdir，不碰真实 HOME）=====

#[test]
fn browser_host_status_install_uninstall() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().to_path_buf();
    let out = host_cmd::status(&home);
    for browser in ["Chrome", "Chromium", "Edge", "Brave", "Firefox", "Vivaldi"] {
        assert!(out.contains(&format!("{browser}：未安装")), "{out}");
    }

    // install_at：伪造宿主二进制 → 五份清单落盘且指向该二进制
    let exe = dir.path().join("bin").join("keyvault-browser-host");
    fs::create_dir_all(exe.parent().unwrap()).unwrap();
    fs::write(&exe, b"#!/bin/sh\nexit 0\n").unwrap();
    let out = host_cmd::install_at(&home, &exe).unwrap();
    assert_eq!(out.matches("已安装").count(), 6, "{out}");
    let manifest = home
        .join(".config/google-chrome/NativeMessagingHosts/org.keepassxc.keepassxc_browser.json");
    let content = fs::read_to_string(&manifest).unwrap();
    assert!(content.contains(exe.to_str().unwrap()), "{content}");
    assert_eq!(host_cmd::status(&home).matches("已安装").count(), 6);

    let out = host_cmd::uninstall(&home).unwrap();
    assert_eq!(out.matches("已卸载").count(), 6, "{out}");
    assert!(!manifest.exists());
    assert_eq!(host_cmd::status(&home).matches("未安装").count(), 6);
    assert!(host_cmd::uninstall(&home).is_err(), "无清单可删应如实报错");
}

// ===== env（Wave 4：list / export；run 的注入逻辑由 core::env_export 单测覆盖）=====

/// 独立建库：1 个 Env 条目 + 1 个登录条目（列表过滤验证）。
fn env_setup() -> (TempDir, CliCtx) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.kvlt");
    let mut vault = sample_vault();
    vault.items.push(make_item("item-env", "部署变量", json!({
        "kind": {"kind": "env", "variables": [
            {"key": "DATABASE_URL", "value": "postgres://u:p@localhost/db"},
            {"key": "API_TOKEN", "value": "tok-42"},
        ]},
    })));
    store::create(&path, MASTER, &vault).expect("造库");
    let ctx = CliCtx::resolve(path, Some(MASTER), false).expect("ctx");
    (dir, ctx)
}

#[test]
fn env_parse_surface() {
    assert!(matches!(
        parse(&["keyvault-cli", "env", "list"]).command,
        Commands::Env { .. }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "env", "export", "部署变量", "--out", "/tmp/x.env"]).command,
        Commands::Env { .. }
    ));
    // `--` 后的子命令整段收集（clap last=true）
    assert!(matches!(
        parse(&["keyvault-cli", "env", "run", "部署变量", "--", "sh", "-c", "echo $API_TOKEN"])
            .command,
        Commands::Env { .. }
    ));
}

#[test]
fn env_list_and_export() {
    use keyvault_cli::env_cmd::{self, EnvCmd};
    let (_dir, ctx) = env_setup();
    // export 到 stdout 走 print!（不可捕获）→ 用 --out 落文件断言内容。
    let out_path = std::env::temp_dir().join(format!("kv-env-test-{}.env", std::process::id()));
    env_cmd::dispatch(
        &ctx,
        &EnvCmd::Export {
            id_or_name: "部署变量".into(),
            out: Some(out_path.to_string_lossy().into_owned()),
        },
    )
    .unwrap();
    let text = fs::read_to_string(&out_path).unwrap();
    fs::remove_file(&out_path).ok();
    assert!(text.contains("DATABASE_URL=postgres://u:p@localhost/db"), "{text}");
    assert!(text.contains("API_TOKEN=tok-42"), "{text}");
    // 非 Env 条目报错。
    let err = env_cmd::dispatch(
        &ctx,
        &EnvCmd::Export {
            id_or_name: "GitHub".into(),
            out: None,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("不是环境变量类型"), "{err}");
}

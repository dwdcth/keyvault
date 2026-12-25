//! Wave 7 端到端测试：多源导入（Bitwarden JSON / Chrome CSV，文件夹去重）、
//! OpenPGP CLI 全往返（keygen → fingerprint → sign → verify → encrypt →
//! decrypt，全程纯 Rust rPGP、零外部 gpg 进程）、宿主二进制名平台断言。
//!
//! 纪律：tempfile 隔离，不依赖 `KEYVAULT_PASSWORD` / 真实 HOME（密码一律
//! `--password` / `CliCtx::resolve` 显式传入）；断言只看计数 / 名称 / Armor
//! 形态，绝不打印明文密码。

mod common;

use std::fs;

use clap::Parser;
use keyvault_cli::ctx::CliCtx;
use keyvault_cli::{gpg_cmd, host_cmd, import_cmd, Cli, Commands, GpgCmd, ImportKind};
use tempfile::TempDir;

use common::MASTER;

fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from(args).expect("解析失败")
}

/// 造临时保险库并返回 (vault 路径字符串, tempdir)。
fn setup_vault() -> (String, TempDir) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("vault.kvlt");
    keyvault_core::store::create(&path, MASTER, &common::sample_vault()).expect("造库");
    (path.to_str().unwrap().to_owned(), dir)
}

/// 解锁临时保险库做断言。
fn unlock(path: &str) -> keyvault_core::model::Vault {
    CliCtx::resolve(path.into(), Some(MASTER), false)
        .unwrap()
        .unlock()
        .expect("解锁")
}

// ===== 解析面 =====

#[test]
fn import_and_gpg_parse_surface() {
    // import：四种来源 + 1password 别名 + 未知来源报错。
    assert!(matches!(
        parse(&["keyvault-cli", "import", "bitwarden", "bw.json"]).command,
        Commands::Import { kind: ImportKind::Bitwarden, .. }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "import", "1password", "1p.csv"]).command,
        Commands::Import { kind: ImportKind::OnePassword, .. }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "import", "onepassword", "1p.csv"]).command,
        Commands::Import { kind: ImportKind::OnePassword, .. }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "import", "firefox", "ff.csv"]).command,
        Commands::Import { kind: ImportKind::Firefox, .. }
    ));
    assert!(Cli::try_parse_from(["keyvault-cli", "import", "lastpass", "x"]).is_err());

    // gpg：keygen 全参数 / verify 三文件 / encrypt 的 --pub 多次收集。
    assert!(matches!(
        parse(&[
            "keyvault-cli", "gpg", "keygen",
            "--user-id", "A <a@b.c>", "--password", "pw",
            "--out-pub", "pub.asc", "--out-sec", "sec.asc",
        ]).command,
        Commands::Gpg { cmd: GpgCmd::Keygen { .. } }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "gpg", "verify", "--pub", "p.asc", "--sig", "s.asc", "--in", "m.txt"]).command,
        Commands::Gpg { cmd: GpgCmd::Verify { .. } }
    ));
    assert!(matches!(
        parse(&["keyvault-cli", "gpg", "sign", "--key", "sec.asc", "--in", "m.txt", "--out", "m.sig"]).command,
        Commands::Gpg { cmd: GpgCmd::Sign { .. } }
    ));
    let cli = parse(&[
        "keyvault-cli", "gpg", "encrypt", "--pub", "a.asc", "--pub", "b.asc", "--in", "m.txt",
    ]);
    match cli.command {
        Commands::Gpg {
            cmd: GpgCmd::Encrypt { pub_keys, .. },
        } => assert_eq!(pub_keys.len(), 2, "--pub 应可多次出现"),
        other => panic!("应为 gpg encrypt：{other:?}"),
    }
    // encrypt 缺 --pub → 参数错误。
    assert!(Cli::try_parse_from(["keyvault-cli", "gpg", "encrypt", "--in", "m.txt"]).is_err());
    assert!(matches!(
        parse(&["keyvault-cli", "gpg", "decrypt", "--key", "sec.asc", "--in", "m.pgp"]).command,
        Commands::Gpg { cmd: GpgCmd::Decrypt { .. } }
    ));
}

// ===== import bitwarden：端到端（run dispatch）+ 文件夹去重 =====

/// 最小 Bitwarden 明文 JSON 导出：2 文件夹 + 2 login 条目（字段格式对照
/// `core/src/importers/bitwarden.rs` 测试 fixture）。
const BW_JSON: &str = r#"{
  "encrypted": false,
  "folders": [
    {"id": "old-folder-1", "name": "工作"},
    {"id": "old-folder-2", "name": "个人"}
  ],
  "items": [
    {
      "id": "cipher-a", "type": 1, "name": "示例站点", "folderId": "old-folder-1",
      "login": {
        "username": "user@example.com", "password": "p@ss-42",
        "uris": [{"uri": "https://example.com"}]
      }
    },
    {
      "id": "cipher-b", "type": 1, "name": "个人站点", "folderId": "old-folder-2",
      "login": {"username": "me@example.com", "password": "p2"}
    }
  ]
}"#;

#[test]
fn import_bitwarden_merges_folders_and_dedupes() {
    let (vault_path, dir) = setup_vault();
    let json_path = dir.path().join("bw.json");
    fs::write(&json_path, BW_JSON).unwrap();

    // 端到端：Cli 解析 → run dispatch（含密码解析与 relock 保存）。
    keyvault_cli::run(&parse(&[
        "keyvault-cli",
        "--vault", vault_path.as_str(),
        "--password", MASTER,
        "import", "bitwarden", json_path.to_str().unwrap(),
    ]))
    .expect("import bitwarden 应成功");

    let vault = unlock(&vault_path);
    assert_eq!(vault.alive_count(), 5, "3 存活 + 2 导入");
    assert_eq!(vault.folders.len(), 2);
    let item = vault.items.iter().find(|i| i.name == "示例站点").unwrap();
    assert_eq!(item.account_id, "acc-local", "导入条目应归一到主账户");
    assert_eq!(item.username, "user@example.com");
    assert_eq!(item.urls, vec!["https://example.com"]);
    assert_eq!(
        vault.folder_name(item.folder_id.as_deref()),
        Some("工作"),
        "folder_id 应改写为导入文件夹的有效 id"
    );

    // 再次导入同一文件：条目翻倍，同名文件夹去重复用（不产生重复）。
    let ctx = CliCtx::resolve(vault_path.clone().into(), Some(MASTER), false).unwrap();
    let out = import_cmd::dispatch(&ctx, ImportKind::Bitwarden, &json_path).unwrap();
    assert!(out.contains("2 条条目"), "汇总文案：{out}");
    let vault = unlock(&vault_path);
    assert_eq!(vault.alive_count(), 7, "导入两次共 4 条新增");
    assert_eq!(
        vault.folders.iter().filter(|f| f.name == "工作").count(),
        1,
        "同名文件夹应去重复用"
    );
    assert_eq!(vault.folders.len(), 2);
    // 两次导入的条目 folder_id 均指向同一个「工作」文件夹 id。
    let work_id = vault
        .folders
        .iter()
        .find(|f| f.name == "工作")
        .unwrap()
        .id
        .clone();
    let linked = vault
        .items
        .iter()
        .filter(|i| i.name == "示例站点" && i.folder_id.as_deref() == Some(work_id.as_str()))
        .count();
    assert_eq!(linked, 2, "两次导入的条目都应挂到同一个文件夹：{work_id}");
}

// ===== import chrome：CSV 追加 + 坏输入报错 =====

#[test]
fn import_chrome_csv_appends_login_items() {
    let (vault_path, dir) = setup_vault();
    let csv_path = dir.path().join("chrome.csv");
    fs::write(
        &csv_path,
        "name,url,username,password\n淘宝,https://www.taobao.com,买家一号,购物密码99\n",
    )
    .unwrap();

    keyvault_cli::run(&parse(&[
        "keyvault-cli",
        "--vault", vault_path.as_str(),
        "--password", MASTER,
        "import", "chrome", csv_path.to_str().unwrap(),
    ]))
    .expect("import chrome 应成功");

    let vault = unlock(&vault_path);
    assert_eq!(vault.alive_count(), 4);
    let item = vault.items.iter().find(|i| i.name == "淘宝").unwrap();
    assert_eq!(item.account_id, "acc-local");
    assert_eq!(item.username, "买家一号");
    assert_eq!(item.urls, vec!["https://www.taobao.com"]);
    assert!(vault.folders.is_empty(), "CSV 导入不产生文件夹");

    // 单行垃圾文本被当作「仅表头」CSV → 0 条条目（行级容错，不报错）。
    let bad = dir.path().join("bad.csv");
    fs::write(&bad, "这不是 CSV").unwrap();
    let ctx = CliCtx::resolve(vault_path.clone().into(), Some(MASTER), false).unwrap();
    let out = import_cmd::dispatch(&ctx, ImportKind::Chrome, &bad).unwrap();
    assert!(out.contains("0 条条目"), "单行垃圾按表头处理：{out}");
    let vault = unlock(&vault_path);
    assert_eq!(vault.alive_count(), 4, "垃圾输入不应新增条目");

    // 空文件 → Format 错误（CSV 缺少表头）。
    let empty = dir.path().join("empty.csv");
    fs::write(&empty, "").unwrap();
    let err = keyvault_cli::run(&parse(&[
        "keyvault-cli",
        "--vault", vault_path.as_str(),
        "--password", MASTER,
        "import", "firefox", empty.to_str().unwrap(),
    ]))
    .unwrap_err();
    assert!(err.to_string().contains("表头"), "实际：{err}");

    // 文件不存在 → 带路径的清晰错误。
    let err = keyvault_cli::run(&parse(&[
        "keyvault-cli",
        "--vault", vault_path.as_str(),
        "--password", MASTER,
        "import", "firefox", dir.path().join("nope.csv").to_str().unwrap(),
    ]))
    .unwrap_err();
    assert!(err.to_string().contains("读取导入文件失败"), "实际：{err}");
}

// ===== gpg 全往返（零外部 gpg 进程）=====

#[test]
fn gpg_keygen_sign_verify_encrypt_decrypt_roundtrip() {
    let dir = TempDir::new().unwrap();
    let pub_path = dir.path().join("pub.asc");
    let sec_path = dir.path().join("sec.asc");
    let plain_path = dir.path().join("msg.txt");
    const SECRET_MSG: &str = "KeyVault Wave 7 端到端测试明文\nsecond line 中文";

    // keygen（带口令，Armor 落盘）。
    let out = gpg_cmd::dispatch(&GpgCmd::Keygen {
        user_id: "KeyVault 测试 <test@example.com>".into(),
        password: Some("pgp-pass".into()),
        out_pub: Some(pub_path.clone()),
        out_sec: Some(sec_path.clone()),
    })
    .unwrap();
    assert!(pub_path.is_file() && sec_path.is_file(), "{out}");
    assert!(out.contains("指纹："), "{out}");
    let fp_keygen = out
        .lines()
        .find(|l| l.starts_with("指纹："))
        .unwrap()
        .trim_start_matches("指纹：")
        .to_owned();
    assert_eq!(fp_keygen.len(), 40, "40 位大写 hex 指纹：{fp_keygen}");
    assert!(fs::read_to_string(&pub_path)
        .unwrap()
        .contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    assert!(fs::read_to_string(&sec_path)
        .unwrap()
        .contains("-----BEGIN PGP PRIVATE KEY BLOCK-----"));

    // fingerprint 子命令与 keygen 输出一致。
    let out = gpg_cmd::dispatch(&GpgCmd::Fingerprint {
        pub_file: pub_path.clone(),
    })
    .unwrap();
    assert_eq!(out.trim(), format!("指纹：{fp_keygen}"));

    // sign（detached Armor 落盘）→ verify 通过。
    fs::write(&plain_path, SECRET_MSG).unwrap();
    let sig_path = dir.path().join("msg.txt.sig");
    let out = gpg_cmd::dispatch(&GpgCmd::Sign {
        key: sec_path.clone(),
        password: Some("pgp-pass".into()),
        input: plain_path.clone(),
        out: Some(sig_path.clone()),
    })
    .unwrap();
    assert!(out.contains("签名已写入") && sig_path.is_file());
    assert!(fs::read_to_string(&sig_path)
        .unwrap()
        .contains("-----BEGIN PGP SIGNATURE-----"));
    let out = gpg_cmd::dispatch(&GpgCmd::Verify {
        pub_key: pub_path.clone(),
        sig: sig_path.clone(),
        input: plain_path.clone(),
    })
    .unwrap();
    assert!(out.contains("验签通过"), "{out}");
    assert!(out.contains(&fp_keygen), "应附公钥指纹：{out}");

    // 篡改明文 → verify 返回错误。
    let tampered = dir.path().join("tampered.txt");
    fs::write(&tampered, "被篡改的内容").unwrap();
    let err = gpg_cmd::dispatch(&GpgCmd::Verify {
        pub_key: pub_path.clone(),
        sig: sig_path.clone(),
        input: tampered,
    })
    .unwrap_err();
    assert!(err.to_string().contains("验签失败"), "实际：{err}");

    // encrypt（stdout Armor）→ decrypt（--out 落盘）→ 明文相等。
    let cipher = gpg_cmd::dispatch(&GpgCmd::Encrypt {
        pub_keys: vec![pub_path.clone()],
        input: plain_path.clone(),
        out: None,
    })
    .unwrap();
    assert!(cipher.contains("-----BEGIN PGP MESSAGE-----"));
    let cipher_path = dir.path().join("msg.txt.pgp");
    fs::write(&cipher_path, &cipher).unwrap();
    let dec_path = dir.path().join("dec.txt");
    gpg_cmd::dispatch(&GpgCmd::Decrypt {
        key: sec_path.clone(),
        password: Some("pgp-pass".into()),
        input: cipher_path.clone(),
        out: Some(dec_path.clone()),
    })
    .unwrap();
    assert_eq!(fs::read_to_string(&dec_path).unwrap(), SECRET_MSG);

    // 错误口令 → 解密失败（错误路径）。
    let err = gpg_cmd::dispatch(&GpgCmd::Decrypt {
        key: sec_path,
        password: Some("wrong-pass".into()),
        input: cipher_path,
        out: None,
    })
    .unwrap_err();
    assert!(err.to_string().contains("解密失败"), "实际：{err}");
}

// ===== 宿主二进制名（Windows .exe 后缀）=====

#[test]
fn host_binary_name_matches_platform() {
    let name = host_cmd::host_binary_name();
    if cfg!(windows) {
        assert_eq!(name, "keyvault-browser-host.exe");
    } else {
        assert_eq!(name, "keyvault-browser-host");
    }
}

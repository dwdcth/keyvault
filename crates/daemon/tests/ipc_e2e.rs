//! 无 GUI 端到端测试：tempdir 内建真实加密保险库 + 专用 config.toml（browser /
//! ssh / lan 全关）→ 专用线程 `run(cfg)` → 客户端有界重试连上控制 socket →
//! 按 proto 契约逐项断言 status / unlock / list / get / totp / generate /
//! backup_now / lock / prompt / quit 全链路。
//!
//! 纪律：杀 daemon 只用 `Op::Quit` + JoinHandle（严禁 pkill）；连接重试
//! deadline 5s / 20ms 步进（严禁无限 sleep）。

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use keyvault_core::model::{
    Account, AccountKind, ItemKind, LoginData, SecretString, TotpAlgorithm, TotpConfig, Vault,
    VaultItem,
};
use keyvault_core::store;
use keyvault_daemon::proto::{LanAction, Op, PromptAction, Request, Response};
use keyvault_daemon::{run, DaemonConfig};

/// 测试主密码。
const MASTER_PASSWORD: &str = "主密码-正确密码-2026";
/// 带 TOTP 的条目 ID（固定 UUID 便于断言）。
const ITEM_TOTP_ID: &str = "11111111-1111-1111-1111-111111111111";
/// 普通登录条目 ID。
const ITEM_PLAIN_ID: &str = "22222222-2222-2222-2222-222222222222";

/// 测试保险库：1 条带 TOTP 的中文登录 + 1 条普通登录。
fn test_vault() -> Vault {
    let now = chrono::Utc::now();
    let account = Account {
        id: "acct-local".to_owned(),
        label: "本地保险库".to_owned(),
        kind: AccountKind::Local,
        color_seed: 7,
        locked: false,
        created_at: now,
        updated_at: now,
        last_sync_at: None,
    };
    let with_totp = VaultItem {
        id: ITEM_TOTP_ID.to_owned(),
        account_id: account.id.clone(),
        name: "示例站点".to_owned(),
        username: "用户甲".to_owned(),
        password: SecretString::new("密码甲-P@ss"),
        urls: vec!["https://example.com/".to_owned()],
        totp: Some(TotpConfig {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            secret: SecretString::new("JBSWY3DPEHPK3PXP"),
            issuer: Some("示例".to_owned()),
            account_name: Some("用户甲".to_owned()),
        }),
        notes: "中文备注内容".to_owned(),
        tags: vec!["标签甲".to_owned()],
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: ItemKind::Login(LoginData::default()),
        folder_id: None,
        favorite: true,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: Some(now),
        created_at: now,
        updated_at: now,
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    };
    let plain = VaultItem {
        id: ITEM_PLAIN_ID.to_owned(),
        account_id: account.id.clone(),
        name: "普通登录".to_owned(),
        username: "user2@example.com".to_owned(),
        password: SecretString::new("pw2-普通密码"),
        urls: Vec::new(),
        totp: None,
        notes: String::new(),
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind: ItemKind::Login(LoginData::default()),
        folder_id: None,
        favorite: false,
        deleted: false,
        deleted_at: None,
        expires_at: None,
        password_changed_at: None,
        created_at: now,
        updated_at: now,
    reprompt: false,
    archived_at: None,
    password_history: Vec::new(),
    uri_match_modes: Default::default(),
    custom_icon: None,
    };
    Vault {
        accounts: vec![account],
        folders: Vec::new(),
        items: vec![with_totp, plain],
        sends: Vec::new(),
        sync_state: Default::default(),
        passkeys: Vec::new(),
        gen_history: Vec::new(),
        resource_key: None,
    }
}

/// 全托管服务关闭的测试配置（daemon 职能只剩控制 IPC + 状态机）。
const CONFIG_TOML: &str = "\
auto_lock_minutes = 15

[browser]
enabled = false

[ssh_agent]
enabled = false

[lan]
enabled = false
";

/// 控制客户端（单连接行分帧）。
struct Client {
    reader: BufReader<UnixStream>,
    next_id: u64,
}

impl Client {
    /// 有界重试连接（deadline 5s / 20ms 步进）。
    fn connect_bounded(socket: &Path) -> std::io::Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match UnixStream::connect(socket) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
                    return Ok(Self { reader: BufReader::new(stream), next_id: 1 });
                }
                Err(_e) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// 发一条请求收一条响应。
    fn call(&mut self, op: Op) -> Response {
        let id = self.next_id;
        self.next_id += 1;
        self.call_id(id, op)
    }

    fn call_id(&mut self, id: u64, op: Op) -> Response {
        let req = Request { id, op };
        let stream = self.reader.get_mut();
        stream.write_all(req.encode().as_bytes()).expect("写请求失败");
        stream.write_all(b"\n").expect("写换行失败");
        stream.flush().expect("flush 失败");
        let mut line = String::new();
        let n = self.reader.read_line(&mut line).expect("读响应失败");
        assert!(n > 0, "daemon 提前关闭连接");
        let resp: Response = serde_json::from_str(line.trim_end()).expect("响应解析失败");
        assert_eq!(resp.id, id, "响应序号应回显请求序号");
        resp
    }

    /// 断言成功的请求，返回 result 载荷。
    fn result(&mut self, op: Op) -> serde_json::Value {
        let resp = self.call(op);
        assert!(resp.ok, "请求意外失败：{:?}", resp.error);
        resp.result.expect("成功响应应带 result")
    }
}

#[test]
fn ipc_end_to_end_full_flow() {
    let dir = tempfile::tempdir().expect("tempdir 失败");
    let vault_path = dir.path().join("测试库.kvlt");
    store::create(&vault_path, MASTER_PASSWORD, &test_vault()).expect("建库失败");
    let config_path = dir.path().join("config.toml");
    std::fs::write(&config_path, CONFIG_TOML).expect("写配置失败");
    let socket = dir.path().join("keyvaultd.sock");

    let daemon_cfg = DaemonConfig {
        vault_path: vault_path.clone(),
        config_path,
        socket_path: Some(socket.clone()),
        spawn_prompt_app: false,
        prompt_app_path: None,
    };
    let handle = std::thread::spawn(move || run(daemon_cfg));

    let mut client = Client::connect_bounded(&socket).expect("5 秒内未连上控制 socket");

    // ① 初始 status：锁定、0 条目、路径回显、lan 关闭。
    let st = client.result(Op::Status);
    assert_eq!(st["locked"], true);
    assert_eq!(st["item_count"], 0);
    assert_eq!(st["vault_path"].as_str().unwrap(), vault_path.display().to_string());
    assert_eq!(st["lan"]["enabled"], false);
    assert!(!st["version"].as_str().unwrap().is_empty());

    // ② 未解锁 list → 空列表（非错误）。
    let li = client.result(Op::List { query: String::new(), limit: 100 });
    assert!(li["items"].as_array().unwrap().is_empty());

    // ③ 错误密码 → ok:false。
    let resp = client.call(Op::Unlock { password: keyvault_core::model::SecretString::new("这是错误密码") });
    assert!(!resp.ok, "错误密码不应解锁");
    assert!(resp.error.as_deref().is_some_and(|e| !e.is_empty()));

    // ④ 正确密码解锁 → status 变为未解锁且条目数 ≥ 2。
    let resp = client.call(Op::Unlock { password: keyvault_core::model::SecretString::new(MASTER_PASSWORD) });
    assert!(resp.ok, "正确密码应解锁：{:?}", resp.error);
    let st = client.result(Op::Status);
    assert_eq!(st["locked"], false);
    assert!(st["item_count"].as_u64().unwrap() >= 2);

    // ⑤ list 命中（中文关键词）。
    let li = client.result(Op::List { query: "示例".to_owned(), limit: 50 });
    let items = li["items"].as_array().unwrap();
    assert_eq!(items.len(), 1, "「示例」应只命中带 TOTP 条目");
    assert_eq!(items[0]["id"].as_str().unwrap(), ITEM_TOTP_ID);
    assert_eq!(items[0]["name"].as_str().unwrap(), "示例站点");
    assert_eq!(items[0]["username"].as_str().unwrap(), "用户甲");
    assert_eq!(items[0]["has_totp"], true);
    assert_eq!(items[0]["favorite"], true);

    // ⑥ get：明文密码与原文一致（中文往返）。
    let g = client.result(Op::Get { item: ITEM_TOTP_ID.to_owned() });
    assert_eq!(g["password"].as_str().unwrap(), "密码甲-P@ss");
    assert_eq!(g["notes"].as_str().unwrap(), "中文备注内容");
    assert_eq!(g["urls"][0].as_str().unwrap(), "https://example.com/");
    assert!(g["totp_uri"].as_str().is_some_and(|u| u.starts_with("otpauth://")));
    let resp = client.call(Op::Get { item: "不存在的条目".to_owned() });
    assert!(!resp.ok);

    // ⑦ totp：6 位数字、剩余秒数 ≤ 30；无 TOTP 条目 → ok:false。
    let t = client.result(Op::Totp { item: ITEM_TOTP_ID.to_owned() });
    let code = t["code"].as_str().unwrap();
    assert_eq!(code.len(), 6, "TOTP 应为 6 位：{code}");
    assert!(code.chars().all(|c| c.is_ascii_digit()), "TOTP 应全数字：{code}");
    assert!(t["remaining_secs"].as_u64().unwrap() <= 30);
    let resp = client.call(Op::Totp { item: ITEM_PLAIN_ID.to_owned() });
    assert!(!resp.ok, "无 TOTP 条目应 ok:false");

    // ⑧ generate：长度符合且不含被排除的符号。
    let generated = client.result(Op::Generate {
        length: 24,
        upper: true,
        lower: true,
        digits: true,
        symbols: false,
        exclude_ambiguous: true,
    });
    let value = generated["value"].as_str().unwrap();
    assert_eq!(value.len(), 24);
    assert!(!value.contains(['!', '@', '#', '$']), "symbols=false 不应出符号：{value}");

    // ⑨ backup_now：返回的备份路径真实存在（文件名为 keyvault-<时间戳>.kvlt.bak）。
    let b = client.result(Op::BackupNow);
    let backup_path = PathBuf::from(b["path"].as_str().unwrap());
    assert!(backup_path.is_file(), "备份文件应存在：{}", backup_path.display());

    // ⑩ prompt list：无待决 → 空数组。
    let p = client.result(Op::Prompt { action: PromptAction::List });
    assert!(p.as_array().unwrap().is_empty());
    let resp = client.call(Op::Prompt { action: PromptAction::Get { prompt: "p-1".to_owned() } });
    assert!(!resp.ok);
    let resp = client.call(Op::Prompt {
        action: PromptAction::Respond { prompt: "p-1".to_owned(), approved: true },
    });
    assert!(!resp.ok);

    // ⑪ lan status（禁用路径，B 轨未实现不影响）。
    let lan = client.result(Op::Lan { action: LanAction::Status });
    assert_eq!(lan["enabled"], false);
    assert_eq!(lan["devices"].as_array().unwrap().len(), 0);

    // ⑫ lock → get 失败、list 回空。
    let resp = client.call(Op::Lock);
    assert!(resp.ok);
    let resp = client.call(Op::Get { item: ITEM_TOTP_ID.to_owned() });
    assert!(!resp.ok, "锁定后取明文必须失败");
    let li = client.result(Op::List { query: String::new(), limit: 100 });
    assert!(li["items"].as_array().unwrap().is_empty());

    // ⑬ quit：优雅退出（线程 Ok 返回，socket 文件删除）。
    let resp = client.call(Op::Quit);
    assert!(resp.ok);
    let joined = handle.join().expect("daemon 线程不应 panic");
    assert!(joined.is_ok(), "run 应返回 Ok：{joined:?}");
    assert!(!socket.exists(), "退出后应删除控制 socket 文件");
}

//! 回环 HTTPS 全矩阵集成测试：真实 TLS + 真实 HTTP，绝不依赖真实网卡 / 外网。
//!
//! 覆盖：未配对 401 → 错码 401 → 连续错码 429（Retry-After）→ 正码配对 →
//! /api/me 权限 → 搜索 / 详情 403(read_only) / TOTP / 生成 / 导出 403(hide_export) →
//! 提权第二台设备 → revoke / logout 吊销 → 静态资源与响应头 → 指纹形状 → stop。

use std::sync::Arc;

use keyvault_lan_server::{
    serve, GenerateParams, ItemDetail, ItemSummary, LanConfig, TotpNow, VaultBackend,
};
use serde_json::Value;

struct FakeBackend;

const TOTP_ID: &str = "totp1";
const PLAIN_ID: &str = "plain2";

fn summary(id: &str, name: &str, username: &str, url: Option<&str>, has_totp: bool, favorite: bool) -> ItemSummary {
    ItemSummary {
        id: id.to_owned(),
        name: name.to_owned(),
        username: username.to_owned(),
        url: url.map(str::to_owned),
        has_totp,
        favorite,
    }
}

impl VaultBackend for FakeBackend {
    fn list(&self, query: &str, limit: usize) -> Vec<ItemSummary> {
        let all = vec![
            summary(TOTP_ID, "GitHub 主账号", "banshan", Some("https://github.com"), true, true),
            summary(PLAIN_ID, "内网路由器", "admin", Some("http://192.168.1.1"), false, false),
        ];
        let q = query.to_lowercase();
        all.into_iter()
            .filter(|s| {
                q.is_empty()
                    || s.name.to_lowercase().contains(&q)
                    || s.username.to_lowercase().contains(&q)
                    || s.url.as_deref().unwrap_or("").to_lowercase().contains(&q)
            })
            .take(limit)
            .collect()
    }

    fn get(&self, id: &str) -> Option<ItemDetail> {
        match id {
            TOTP_ID => Some(ItemDetail {
                id: TOTP_ID.to_owned(),
                name: "GitHub 主账号".to_owned(),
                username: "banshan".to_owned(),
                password: "hunter2-super-secret".to_owned(),
                url: Some("https://github.com".to_owned()),
                notes: "恢复码在保险柜".to_owned(),
                totp_uri: Some("otpauth://totp/GitHub:banshan?secret=JBSWY3DPEHPK3PXP".to_owned()),
                tags: vec!["dev".to_owned(), "重要".to_owned()],
                updated_at: "2026-12-25T00:00:00Z".to_owned(),
            }),
            PLAIN_ID => Some(ItemDetail {
                id: PLAIN_ID.to_owned(),
                name: "内网路由器".to_owned(),
                username: "admin".to_owned(),
                password: "router-pw-123".to_owned(),
                url: Some("http://192.168.1.1".to_owned()),
                notes: String::new(),
                totp_uri: None,
                tags: vec![],
                updated_at: "2026-12-24T00:00:00Z".to_owned(),
            }),
            _ => None,
        }
    }

    fn totp(&self, id: &str) -> Option<TotpNow> {
        match id {
            TOTP_ID => Some(TotpNow { code: "493021".to_owned(), remaining_secs: 17 }),
            _ => None,
        }
    }

    fn generate(&self, params: &GenerateParams) -> Result<String, String> {
        let mut charset = String::new();
        if params.upper { charset.push_str("ABCDEFGHJKLMNPQRSTUVWXYZ"); }
        if params.lower { charset.push_str("abcdefghijkmnpqrstuvwxyz"); }
        if params.digits { charset.push_str("23456789"); }
        if params.symbols { charset.push_str("!@#$%^&*-_=+?"); }
        if params.exclude_ambiguous {
            charset = charset.chars().filter(|c| !"IlO01o".contains(*c)).collect();
        }
        if charset.is_empty() {
            return Err("至少选择一种字符集".to_owned());
        }
        // 无 rand 依赖：确定性循环取字符（仅验证长度 / 字符集语义）
        Ok((0..params.length)
            .map(|i| charset.as_bytes()[i % charset.len()] as char)
            .collect())
    }
}

fn make_client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true) // 仅测试：自签证书
        .build()
        .expect("测试客户端构建失败")
}

fn authed(client: &reqwest::blocking::Client, url: &str, token: &str) -> reqwest::blocking::Response {
    client
        .get(url)
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .expect("请求失败")
}

#[test]
fn https_loopback_full_matrix() {
    let startup = serve(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(FakeBackend),
        LanConfig { read_only: true, hide_export: true, pqc_tls: false },
        None, // 纯内存设备表
    )
    .expect("serve 启动失败");
    let base = format!("https://{}", startup.bind_addr);
    let client = make_client();

    // ① 未配对 → 401
    let resp = client.get(format!("{base}/api/items")).send().unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let body: Value = resp.json().unwrap();
    assert_eq!(body["error"], "未授权");

    // ② 错码 → 401
    let resp = client
        .post(format!("{base}/api/pair"))
        .json(&serde_json::json!({ "code": "000001", "name": "测试设备A" }))
        .send()
        .unwrap();
    assert_eq!(resp.status(), 401, "错码应 401");
    assert_eq!(resp.headers()["cache-control"], "no-store");

    // ③ 连续错码（退避期内）→ 429 + Retry-After
    let resp = client
        .post(format!("{base}/api/pair"))
        .json(&serde_json::json!({ "code": "000002" }))
        .send()
        .unwrap();
    assert_eq!(resp.status(), 429, "第二次错码应触发限速");
    assert!(resp.headers().contains_key("retry-after"), "429 必须带 Retry-After");
    assert_eq!(resp.headers()["cache-control"], "no-store");

    // 等退避窗口（1 次失败 → 1 秒）过去
    std::thread::sleep(std::time::Duration::from_millis(1500));

    // ④ 正码配对 → 200 + token + 只读权限
    let code = startup.handle.new_pairing_code();
    assert_eq!(code.code.len(), 6);
    let resp = client
        .post(format!("{base}/api/pair"))
        .json(&serde_json::json!({ "code": code.code, "name": "测试设备A" }))
        .send()
        .unwrap();
    assert_eq!(resp.status(), 200, "退避后正码应放行");
    let body: Value = resp.json().unwrap();
    let token1 = body["token"].as_str().expect("token").to_owned();
    assert!(!token1.is_empty());
    assert_eq!(body["read_only"], true);
    assert_eq!(body["hide_export"], true);

    // ⑤ /api/me 权限正确
    let resp = authed(&client, &format!("{base}/api/me"), &token1);
    assert_eq!(resp.status(), 200);
    let me: Value = resp.json().unwrap();
    assert_eq!(me["read_only"], true);
    assert_eq!(me["hide_export"], true);
    assert_eq!(me["device_name"], "测试设备A");

    // ⑥ 搜索命中
    let resp = authed(&client, &format!("{base}/api/items?q=github"), &token1);
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let list: Value = resp.json().unwrap();
    assert_eq!(list["items"].as_array().unwrap().len(), 1);
    assert_eq!(list["items"][0]["id"], TOTP_ID);

    // ⑦ read_only → 详情 403
    let resp = authed(&client, &format!("{base}/api/items/{TOTP_ID}"), &token1);
    assert_eq!(resp.status(), 403);

    // ⑧ TOTP：read_only 也可用，6 位码
    let resp = authed(&client, &format!("{base}/api/items/{TOTP_ID}/totp"), &token1);
    assert_eq!(resp.status(), 200);
    let totp: Value = resp.json().unwrap();
    assert_eq!(totp["code"].as_str().unwrap().len(), 6);
    assert!(totp["code"].as_str().unwrap().bytes().all(|b| b.is_ascii_digit()));
    assert!(totp["remaining_secs"].as_u64().is_some());
    // 无 TOTP 条目 → 404
    let resp = authed(&client, &format!("{base}/api/items/{PLAIN_ID}/totp"), &token1);
    assert_eq!(resp.status(), 404);
    // 不存在条目 → 404
    let resp = authed(&client, &format!("{base}/api/items/nope/totp"), &token1);
    assert_eq!(resp.status(), 404);

    // ⑨ 生成器长度正确
    let resp = client
        .post(format!("{base}/api/generate"))
        .header("Authorization", format!("Bearer {token1}"))
        .json(&serde_json::json!({ "length": 32 }))
        .send()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let generated: Value = resp.json().unwrap();
    assert_eq!(generated["value"].as_str().unwrap().len(), 32);

    // ⑩ hide_export → 导出 403
    let resp = authed(&client, &format!("{base}/api/export"), &token1);
    assert_eq!(resp.status(), 403);

    // ⑪ read_only=false 的第二台设备 → 详情 200 密码正确、导出 200
    let code2 = startup.handle.new_pairing_code(); // 旧码即刻作废
    let resp = client
        .post(format!("{base}/api/pair"))
        .json(&serde_json::json!({ "code": code2.code, "name": "测试设备B" }))
        .send()
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().unwrap();
    let token2 = body["token"].as_str().unwrap().to_owned();
    // 主机侧提权第二台设备
    let devices = startup.handle.paired_devices();
    assert_eq!(devices.len(), 2);
    let dev_b = devices.iter().find(|d| d.name == "测试设备B").expect("设备B");
    assert!(startup.handle.set_device_flags(&dev_b.id, false, false));
    // /api/me 反映新权限
    let resp = authed(&client, &format!("{base}/api/me"), &token2);
    let me: Value = resp.json().unwrap();
    assert_eq!(me["read_only"], false);
    assert_eq!(me["hide_export"], false);
    // 详情 200 + 明文密码
    let resp = authed(&client, &format!("{base}/api/items/{TOTP_ID}"), &token2);
    assert_eq!(resp.status(), 200);
    let detail: Value = resp.json().unwrap();
    assert_eq!(detail["password"], "hunter2-super-secret");
    assert_eq!(detail["username"], "banshan");
    // 导出 200：全量两条
    let resp = authed(&client, &format!("{base}/api/export"), &token2);
    assert_eq!(resp.status(), 200);
    let exported: Value = resp.json().unwrap();
    assert_eq!(exported.as_array().unwrap().len(), 2);

    // ⑫ 主机侧 revoke 设备A → 原 token 401
    let dev_a = devices.iter().find(|d| d.name == "测试设备A").expect("设备A");
    assert!(startup.handle.revoke(&dev_a.id));
    let resp = authed(&client, &format!("{base}/api/items"), &token1);
    assert_eq!(resp.status(), 401, "被撤销 Token 必须 401");

    // ⑬ 设备B 登出 → 204 → token 401
    let resp = client
        .post(format!("{base}/api/logout"))
        .header("Authorization", format!("Bearer {token2}"))
        .send()
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    let resp = authed(&client, &format!("{base}/api/items"), &token2);
    assert_eq!(resp.status(), 401);
    // 设备表清空（revoke + logout 各掉一台）
    assert!(startup.handle.paired_devices().is_empty());

    // ⑭ 静态资源：200 + 正确 Content-Type + no-store + 无 CORS 头
    for (path, ctype_prefix) in [("/", "text/html"), ("/app.css", "text/css"), ("/app.js", "application/javascript")] {
        let resp = client.get(format!("{base}{path}")).send().unwrap();
        assert_eq!(resp.status(), 200, "{path} 应 200");
        let ct = resp.headers()["content-type"].to_str().unwrap().to_owned();
        assert!(ct.starts_with(ctype_prefix), "{path} Content-Type={ct}");
        assert_eq!(resp.headers()["cache-control"], "no-store");
        assert!(!resp.headers().contains_key("access-control-allow-origin"), "禁止 CORS 头");
    }
    // 未知 API 路径 → 404 + no-store + JSON 错误体
    let resp = client.get(format!("{base}/api/unknown")).send().unwrap();
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    assert!(resp.text().unwrap().contains("error"));

    // ⑮ 端口 0 → 系统分配；指纹 95 字符大写冒号分组
    assert_ne!(startup.bind_addr.port(), 0);
    assert_eq!(startup.bind_addr.ip().to_string(), "127.0.0.1");
    assert_eq!(startup.tls_sha256_fingerprint.len(), 95);
    let groups: Vec<&str> = startup.tls_sha256_fingerprint.split(':').collect();
    assert_eq!(groups.len(), 32);
    assert!(groups.iter().all(|g| {
        g.len() == 2 && g.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
    }));

    // 服务运行中（stop(self) 消费句柄，先在克隆上断言）
    let handle_probe = startup.handle.clone();
    assert!(handle_probe.is_running());

    // ⑯ stop() 后连接失败
    startup.handle.stop();
    assert!(!handle_probe.is_running());
    let fresh = make_client();
    let result = fresh.get(format!("{base}/api/items")).send();
    assert!(result.is_err(), "stop 后必须连接失败");
}

#[test]
fn https_loopback_pqc_tls_serves() {
    let startup = serve(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(FakeBackend),
        LanConfig { read_only: true, hide_export: true, pqc_tls: true },
        None,
    )
    .expect("PQC serve 启动失败");
    assert!(startup.pqc_tls);
    let base = format!("https://{}", startup.bind_addr);
    let client = make_client();
    let resp = client.get(format!("{base}/api/items")).send().unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers()["cache-control"], "no-store");
    startup.handle.stop();
}

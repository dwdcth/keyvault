//! CLI / MCP 集成测试共享底稿（`tests/common/mod.rs`，非独立测试二进制）。
//!
//! tempfile 隔离，绝不触碰真实 ~/.local/share 保险库；构造 `VaultItem` /
//! `Account` 不经 chrono（CLI 无该依赖），全部经 `serde_json::from_value`
//! 反序列化，时间字段用固定 ISO 字符串。
//!
//! 两个测试二进制（cli_e2e / mcp_e2e）各自按需取用，未用条目不告警。
#![allow(dead_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use keyvault_cli::ctx::CliCtx;
use keyvault_core::model::{Account, Vault, VaultItem};
use keyvault_core::store;
use serde_json::{json, Value};
use tempfile::TempDir;

pub const MASTER: &str = "master-pass-123";
/// RFC 6238 附录 B 密钥的 Base32 形态（32 字符）。
pub const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
pub const T0: &str = "2026-01-02T03:04:05Z";
pub const PW: &str = "s3cret-password-42"; // 18 位

// ===== 测试底稿 =====

/// JSON 反序列化构造条目（`extra` 覆盖公共字段与 kind 载荷）。
pub fn make_item(id: &str, name: &str, extra: Value) -> VaultItem {
    let mut base = json!({
        "id": id, "account_id": "acc-local", "name": name,
        "username": "", "password": "", "urls": [], "totp": null,
        "notes": "", "tags": [], "fields": [], "attachments": [],
        "kind": {"kind": "login", "app_hint": ""},
        "folder_id": null, "favorite": false, "deleted": false,
        "deleted_at": null, "expires_at": null, "password_changed_at": null,
        "created_at": T0, "updated_at": T0,
    });
    let obj = base.as_object_mut().expect("base 必为 JSON 对象");
    for (key, value) in extra.as_object().into_iter().flatten() {
        obj.insert(key.clone(), value.clone());
    }
    serde_json::from_value(base).expect("VaultItem 反序列化失败")
}

/// 登录条目（含 TOTP）。
pub fn github_item() -> VaultItem {
    make_item("item-github", "GitHub", json!({
        "username": "dev@example.com", "password": PW,
        "urls": ["https://github.com"],
        "totp": {"algorithm": "sha1", "digits": 6, "period": 30, "secret": TOTP_SECRET,
                  "issuer": "GitHub", "account_name": "dev@example.com"},
        "notes": "工作账号",
    }))
}

/// 弱密码登录条目（弱密码 / 未开 2FA / 明文 HTTP 三项体检靶子）。
pub fn forum_item() -> VaultItem {
    make_item("item-forum", "旧论坛", json!({
        "username": "forum-user", "password": "123456",
        "urls": ["http://old-forum.example"],
    }))
}

/// SSH 密钥条目（私钥含可检索明文片段）。
pub fn ssh_item() -> VaultItem {
    make_item("item-ssh", "服务器密钥", json!({
        "username": "root",
        "kind": {"kind": "sshkey", "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1test",
                  "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nPrIvAtEtest\n-----END OPENSSH PRIVATE KEY-----\n",
                  "key_type": "ssh-ed25519", "fingerprint": "SHA256:testfp", "comment": "备注"},
    }))
}

/// 回收站条目。
pub fn trash_item() -> VaultItem {
    make_item("item-trash", "已删除笔记", json!({
        "deleted": true, "kind": {"kind": "note"}, "notes": "已废弃",
    }))
}

pub fn local_account() -> Account {
    serde_json::from_value(json!({
        "id": "acc-local", "label": "本地保险库", "kind": {"type": "local"},
        "color_seed": 7, "locked": false,
        "created_at": T0, "updated_at": T0, "last_sync_at": null,
    }))
    .expect("Account 反序列化失败")
}

/// 样例保险库：3 存活 + 1 回收站。
pub fn sample_vault() -> Vault {
    let mut vault = Vault::default();
    vault.accounts.push(local_account());
    vault.items = vec![github_item(), forum_item(), ssh_item(), trash_item()];
    vault
}

/// tempdir 建库 + 解锁 ctx（默认 secrets 关闭）。
pub fn setup() -> (TempDir, CliCtx) {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("vault.kvlt");
    store::create(&path, MASTER, &sample_vault()).expect("造库");
    let ctx = CliCtx::resolve(path, Some(MASTER), false).expect("ctx");
    (dir, ctx)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("系统时间")
        .as_secs()
}

pub fn parse_json(text: &str) -> Value {
    serde_json::from_str(text).expect("合法 JSON")
}

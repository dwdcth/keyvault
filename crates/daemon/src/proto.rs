//! keyvaultd 控制协议：**行分帧 JSON**（一次请求一行 `\n`，一行一响应）。
//!
//! 传输层：Unix Domain Socket（`keyvaultd.sock`，权限 0600，Linux `SO_PEERCRED`
//! 同 UID 校验）。序列化：`serde_json`。该文件为**冻结契约**——app 薄客户端
//! （`crates/app/src/daemon_client.rs`）与测试客户端据此独立解析，勿改形状。
//!
//! ## 操作一览（`{"id":N,"op":…}` → `{"id":N,"ok":bool,"error"?,"result"?}`）
//!
//! | op | 载荷 | result |
//! |---|---|---|
//! | `status` | — | [`StatusInfo`] |
//! | `unlock` | `{password}` | `{}`（错误密码 → `ok:false`） |
//! | `lock` | — | `{}` |
//! | `list` | `{query?, limit?}` | `{items:[ListItem…]}`（仅未锁定时有内容） |
//! | `get` | `{item}` | [`GetItem`]（未解锁 / 无此条 → `ok:false`） |
//! | `totp` | `{item}` | [`TotpInfo`]（无 TOTP → `ok:false`） |
//! | `generate` | `{length?,upper?,…}` | [`GenerateInfo`] |
//! | `backup_now` | — | `{path}` |
//! | `attach` | — | `{}`（UI 声明在场，抑制 `--prompt` 拉起 120 秒） |
//! | `quit` | — | `{}`（同 UID 才可达；优雅退出） |
//! | `lan` | `{action:…}`（enable/disable/status/new_code/revoke） | [`LanInfo`] / [`PairingInfo`] / `{}` |
//! | `prompt` | `{action:…}`（list/get/respond） | `[PromptSummary…]` / [`PromptDetail`] / `{}` |

use keyvault_core::model::SecretString;
use serde::{Deserialize, Serialize};

/// 控制协议版本（不匹配时 `status` 仍可应答，result.version 供客户端判断）。
pub const PROTOCOL_VERSION: u32 = 1;

/// 客户端请求（`{"id":1,"op":"status"}` 形态：tag + flatten）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// 请求序号（响应原样回显；客户端自增配对用）。
    pub id: u64,
    /// 操作（flatten 内联为 `op` 字段）。
    #[serde(flatten)]
    pub op: Op,
}

/// 服务端响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    /// 回显请求序号。
    pub id: u64,
    /// 是否成功。
    pub ok: bool,
    /// 失败原因（`ok:false` 时存在）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// 成功载荷（`ok:true` 时存在；具体形状按 op 见模块文档）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

impl Response {
    /// 构造成功响应。
    pub fn ok(id: u64, result: serde_json::Value) -> Self {
        Self { id, ok: true, error: None, result: Some(result) }
    }

    /// 构造失败响应。
    pub fn err(id: u64, error: impl Into<String>) -> Self {
        Self { id, ok: false, error: Some(error.into()), result: None }
    }

    /// 单行 JSON 编码（含结尾换行由调用方 write_line 处理；此处不带 `\n`）。
    pub fn encode(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            format!("{{\"id\":{},\"ok\":false,\"error\":\"响应编码失败\"}}", self.id)
        })
    }
}

impl Request {
    /// 单行 JSON 编码。
    pub fn encode(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "{\"op\":\"status\"}".to_owned())
    }
}

/// 控制操作。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    /// 状态探测（永远可应答）。
    Status,
    /// 以主密码解锁（错误密码 / 已解锁再解锁 → `ok:false`）。
    Unlock {
        /// 主密码（`SecretString`：Drop 擦除 + Debug 脱敏）。
        password: SecretString,
    },
    /// 立即锁定（擦除内存明文；幂等）。
    Lock,
    /// 搜索条目（未锁定 → 空列表而非错误）。
    List {
        /// 搜索词（名称 / 用户名子串不敏感；缺省空）。
        #[serde(default)]
        query: String,
        /// 上限（缺省 100）。
        #[serde(default = "default_limit")]
        limit: usize,
    },
    /// 取条目完整详情（含明文密码）。
    Get {
        /// 条目 ID。
        item: String,
    },
    /// 取条目当前 TOTP。
    Totp {
        /// 条目 ID。
        item: String,
    },
    /// 强密码生成（不落库）。
    Generate {
        /// 长度（缺省 20）。
        #[serde(default = "default_length")]
        length: usize,
        /// 含大写（缺省 true）。
        #[serde(default = "default_true")]
        upper: bool,
        /// 含小写（缺省 true）。
        #[serde(default = "default_true")]
        lower: bool,
        /// 含数字（缺省 true）。
        #[serde(default = "default_true")]
        digits: bool,
        /// 含符号（缺省 true）。
        #[serde(default = "default_true")]
        symbols: bool,
        /// 排除易混淆字符（缺省 true）。
        #[serde(default = "default_true")]
        exclude_ambiguous: bool,
    },
    /// 立即执行一次自动备份快照。
    BackupNow,
    /// UI 在场声明（抑制 `--prompt` 拉起 120 秒）。
    Attach,
    /// 优雅退出（仅同 UID 控制连接可达）。
    Quit,
    /// LAN 服务控制。
    Lan {
        /// 动作。
        #[serde(flatten)]
        action: LanAction,
    },
    /// 审批提示控制。
    Prompt {
        /// 动作。
        #[serde(flatten)]
        action: PromptAction,
    },
}

/// LAN 服务动作（`Op::Lan` 载荷）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LanAction {
    /// 启用（bind 形如 `192.168.1.5:8443`；`0.0.0.0:0` 等由 lan-server 报错拒绝）。
    Enable {
        /// 监听地址。
        bind: String,
        /// 新设备默认只读。
        #[serde(default = "default_true")]
        read_only: bool,
        /// 新设备默认隐藏导出。
        #[serde(default)]
        hide_export: bool,
        /// 启用纯 Rust 抗量子混合 TLS（`X25519MLKEM768` 优先）。
        #[serde(default)]
        pqc_tls: bool,
    },
    /// 停用。
    Disable,
    /// 状态（含设备表 / 配对码活跃标志 / TLS 指纹）。
    Status,
    /// 生成新一次性配对码（旧码作废）。
    NewCode,
    /// 撤销设备（吊销 Token）。
    Revoke {
        /// 设备 ID。
        device: String,
    },
}

/// 审批提示动作（`Op::Prompt` 载荷）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PromptAction {
    /// 待决提示列表。
    List,
    /// 取单条详情。
    Get {
        /// 提示 ID。
        prompt: String,
    },
    /// 应答（批准 / 拒绝；不存在或已超时 → `ok:false`）。
    Respond {
        /// 提示 ID。
        prompt: String,
        /// 是否批准。
        approved: bool,
    },
}

fn default_limit() -> usize {
    100
}
fn default_length() -> usize {
    20
}
fn default_true() -> bool {
    true
}

/// `status` 的 result 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusInfo {
    /// 保险库是否锁定。
    pub locked: bool,
    /// 保险库文件路径。
    pub vault_path: String,
    /// 条目总数（锁定时 0）。
    pub item_count: usize,
    /// 自动锁定分钟数（配置值）。
    pub auto_lock_minutes: u32,
    /// LAN 服务状态。
    pub lan: LanInfo,
    /// 协议 / 服务版本。
    pub version: String,
}

/// LAN 状态（`lan status` / `status.lan` 的载荷）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LanInfo {
    /// 是否启用。
    pub enabled: bool,
    /// 监听地址（未启用为空串）。
    pub bind: String,
    /// 证书 SHA-256 指纹（大写冒号分组；未启用为空串）。
    pub tls_sha256: String,
    /// 是否启用了抗量子混合 TLS（`X25519MLKEM768` 优先）。
    #[serde(default)]
    pub pqc_tls: bool,
    /// 是否存在未过期配对码。
    pub code_active: bool,
    /// 已配对设备（按配对时间倒序）。
    pub devices: Vec<DeviceInfo>,
}

/// 已配对设备（`LanInfo.devices` 元素）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// 设备 ID。
    pub id: String,
    /// 设备名。
    pub name: String,
    /// 只读模式。
    pub read_only: bool,
    /// 隐藏导出。
    pub hide_export: bool,
    /// 配对时刻（RFC 3339）。
    pub paired_at: String,
    /// 最近请求时刻（RFC 3339；从未请求为 `None`）。
    pub last_seen: Option<String>,
}

/// `list` 的 result 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListResult {
    /// 命中条目摘要。
    pub items: Vec<ListItem>,
}

/// 条目摘要。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListItem {
    /// 条目 ID。
    pub id: String,
    /// 名称。
    pub name: String,
    /// 用户名。
    pub username: String,
    /// URL 列表（可空）。
    pub urls: Vec<String>,
    /// 是否配置 TOTP。
    pub has_totp: bool,
    /// 是否收藏。
    pub favorite: bool,
}

/// `get` 的 result 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetItem {
    /// 条目 ID。
    pub id: String,
    /// 名称。
    pub name: String,
    /// 用户名。
    pub username: String,
    /// 明文密码（`SecretString`：Drop 擦除 + Debug 脱敏）。
    pub password: SecretString,
    /// URL 列表。
    pub urls: Vec<String>,
    /// 备注。
    pub notes: String,
    /// TOTP otpauth URI（无则 `None`）。
    pub totp_uri: Option<String>,
    /// 标签。
    pub tags: Vec<String>,
    /// 更新时间（RFC 3339）。
    pub updated_at: String,
}

/// `totp` 的 result 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TotpInfo {
    /// 当前验证码。
    pub code: String,
    /// 本步剩余秒数。
    pub remaining_secs: u32,
}

/// `generate` 的 result 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GenerateInfo {
    /// 生成的密码（`SecretString`：Drop 擦除 + Debug 脱敏）。
    pub value: SecretString,
}

/// `backup_now` 的 result 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BackupInfo {
    /// 新备份文件路径。
    pub path: String,
}

/// `lan new_code` 的 result 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PairingInfo {
    /// 6 位数字码（`SecretString`：Drop 擦除 + Debug 脱敏）。
    pub code: SecretString,
    /// 过期时刻（RFC 3339）。
    pub expires_at: String,
}

/// 待决审批提示摘要（`prompt list` 元素 / `prompt get` 载荷）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromptSummary {
    /// 提示 ID。
    pub id: String,
    /// 种类：`browser_pair`（浏览器配对审批）/ `ssh_sign`（SSH 签名审批）。
    pub kind: String,
    /// 人读摘要（如「浏览器请求配对：id-key 前 8 位…」/「SSH 签名：SHA256:xxx」）。
    pub summary: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_roundtrip_all_ops() {
        let cases: Vec<Request> = vec![
            Request { id: 1, op: Op::Status },
            Request { id: 2, op: Op::Unlock { password: SecretString::new("pw") } },
            Request { id: 3, op: Op::Lock },
            Request { id: 4, op: Op::List { query: "git".to_owned(), limit: 50 } },
            Request { id: 5, op: Op::List { query: String::new(), limit: 100 } },
            Request { id: 6, op: Op::Get { item: "uuid-1".to_owned() } },
            Request { id: 7, op: Op::Totp { item: "uuid-1".to_owned() } },
            Request {
                id: 8,
                op: Op::Generate {
                    length: 32,
                    upper: false,
                    lower: true,
                    digits: true,
                    symbols: false,
                    exclude_ambiguous: true,
                },
            },
            Request { id: 9, op: Op::BackupNow },
            Request { id: 10, op: Op::Attach },
            Request { id: 11, op: Op::Quit },
            Request {
                id: 12,
                op: Op::Lan {
                    action: LanAction::Enable {
                        bind: "192.168.1.5:8443".to_owned(),
                        read_only: true,
                        hide_export: false,
                        pqc_tls: true,
                    },
                },
            },
            Request { id: 13, op: Op::Lan { action: LanAction::Disable } },
            Request { id: 14, op: Op::Lan { action: LanAction::Status } },
            Request { id: 15, op: Op::Lan { action: LanAction::NewCode } },
            Request { id: 16, op: Op::Lan { action: LanAction::Revoke { device: "d-1".to_owned() } } },
            Request { id: 17, op: Op::Prompt { action: PromptAction::List } },
            Request { id: 18, op: Op::Prompt { action: PromptAction::Get { prompt: "p-1".to_owned() } } },
            Request {
                id: 19,
                op: Op::Prompt {
                    action: PromptAction::Respond { prompt: "p-1".to_owned(), approved: true },
                },
            },
        ];
        for req in &cases {
            let text = req.encode();
            assert!(!text.contains('\n'), "行分帧要求单行编码: {text}");
            let back: Request = serde_json::from_str(&text).expect("回读失败");
            assert_eq!(&back, req, "往返不一致: {text}");
        }
    }

    #[test]
    fn wire_shapes_are_stable() {
        // 形状锚点测试：改字段名 / tag 名会在此炸出，防止破坏薄客户端兼容。
        let text = Request { id: 7, op: Op::Get { item: "x".to_owned() } }.encode();
        assert_eq!(text, r#"{"id":7,"op":"get","item":"x"}"#);
        let text = Request { id: 1, op: Op::Status }.encode();
        assert_eq!(text, r#"{"id":1,"op":"status"}"#);
        let text = Request {
            id: 3,
            op: Op::Lan { action: LanAction::Revoke { device: "d".to_owned() } },
        }
        .encode();
        assert_eq!(text, r#"{"id":3,"op":"lan","action":"revoke","device":"d"}"#);
        // 缺省字段填充（generate 全缺省 → 默认值）。
        let req: Request = serde_json::from_str(r#"{"id":2,"op":"generate"}"#).expect("解析失败");
        assert_eq!(
            req.op,
            Op::Generate {
                length: 20,
                upper: true,
                lower: true,
                digits: true,
                symbols: true,
                exclude_ambiguous: true,
            }
        );
        // list 缺省。
        let req: Request = serde_json::from_str(r#"{"id":3,"op":"list"}"#).expect("解析失败");
        assert_eq!(req.op, Op::List { query: String::new(), limit: 100 });
    }

    #[test]
    fn response_roundtrip_and_encode() {
        let ok = Response::ok(5, serde_json::json!({"value": "abc"}));
        assert_eq!(ok.encode(), r#"{"id":5,"ok":true,"result":{"value":"abc"}}"#);
        let back: Response = serde_json::from_str(&ok.encode()).expect("回读失败");
        assert_eq!(back, ok);
        let err = Response::err(6, "主密码错误");
        assert_eq!(err.encode(), r#"{"id":6,"ok":false,"error":"主密码错误"}"#);
        assert!(err.result.is_none());
        // 未知 op → 解析失败（客户端侧表现为 Io/Format 层错误，由调用方包装）。
        assert!(serde_json::from_str::<Request>(r#"{"id":1,"op":"nope"}"#).is_err());
    }

    #[test]
    fn result_payloads_parse_from_value() {
        // 薄客户端从 Value 解析 result 的路径（app 侧镜像同形结构）。
        let status: StatusInfo = serde_json::from_value(serde_json::json!({
            "locked": true,
            "vault_path": "/tmp/v.kvlt",
            "item_count": 0,
            "auto_lock_minutes": 15,
            "lan": {
                "enabled": false, "bind": "", "tls_sha256": "",
                "code_active": false, "devices": []
            },
            "version": "0.1.0"
        }))
        .expect("解析失败");
        assert!(status.locked);
        assert!(!status.lan.pqc_tls);
        assert_eq!(status.lan.devices.len(), 0);
        let item: GetItem = serde_json::from_value(serde_json::json!({
            "id": "a", "name": "N", "username": "u", "password": "p",
            "urls": [], "notes": "", "totp_uri": null, "tags": [], "updated_at": "t"
        }))
        .expect("解析失败");
        assert_eq!(item.password.as_str(), "p");
        assert!(item.totp_uri.is_none());
    }
}

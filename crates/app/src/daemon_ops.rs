//! `DaemonClient` 扩展操作（Wave 7.5 Track C）：`list` / `get` / `totp` /
//! `generate` / `backup_now` 与镜像载荷结构。契约来源
//! `crates/daemon/src/proto.rs`（冻结，字段名逐一核对）：`list` result 为
//! `{items:[…]}` 外层包裹；`get.totp_uri` 为 `Option`；`generate` result 为
//! `{value}`；`backup_now` result 为 `{path}`。**严禁改动 `daemon_client.rs`**
//! （已 737 行逼近红线），全部扩展落在本文件（`<= 200` 行）。

use crate::daemon_client::{from_value, DaemonClient};

/// 条目列表行（proto.rs `ListItem` 镜像）。
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct DaemonListItem {
    /// 条目 ID。
    #[serde(default)]
    pub id: String,
    /// 名称。
    #[serde(default)]
    pub name: String,
    /// 用户名。
    #[serde(default)]
    pub username: String,
    /// URL 列表。
    #[serde(default)]
    pub urls: Vec<String>,
    /// 是否配置 TOTP。
    #[serde(default)]
    pub has_totp: bool,
    /// 是否收藏。
    #[serde(default)]
    pub favorite: bool,
}

/// 条目详情（proto.rs `GetItem` 镜像；`totp_uri` 无则 `None`——与 proto
/// 字段类型严格一致。密码现取现用，不长期缓存）。
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct DaemonItemDetail {
    /// 条目 ID。
    #[serde(default)]
    pub id: String,
    /// 名称。
    #[serde(default)]
    pub name: String,
    /// 用户名。
    #[serde(default)]
    pub username: String,
    /// 明文密码。
    #[serde(default)]
    pub password: String,
    /// URL 列表。
    #[serde(default)]
    pub urls: Vec<String>,
    /// 备注。
    #[serde(default)]
    pub notes: String,
    /// TOTP otpauth URI（无则 `None`）。
    #[serde(default)]
    pub totp_uri: Option<String>,
    /// 标签。
    #[serde(default)]
    pub tags: Vec<String>,
    /// 更新时间（RFC 3339）。
    #[serde(default)]
    pub updated_at: String,
}

/// TOTP 现码（proto.rs `TotpInfo` 镜像）。
#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize)]
pub struct DaemonTotp {
    /// 当前验证码。
    #[serde(default)]
    pub code: String,
    /// 本步剩余秒数。
    #[serde(default)]
    pub remaining_secs: u32,
}

/// `list` result 外层载荷（proto.rs `ListResult { items }` 镜像）。
#[derive(Debug, Default, serde::Deserialize)]
struct ListPayload {
    #[serde(default)]
    items: Vec<DaemonListItem>,
}

/// `generate` result 载荷（proto.rs `GenerateInfo { value }` 镜像）。
#[derive(Debug, Default, serde::Deserialize)]
struct GenerateValue {
    #[serde(default)]
    value: String,
}

/// `backup_now` result 载荷（proto.rs `BackupInfo { path }` 镜像）。
#[derive(Debug, Default, serde::Deserialize)]
struct BackupPath {
    #[serde(default)]
    path: String,
}

impl DaemonClient {
    /// 搜索条目（未锁定时服务端返回空列表而非错误）。
    pub fn list(&mut self, query: &str, limit: usize) -> Result<Vec<DaemonListItem>, String> {
        Ok(from_value::<ListPayload>(self.request(serde_json::json!({
            "op": "list", "query": query, "limit": limit,
        }))?)?
        .items)
    }

    /// 取条目完整详情（含明文密码，现取现用）。
    pub fn get(&mut self, id: &str) -> Result<DaemonItemDetail, String> {
        from_value(self.request(serde_json::json!({ "op": "get", "item": id }))?)
    }

    /// 取条目当前 TOTP 码（未配置 / 未解锁 → `ok:false`）。
    pub fn totp(&mut self, id: &str) -> Result<DaemonTotp, String> {
        from_value(self.request(serde_json::json!({ "op": "totp", "item": id }))?)
    }

    /// 强密码生成（不落库；其余字符集参数走 proto 缺省值全 true）。
    pub fn generate(&mut self, length: usize) -> Result<String, String> {
        Ok(from_value::<GenerateValue>(
            self.request(serde_json::json!({ "op": "generate", "length": length }))?,
        )?
        .value)
    }

    /// 立即执行一次自动备份快照，返回新备份文件路径。
    pub fn backup_now(&mut self) -> Result<String, String> {
        Ok(from_value::<BackupPath>(
            self.request(serde_json::json!({ "op": "backup_now" }))?,
        )?
        .path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// proto.rs 冻结载荷样本 → 镜像结构解析（字段名锚点逐项断言）。
    #[test]
    fn mirror_payloads_parse() {
        // ListItem（list 结果数组的元素形状）。
        let items: Vec<DaemonListItem> = serde_json::from_str(
            r#"[{"id":"a1","name":"GitHub","username":"me",
                "urls":["https://github.com"],"has_totp":true,"favorite":true}]"#,
        )
        .expect("ListItem 解析");
        assert_eq!(items[0].id, "a1");
        assert_eq!(items[0].urls, vec!["https://github.com".to_owned()]);
        assert!(items[0].has_totp && items[0].favorite);
        // list 外层 {items:[…]} 包裹。
        let list: ListPayload = serde_json::from_str(
            r#"{"items":[{"id":"b","name":"N","username":"","urls":[],
                "has_totp":false,"favorite":false}]}"#,
        )
        .expect("ListPayload 解析");
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].name, "N");
        // GetItem：totp_uri 显式 null → None。
        let d: DaemonItemDetail = serde_json::from_str(
            r#"{"id":"a1","name":"GitHub","username":"me","password":"pw",
                "urls":["https://github.com"],"notes":"n","totp_uri":null,
                "tags":["dev"],"updated_at":"2026-12-25T00:00:00Z"}"#,
        )
        .expect("DaemonItemDetail 解析");
        assert_eq!(d.password, "pw");
        assert_eq!(d.totp_uri, None);
        assert_eq!(d.tags, vec!["dev".to_owned()]);
        // TotpInfo / GenerateInfo / BackupInfo。
        let t: DaemonTotp =
            serde_json::from_str(r#"{"code":"123456","remaining_secs":17}"#).unwrap();
        assert_eq!((t.code.as_str(), t.remaining_secs), ("123456", 17));
        let g: GenerateValue = serde_json::from_str(r#"{"value":"x9!AaBb"}"#).unwrap();
        assert_eq!(g.value, "x9!AaBb");
        let b: BackupPath = serde_json::from_str(r#"{"path":"/tmp/v.kvlt.20261225.bak"}"#).unwrap();
        assert_eq!(b.path, "/tmp/v.kvlt.20261225.bak");
    }

    /// `#[serde(default)]` 容错：缺字段回退默认值（不 panic）。
    #[test]
    fn mirror_payloads_default_on_missing_fields() {
        let d: DaemonItemDetail = serde_json::from_str(r#"{"id":"x"}"#).expect("缺字段解析");
        assert_eq!(d.password, "");
        assert_eq!(d.totp_uri, None);
        let t: DaemonTotp = serde_json::from_str(r#"{}"#).expect("空对象解析");
        assert_eq!(t.remaining_secs, 0);
        let list: ListPayload = serde_json::from_str(r#"{}"#).expect("空对象解析");
        assert!(list.items.is_empty());
    }
}

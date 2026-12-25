//! 可插拔签名审批（冻结契约见 `lib.rs`）。

/// 签名请求摘要信息（传递给审批器的展示面；不透传待签名数据本体）。
pub struct SignRequestInfo {
    /// 请求使用的密钥指纹（`SHA256:…`）。
    pub fingerprint: String,
    /// 密钥注释。
    pub comment: String,
    /// 待签名数据字节数。
    pub data_len: usize,
}

/// 签名审批器（可插拔：桌面弹窗 / 无头自动允许 / 测试注入）。
pub trait SignApproval: Send + Sync {
    /// 返回 `true` 允许签名；`false` / 超时 / Err → 拒绝。
    fn approve(&self, info: &SignRequestInfo) -> bool;
}

/// 恒允许审批（测试 / 关闭确认时使用）。
pub struct AlwaysApprove;

impl SignApproval for AlwaysApprove {
    fn approve(&self, _info: &SignRequestInfo) -> bool {
        true
    }
}

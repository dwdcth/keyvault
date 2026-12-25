//! Toast 状态类型。

/// Toast 色调。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastTone {
    /// 一般信息（强调色）。
    Info,
    /// 成功。
    Success,
    /// 警告。
    Warning,
    /// 错误。
    Error,
}

/// 一条待弹出的 Toast。
#[derive(Debug, Clone)]
pub struct ToastMsg {
    /// 色调。
    pub tone: ToastTone,
    /// 主文本。
    pub title: String,
    /// 副文本。
    pub body: String,
}
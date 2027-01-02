//! 同步元信息持久化模型（自 `model.rs` 拆出，控行数红线）。

use serde::{Deserialize, Serialize};

/// 本地附件与远端 Bitwarden 附件的映射锚点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentSyncRef {
    /// 所属远端 cipher UUID。
    pub cipher_id: String,
    /// 远端附件 ID。
    pub remote_id: String,
}

/// 同步下来的组织集合展示元信息（解密后名称随加密 `.kvlt` 落盘）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedCollectionInfo {
    /// 集合 UUID。
    pub id: String,
    /// 所属组织 UUID。
    pub organization_id: String,
    /// 已解密的集合名。
    pub name: String,
    /// 是否只读集合。
    #[serde(default)]
    pub read_only: bool,
}

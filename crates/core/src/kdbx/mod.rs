//! KeePass `.kdbx` 双向读写。
//!
//! 子目录拆分：
//! - [`import`]：只读导入（`keepass 0.18.9` 真实解析 → KeyVault 条目映射）；
//! - [`export`]：完整写回（`save_kdbx4`）——`export_kdbx`（新建导出）与
//!   `write_back_kdbx`（已有文件回写），以自定义字段 `kv:id` 建立
//!   VaultItem ↔ KeePass 条目的稳定锚点；
//! - [`sync`]：账户级同步闭环（Wave 10 Track D）——`mtime + size` sidecar
//!   外部变更检测 + 无锚条目拉取 + 本地为准回写。
//!
//! 模块契约见 `lib.rs` 的 `### kdbx` 段（签名已冻结；`_ex` 变体为 Wave 10
//! 扩展，`keyfile = None` 时与冻结签名行为一致）。

pub mod export;
pub mod export_extra;
pub mod import;
pub(crate) mod private_io;
pub mod remote;
pub mod sync;

pub use export::{
    export_kdbx, export_kdbx_ex, export_kdbx_with_extras, write_back_kdbx, write_back_kdbx_ex,
    write_back_kdbx_with_extras,
};
pub use export_extra::{
    custom_icons_dir, persist_custom_icons, read_custom_icon, AttachmentSource, ExportExtras,
    IconLookup, IconSink, IconSource,
};
pub use import::{import_kdbx, import_kdbx_ex, AttachmentSink, KdbxImport};
pub use remote::{
    remote_sidecar_path, sync_remote_kdbx, RemoteKdbxConfig, RemoteKdbxKind, RemoteKdbxOutcome,
};
pub use sync::{
    sync_kdbx_account, sync_kdbx_account_full, sync_kdbx_account_with_mode, KdbxConflict,
    KdbxSyncOutcome, KdbxSyncState,
};

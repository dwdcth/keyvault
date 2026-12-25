//! KeePass `.kdbx` 双向读写。
//!
//! 子目录拆分：
//! - [`import`]：只读导入（`keepass 0.18.9` 真实解析 → KeyVault 条目映射）；
//! - [`export`]：完整写回（`save_kdbx4`）——`export_kdbx`（新建导出）与
//!   `write_back_kdbx`（已有文件回写），以自定义字段 `kv:id` 建立
//!   VaultItem ↔ KeePass 条目的稳定锚点。
//!
//! 模块契约见 `lib.rs` 的 `### kdbx` 段（签名已冻结）。

pub mod export;
pub mod import;
pub(crate) mod private_io;

pub use export::{export_kdbx, write_back_kdbx};
pub use import::import_kdbx;
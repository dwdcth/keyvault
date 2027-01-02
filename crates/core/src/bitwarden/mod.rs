//! Bitwarden / Vaultwarden 云端同步（Wave 1 真实网络层）。
//!
//! 子目录拆分（模块契约见 `lib.rs` 的 `### bitwarden` 段，签名已冻结）：
//! - [`models`]：serde 协议模型（prelogin / token / sync 响应）。**注意**：
//!   `CipherDto` / `LoginDto` / `FolderDto` 的 `name` / `username` / `password`
//!   等字段承载的是**原始 EncString 密文**（如 `2.iv|ct|mac`），解密由
//!   sync 层完成；
//! - [`enc`]：`EncString` 解封 / 封装、主密钥派生（PBKDF2 / Argon2id）、
//!   HKDF 拉伸、auth hash、RSA-2048-OAEP-SHA1（`4.` 形态，组织密钥 /
//!   Send key）；
//! - [`client`]：`reqwest` blocking HTTP 客户端（prelogin / token / sync /
//!   ciphers 写回），2FA 回调；
//! - [`client_extra`]（Wave 10）：cipher 写回载荷全量编码 + 组织条目守卫、
//!   2FA 重发邮件、refresh_token 续期、文件夹 CRUD / 回收站、Passkey
//!   反向编码；
//! - [`send_extra`]（Wave 10）：Sends 增强——hideEmail / PUT 编辑 /
//!   removePassword / 文件 Send（v2 + multipart 直传）；
//! - [`sync`]：拉取解密 → `crate::model::Vault` 合并（`revisionDate` 冲突
//!   解决 + `ConflictPair` 捕获 + 本地脏标记）与写回推送支撑；
//! - [`sync_extra`]（Wave 10）：解密侧扩展载荷解码（Card / Identity /
//!   SshKey / fields / passwordHistory）；
//! - [`conflict`]：冲突解决三分支（保留本地 / 采用远端 / 保留两者），
//!   UI 冲突弹窗按钮直调的纯逻辑层。
//!
//! 协议事实以公开的 Bitwarden 加密规范为准（见各模块文档），严格 Clean-Room。
//!
//! 测试纪律：全部端到端测试走本地 `std::net::TcpListener` 假服务器回环
//! （prelogin → token → sync → 解密 → 创建 / 修改 → 冲突检测），绝不依赖外网。

pub mod attachments;
pub mod auth_requests;
pub mod client;
pub mod client_extra;
pub mod conflict;
pub mod dto_extra;
pub mod enc;
pub mod fido2_encode;
pub mod models;
pub mod send_extra;
pub mod sync;
pub mod sync_extra;
pub(crate) mod sync_local_kinds;
mod sync_prune;

pub use attachments::{decrypt_enc_buffer, encrypt_enc_buffer};
pub use auth_requests::{
    AuthRequestDto, auth_request_fingerprint, list_auth_requests, respond_auth_request,
};
pub use client::{
    BitwardenClient, LoginSecrets, TwoFactorCallback, TwoFactorPrompt, TwoFactorProvider,
    TwoFactorSubmission,
};
pub use fido2_encode::encode_fido2_credentials;
pub use send_extra::{
    create_remote_file_send, create_remote_send_opts, edit_remote_send,
    remove_remote_send_password,
};
pub use enc::{EncString, MasterKey, UserKey, parse_private_key, rsa_private_decrypt, rsa_public_wrap};
pub use models::{
    CipherDto, CollectionDto, FolderDto, HttpTransport, KdfType, LoginDto, OrganizationDto,
    PreloginRequest, PreloginResponse, Profile, SyncResponse, UriDto, CIPHER_TYPE_CARD,
    CIPHER_TYPE_IDENTITY, CIPHER_TYPE_LOGIN, CIPHER_TYPE_NOTE,
};
pub use conflict::{
    ConflictPair, resolve_conflict_keep_both, resolve_conflict_keep_local,
    resolve_conflict_take_remote,
};
pub use sync::{ApplyReport, DecryptedSync, apply_sync, dirty_items, mark_dirty, set_mapping};

// `SyncState` / `CipherMapping` 定义在 `crate::model`（保险库持久化字段），
// 此处 re-export 便于 sends / app 层从 `bitwarden` 命名空间一并引用。
pub use crate::model::{CipherMapping, SyncState};
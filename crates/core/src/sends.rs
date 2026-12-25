//! Bitwarden Sends 真实 API（实现者：Wave 1 子代理 C）。
//!
//! 本文件为冻结占位骨架，由子代理 C 全量实现（模块契约见 `lib.rs`
//! `### sends` 段）：依托 `crate::bitwarden` 客户端的 `EncString` 与 HTTP
//! 层，支持 Text Send 创建、加密上传、列表同步、删除与复制分享链接；
//! 无 Bitwarden 账户时优雅回退本地草稿模式（`crate::model::SendItem`）。
//!
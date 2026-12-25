//! # Bitwarden 同步：拉取解密 → 本地合并（冲突解决）→ 写回支撑
//!
//! 职责拆分：
//! - [`decrypt_sync`]：把 `client` 拉取的 [`SyncResponse`] 逐 cipher / folder
//!   解密（组织条目用组织密钥、个人条目用用户密钥），产出
//!   [`DecryptedSync`]（`items` 与 `mappings` 同下标一一对应）；
//!   单条目解密失败（密文损坏 / 组织密钥缺失 / 未知类型）**静默跳过**，
//!   不让一条脏数据毁掉整个同步；
//! - [`apply_sync`]：把 [`DecryptedSync`] 合并进本地保险库
//!   （按 `vault.sync_state.mappings` 的 cipher_id 匹配本地条目，
//!   `revisionDate` 冲突解决：新增 / 覆盖非脏本地 / 冲突保本地 / 软删除）；
//! - [`mark_dirty`] / [`dirty_items`] / [`set_mapping`]：本地编辑与写回后的
//!   映射维护（UI 层在本地保存 / 推送成功后调用）；
//! - 冲突解决（`ConflictPair` 快照捕获 + `resolve_conflict_*` 三分支）在
//!   [`super::conflict`] 模块（UI 冲突弹窗三按钮直调的纯逻辑层）。
//!
//! 已知边界（Wave 1）：`folder` 按 id **upsert**（远端文件夹按 id 替换或
//! 新增）；本地文件夹无法区分归属账户，不做远端已删除文件夹的本地清除。
//! `SyncState` / `CipherMapping` 定义在 [`crate::model`]（保险库持久化字段）。

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};

use crate::model::{
    CardData, CipherMapping, Folder, IdentityData, ItemKind, LoginData, SecretString, Vault,
    VaultItem,
};
use crate::totp::parse_otpauth;

use super::conflict::ConflictPair;
use super::enc::{EncString, UserKey};
use super::models::{CipherDto, SyncResponse, CIPHER_TYPE_CARD, CIPHER_TYPE_IDENTITY,
    CIPHER_TYPE_LOGIN, CIPHER_TYPE_NOTE};

// ===== 解密后的同步载荷 =====

/// 一次拉取解密后的远端状态：`items` 与 `mappings` 同下标一一对应。
#[derive(Debug, Clone)]
pub struct DecryptedSync {
    /// sync 响应 `profile.id`（云端用户 UUID，与本地账户 id 无关）。
    pub profile_id: String,
    /// 远端文件夹（Bitwarden 扁平结构 → `parent_id: None`）。
    pub folders: Vec<Folder>,
    /// 解密后条目（`id` 为新分配 UUID；`deleted` 透传给 [`apply_sync`]）。
    pub items: Vec<VaultItem>,
    /// 与 `items` 同下标一一对应的 cipher 映射。
    pub mappings: Vec<CipherMapping>,
}

/// 一次 [`apply_sync`] 的结果统计。
#[derive(Debug, Clone, Default)]
pub struct ApplyReport {
    /// 无映射 → 新增本地条目 + 建映射。
    pub added: usize,
    /// 远端更新且本地非脏 → 覆盖本地字段 + 推进映射。
    pub updated: usize,
    /// 本地脏且远端也更新 → 冲突（保本地，映射不动）。
    pub conflicted: usize,
    /// 远端软删除 → 本地条目置 deleted。
    pub trashed: usize,
    /// 无实际变化（远端未变 / 本地脏但远端未变）。
    pub unchanged: usize,
    /// 真冲突的完整双方快照（与 `conflicted` 计数配套；无冲突时空 Vec）。
    pub conflicts: Vec<ConflictPair>,
}

// ===== 拉取解密 =====

/// 把 sync 响应逐条解密为 [`DecryptedSync`]。
///
/// - 组织条目（`organizationId` 非空）用 `org_keys` 中该组织的密钥解密，
///   个人条目用 `user_key`；
/// - `name` / `username` / `password` / `notes` / `totp` / `uris` 任一解密
///   失败 → **整条跳过**（不进 `items` / `mappings`）；
/// - `totp` 解密后按 otpauth 解析（失败静默置 None）；
/// - `uris` 取**首个非空**解密 uri；
/// - 未知类型（如 SSH 密钥 type 5）跳过；
/// - `revisionDate` 缺省时映射为 Unix epoch；
/// - `deleted` / `deletedDate` 透传（合并由 [`apply_sync`] 处理）。
///
/// `items` 的 `account_id` 先记 `profile.email`（解密层不知道本地账户 id，
/// [`apply_sync`] 新增时以保险库账户 id 覆盖）。
pub fn decrypt_sync(
    response: &SyncResponse,
    user_key: &UserKey,
    org_keys: &BTreeMap<String, UserKey>,
) -> DecryptedSync {
    let profile_id = response.profile.id.clone();
    let account_id = response.profile.email.clone();

    // 文件夹：name 解密失败的跳过（不毁掉整个同步）。
    let mut folders = Vec::with_capacity(response.folders.len());
    for dto in &response.folders {
        if let Some(name) = decrypt_field(user_key, &dto.name) {
            folders.push(Folder { id: dto.id.clone(), name, parent_id: None });
        }
    }

    let mut items = Vec::new();
    let mut mappings = Vec::new();
    for cipher in &response.ciphers {
        // 密钥选择：组织条目用组织密钥（缺失则跳过），个人条目用用户密钥。
        let key: &UserKey = match &cipher.organization_id {
            Some(org_id) => match org_keys.get(org_id) {
                Some(org_key) => org_key,
                None => continue,
            },
            None => user_key,
        };
        if let Some((item, mapping)) = cipher_to_item(cipher, key, &account_id) {
            items.push(item);
            mappings.push(mapping);
        }
    }

    DecryptedSync { profile_id, folders, items, mappings }
}

/// 解密单个可选字段（`None` = 跳过整条目的信号）。
fn decrypt_field(key: &UserKey, raw: &str) -> Option<String> {
    let enc = EncString::parse(raw).ok()?;
    key.decrypt_str(&enc).ok()
}

/// 单个 cipher →（条目， 映射）；解密失败 / 未知类型返回 `None`。
fn cipher_to_item(
    cipher: &CipherDto,
    key: &UserKey,
    account_id: &str,
) -> Option<(VaultItem, CipherMapping)> {
    let kind = match cipher.cipher_type {
        CIPHER_TYPE_LOGIN => ItemKind::Login(LoginData::default()),
        CIPHER_TYPE_NOTE => ItemKind::Note,
        CIPHER_TYPE_CARD => ItemKind::Card(CardData::default()),
        CIPHER_TYPE_IDENTITY => ItemKind::Identity(IdentityData::default()),
        // 未知类型（SSH 密钥等）：不在六类模型内 → 跳过。
        _ => return None,
    };

    let login = cipher.login.as_ref();
    // 任一字段解密失败 → 整条跳过（脏数据不毁掉同步）。
    let name = decrypt_field(key, &cipher.name)?;
    let username = login
        .and_then(|l| l.username.as_deref())
        .and_then(|raw| decrypt_field(key, raw))
        .unwrap_or_default();
    let password = login
        .and_then(|l| l.password.as_deref())
        .and_then(|raw| decrypt_field(key, raw))
        .unwrap_or_default();
    // uris：首个非空解密 uri。
    let urls = login
        .and_then(|l| l.uris.as_ref())
        .and_then(|uris| {
            uris.iter().find_map(|uri| {
                let url = decrypt_field(key, &uri.uri)?;
                (!url.is_empty()).then_some(url)
            })
        })
        .map(|url| vec![url])
        .unwrap_or_default();
    // totp：解密后按 otpauth 解析（失败静默 None）。
    let totp = login
        .and_then(|l| l.totp.as_deref())
        .and_then(|raw| decrypt_field(key, raw))
        .and_then(|raw| parse_otpauth(&raw).ok());
    let notes = cipher
        .notes
        .as_deref()
        .and_then(|raw| decrypt_field(key, raw))
        .unwrap_or_default();

    let deleted = cipher.deleted || cipher.deleted_date.is_some();
    let now = Utc::now();
    let item = VaultItem {
        // 新分配本地 UUID（cipher UUID 存映射，不参与本地主键）。
        id: Vault::new_uuid(),
        account_id: account_id.to_owned(),
        name,
        username,
        password: SecretString::new(password),
        urls,
        totp,
        notes,
        // Bitwarden 无标签概念（文件夹即分组），标签留空。
        tags: Vec::new(),
        fields: Vec::new(),
        attachments: Vec::new(),
        kind,
        folder_id: cipher.folder_id.clone(),
        favorite: cipher.favorite,
        deleted,
        deleted_at: cipher.deleted_date,
        expires_at: None,
        password_changed_at: None,
        created_at: now,
        updated_at: now,
    };
    let mapping = CipherMapping {
        cipher_id: cipher.id.clone(),
        // revisionDate 缺省 → Unix epoch（视为远古版本，远端任何更新都胜出）。
        revision_date: cipher.revision_date.unwrap_or(DateTime::<Utc>::UNIX_EPOCH),
        dirty: false,
    };
    Some((item, mapping))
}

// ===== 合并与冲突解决 =====

/// 把远端同步载荷合并进本地保险库（冲突解决 + 软删除透传）。
///
/// 对远端每条 cipher（按 `vault.sync_state.mappings` 的 cipher_id 匹配本地条目）：
///
/// - 无映射 → 新增本地条目 + 建映射（`added`，条目 `account_id` 换成本地账户）；
/// - 有映射：
///   - 远端 `deleted` → 本地条目置 deleted（`trashed`），映射推进到远端修订时间；
///   - 本地脏 且 远端更新 → **真冲突**：保本地、映射不动，push
///     [`ConflictPair`]（`conflicted`）；
///   - 本地脏 且 远端未变 → 不变（`unchanged`）；
///   - 本地非脏 且 远端更新 → 覆盖本地字段（保留本地 ID / created_at / account_id）
///     + 推进映射（`updated`）；
///   - 其余 → `unchanged`；
/// - 文件夹：远端文件夹按 id upsert（替换同名 / 新增；其他账户文件夹不动）。
///
/// 不做的事（上层负责）：远端已删但本地还有映射的清理、冲突的自动解决
/// （见 [`resolve_conflict_take_remote`] 等）、写回推送（`dirty_items` +
/// `BitwardenClient::create_cipher` / `update_cipher`）。
pub fn apply_sync(vault: &mut Vault, account_id: &str, remote: &DecryptedSync) -> ApplyReport {
    let mut report = ApplyReport::default();

    for (remote_item, remote_map) in remote.items.iter().zip(remote.mappings.iter()) {
        let existing = vault
            .sync_state
            .mappings
            .iter()
            .find(|(_, mapping)| mapping.cipher_id == remote_map.cipher_id)
            .map(|(local_id, mapping)| (local_id.clone(), mapping.clone()));

        let Some((local_id, mapping)) = existing else {
            // 新增：沿用解密层分配的新 UUID；account_id 换成本地账户。
            let mut item = remote_item.clone();
            item.account_id = account_id.to_owned();
            vault.sync_state.mappings.insert(
                item.id.clone(),
                CipherMapping {
                    cipher_id: remote_map.cipher_id.clone(),
                    revision_date: remote_map.revision_date,
                    dirty: false,
                },
            );
            vault.items.push(item);
            report.added += 1;
            continue;
        };

        if remote_item.deleted {
            // 远端软删除 → 本地置 deleted（软删除优先于本地脏编辑）。
            if let Some(item) = vault.items.iter_mut().find(|i| i.id == local_id) {
                item.deleted = true;
                item.deleted_at = remote_item
                    .deleted_at
                    .or(item.deleted_at)
                    .or_else(|| Some(Utc::now()));
            }
            if let Some(mapping) = vault.sync_state.mappings.get_mut(&local_id) {
                mapping.revision_date = remote_map.revision_date;
                mapping.dirty = false;
            }
            report.trashed += 1;
        } else if mapping.dirty {
            if remote_map.revision_date > mapping.revision_date {
                // 真冲突：保本地、映射不动，捕获完整双方快照。
                report.conflicted += 1;
                if let Some(local_item) = vault.items.iter().find(|i| i.id == local_id) {
                    report.conflicts.push(ConflictPair {
                        local: local_item.clone(),
                        remote: remote_item.clone(),
                        mapping,
                        remote_revision: remote_map.revision_date,
                    });
                }
            } else {
                // 本地脏但远端未变 → 等待本地推送，不动。
                report.unchanged += 1;
            }
        } else if remote_map.revision_date > mapping.revision_date {
            // 远端更新 + 本地非脏 → 覆盖本地字段，映射推进。
            match vault.items.iter_mut().find(|i| i.id == local_id) {
                Some(item) => overwrite_fields(item, remote_item),
                // 映射存在但本地条目丢失：以原本地 ID 复活（保持映射一致）。
                None => {
                    let mut resurrected = remote_item.clone();
                    resurrected.id = local_id.clone();
                    resurrected.account_id = account_id.to_owned();
                    vault.items.push(resurrected);
                }
            }
            if let Some(mapping) = vault.sync_state.mappings.get_mut(&local_id) {
                mapping.revision_date = remote_map.revision_date;
                mapping.dirty = false;
            }
            report.updated += 1;
        } else {
            // 远端未变且本地非脏 → 不变。
            report.unchanged += 1;
        }
    }

    // 文件夹按 id upsert（Bitwarden 扁平结构）。
    for folder in &remote.folders {
        match vault.folders.iter_mut().find(|f| f.id == folder.id) {
            Some(existing) => {
                existing.name = folder.name.clone();
                existing.parent_id = None;
            }
            None => vault.folders.push(folder.clone()),
        }
    }

    report
}

/// 「覆盖本地字段」内部辅助：全量覆盖但保留 id / account_id / created_at
/// （`updated_at` 刷新为当前时间；幂等）。`pub(super)`：`conflict` 模块的
/// `take_remote_inplace` 复用同一覆盖语义。
pub(super) fn overwrite_fields(local: &mut VaultItem, remote: &VaultItem) {
    local.name = remote.name.clone();
    local.username = remote.username.clone();
    local.password = remote.password.clone();
    local.urls = remote.urls.clone();
    local.totp = remote.totp.clone();
    local.notes = remote.notes.clone();
    local.tags = remote.tags.clone();
    local.fields = remote.fields.clone();
    local.attachments = remote.attachments.clone();
    local.kind = remote.kind.clone();
    local.folder_id = remote.folder_id.clone();
    local.favorite = remote.favorite;
    local.deleted = remote.deleted;
    local.deleted_at = remote.deleted_at;
    local.expires_at = remote.expires_at;
    local.password_changed_at = remote.password_changed_at;
    local.updated_at = Utc::now();
}

// ===== 脏标记与映射维护（本地编辑 / 写回后调用） =====

/// 本地脏标记：条目在本地被修改但尚未推送（本地编辑保存时调用）。
pub fn mark_dirty(vault: &mut Vault, item_id: &str) {
    if let Some(mapping) = vault.sync_state.mappings.get_mut(item_id) {
        mapping.dirty = true;
    }
}

/// 该账户的待推送脏条目（`dirty = true` 且属于该账户的本地条目）。
pub fn dirty_items(vault: &Vault, account_id: &str) -> Vec<VaultItem> {
    vault
        .items
        .iter()
        .filter(|item| {
            item.account_id == account_id
                && vault
                    .sync_state
                    .mappings
                    .get(&item.id)
                    .is_some_and(|mapping| mapping.dirty)
        })
        .cloned()
        .collect()
}

/// 建立或推进映射（写回成功后调用：`dirty = false`）。
pub fn set_mapping(
    vault: &mut Vault,
    item_id: &str,
    cipher_id: &str,
    revision_date: DateTime<Utc>,
) {
    vault.sync_state.mappings.insert(
        item_id.to_owned(),
        CipherMapping {
            cipher_id: cipher_id.to_owned(),
            revision_date,
            dirty: false,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOTP_URI: &str =
        "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA1&digits=6&period=30";

    fn test_key() -> UserKey {
        UserKey::from_raw_64(&(0u8..64).collect::<Vec<u8>>()).expect("测试密钥构造失败")
    }

    /// 测试用固定时间戳（Unix 秒）。
    fn ts(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(secs, 0).expect("测试时间戳非法")
    }

    fn org_key() -> UserKey {
        UserKey::from_raw_64(&(100u8..164).collect::<Vec<u8>>()).expect("组织密钥构造失败")
    }

    /// 用真实加密把明文字段包成 EncString 字符串（动态 fixture，非字面量）。
    fn enc(key: &UserKey, plaintext: &str) -> String {
        key.encrypt_str(plaintext).expect("加密失败").to_ciphertext()
    }

    /// 带真实加密数据的 sync 响应 fixture（个人 / 组织 / 已删 / 未知类型 / 脏数据）。
    fn fixture_sync_response() -> SyncResponse {
        let key = test_key();
        let org = org_key();
        let json = serde_json::json!({
            "profile": { "id": "prof-1", "email": "alice@example.com", "name": "Alice" },
            "folders": [
                { "id": "f-1", "name": enc(&key, "工作") },
                { "id": "f-2", "name": "not-an-encstring!!" }
            ],
            "ciphers": [
                {
                    "id": "c-1", "type": 1, "name": enc(&key, "GitHub 账号"),
                    "login": {
                        "username": enc(&key, "alice"),
                        "password": enc(&key, "hunter2!中文密码"),
                        "uris": [ { "uri": enc(&key, "https://github.com") } ],
                        "totp": enc(&key, TOTP_URI)
                    },
                    "notes": enc(&key, "工作账号备注"), "favorite": true, "folderId": "f-1",
                    "revisionDate": "2026-01-15T10:00:00.000Z"
                },
                { "id": "c-2", "type": 2, "name": enc(&key, "服务器备忘"),
                  "notes": enc(&key, "root 只允许密钥登录") },
                { "id": "c-3", "type": 5, "name": enc(&key, "未知类型条目") },
                { "id": "c-4", "type": 1, "name": "损坏的密文@@@",
                  "login": { "username": enc(&key, "x"), "password": enc(&key, "y") } },
                { "id": "c-5", "type": 1, "name": enc(&key, "已删条目"),
                  "login": { "username": enc(&key, "ghost"), "password": enc(&key, "boo") },
                  "deleted": true, "deletedDate": "2026-02-02T03:04:05.000Z" },
                { "id": "c-6", "type": 1, "name": enc(&org, "组织共享条目"),
                  "login": { "username": enc(&org, "org-user"), "password": enc(&org, "org-pass") },
                  "organizationId": "org-1", "revisionDate": "2026-01-16T10:00:00.000Z" }
            ],
            "organizations": [ { "id": "org-1", "key": "4.org-key-wrapped" } ],
            "collections": [ { "id": "col-1", "name": enc(&key, "集合1") } ]
        })
        .to_string();
        super::super::models::parse_sync_response(&json).expect("fixture 解析失败")
    }

    #[test]
    fn decrypt_sync_maps_fields_and_skips_dirty_ciphers() {
        let response = fixture_sync_response();
        let user_key = test_key();
        let mut org_keys = BTreeMap::new();
        org_keys.insert("org-1".to_owned(), org_key());

        let decrypted = decrypt_sync(&response, &user_key, &org_keys);
        assert_eq!(decrypted.profile_id, "prof-1");
        // 6 个 cipher：1 未知类型跳过 + 1 脏密文跳过 + 1 坏文件夹跳过 → 4 条目 / 1 文件夹。
        assert_eq!(decrypted.items.len(), 4);
        assert_eq!(decrypted.mappings.len(), 4);
        assert_eq!(decrypted.folders.len(), 1);
        assert_eq!(decrypted.folders[0].name, "工作");
        assert_eq!(decrypted.folders[0].parent_id, None);

        // 个人登录条目：字段全量映射（中文 / 特殊字符密码 / TOTP 解析 / 首个 uri）。
        let login = decrypted.items.iter().find(|i| i.name == "GitHub 账号").expect("条目缺失");
        assert_eq!(login.username, "alice");
        assert_eq!(login.password.as_str(), "hunter2!中文密码");
        assert_eq!(login.urls, ["https://github.com".to_owned()]);
        let totp = login.totp.as_ref().expect("TOTP 未解析");
        assert_eq!(totp.secret.as_str(), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(login.notes, "工作账号备注");
        assert!(login.favorite);
        assert_eq!(login.folder_id.as_deref(), Some("f-1"));
        // 映射同下标对应：cipher_id + revisionDate。
        let idx = decrypted.items.iter().position(|i| i.name == "GitHub 账号").unwrap();
        assert_eq!(decrypted.mappings[idx].cipher_id, "c-1");
        assert_eq!(
            decrypted.mappings[idx].revision_date.to_rfc3339(),
            "2026-01-15T10:00:00+00:00"
        );
        assert!(!decrypted.mappings[idx].dirty);

        // 笔记条目：revisionDate 缺省 → Unix epoch。
        let note = decrypted.items.iter().find(|i| i.name == "服务器备忘").unwrap();
        let idx = decrypted.items.iter().position(|i| i.name == "服务器备忘").unwrap();
        assert_eq!(decrypted.mappings[idx].cipher_id, "c-2");
        assert_eq!(decrypted.mappings[idx].revision_date, DateTime::<Utc>::UNIX_EPOCH);
        assert_eq!(note.notes, "root 只允许密钥登录");

        // 已删条目：deleted 透传 + deleted_at = deletedDate。
        let ghost = decrypted.items.iter().find(|i| i.name == "已删条目").unwrap();
        assert!(ghost.deleted);
        assert_eq!(
            ghost.deleted_at.unwrap().to_rfc3339(),
            "2026-02-02T03:04:05+00:00"
        );

        // 组织条目：组织密钥解密成功。
        let org_item = decrypted.items.iter().find(|i| i.name == "组织共享条目").unwrap();
        assert_eq!(org_item.username, "org-user");
        assert_eq!(org_item.password.as_str(), "org-pass");

        // 跳过项不在结果中：未知类型 / 脏密文。
        assert!(!decrypted.items.iter().any(|i| i.name == "未知类型条目"));
        assert!(!decrypted.items.iter().any(|i| i.name == "损坏的密文@@@"));
        // 全部条目 account_id = profile.email（apply_sync 新增时会覆盖为本地账户）。
        assert!(decrypted.items.iter().all(|i| i.account_id == "alice@example.com"));
    }

    #[test]
    fn decrypt_sync_skips_org_cipher_without_org_key() {
        let response = fixture_sync_response();
        let user_key = test_key();
        // 组织密钥缺失 → 组织条目跳过（其余正常）。
        let decrypted = decrypt_sync(&response, &user_key, &BTreeMap::new());
        assert_eq!(decrypted.items.len(), 3);
        assert!(!decrypted.items.iter().any(|i| i.name == "组织共享条目"));
    }

    // ===== apply_sync 合并分支 =====

    fn vault_with_account() -> Vault {
        let account = crate::model::Account {
            id: "local-acc".to_owned(),
            label: "本地保险库".to_owned(),
            kind: crate::model::AccountKind::Local,
            color_seed: 0,
            locked: false,
            created_at: DateTime::<Utc>::UNIX_EPOCH,
            updated_at: DateTime::<Utc>::UNIX_EPOCH,
            last_sync_at: None,
        };
        Vault { accounts: vec![account], ..Vault::default() }
    }

    /// 构造单条目远端载荷。
    fn remote_of(item: &VaultItem, cipher_id: &str, revision: DateTime<Utc>) -> DecryptedSync {
        DecryptedSync {
            profile_id: "prof-1".to_owned(),
            folders: vec![Folder {
                id: "f-1".to_owned(),
                name: "远端文件夹".to_owned(),
                parent_id: None,
            }],
            items: vec![item.clone()],
            mappings: vec![CipherMapping {
                cipher_id: cipher_id.to_owned(),
                revision_date: revision,
                dirty: false,
            }],
        }
    }

    fn plain_item(name: &str) -> VaultItem {
        let now = Utc::now();
        VaultItem {
            id: Vault::new_uuid(),
            account_id: "alice@example.com".to_owned(),
            name: name.to_owned(),
            username: "user".to_owned(),
            password: SecretString::new("pass"),
            urls: vec!["https://example.com".to_owned()],
            totp: None,
            notes: "notes".to_owned(),
            tags: vec![],
            fields: vec![],
            attachments: vec![],
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn apply_sync_adds_and_sets_mapping() {
        let mut vault = vault_with_account();
        let item = plain_item("新增条目");
        let remote = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
        let report = apply_sync(&mut vault, "local-acc", &remote);
        assert_eq!(report.added, 1);
        assert_eq!(report.updated, 0);
        assert_eq!(report.conflicted, 0);
        assert_eq!(report.trashed, 0);
        assert_eq!(report.unchanged, 0);
        // 本地条目 account_id 覆盖为保险库账户 id。
        assert_eq!(vault.items.len(), 1);
        assert_eq!(vault.items[0].name, "新增条目");
        assert_eq!(vault.items[0].account_id, "local-acc");
        // 映射：本地条目 id ↔ cipher_id。
        let mapping = vault.sync_state.mappings.get(&vault.items[0].id).expect("映射缺失");
        assert_eq!(mapping.cipher_id, "cipher-1");
        assert_eq!(mapping.revision_date, DateTime::<Utc>::UNIX_EPOCH);
        assert!(!mapping.dirty);
        // 文件夹按 id upsert。
        assert!(vault.folders.iter().any(|f| f.id == "f-1" && f.name == "远端文件夹"));
    }

    #[test]
    fn apply_sync_updates_when_local_not_dirty() {
        let mut vault = vault_with_account();
        let item = plain_item("条目");
        let remote_v1 = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
        apply_sync(&mut vault, "local-acc", &remote_v1);
        let local_id = vault.items[0].id.clone();
        let local_created_at = vault.items[0].created_at;

        // 远端更新：新名字 + 新 revisionDate。
        let mut updated_item = plain_item("远端新名字");
        updated_item.username = "new-user".to_owned();
        let new_revision = ts(1_800_000_000);
        let remote_v2 = remote_of(&updated_item, "cipher-1", new_revision);
        let report = apply_sync(&mut vault, "local-acc", &remote_v2);

        assert_eq!(report.updated, 1);
        assert_eq!(report.conflicted, 0);
        // 字段覆盖，但保留本地 id / created_at / account_id。
        assert_eq!(vault.items[0].id, local_id);
        assert_eq!(vault.items[0].created_at, local_created_at);
        assert_eq!(vault.items[0].account_id, "local-acc");
        assert_eq!(vault.items[0].name, "远端新名字");
        assert_eq!(vault.items[0].username, "new-user");
        // 映射推进。
        let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
        assert_eq!(mapping.revision_date, new_revision);
        assert!(!mapping.dirty);

        // 再来一次同 revision 的 sync → unchanged。
        let report = apply_sync(&mut vault, "local-acc", &remote_v2);
        assert_eq!(report.unchanged, 1);
        assert_eq!(report.updated, 0);
    }

    #[test]
    fn apply_sync_conflict_captures_pair_and_keeps_local() {
        let mut vault = vault_with_account();
        let item = plain_item("初始条目");
        let remote_v1 = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
        apply_sync(&mut vault, "local-acc", &remote_v1);
        let local_id = vault.items[0].id.clone();

        // 本地编辑 → 脏；远端也更新（新 revision）。
        vault.items[0].name = "本地修改".to_owned();
        vault.items[0].username = "local-user".to_owned();
        mark_dirty(&mut vault, &local_id);

        let mut remote_item = plain_item("远端修改");
        remote_item.username = "remote-user".to_owned();
        let new_revision = ts(1_800_000_000);
        let old_mapping = vault.sync_state.mappings.get(&local_id).cloned().unwrap();
        let remote_v2 = remote_of(&remote_item, "cipher-1", new_revision);

        let report = apply_sync(&mut vault, "local-acc", &remote_v2);
        assert_eq!(report.conflicted, 1);
        assert_eq!(report.updated, 0);
        assert_eq!(report.conflicts.len(), 1);
        // 本地条目与映射都未动。
        assert_eq!(vault.items[0].name, "本地修改");
        assert_eq!(vault.items[0].username, "local-user");
        let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
        assert_eq!(mapping.revision_date, old_mapping.revision_date);
        assert!(mapping.dirty);
        // ConflictPair 双方快照正确。
        let pair = &report.conflicts[0];
        assert_eq!(pair.local.name, "本地修改");
        assert_eq!(pair.local.id, local_id);
        assert_eq!(pair.remote.name, "远端修改");
        assert_eq!(pair.remote.username, "remote-user");
        assert_eq!(pair.mapping.cipher_id, "cipher-1");
        assert_eq!(pair.mapping.revision_date, DateTime::<Utc>::UNIX_EPOCH);
        assert_eq!(pair.remote_revision, new_revision);
    }

    #[test]
    fn apply_sync_trashes_remote_deleted() {
        let mut vault = vault_with_account();
        let item = plain_item("待删条目");
        let remote_v1 = remote_of(&item, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
        apply_sync(&mut vault, "local-acc", &remote_v1);
        let local_id = vault.items[0].id.clone();
        assert!(!vault.items[0].deleted);

        // 远端软删除（deleted + deletedDate）。
        let mut ghost = plain_item("待删条目");
        ghost.deleted = true;
        ghost.deleted_at = Some(ts(1_800_000_000));
        let remote_v2 = remote_of(&ghost, "cipher-1", DateTime::<Utc>::UNIX_EPOCH);
        let report = apply_sync(&mut vault, "local-acc", &remote_v2);

        assert_eq!(report.trashed, 1);
        assert!(vault.items[0].deleted);
        assert_eq!(vault.items[0].deleted_at.unwrap(), ts(1_800_000_000));
        // 映射保留（本地不再推送已删条目：dirty 清零）。
        let mapping = vault.sync_state.mappings.get(&local_id).unwrap();
        assert!(!mapping.dirty);
    }

    #[test]
    fn apply_sync_unchanged_when_local_dirty_and_remote_same() {
        let mut vault = vault_with_account();
        let item = plain_item("脏条目");
        let same_revision = ts(1_700_000_000);
        let remote = remote_of(&item, "cipher-1", same_revision);
        apply_sync(&mut vault, "local-acc", &remote);
        let local_id = vault.items[0].id.clone();

        // 本地脏但远端同版本 → unchanged（等本地推送）。
        mark_dirty(&mut vault, &local_id);
        let report = apply_sync(&mut vault, "local-acc", &remote);
        assert_eq!(report.unchanged, 1);
        assert_eq!(report.conflicted, 0);
        assert!(vault.sync_state.mappings.get(&local_id).unwrap().dirty);
    }

    #[test]
    fn mark_dirty_dirty_items_and_set_mapping() {
        let mut vault = vault_with_account();
        let item_a = plain_item("A");
        let item_b = plain_item("B");
        vault.items.push(item_a.clone());
        vault.items.push(item_b.clone());

        // 未映射条目：mark_dirty 无效果，dirty_items 不含。
        mark_dirty(&mut vault, &item_a.id);
        assert!(dirty_items(&vault, "alice@example.com").is_empty());

        // set_mapping 建映射（dirty=false）。
        set_mapping(&mut vault, &item_a.id, "cipher-a", DateTime::<Utc>::UNIX_EPOCH);
        let mapping = vault.sync_state.mappings.get(&item_a.id).unwrap();
        assert_eq!(mapping.cipher_id, "cipher-a");
        assert!(!mapping.dirty);

        // mark_dirty → 该账户脏条目列表；其他账户条目不在内。
        mark_dirty(&mut vault, &item_a.id);
        let dirty = dirty_items(&vault, "alice@example.com");
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].id, item_a.id);
        assert!(vault.sync_state.mappings.get(&item_a.id).unwrap().dirty);
        // 条目属于别的账户 → 不在列表。
        let other_id = vault.items[1].id.clone();
        vault.items[1].account_id = "其他账户".to_owned();
        mark_dirty(&mut vault, &other_id);
        assert_eq!(dirty_items(&vault, "alice@example.com").len(), 1);

        // 再 set_mapping（写回成功后）→ dirty 清零。
        set_mapping(&mut vault, &item_a.id, "cipher-a", ts(1_800_000_000));
        assert!(!vault.sync_state.mappings.get(&item_a.id).unwrap().dirty);
    }
}
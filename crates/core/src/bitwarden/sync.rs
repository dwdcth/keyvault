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

use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};

use crate::model::{
    CipherMapping, Folder, ItemKind, LoginData, SecretString, Vault, VaultItem,
};
use crate::passkeys::PasskeyCredential;
#[cfg(test)]
use crate::passkeys::PasskeyAlg;
use crate::totp::parse_otpauth;

use super::conflict::ConflictPair;
use super::enc::{EncString, UserKey};
use super::fido2_encode::decrypt_fido2_credential;
use super::models::{
    CIPHER_TYPE_CARD, CIPHER_TYPE_IDENTITY, CIPHER_TYPE_LOGIN, CIPHER_TYPE_NOTE,
    CIPHER_TYPE_SSH_KEY, CipherDto, SyncResponse,
};
use super::sync_extra;

// ===== 解密后的同步载荷 =====

/// 一次拉取解密后的远端状态：`items` 与 `mappings` 同下标一一对应。
#[derive(Debug, Clone, Default)]
pub struct DecryptedSync {
    /// sync 响应 `profile.id`（云端用户 UUID，与本地账户 id 无关）。
    pub profile_id: String,
    /// 远端文件夹（Bitwarden 扁平结构 → `parent_id: None`）。
    pub folders: Vec<Folder>,
    /// 解密后条目（`id` 为新分配 UUID；`deleted` 透传给 [`apply_sync`]）。
    pub items: Vec<VaultItem>,
    /// 与 `items` 同下标一一对应的 cipher 映射。
    pub mappings: Vec<CipherMapping>,
    /// 从 `login.fido2Credentials` 解密出的软件 Passkeys（合并入 `vault.passkeys`）。
    pub passkeys: Vec<PasskeyCredential>,
    /// 等价域名组（Wave 10：`SyncResponse.domains` 的用户自定义组 + 全局组，
    /// `apply_sync` 合并入 `vault.sync_state.equivalent_domains`）。
    pub equivalent_domains: Vec<Vec<String>>,
    /// 远端 sync 响应是否携带 `domains` 字段（Wave 10.1 P2：`true` 时
    /// 即使远端为空也同步清空本地等价域名；`false`（老服务器缺字段）
    /// 保留本地不动）。
    pub domains_from_remote: bool,
    /// 解密失败 / 缺少组织密钥 / 未知类型而被跳过的远端条目数量（供 UI 告警）。
    pub skipped_ciphers: usize,
    /// 被跳过条目的明细（仅记录 ID 与原因，绝不含密码/私钥等敏感明文）。
    pub skipped_details: Vec<String>,
    /// 本次是否为完整 `/api/sync` 快照（手工构造局部夹具时为 `false`，不触发删除清理）。
    pub has_full_snapshot: bool,
    /// 远端出现过的全部 cipher ID（含跳过条目，防止解密失败项被误判为远端已删除）。
    pub remote_cipher_ids: HashSet<String>,
    /// 远端出现过的全部文件夹 ID。
    pub remote_folder_ids: HashSet<String>,
    /// cipher UUID → 已解密的远端附件列表。
    pub cipher_attachments: BTreeMap<String, Vec<super::dto_extra::RemoteAttachment>>,
    /// Passkey ID → 所属 cipher UUID。
    pub passkey_owners: BTreeMap<String, String>,
    /// 远端只读组织条目 cipher UUID（`edit == false`）。
    pub read_only_ciphers: HashSet<String>,
    /// cipher UUID → `(org_id, collection_ids)`。
    pub cipher_org_meta: BTreeMap<String, (String, Vec<String>)>,
    /// 组织 ID → 组织名称。
    pub organizations: BTreeMap<String, String>,
    /// 解密后的组织集合列表。
    pub collections: Vec<crate::model::SyncedCollectionInfo>,
    /// 随主同步解密的云端 Sends。
    pub sends: Vec<crate::model::SendItem>,
    /// 远端 sync 响应是否显式携带 `sends` 字段（区分缺失与已清空）。
    pub sends_from_remote: bool,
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
    /// 远端永久删除触发的本地清理条数。
    pub purged: usize,
    /// 无实际变化（远端未变 / 本地脏但远端未变）。
    pub unchanged: usize,
    /// 真冲突的完整双方快照（与 `conflicted` 计数配套；无冲突时空 Vec）。
    pub conflicts: Vec<ConflictPair>,
    /// 因远端永久删除而被移出的本地附件元数据（供 UI 清理 `.kvres` 密文）。
    pub purged_attachments: Vec<crate::model::AttachmentMeta>,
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

    // 等价域名（Wave 10）：用户自定义组 + 全局组（`excluded == true` 的
    // 全局组跳过——服务器策略排除位，P0-3）都进（远端权威，
    // `apply_sync` 携带 domains 字段时整体替换本地）。
    let (equivalent_domains, domains_from_remote) = match response.domains.as_ref() {
        Some(domains) => {
            let groups: Vec<Vec<String>> = domains
                .equivalent_domains
                .iter()
                .chain(
                    domains
                        .global_equivalent_domains
                        .iter()
                        .filter(|global| !global.excluded)
                        .map(|global| &global.domains),
                )
                .cloned()
                .collect();
            (groups, true)
        }
        None => (Vec::new(), false),
    };

    // 文件夹：name 解密失败的跳过（不毁掉整个同步）；收集全量远端文件夹 ID 并还原 `/` 嵌套树。
    let remote_folder_ids: HashSet<String> =
        response.folders.iter().map(|dto| dto.id.clone()).collect();
    let mut folders = Vec::with_capacity(response.folders.len());
    for dto in &response.folders {
        if let Some(name) = decrypt_field(user_key, &dto.name) {
            folders.push(Folder { id: dto.id.clone(), name, parent_id: None });
        }
    }
    sync_extra::build_folder_hierarchy(&mut folders);

    // 组织名与集合名解密。
    let mut organizations = BTreeMap::new();
    for org in response.profile.organizations.iter().chain(&response.organizations) {
        if let Some(name) = org.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            organizations.insert(org.id.clone(), name.to_owned());
        }
    }
    let mut collections = Vec::new();
    for col in &response.collections {
        let org_id = col.organization_id.clone().unwrap_or_default();
        let dec_key = (!org_id.is_empty()).then(|| org_keys.get(&org_id)).flatten().unwrap_or(user_key);
        let name = col
            .name
            .as_deref()
            .and_then(|raw| decrypt_field(dec_key, raw))
            .unwrap_or_default();
        collections.push(crate::model::SyncedCollectionInfo {
            id: col.id.clone(),
            organization_id: org_id,
            name,
            read_only: col.read_only,
        });
    }

    let mut items = Vec::new();
    let mut mappings = Vec::new();
    let mut passkeys = Vec::new();
    let mut passkey_owners = BTreeMap::new();
    let mut cipher_attachments = BTreeMap::new();
    let mut read_only_ciphers = HashSet::new();
    let mut cipher_org_meta = BTreeMap::new();
    let mut remote_cipher_ids = HashSet::with_capacity(response.ciphers.len());
    let mut skipped_ciphers = 0usize;
    let mut skipped_details = Vec::new();
    for cipher in &response.ciphers {
        remote_cipher_ids.insert(cipher.id.clone());
        if cipher.edit == Some(false) {
            read_only_ciphers.insert(cipher.id.clone());
        }
        let org_opt = cipher
            .organization_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(org_id) = org_opt {
            cipher_org_meta.insert(
                cipher.id.clone(),
                (org_id.to_owned(), cipher.collection_ids.clone().unwrap_or_default()),
            );
        }
        let base_key: &UserKey = match org_opt {
            Some(org_id) => match org_keys.get(org_id) {
                Some(org_key) => org_key,
                None => {
                    skipped_ciphers += 1;
                    skipped_details.push(format!("{} (缺少组织密钥 {org_id})", cipher.id));
                    continue;
                }
            },
            None => user_key,
        };
        let per_cipher_key = match cipher
            .key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_key) => match unwrap_cipher_key(base_key, raw_key) {
                Some(key) => Some(key),
                None => {
                    skipped_ciphers += 1;
                    skipped_details.push(format!("{} (条目密钥解包失败)", cipher.id));
                    continue;
                }
            },
            None => None,
        };
        let key: &UserKey = per_cipher_key.as_ref().unwrap_or(base_key);
        match cipher_to_item(cipher, key, &account_id) {
            Some((item, mapping)) => {
                if !item.deleted {
                    let atts = sync_extra::decode_attachments(key, cipher.attachments.as_deref());
                    if !atts.is_empty() {
                        cipher_attachments.insert(cipher.id.clone(), atts);
                    }
                    if let Some(fido_list) = cipher
                        .login
                        .as_ref()
                        .and_then(|l| l.fido2_credentials.as_deref())
                    {
                        for dto in fido_list {
                            if let Some(cred) = decrypt_fido2_credential(dto, key) {
                                passkey_owners.insert(cred.id.clone(), cipher.id.clone());
                                passkeys.push(cred);
                            }
                        }
                    }
                }
                items.push(item);
                mappings.push(mapping);
            }
            None => {
                skipped_ciphers += 1;
                skipped_details.push(format!(
                    "{} (type={}, 解密或格式校验失败)",
                    cipher.id, cipher.cipher_type
                ));
            }
        }
    }

    DecryptedSync {
        profile_id,
        folders,
        items,
        mappings,
        passkeys,
        equivalent_domains,
        domains_from_remote,
        skipped_ciphers,
        skipped_details,
        has_full_snapshot: true,
        remote_cipher_ids,
        remote_folder_ids,
        cipher_attachments,
        passkey_owners,
        read_only_ciphers,
        cipher_org_meta,
        organizations,
        collections,
        sends: Vec::new(),
        sends_from_remote: response.sends.is_some(),
    }
}

/// 使用 `base_key`（用户或组织密钥）解包条目级对称密钥 `cipher.key`。
fn unwrap_cipher_key(base_key: &UserKey, raw: &str) -> Option<UserKey> {
    let enc = EncString::parse(raw).ok()?;
    let raw_bytes = zeroize::Zeroizing::new(base_key.decrypt(&enc).ok()?);
    UserKey::from_raw_64(&raw_bytes).ok()
}

/// 解密单个可选字段（`None` = 跳过整条目的信号）。
fn decrypt_field(key: &UserKey, raw: &str) -> Option<String> {
    let enc = EncString::parse(raw).ok()?;
    key.decrypt_str(&enc).ok()
}

/// 解密「字段存在则必须成功」的核心凭据字段（Wave 10.1 P1-9）。
///
/// - 字段缺失（`None`）或空白串 → `Some(None)`（按空值处理）；
/// - 字段存在且非空但密文损坏 / 解密失败 → `None`（调用方跳过整条目——
///   绝不以空串覆盖本地有效值、不推进 `revision_date`）。
fn decrypt_required(key: &UserKey, raw: Option<&str>) -> Option<Option<String>> {
    match raw {
        None => Some(None),
        Some(raw) if raw.trim().is_empty() => Some(None),
        Some(raw) => decrypt_field(key, raw).map(Some),
    }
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
        CIPHER_TYPE_CARD => {
            ItemKind::Card(sync_extra::decode_card(key, cipher.card.as_ref()))
        }
        CIPHER_TYPE_IDENTITY => {
            ItemKind::Identity(sync_extra::decode_identity(key, cipher.identity.as_ref()))
        }
        // Wave 10：SSH 密钥 type 5 建模双向同步（私钥解密失败 → 跳过整条）。
        CIPHER_TYPE_SSH_KEY => {
            ItemKind::SshKey(sync_extra::decode_ssh_key(key, cipher.ssh_key.as_ref())?)
        }
        // 未知类型（服务器新增 / 实验类型）：不在模型内 → 跳过。
        _ => return None,
    };

    let login = cipher.login.as_ref();
    // 任一字段解密失败 → 整条跳过（脏数据不毁掉同步）。
    let name = decrypt_field(key, &cipher.name)?;
    // 核心凭据字段（P1-9）：密文**存在**但解密失败 → 跳过整条（不以空串
    // 覆盖本地有效值）；字段缺失 → 空值。
    let username = decrypt_required(
        key,
        login.and_then(|l| l.username.as_deref()),
    )?
    .unwrap_or_default();
    let password = decrypt_required(
        key,
        login.and_then(|l| l.password.as_deref()),
    )?
    .unwrap_or_default();
    // uris：全部非空解密 uri 依序导入（Wave 8 P0-11：次要 URI 不再丢弃；
    // 任一 uri 解密失败仅跳过该条 uri，不毁掉整条目）。Wave 10：逐 URI
    // `match` 线值在**同一趟**里配对收集（先过滤再按下标对齐会在 uri 解密
    // 失败时错位挂到相邻 url）。
    let mut urls_and_modes: Vec<(String, Option<u8>)> = login
        .and_then(|l| l.uris.as_ref())
        .map(|uris| {
            uris.iter()
                .filter_map(|uri| {
                    let raw = uri.uri.as_deref().map(str::trim).filter(|s| !s.is_empty())?;
                    let url = decrypt_field(key, raw)?;
                    (!url.trim().is_empty()).then_some((url, uri.match_type))
                })
                .collect()
        })
        .unwrap_or_default();
    if urls_and_modes.is_empty()
        && let Some(raw) = login
            .and_then(|l| l.uri.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Some(url) = decrypt_field(key, raw)
        && !url.trim().is_empty()
    {
        urls_and_modes.push((url, None));
    }
    let urls: Vec<String> = urls_and_modes.iter().map(|(url, _)| url.clone()).collect();
    // P2：match 模式的 key 与 `VaultItem::uri_match_mode` 查询一致按 trim 后
    // 明文存（密文两侧空白差异不再导致模式失联）。
    let uri_match_modes: std::collections::BTreeMap<String, u8> = urls_and_modes
        .into_iter()
        .filter_map(|(url, mode)| mode.map(|mode| (url.trim().to_owned(), mode)))
        .collect();
    // totp：解密后按 otpauth 解析（P1-9：密文存在但解密失败 → 跳过整条，
    // 防本地 TOTP 被静默清空；解析失败静默 None）。
    let totp = decrypt_required(key, login.and_then(|l| l.totp.as_deref()))?
        .and_then(|raw| parse_otpauth(&raw).ok());
    let notes = decrypt_required(key, cipher.notes.as_deref())?
        .unwrap_or_default();
    // Wave 10 扩展载荷：自定义字段 / 密码历史（cipher 顶层）/ reprompt / 归档；
    // 安全笔记带 `kv:type` 标记时无损还原为 5 类玄钥专属类型。
    let raw_fields = sync_extra::decode_fields(key, cipher.fields.as_deref());
    let (kind, fields) = if matches!(kind, ItemKind::Note) {
        super::sync_local_kinds::decode_local_kind_from_note(raw_fields)
    } else {
        (kind, raw_fields)
    };
    let password_history =
        sync_extra::decode_password_history(key, cipher.password_history.as_deref());
    let reprompt = cipher.reprompt.is_some_and(|value| value == 1);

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
        fields,
        attachments: Vec::new(),
        kind,
        folder_id: cipher.folder_id.clone(),
        favorite: cipher.favorite,
        deleted,
        deleted_at: cipher.deleted_date,
        expires_at: None,
        password_changed_at: login.and_then(|l| l.password_revision_date),
        created_at: cipher.creation_date.unwrap_or(now),
        updated_at: now,
        reprompt,
        archived_at: cipher.archived_date,
        password_history,
        uri_match_modes,
        custom_icon: None,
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
    if !vault.accounts.iter().any(|a| a.id == account_id) {
        return report;
    }

    // P0-11：一次建索引替代逐条线性扫——cipher_id →（本地条目 id，映射
    // 快照）与 条目 id → 下标（HashMap，O(N*M) → O(N+M)；键值克隆断开
    // 对 `vault` 的借用，循环内的可变写不再与索引冲突）。
    // P2（Wave 10.1）：仅索引**当前账户**的映射（多账户本地库下，其他
    // 账户的同 cipher_id 映射不得劫持本次同步）。
    let account_items: HashMap<&str, usize> = vault
        .items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.account_id == account_id)
        .map(|(idx, item)| (item.id.as_str(), idx))
        .collect();
    let mut by_cipher: HashMap<String, (String, CipherMapping)> = vault
        .sync_state
        .mappings
        .iter()
        .filter(|(local_id, _)| account_items.contains_key(local_id.as_str()))
        .map(|(local_id, mapping)| {
            (mapping.cipher_id.clone(), (local_id.clone(), mapping.clone()))
        })
        .collect();
    if let Some(acc_map) = vault.sync_state.account_mappings.get(account_id) {
        for (local_id, mapping) in acc_map {
            by_cipher.insert(
                mapping.cipher_id.clone(),
                (local_id.clone(), mapping.clone()),
            );
        }
    }
    let mut item_index: HashMap<String, usize> = vault
        .items
        .iter()
        .enumerate()
        .map(|(idx, item)| (item.id.clone(), idx))
        .collect();

    for (remote_item, remote_map) in remote.items.iter().zip(remote.mappings.iter()) {
        let existing = by_cipher
            .get(&remote_map.cipher_id)
            .map(|(local_id, mapping)| (local_id.clone(), mapping.clone()));

        let Some((local_id, mapping)) = existing else {
            // 新增：沿用解密层分配的新 UUID；account_id 换成本地账户。
            let mut item = remote_item.clone();
            item.account_id = account_id.to_owned();
            let new_id = item.id.clone();
            item_index.insert(new_id.clone(), vault.items.len());
            vault.items.push(item);
            vault.set_item_mapping(
                account_id,
                &new_id,
                CipherMapping {
                    cipher_id: remote_map.cipher_id.clone(),
                    revision_date: remote_map.revision_date,
                    dirty: false,
                },
            );
            report.added += 1;
            continue;
        };

        if remote_item.deleted {
            // 远端软删撞上本地未删脏编辑（含同 revisionDate）→ 留冲突保本地。
            let local_deleted = item_index
                .get(local_id.as_str())
                .is_some_and(|&idx| vault.items[idx].deleted);
            if mapping.dirty && !local_deleted {
                report.conflicted += 1;
                if let Some(&idx) = item_index.get(local_id.as_str()) {
                    report.conflicts.push(ConflictPair {
                        local: vault.items[idx].clone(),
                        remote: remote_item.clone(),
                        mapping,
                        remote_revision: remote_map.revision_date,
                    });
                }
                continue;
            }
            // 远端软删除 → 本地置 deleted（软删除优先于本地脏编辑）。
            if let Some(&idx) = item_index.get(local_id.as_str()) {
                let item = &mut vault.items[idx];
                item.deleted = true;
                item.deleted_at = remote_item
                    .deleted_at
                    .or(item.deleted_at)
                    .or_else(|| Some(Utc::now()));
            }
            let updated_map = CipherMapping {
                cipher_id: mapping.cipher_id.clone(),
                revision_date: remote_map.revision_date,
                dirty: false,
            };
            vault.set_item_mapping(account_id, &local_id, updated_map);
            report.trashed += 1;
        } else if mapping.dirty {
            if remote_map.revision_date > mapping.revision_date {
                // 真冲突：保本地、映射不动，捕获完整双方快照。
                report.conflicted += 1;
                if let Some(&idx) = item_index.get(local_id.as_str()) {
                    report.conflicts.push(ConflictPair {
                        local: vault.items[idx].clone(),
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
            match item_index.get(local_id.as_str()) {
                Some(&idx) => overwrite_fields(&mut vault.items[idx], remote_item),
                // 映射存在但本地条目丢失：以原本地 ID 复活（保持映射一致）。
                None => {
                    let mut resurrected = remote_item.clone();
                    resurrected.id = local_id.clone();
                    resurrected.account_id = account_id.to_owned();
                    item_index.insert(local_id.clone(), vault.items.len());
                    vault.items.push(resurrected);
                }
            }
            let updated_map = CipherMapping {
                cipher_id: mapping.cipher_id.clone(),
                revision_date: remote_map.revision_date,
                dirty: false,
            };
            vault.set_item_mapping(account_id, &local_id, updated_map);
            report.updated += 1;
        } else if remote_map.revision_date == mapping.revision_date
            && let Some(&idx) = item_index.get(local_id.as_str())
            && ((vault.items[idx].totp.is_none() && remote_item.totp.is_some())
                || (vault.items[idx].password_changed_at.is_none()
                    && remote_item.password_changed_at.is_some()))
        {
            // 同版本非脏条目回填曾因解析过严丢失的 TOTP 或未同步的 passwordRevisionDate。
            if vault.items[idx].totp.is_none() && remote_item.totp.is_some() {
                vault.items[idx].totp = remote_item.totp.clone();
            }
            if vault.items[idx].password_changed_at.is_none()
                && remote_item.password_changed_at.is_some()
            {
                vault.items[idx].password_changed_at = remote_item.password_changed_at;
            }
            vault.items[idx].updated_at = Utc::now();
            report.updated += 1;
        } else {
            // 远端未变且本地非脏 → 不变。
            report.unchanged += 1;
        }
    }

    // 文件夹按 id upsert（保留已还原的斜杠嵌套 parent_id）。
    for folder in &remote.folders {
        match vault.folders.iter_mut().find(|f| f.id == folder.id) {
            Some(existing) => {
                existing.name = folder.name.clone();
                existing.parent_id = folder.parent_id.clone();
            }
            None => vault.folders.push(folder.clone()),
        }
    }

    // 等价域名（Wave 10）：远端携带 `domains` 字段（用户组 + 未排除的全局
    // 组）→ 远端权威整体替换（P2：远端清空时同步清空，不抹残留）；远端
    // 缺省（无 domains 字段的老服务器）→ 保留本地不动。
    if remote.domains_from_remote {
        vault.sync_state.equivalent_domains = remote.equivalent_domains.clone();
    }

    // 远端 Passkeys（login.fido2Credentials）按 credential id upsert，
    // 跳过本地删除墓碑，签名计数器取较大值防止回退。
    for cred in &remote.passkeys {
        if vault.sync_state.deleted_passkey_ids.contains(&cred.id) {
            continue;
        }
        match vault.passkeys.iter_mut().find(|p| p.id == cred.id) {
            Some(existing) => {
                let kept_count = existing.sign_count.max(cred.sign_count);
                *existing = cred.clone();
                existing.sign_count = kept_count;
            }
            None => vault.passkeys.push(cred.clone()),
        }
    }

    super::sync_prune::sync_metadata_and_prune(vault, account_id, remote, &mut report);
    report
}

/// 「覆盖本地字段」内部辅助：全量覆盖但保留 id / account_id / created_at
/// （`updated_at` 刷新为当前时间；幂等）。`pub(super)`：`conflict` 模块的
/// `take_remote_inplace` 复用同一覆盖语义。
///
/// Wave 10：`fields` / `password_history` / `reprompt` / `archived_at` /
/// `uri_match_modes` 已由 Bitwarden 同步载荷全量承载 → 改为**无条件覆盖**
/// （远端是权威；远端清空即本地清空）。仍保留本地的只剩四项本地专属
/// 元数据（Wave 8 P0-11 纪律）：`attachments` / `tags` / `expires_at` /
/// `password_changed_at`（Bitwarden 同步载荷从不携带，远端缺省不动本地）。
pub(super) fn overwrite_fields(local: &mut VaultItem, remote: &VaultItem) {
    local.name = remote.name.clone();
    local.username = remote.username.clone();
    local.password = remote.password.clone();
    local.urls = remote.urls.clone();
    local.totp = remote.totp.clone();
    local.notes = remote.notes.clone();
    local.fields = remote.fields.clone();
    local.password_history = remote.password_history.clone();
    local.reprompt = remote.reprompt;
    local.archived_at = remote.archived_at;
    local.uri_match_modes = remote.uri_match_modes.clone();
    if !remote.tags.is_empty() {
        local.tags = remote.tags.clone();
    }
    if !remote.attachments.is_empty() {
        local.attachments = remote.attachments.clone();
    }
    sync_extra::merge_item_kind(&mut local.kind, &remote.kind);
    local.folder_id = remote.folder_id.clone();
    local.favorite = remote.favorite;
    local.deleted = remote.deleted;
    local.deleted_at = remote.deleted_at;
    if remote.expires_at.is_some() {
        local.expires_at = remote.expires_at;
    }
    if remote.password_changed_at.is_some() {
        local.password_changed_at = remote.password_changed_at;
    }
    local.updated_at = Utc::now();
}

// ===== 脏标记与映射维护（本地编辑 / 写回后调用） =====

/// 本地脏标记：条目在本地被修改但尚未推送（同时标记旧映射与全部账户级映射）。
pub fn mark_dirty(vault: &mut Vault, item_id: &str) {
    if let Some(mapping) = vault.sync_state.mappings.get_mut(item_id) {
        mapping.dirty = true;
    }
    for map in vault.sync_state.account_mappings.values_mut() {
        if let Some(mapping) = map.get_mut(item_id) {
            mapping.dirty = true;
        }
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

/// 建立或推进指定账户的条目映射（写回成功后调用：`dirty = false`）。
pub fn set_mapping_for(
    vault: &mut Vault,
    account_id: &str,
    item_id: &str,
    cipher_id: &str,
    revision_date: DateTime<Utc>,
) {
    vault.set_item_mapping(
        account_id,
        item_id,
        CipherMapping {
            cipher_id: cipher_id.to_owned(),
            revision_date,
            dirty: false,
        },
    );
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

// 内联测试整体拆分至独立文件（Wave 8 行数红线；`#[path]` 挂载为
// `bitwarden::sync::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "sync_tests.rs"]
mod tests;


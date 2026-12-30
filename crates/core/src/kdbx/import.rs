//! KeePass `.kdbx` 只读导入：`keepass 0.18.9` 真实解析 → KeyVault 条目映射。
//!
//! 两层入口：
//! - [`import_kdbx`]：冻结契约签名（`lib.rs` `### kdbx` 段），返回
//!   `(账户标签, 条目列表)`，条目 `account_id` 留空、`folder_id` 清空
//!   （不建文件夹）；
//! - [`import_kdbx_ex`]：Wave 10 Track D 全量导入——额外支持**密钥文件**、
//!   **组链 → Folder 层级**（回收站组除外）、**附件迁入 `.kvlt.attachments`**
//!   （经 [`crate::attachments::upload`] 封存，密钥由调用方从保险库主密码
//!   派生）、**条目密码历史**（keepass entry history → `password_history`，
//!   封顶 20），返回 [`KdbxImport`]（条目 + 重建的文件夹）。
//!
//! 字段映射：
//! - `Title` / `UserName` / `Password` / `URL` / `Notes` → [`VaultItem`] 公共字段；
//! - OTP 字段（`otp` / `otpauth` / `TOTP Seed` / `TOTP`，按序取首个非空）：
//!   值是 otpauth URI 时经 [`crate::totp::parse_otpauth`] 解析为 [`TotpConfig`]，
//!   解析失败（如裸 Base32 种子）按契约静默忽略为 `None`；
//! - 内建字段以外的其余字段 → 自定义字段（受保护字段 `hidden = true`）；
//! - KeePass entry `tags` → 条目标签；
//! - `Times.expires == Some(true)` → `expires_at`；
//! - 回收站组（`Meta.RecycleBinUUID`，含其子组）内的条目 → `deleted = true`
//!   （整棵子树不建文件夹）；
//! - 类型启发：无任何凭证要素（用户名 / 密码 / URL / TOTP 全空）→ `Note`，
//!   否则 `Login`；
//! - 条目 ID 重新分配（`Vault::new_uuid`），与本地保险库无碰撞。

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use chrono::{DateTime, NaiveDateTime, Utc};
use keepass::db::{Entry, EntryRef, GroupId, GroupRef, Times, fields};
use keepass::{Database, DatabaseKey};

use crate::error::CoreError;
use crate::model::{
    AttachmentMeta, CustomField, Folder, ItemKind, LoginData, PasswordHistoryEntry, SecretString,
    TotpConfig, Vault, VaultItem, PASSWORD_HISTORY_CAP,
};
use crate::totp::parse_otpauth;

/// 全量导入结果：账户标签 + 条目 + 组链重建的文件夹。
///
/// 条目 `account_id` **留空字符串**，由调用方在导入后统一改写为本账户 ID
/// （同 [`import_kdbx`] 契约）；`items` 的 `folder_id` 指向 `folders` 中的
/// 新建文件夹（根组条目为 `None`）。
#[derive(Debug, Clone, Default)]
pub struct KdbxImport {
    /// 账户标签（文件名主干）。
    pub label: String,
    /// 导入的条目。
    pub items: Vec<VaultItem>,
    /// 组链折叠出的文件夹（`parent_id` 层级；回收站组不参与）。
    pub folders: Vec<Folder>,
    /// 锚点条目远端更新结果（`id` 与本地条目 ID 相同，仅 `kdbx::sync` 填充）。
    pub updated_items: Vec<VaultItem>,
    /// 数据库自定义图标列表：`(UUID 字符串, 原始图像字节)`。
    pub custom_icons: Vec<(String, Vec<u8>)>,
    /// 条目 ID → 自定义图标 UUID 字符串映射（供上层关联图标）。
    pub entry_icons: HashMap<String, String>,
}

/// 附件迁移落点：`.kvlt.attachments` 所属保险库路径 + 封存密钥
/// （32 字节，与库文件同源自主密码派生，见 `attachments` 模块文档）。
///
/// 导入侧不提供（`None`）时附件不迁移（密文无法落盘），条目照常导入。
pub struct AttachmentSink<'a> {
    /// 保险库文件路径（旧目录回退 = `<vault>.kvlt.attachments`）。
    pub vault_path: &'a Path,
    /// 附件封存密钥（`crypto::derive_key` 派生）。
    pub key: &'a [u8; 32],
    /// 可选 `.kvres` 资源库（提供时优先直接写入 `/attachments/<id>`）。
    pub pack: Option<&'a crate::respack::ResPack>,
}

/// 导入 `.kdbx` 文件（冻结契约签名）：`(账户标签 = 文件名主干, 条目列表)`。
///
/// 行为与 Wave 1 完全一致：不建文件夹（条目 `folder_id` 清空）、无密钥文件、
/// 不迁移附件与密码历史。需要完整迁移能力时用 [`import_kdbx_ex`]。
///
/// - 文件不存在等 IO 错误 → [`CoreError::Io`]；
/// - keepass 解析失败 / 口令错误 → [`CoreError::Kdbx`]；
/// - 未提供口令（或口令为空白）时仍以**空密钥**尝试打开——加密库一律会因
///   空密钥组件失败（`DatabaseOpenError::Key`），同样归入 [`CoreError::Kdbx`]。
pub fn import_kdbx(
    path: &Path,
    password: Option<&str>,
) -> Result<(String, Vec<VaultItem>), CoreError> {
    let import = import_kdbx_ex(path, password, None, None)?;
    // 薄包装：文件夹不返回 → 条目 folder_id 一并清空（不悬空）。
    let mut items = import.items;
    for item in &mut items {
        item.folder_id = None;
    }
    Ok((import.label, items))
}

/// 全量导入（Wave 10 Track D）：密钥文件 + 组链→文件夹 + 附件迁移 + 密码历史。
///
/// - `keyfile`：密钥文件路径（`DatabaseKey::with_keyfile`；与口令可同时使用，
///   打开失败归入 [`CoreError::Kdbx`]，读取密钥文件失败为 [`CoreError::Io`]）；
/// - `sink`：附件迁移落点（`None` 跳过附件）；单个附件迁移失败（如超过
///   16 MiB 上限）**跳过该附件不报错**，其余照常；
/// - 密码历史按 keepass 语义（最新在前）转换为「最旧在前」，封顶
///   [`PASSWORD_HISTORY_CAP`]，跳过空密码与相邻重复值。
pub fn import_kdbx_ex(
    path: &Path,
    password: Option<&str>,
    keyfile: Option<&Path>,
    sink: Option<&AttachmentSink<'_>>,
) -> Result<KdbxImport, CoreError> {
    let mut file = fs::File::open(path)?;
    let key = build_key(password, keyfile)?;
    let database = Database::open(&mut file, key)?;
    let mut import = collect_import(&database, sink);
    import.label = account_label(path);
    Ok(import)
}

/// 组装数据库密钥：口令（**空串视同未提供；纯空白口令保留**——P1-10：
/// `is_empty` 判定，不再 `trim()` 后丢弃纯空格口令的语义）+ 可选密钥文件。
pub(crate) fn build_key(
    password: Option<&str>,
    keyfile: Option<&Path>,
) -> Result<DatabaseKey, CoreError> {
    let mut key = DatabaseKey::new();
    if let Some(pw) = password.filter(|pw| !pw.is_empty()) {
        key = key.with_password(pw);
    }
    if let Some(kf) = keyfile {
        let mut reader = fs::File::open(kf)?;
        key = key.with_keyfile(&mut reader)?;
    }
    Ok(key)
}

/// 打开数据库并完成全量收集（条目 + 文件夹；`kdbx::sync` 拉取复用）。
pub(crate) fn collect_import(
    database: &Database,
    sink: Option<&AttachmentSink<'_>>,
) -> KdbxImport {
    // 两遍：先收组链建文件夹表，再构造条目（EntryRef 不可跨遍暂存）。
    let mut chains: Vec<Vec<String>> = Vec::new();
    visit_entries(database, |_entry, _deleted, chain| {
        if !chain.is_empty() {
            chains.push(chain.to_vec());
        }
    });
    let folder_ids = folders_from_chains(&chains);
    let now = Utc::now();
    let mut items = Vec::new();
    let mut entry_icons = HashMap::new();
    visit_entries(database, |entry, deleted, chain| {
        let item = item_from_entry(&entry, deleted, chain, &folder_ids, sink, now);
        if let Some(icon) = entry.custom_icon() {
            entry_icons.insert(item.id.clone(), icon.id().to_string());
        }
        items.push(item);
    });
    let custom_icons = collect_custom_icons(database);
    KdbxImport {
        label: String::new(),
        items,
        folders: folder_ids.into_values().collect(),
        updated_items: Vec::new(),
        custom_icons,
        entry_icons,
    }
}

/// 收集数据库自定义图标列表（忽略空字节条目）。
pub(crate) fn collect_custom_icons(database: &Database) -> Vec<(String, Vec<u8>)> {
    database
        .iter_all_custom_icons()
        .filter(|icon| !icon.data.is_empty())
        .map(|icon| (icon.id().to_string(), icon.data.clone()))
        .collect()
}

/// 账户标签 = 文件名主干（`/path/vault.kdbx` → `vault`；
/// 无主干（如路径以 `..` 结尾）时退回整段路径文本）。
pub(crate) fn account_label(path: &Path) -> String {
    path.file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// 先序遍历组树（回调式）：本组条目 + 递归子组；进入回收站后整棵子树
/// 都算 deleted 且链为空。`EntryRef` 的生命周期绑定当前组节点，引用只在
/// 回调内有效（keepass `entries()` 项自绑定，跨迭代收集不可行——HRTB
/// `FnMut(EntryRef<'_>, …)` 是标准出路）。
pub(crate) fn visit_entries<F>(database: &Database, mut f: F)
where
    F: FnMut(EntryRef<'_>, bool, &[String]),
{
    let recycle_bin_id = database.recycle_bin().map(|group| group.id());
    visit_group(database.root(), recycle_bin_id, false, Vec::new(), &mut f);
}

/// 递归主体：`prefix` 为父链（不含本组名）。
fn visit_group<F>(
    group: GroupRef<'_>,
    recycle_bin_id: Option<GroupId>,
    in_recycle_bin: bool,
    prefix: Vec<String>,
    f: &mut F,
) where
    F: FnMut(EntryRef<'_>, bool, &[String]),
{
    let in_recycle_bin = in_recycle_bin || Some(group.id()) == recycle_bin_id;
    // 本组有效链：回收站内清空；空名组不占链（名字为空的组折叠跳过）。
    let chain = if in_recycle_bin {
        Vec::new()
    } else if group.name.is_empty() {
        prefix.clone()
    } else {
        let mut chain = prefix.clone();
        chain.push(group.name.clone());
        chain
    };
    let child_chain = chain.clone();
    for entry in group.entries() {
        let entry_chain = if in_recycle_bin { &[][..] } else { chain.as_slice() };
        f(entry, in_recycle_bin, entry_chain);
    }
    for child in group.groups() {
        visit_group(child, recycle_bin_id, in_recycle_bin, child_chain.clone(), f);
    }
}

/// 组名链 → 文件夹列表（每条唯一链前缀一个文件夹，`parent_id` 指向父链）。
///
/// 返回 `HashMap<Vec<String>, String>`（链 → 新文件夹 ID）供条目折叠引用。
fn folders_from_chains(chains: &[Vec<String>]) -> HashMap<Vec<String>, Folder> {
    let mut ids: HashMap<Vec<String>, Folder> = HashMap::new();
    for chain in chains {
        // 逐级前缀建文件夹：["工作","子文件夹"] → "工作" + "工作/子文件夹"
        //（depth 升序保证父先入表，parent_id 可直接查前缀）。
        for depth in 1..=chain.len() {
            let prefix = chain[..depth].to_vec();
            if !ids.contains_key(&prefix) {
                let parent_id = if depth == 1 {
                    None
                } else {
                    ids.get(&chain[..depth - 1]).map(|f| f.id.clone())
                };
                ids.insert(
                    prefix,
                    Folder {
                        id: Vault::new_uuid(),
                        name: chain[depth - 1].clone(),
                        parent_id,
                    },
                );
            }
        }
    }
    ids
}

/// 单个 KeePass 条目 → KeyVault 条目（映射规则见模块文档）。
///
/// `folder_ids` 来自 [`folders_from_chains`]；`sink` 提供时迁移附件。
pub(crate) fn item_from_entry(
    entry: &EntryRef<'_>,
    deleted: bool,
    chain: &[String],
    folder_ids: &HashMap<Vec<String>, Folder>,
    sink: Option<&AttachmentSink<'_>>,
    fallback_time: DateTime<Utc>,
) -> VaultItem {
    let username = entry.get_username().unwrap_or_default().to_owned();
    let password = entry.get_password().unwrap_or_default().to_owned();
    let url = entry
        .get_url()
        .filter(|url| !url.is_empty())
        .map(str::to_owned);
    let totp = extract_totp(entry);
    let notes = entry.get(fields::NOTES).unwrap_or_default().to_owned();

    // 类型启发：无任何凭证要素 → 安全笔记，否则登录凭证。
    let has_credential =
        !username.is_empty() || !password.is_empty() || url.is_some() || totp.is_some();
    let kind = if has_credential {
        ItemKind::Login(LoginData::default())
    } else {
        ItemKind::Note
    };

    let mut item = VaultItem {
        id: Vault::new_uuid(),
        // 调用方（modals.rs create_account / kdbx::sync）导入后统一改写为本账户 ID。
        account_id: String::new(),
        name: entry.get_title().unwrap_or_default().to_owned(),
        username,
        password: SecretString::new(password),
        urls: url.map(|url| vec![url]).unwrap_or_default(),
        totp,
        notes,
        tags: entry.tags.clone(),
        fields: custom_fields(entry),
        attachments: migrate_attachments(entry, sink),
        kind,
        folder_id: if chain.is_empty() {
            None
        } else {
            folder_ids.get(chain).map(|f| f.id.clone())
        },
        favorite: false,
        deleted,
        deleted_at: None,
        expires_at: expires_at_of(&entry.times),
        password_changed_at: None,
        created_at: entry
            .times
            .creation
            .map(naive_to_utc)
            .unwrap_or(fallback_time),
        updated_at: entry
            .times
            .last_modification
            .map(naive_to_utc)
            .unwrap_or(fallback_time),
        reprompt: false,
        archived_at: None,
        password_history: password_history_of(entry, fallback_time),
        uri_match_modes: Default::default(),
        custom_icon: None,
    };
    if let Some(at) = entry.autotype.as_ref() {
        crate::autotype_meta::set_enabled(&mut item, at.enabled);
        if let Some(seq) = at.default_sequence.as_deref() {
            crate::autotype_meta::set_sequence(&mut item, Some(seq));
        }
        let assocs: Vec<crate::autotype_meta::AutoTypeAssociation> = at
            .associations
            .iter()
            .map(|a| crate::autotype_meta::AutoTypeAssociation {
                window: a.window.clone(),
                sequence: a.sequence.clone(),
            })
            .collect();
        if !assocs.is_empty() {
            crate::autotype_meta::set_associations(&mut item, &assocs);
        }
    }
    item
}

/// 常见 OTP 字段键（KeePassXC / KeePass2 生态约定，按序优先）。
const OTP_KEYS: [&str; 4] = ["otp", "otpauth", "TOTP Seed", "TOTP"];

/// 提取并解析 TOTP：取首个非空 OTP 字段的值，按 otpauth URI 解析；
/// 失败（字段值不是 URI、Base32 裸种子等）静默忽略为 `None`。
fn extract_totp(entry: &Entry) -> Option<TotpConfig> {
    OTP_KEYS
        .iter()
        .filter_map(|key| entry.get(key).filter(|value| !value.trim().is_empty()))
        .find_map(|raw| parse_otpauth(raw).ok())
}

/// KeePass 内建字段名（已映射到 VaultItem 专有字段，不进自定义字段）。
fn is_builtin_field(key: &str) -> bool {
    fields::KNOWN_FIELDS.contains(&key) || key == fields::OTP
}

/// 其余字段 → 自定义字段（受保护字段 `hidden = true`）。
fn custom_fields(entry: &Entry) -> Vec<CustomField> {
    entry
        .fields
        .iter()
        .filter(|(key, _)| !is_builtin_field(key))
        .map(|(key, value)| CustomField {
            label: key.clone(),
            value: SecretString::new(value.get().to_string()),
            hidden: value.is_protected(),
            kind: Default::default(),
        })
        .collect()
}

/// 条目密码历史：keepass `History`（最新在前）→ 最旧在前 `Vec`，封顶 20，
/// 跳过空密码与相邻重复值；`changed_at` 取历史版本自身 `last_modification`。
fn password_history_of(entry: &Entry, fallback_time: DateTime<Utc>) -> Vec<PasswordHistoryEntry> {
    let Some(history) = entry.history.as_ref() else {
        return Vec::new();
    };
    let mut out: Vec<PasswordHistoryEntry> = Vec::new();
    for historical in history.get_entries() {
        let password = historical.get_password().unwrap_or_default();
        if password.is_empty() {
            continue;
        }
        // 相邻重复（keepass 每次编辑都快照，密码未变的快照会成对出现）
        // 只保留较新一份；迭代序为最新 → 最旧，`out.last()` 即相邻较新版本。
        if out.last().is_some_and(|kept| kept.password.as_str() == password) {
            continue;
        }
        out.push(PasswordHistoryEntry {
            password: SecretString::new(password),
            changed_at: historical
                .times
                .last_modification
                .map(naive_to_utc)
                .unwrap_or(fallback_time),
        });
        if out.len() >= PASSWORD_HISTORY_CAP {
            break;
        }
    }
    // 迭代序最新在前 → 反转成最旧在前（与 push_password_history 追加序一致）。
    out.reverse();
    out
}

/// 迁移条目附件：经 [`crate::attachments::upload`] 封入 `.kvlt.attachments`。
///
/// 无 sink / 单个附件失败（超上限等）→ 跳过该附件，不中断导入。
fn migrate_attachments(
    entry: &EntryRef<'_>,
    sink: Option<&AttachmentSink<'_>>,
) -> Vec<AttachmentMeta> {
    let Some(sink) = sink else {
        return Vec::new();
    };
    let item_id = entry.id().to_string();
    let mut metas = Vec::new();
    for (name, attachment) in entry.attachments_named() {
        // 失败（超 16 MiB 上限等）跳过单个附件。
        let res = match sink.pack {
            Some(pack) => crate::attachments::upload_pack(
                pack,
                crate::attachments::max_attachment_bytes(crate::attachments::DEFAULT_MAX_ATTACHMENT_MIB),
                name,
                guess_mime(name),
                attachment.get(),
            ),
            None => crate::attachments::upload(
                sink.vault_path,
                sink.key,
                &item_id,
                name,
                guess_mime(name),
                attachment.get(),
            ),
        };
        if let Ok(meta) = res {
            metas.push(meta);
        }
    }
    metas
}

/// 按扩展名猜 MIME（仅元数据展示用；未知 → `application/octet-stream`）。
fn guess_mime(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or_default();
    match ext.to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" => "text/plain",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "csv" => "text/csv",
        "zip" => "application/zip",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    }
}

/// 过期时间：`Times.expires == Some(true)` 时取 `Times.expiry`。
fn expires_at_of(times: &Times) -> Option<DateTime<Utc>> {
    times
        .expires
        .filter(|expires| *expires)
        .map(|_| naive_to_utc(times.expiry))
}

/// `NaiveDateTime`（KeePass 文件内即 UTC、秒精度）→ `DateTime<Utc>`。
fn naive_to_utc(time: NaiveDateTime) -> DateTime<Utc> {
    time.and_utc()
}

#[cfg(test)]
#[path = "import_tests.rs"]
mod tests;

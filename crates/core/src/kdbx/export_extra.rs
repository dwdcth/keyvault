//! KeePass `.kdbx4` 扩展读写（Wave A Track A4 / P1-25）：
//! - **密码历史写回**：`VaultItem.password_history`（最旧在前）→ keepass
//!   `Entry.history`（最新在前），保留既有历史并按 `(密码, 修改秒)` 去重；
//! - **附件写回**：通过 [`AttachmentSource`] 从 `.kvlt.attachments` 解密读取
//!   并写入条目二进制附件；本地缺失 / 解密失败时跳过并保留远端原件；
//! - **自定义图标持久化与写回**：通过 [`IconSink`] 将导入的 `Database`
//!   自定义图标落盘至 `<dir>/<uuid>.png`（`0o600`，严格 UUID 校验防穿越），
//!   并通过 [`ExportExtras::icon_lookup`] 在导出 / 回写时按内容 SHA-256
//!   去重挂载自定义图标（`VaultItem.custom_icon` 字段落地前保持回调注入）。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use keepass::db::{CustomIconId, Entry, EntryMut, History, Value, fields};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::model::{PasswordHistoryEntry, VaultItem};

/// 单个自定义图标落盘大小上限（2 MiB，防异常 `.kdbx` 撑满磁盘）。
const MAX_CUSTOM_ICON_BYTES: usize = 2 * 1024 * 1024;

/// 自定义图标子目录名（位于保险库数据目录下：`<data_dir>/custom_icons/`）。
pub const CUSTOM_ICONS_DIR_NAME: &str = "custom_icons";

/// 附件导出读取源：`.kvlt.attachments` 所属保险库路径 + 32 字节解封密钥。
pub struct AttachmentSource<'a> {
    /// 保险库文件路径。
    pub vault_path: &'a Path,
    /// 附件封存密钥（与库文件同源派生）。
    pub key: &'a [u8; 32],
    /// 可选 `.kvres` 资源库（提供时优先读取 `/attachments/<id>`）。
    pub pack: Option<&'a crate::respack::ResPack>,
}

/// 导出自定义图标查询回调：给定条目，返回其图标原始 PNG 字节（`None` = 不改动）。
pub type IconLookup<'a> = dyn Fn(&VaultItem) -> Option<Vec<u8>> + 'a;

/// 导出 / 回写附加选项（全部可选；全 `None` 时与原有写回行为完全一致）。
#[derive(Default)]
pub struct ExportExtras<'a> {
    /// 本地加密附件读取源（提供时把本地附件写回 KDBX）。
    pub attachments: Option<&'a AttachmentSource<'a>>,
    /// 条目自定义图标查找回调（返回 PNG 字节；相同字节自动去重共享 UUID）。
    pub icon_lookup: Option<&'a IconLookup<'a>>,
}

/// 自定义图标导入落点：将 `(uuid, bytes)` 持久化到 `<dir>/<uuid>.png`（`0o600`）。
#[derive(Debug, Clone)]
pub struct IconSink {
    dir: PathBuf,
}

impl IconSink {
    /// 以指定目录创建落点（通常为 [`custom_icons_dir`]）。
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// 按保险库文件路径构造默认 `<data_dir>/custom_icons` 落点。
    pub fn for_vault(vault_path: &Path) -> Self {
        Self::new(custom_icons_dir(vault_path))
    }

    /// 持久化一批自定义图标，返回成功写入或已存在的规范 UUID 列表。
    ///
    /// 非法 UUID（含路径分隔符 / `..`）、空字节或超上限条目会被安全跳过。
    pub fn persist(&self, icons: &[(String, Vec<u8>)]) -> Result<Vec<String>, CoreError> {
        persist_custom_icons(&self.dir, icons)
    }
}

/// 自定义图标读取源：从 `<dir>/<uuid>.png` 安全读取图标字节。
#[derive(Debug, Clone)]
pub struct IconSource {
    dir: PathBuf,
}

impl IconSource {
    /// 以指定目录创建读取源。
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// 按保险库文件路径构造默认 `<data_dir>/custom_icons` 读取源。
    pub fn for_vault(vault_path: &Path) -> Self {
        Self::new(custom_icons_dir(vault_path))
    }

    /// 按 UUID 读取图标原始字节（非法 UUID / 缺失 / 超限一律返回 `None`）。
    pub fn read(&self, icon_uuid: &str) -> Option<Vec<u8>> {
        read_custom_icon(&self.dir, icon_uuid)
    }
}

/// 计算自定义图标目录：`<vault_dir>/custom_icons`（无父目录时退回 `./custom_icons`）。
pub fn custom_icons_dir(vault_path: &Path) -> PathBuf {
    let base = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    base.join(CUSTOM_ICONS_DIR_NAME)
}

/// 校验并规范化图标 UUID 字符串（严防路径穿越）。
fn canonical_icon_uuid(raw: &str) -> Option<String> {
    uuid::Uuid::parse_str(raw.trim()).ok().map(|u| u.to_string())
}

/// 持久化自定义图标到 `<dir>/<uuid>.png`（`0o600` 原子写）。
pub fn persist_custom_icons(
    dir: &Path,
    icons: &[(String, Vec<u8>)],
) -> Result<Vec<String>, CoreError> {
    let mut saved = Vec::new();
    for (raw_id, bytes) in icons {
        if bytes.is_empty() || bytes.len() > MAX_CUSTOM_ICON_BYTES {
            continue;
        }
        let Some(id) = canonical_icon_uuid(raw_id) else {
            continue;
        };
        fs::create_dir_all(dir)?;
        let path = dir.join(format!("{id}.png"));
        if path.is_file() && fs::read(&path).is_ok_and(|cur| cur == *bytes) {
            saved.push(id);
            continue;
        }
        super::private_io::write_private_atomic(&path, bytes)?;
        saved.push(id);
    }
    Ok(saved)
}

/// 从 `<dir>/<uuid>.png` 读取图标字节（非法 UUID / 缺失 / 超限返回 `None`）。
pub fn read_custom_icon(dir: &Path, raw_id: &str) -> Option<Vec<u8>> {
    let id = canonical_icon_uuid(raw_id)?;
    let path = dir.join(format!("{id}.png"));
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() as usize > MAX_CUSTOM_ICON_BYTES {
        return None;
    }
    fs::read(&path).ok()
}

/// 单条目附加写入结果（供 `apply_write_back` 判断是否需要保存与重建附件引用）。
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct EntryExtrasApplied {
    pub history_changed: bool,
    pub attachment_changed: bool,
    pub icon_changed: bool,
}

impl EntryExtrasApplied {
    pub(crate) const fn any(self) -> bool {
        self.history_changed || self.attachment_changed || self.icon_changed
    }
}

/// 将密码历史、附件与可选自定义图标写入目标 KeePass 条目。
pub(crate) fn apply_entry_extras(
    entry: &mut EntryMut<'_>,
    item: &VaultItem,
    extras: Option<&ExportExtras<'_>>,
    icon_cache: &mut HashMap<[u8; 32], CustomIconId>,
) -> EntryExtrasApplied {
    let history_changed = apply_password_history(entry, item);
    let attachment_changed = match extras.and_then(|e| e.attachments) {
        Some(source) => apply_attachments(entry, item, source),
        None => false,
    };
    let icon_changed = match extras.and_then(|e| e.icon_lookup).and_then(|f| f(item)) {
        Some(bytes) if !bytes.is_empty() && bytes.len() <= MAX_CUSTOM_ICON_BYTES => {
            apply_custom_icon(entry, bytes, icon_cache)
        }
        _ => false,
    };
    EntryExtrasApplied {
        history_changed,
        attachment_changed,
        icon_changed,
    }
}

/// 写回密码历史：保留既有 KeePass 历史条目，仅补充缺失的 `(密码, 修改秒)` 快照，
/// 并按修改时间排序维持 keepass「最新在前」语义。
pub(crate) fn apply_password_history(entry: &mut EntryMut<'_>, item: &VaultItem) -> bool {
    if item.password_history.is_empty() {
        return false;
    }
    let existing = entry
        .history
        .as_ref()
        .map(|h| h.get_entries().clone())
        .unwrap_or_default();
    let mut seen: HashSet<(String, i64)> = existing
        .iter()
        .filter_map(|e| {
            let pw = e.get_password()?;
            let secs = e.times.last_modification.map(|t| t.and_utc().timestamp())?;
            Some((pw.to_owned(), secs))
        })
        .collect();

    let mut missing: Vec<&PasswordHistoryEntry> = Vec::new();
    for h in &item.password_history {
        if h.password.is_empty() {
            continue;
        }
        let key = (h.password.as_str().to_owned(), h.changed_at.timestamp());
        if seen.insert(key) {
            missing.push(h);
        }
    }
    if missing.is_empty() {
        return false;
    }

    let base_snapshot: Entry = (**entry).clone();
    let mut tmp_db = keepass::Database::new();
    // 历史快照必须与父条目共用同一 EntryId（keepass 0.18.9 解析历史条目时按其 UUID 回查父条目）。
    let mut tmp_root = tmp_db.root_mut();
    let Ok(empty_entry) = tmp_root.add_entry_with_id(base_snapshot.id()) else {
        return false;
    };
    let empty_snap: Entry = empty_entry.clone();
    let mut combined = existing;
    for h in missing {
        // 经全新空条目构造合成历史快照，避免携带原条目的附件/图标引用。
        let mut snap = empty_snap.clone();
        snap.fields = base_snapshot.fields.clone();
        snap.tags = base_snapshot.tags.clone();
        snap.times = base_snapshot.times.clone();
        snap.history = None;
        snap.set_protected(fields::PASSWORD, h.password.as_str());
        snap.times.last_modification = Some(h.changed_at.naive_utc());
        combined.push(snap);
    }
    // 升序排序后逐条 add_entry（插入头部）→ 最终 index 0 最新、末尾最旧。
    combined.sort_by_key(|e| e.times.last_modification.map(|t| t.and_utc().timestamp()).unwrap_or(0));
    let mut rebuilt = History::default();
    for snap in combined {
        rebuilt.add_entry(snap);
    }
    entry.history = Some(rebuilt);
    true
}

/// 写回条目附件：仅读取本地存在且可解密的附件；同名同内容跳过，同名异内容更新，
/// 远端独有附件保守保留。
pub(crate) fn apply_attachments(
    entry: &mut EntryMut<'_>,
    item: &VaultItem,
    source: &AttachmentSource<'_>,
) -> bool {
    if item.attachments.is_empty() {
        return false;
    }
    let mut changed = false;
    let mut used_names: HashSet<String> = HashSet::new();
    for meta in &item.attachments {
        let Ok(bytes) =
            crate::attachments::read_pack_or_legacy(source.pack, source.vault_path, source.key, meta)
        else {
            continue;
        };
        let target_name = unique_attachment_name(&mut used_names, &meta.name);
        let already_same = entry
            .as_ref()
            .attachment_by_name(&target_name)
            .is_some_and(|att| att.data.get().as_slice() == bytes.as_slice());
        if already_same {
            continue;
        }
        let _ = entry.add_attachment(target_name, Value::protected(bytes));
        changed = true;
    }
    changed
}

/// 同条目内重名附件去重：`a.txt` / `a (2).txt` / `a (3).txt`。
fn unique_attachment_name(used: &mut HashSet<String>, raw: &str) -> String {
    let base = if raw.is_empty() { "attachment" } else { raw };
    if used.insert(base.to_owned()) {
        return base.to_owned();
    }
    let (stem, ext) = match base.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, Some(e)),
        _ => (base, None),
    };
    let mut idx = 2usize;
    loop {
        let candidate = match ext {
            Some(e) => format!("{stem} ({idx}).{e}"),
            None => format!("{stem} ({idx})"),
        };
        if used.insert(candidate.clone()) {
            return candidate;
        }
        idx += 1;
    }
}

/// 挂载自定义图标：内容 SHA-256 命中缓存时复用同一 `CustomIconId`，避免重复图标。
fn apply_custom_icon(
    entry: &mut EntryMut<'_>,
    bytes: Vec<u8>,
    icon_cache: &mut HashMap<[u8; 32], CustomIconId>,
) -> bool {
    if entry.as_ref().custom_icon().is_some_and(|ci| ci.data == bytes) {
        return false;
    }
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if let Some(&cid) = icon_cache.get(&digest)
        && entry.set_icon_custom(cid).is_ok()
    {
        return true;
    }
    let cid = {
        let icon_mut = entry.set_icon_custom_new(bytes);
        icon_mut.id()
    };
    icon_cache.insert(digest, cid);
    true
}

/// 判断条目核心字段与时间（秒精度）是否一致，供同步侧检测是否有实质改动。
pub(crate) fn entry_snapshot_diff(
    before: &Entry,
    after: &Entry,
) -> bool {
    let ts_eq = |a: Option<chrono::NaiveDateTime>, b: Option<chrono::NaiveDateTime>| {
        a.map(|t| t.and_utc().timestamp()) == b.map(|t| t.and_utc().timestamp())
    };
    before.fields != after.fields
        || before.tags != after.tags
        || before.times.expires != after.times.expires
        || !ts_eq(before.times.creation, after.times.creation)
        || !ts_eq(before.times.last_modification, after.times.last_modification)
        || (after.times.expires == Some(true)
            && !ts_eq(Some(before.times.expiry), Some(after.times.expiry)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{export_kdbx_with_extras, import_kdbx_ex};
    use crate::model::{ItemKind, LoginData, SecretString, Vault};
    use chrono::TimeZone;

    fn sample_item(id: &str) -> VaultItem {
        let ts = chrono::Utc.with_ymd_and_hms(2026, 2, 1, 12, 0, 0).unwrap();
        VaultItem {
            id: id.to_owned(),
            account_id: "acc".to_owned(),
            name: "Iconed".to_owned(),
            username: "alice".to_owned(),
            password: SecretString::new("pw-now"),
            urls: vec!["https://example.com".to_owned()],
            totp: None,
            notes: String::new(),
            tags: Vec::new(),
            fields: Vec::new(),
            attachments: Vec::new(),
            kind: ItemKind::Login(LoginData::default()),
            folder_id: None,
            favorite: false,
            deleted: false,
            deleted_at: None,
            expires_at: None,
            password_changed_at: None,
            created_at: ts,
            updated_at: ts,
            reprompt: false,
            archived_at: None,
            password_history: vec![
                PasswordHistoryEntry {
                    password: SecretString::new("pw-v1"),
                    changed_at: chrono::Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
                },
                PasswordHistoryEntry {
                    password: SecretString::new("pw-v2"),
                    changed_at: chrono::Utc.with_ymd_and_hms(2026, 1, 15, 0, 0, 0).unwrap(),
                },
            ],
            uri_match_modes: Default::default(),
            custom_icon: None,
        }
    }

    #[test]
    fn roundtrip_attachments_history_and_custom_icons() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_path = dir.path().join("vault.kvlt");
        let kdbx_path = dir.path().join("full.kdbx");
        let key = [42u8; 32];
        let meta = crate::attachments::upload(
            &vault_path,
            &key,
            "item-1",
            "doc.txt",
            "text/plain",
            b"secret-attachment",
        )
        .expect("upload attachment");
        let mut item = sample_item("item-1");
        item.attachments.push(meta);
        let vault = Vault {
            items: vec![item.clone()],
            ..Vault::default()
        };
        let fake_png = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
        let lookup = |_: &VaultItem| Some(fake_png.clone());
        let src = AttachmentSource {
            vault_path: &vault_path,
            key: &key,
            pack: None,
        };
        let extras = ExportExtras {
            attachments: Some(&src),
            icon_lookup: Some(&lookup),
        };
        export_kdbx_with_extras(&kdbx_path, "pw", None, &vault, "acc", Some(&extras))
            .expect("export with extras");

        let restored_vault = dir.path().join("restored.kvlt");
        let sink = crate::kdbx::AttachmentSink {
            vault_path: &restored_vault,
            key: &key,
            pack: None,
        };
        let imp = import_kdbx_ex(&kdbx_path, Some("pw"), None, Some(&sink)).expect("import");
        assert_eq!(imp.items.len(), 1);
        let got = &imp.items[0];
        // 密码历史往返（最旧在前）。
        assert_eq!(got.password_history.len(), 2);
        assert_eq!(got.password_history[0].password.as_str(), "pw-v1");
        assert_eq!(got.password_history[1].password.as_str(), "pw-v2");
        // 附件往返。
        assert_eq!(got.attachments.len(), 1);
        let att_bytes = crate::attachments::read(&restored_vault, &key, &got.attachments[0])
            .expect("read restored attachment");
        assert_eq!(att_bytes, b"secret-attachment");
        // 自定义图标往返 + 持久化 0o600。
        assert_eq!(imp.custom_icons.len(), 1);
        assert_eq!(imp.custom_icons[0].1, fake_png);
        assert_eq!(imp.entry_icons.get(&got.id), Some(&imp.custom_icons[0].0));
        let icon_sink = IconSink::for_vault(&restored_vault);
        let saved = icon_sink.persist(&imp.custom_icons).expect("persist icons");
        assert_eq!(saved.len(), 1);
        let icon_source = IconSource::for_vault(&restored_vault);
        assert_eq!(icon_source.read(&saved[0]), Some(fake_png));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = custom_icons_dir(&restored_vault).join(format!("{}.png", saved[0]));
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn icon_persistence_rejects_path_traversal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sink = IconSink::new(dir.path().join("icons"));
        let saved = sink
            .persist(&[
                ("../evil".to_owned(), vec![1, 2, 3]),
                ("not-a-uuid".to_owned(), vec![1, 2, 3]),
            ])
            .expect("persist skips bad ids");
        assert!(saved.is_empty());
        assert!(IconSource::new(dir.path().join("icons")).read("../evil").is_none());
    }
}

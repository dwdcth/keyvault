//! `pass`（password-store）目录扫描、明文解析与批量导入（纯 Rust rPGP）。
//!
//! 安全边界：
//! - 扫描阶段跳过 `.git/` 目录，拒绝任何规范化后越出 `root` 的符号链接，
//!   并记录已访问真实目录避免符号链接环无限递归；
//! - 深度上限 [`MAX_DEPTH`]、文件数上限 [`MAX_FILES`]、单文件体积上限
//!   [`MAX_GPG_FILE_BYTES`]；
//! - 解密明文立即包裹 [`Zeroizing`]，离开作用域即擦除内存。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use chrono::Utc;
use keyvault_core::model::{
    Folder, ItemKind, LoginData, SecretString, TotpConfig, Vault, VaultItem,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 递归扫描最大目录深度。
const MAX_DEPTH: usize = 16;
/// 单次扫描最大 `.gpg` 文件数。
const MAX_FILES: usize = 5000;
/// 单个 `.gpg` 文件最大字节数（1 MiB）。
const MAX_GPG_FILE_BYTES: u64 = 1024 * 1024;

/// 批量导入结果。
#[derive(Debug, Clone, Default)]
pub struct PassImportSummary {
    /// 成功解密并解析的条目。
    pub items: Vec<VaultItem>,
    /// 需要合并的层级文件夹（父级在前，已按相对路径链去重）。
    pub folders: Vec<Folder>,
    /// 成功导入条目数。
    pub imported: usize,
    /// 逐文件失败列表：`(相对路径, 错误原因)`。
    pub failed: Vec<(String, String)>,
    /// 扫描是否触发 `MAX_DEPTH` 或 `MAX_FILES` 上限截断。
    pub truncated: bool,
}

/// 合并进保险库的统计结果。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PassMergeResult {
    /// 新增条目数。
    pub added_items: usize,
    /// 新增文件夹数。
    pub added_folders: usize,
    /// 跳过的重复条目数（按账户、文件夹、名称、用户名、密码指纹判重）。
    pub skipped_duplicates: usize,
}

/// 自动探测默认 `pass` 存储目录：
/// 优先 `$PASSWORD_STORE_DIR`（非空且为目录），其次 `$HOME/.password-store`
/// （Unix）或 `%USERPROFILE%\.password-store`（Windows）。
pub fn default_pass_dir() -> Option<PathBuf> {
    if let Some(val) = std::env::var_os("PASSWORD_STORE_DIR")
        && !val.is_empty()
    {
        let dir = PathBuf::from(val);
        if dir.is_dir() {
            return Some(dir);
        }
    }
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");

    let candidate = PathBuf::from(home?).join(".password-store");
    candidate.is_dir().then_some(candidate)
}

/// 递归收集 `root` 下全部 `*.gpg` 相对路径（已排序）。
///
/// - 跳过 `.git/` 目录；
/// - 拒绝任何 canonicalize 后逃逸出 `root` 的符号链接；
/// - 防止符号链接目录成环；
/// - 受 [`MAX_DEPTH`] 与 [`MAX_FILES`] 双重限制。
pub fn scan_pass_dir(root: &Path) -> Vec<PathBuf> {
    scan_pass_dir_checked(root).0
}

/// 递归收集 `root` 下全部 `*.gpg` 相对路径（已排序），并返回是否触发上限截断。
pub fn scan_pass_dir_checked(root: &Path) -> (Vec<PathBuf>, bool) {
    let Ok(canon_root) = std::fs::canonicalize(root) else {
        return (Vec::new(), false);
    };
    if !canon_root.is_dir() {
        return (Vec::new(), false);
    }
    let mut visited = HashSet::new();
    visited.insert(canon_root.clone());
    let mut out = Vec::new();
    let mut truncated = false;
    walk_dir(
        &canon_root,
        &canon_root,
        Path::new(""),
        0,
        &mut visited,
        &mut out,
        &mut truncated,
    );
    out.sort();
    (out, truncated)
}

fn walk_dir(
    canon_root: &Path,
    physical_dir: &Path,
    logical_rel: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
    truncated: &mut bool,
) {
    if depth > MAX_DEPTH || out.len() >= MAX_FILES {
        *truncated = true;
        return;
    }
    let Ok(rd) = std::fs::read_dir(physical_dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        if out.len() >= MAX_FILES {
            *truncated = true;
            break;
        }
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let path = entry.path();
        let target = match std::fs::canonicalize(&path) {
            Ok(p) => p,
            Err(_) => continue,
        };
        // 严格防越界：无论是否显式符号链接，真实目标都必须位于 canon_root 内。
        if !target.starts_with(canon_root) {
            continue;
        }
        let next_rel = logical_rel.join(&name);
        if target.is_dir() {
            if depth >= MAX_DEPTH {
                *truncated = true;
                continue;
            }
            if !visited.insert(target.clone()) {
                continue;
            }
            walk_dir(canon_root, &target, &next_rel, depth + 1, visited, out, truncated);
        } else if target.is_file() && is_gpg_file(&path) {
            out.push(next_rel);
        }
    }
}

fn is_gpg_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gpg"))
}

/// 解析单个 `pass` 条目明文与相对路径，返回 `(VaultItem, 文件夹层级链)`。
///
/// - 第 1 行作为密码（仅剥离尾部 `\r`，完整保留前导/尾随空白与字符）；
/// - 后续行识别 `username:`/`login:`/`user:`/`email:`/`url:`/`website:`
///   （大小写不敏感）与 `otpauth://...`（经 `keyvault_core::totp::parse_otpauth`
///   解析；无效则静默保留在备注）；
/// - 其余行保留在 `notes`（去除末尾多余空行）。
pub fn parse_pass_plaintext(rel_path: &Path, text: &str) -> (VaultItem, Vec<String>) {
    let folders: Vec<String> = rel_path
        .parent()
        .into_iter()
        .flat_map(Path::components)
        .filter_map(|c| match c {
            Component::Normal(os) => {
                let s = os.to_string_lossy().into_owned();
                (!s.is_empty()).then_some(s)
            }
            _ => None,
        })
        .collect();

    let name = rel_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .map(|s| strip_gpg_suffix(&s).to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "未命名条目".to_owned());

    let mut lines = text.split('\n');
    let first = lines.next().unwrap_or("");
    let password = first.strip_suffix('\r').unwrap_or(first);

    let mut username = String::new();
    let mut urls = Vec::new();
    let mut totp: Option<TotpConfig> = None;
    let mut note_lines = Vec::new();

    for raw_line in lines {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();

        if trimmed
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case("otpauth://"))
        {
            if totp.is_none()
                && let Ok(cfg) = keyvault_core::totp::parse_otpauth(trimmed)
            {
                totp = Some(cfg);
                continue;
            }
            note_lines.push(line.to_owned());
            continue;
        }

        if let Some((raw_key, raw_val)) = line.split_once(':') {
            let key = raw_key.trim().to_ascii_lowercase();
            let val = raw_val.trim();
            match key.as_str() {
                "username" | "login" | "user" | "email" if !val.is_empty() && username.is_empty() => {
                    username = val.to_owned();
                    continue;
                }
                "url" | "website" if !val.is_empty() => {
                    urls.push(val.to_owned());
                    continue;
                }
                _ => {}
            }
        }
        note_lines.push(line.to_owned());
    }

    while note_lines.last().is_some_and(|l| l.is_empty()) {
        note_lines.pop();
    }
    let notes = note_lines.join("\n");
    let now = Utc::now();

    let item = VaultItem {
        id: Vault::new_uuid(),
        account_id: String::new(),
        name,
        username,
        password: SecretString::new(password),
        urls,
        totp,
        notes,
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
        created_at: now,
        updated_at: now,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: BTreeMap::new(),
        custom_icon: None,
    };
    (item, folders)
}

fn strip_gpg_suffix(filename: &str) -> &str {
    if let Some(idx) = filename.len().checked_sub(4)
        && filename
            .get(idx..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".gpg"))
    {
        &filename[..idx]
    } else {
        filename
    }
}

/// 批量解密并解析 `root` 下的 `pass` 条目；单文件失败仅记入 `failed`，不中止整批。
pub fn import_pass_dir(
    root: &Path,
    armored_secret: &str,
    passphrase: Option<&str>,
    account_id: &str,
) -> Result<PassImportSummary, String> {
    let canon_root = std::fs::canonicalize(root)
        .map_err(|e| format!("无法访问目录 {}：{e}", root.display()))?;
    if !canon_root.is_dir() {
        return Err(format!("所选路径不是目录：{}", root.display()));
    }
    if armored_secret.trim().is_empty() {
        return Err("请先选择或粘贴 GPG 私钥 Armor".to_owned());
    }

    let (files, truncated) = scan_pass_dir_checked(&canon_root);
    let mut summary = PassImportSummary {
        truncated,
        ..PassImportSummary::default()
    };
    let mut folder_map: HashMap<Vec<String>, String> = HashMap::new();

    for rel in files {
        let display = rel.to_string_lossy().into_owned();
        let candidate = canon_root.join(&rel);
        let target = match std::fs::canonicalize(&candidate) {
            Ok(p) if p.starts_with(&canon_root) => p,
            _ => {
                summary
                    .failed
                    .push((display, "路径越界或符号链接不可达".to_owned()));
                continue;
            }
        };
        let file = match std::fs::File::open(&target) {
            Ok(f) => f,
            Err(e) => {
                summary.failed.push((display, format!("打开文件失败：{e}")));
                continue;
            }
        };
        let mut raw = Vec::new();
        if let Err(e) = file.take(MAX_GPG_FILE_BYTES + 1).read_to_end(&mut raw) {
            summary.failed.push((display, format!("读取文件失败：{e}")));
            continue;
        }
        if raw.len() as u64 > MAX_GPG_FILE_BYTES {
            summary
                .failed
                .push((display, format!("文件过大（超过 {} 字节）", MAX_GPG_FILE_BYTES)));
            continue;
        }
        let plain = match keyvault_gpg_tools::decrypt_bytes(armored_secret, passphrase, &raw) {
            Ok(text) => Zeroizing::new(text),
            Err(e) => {
                summary.failed.push((display, e.to_string()));
                continue;
            }
        };
        let (mut item, chain) = parse_pass_plaintext(&rel, &plain);
        item.account_id = account_id.to_owned();
        item.folder_id = ensure_folder_chain(&chain, &mut folder_map, &mut summary.folders);
        summary.items.push(item);
        summary.imported += 1;
    }

    Ok(summary)
}

fn ensure_folder_chain(
    chain: &[String],
    folder_map: &mut HashMap<Vec<String>, String>,
    folders: &mut Vec<Folder>,
) -> Option<String> {
    if chain.is_empty() {
        return None;
    }
    let mut parent_id: Option<String> = None;
    for len in 1..=chain.len() {
        let key = chain[..len].to_vec();
        let id = if let Some(existing) = folder_map.get(&key) {
            existing.clone()
        } else {
            let new_id = Vault::new_uuid();
            folders.push(Folder {
                id: new_id.clone(),
                name: chain[len - 1].clone(),
                parent_id: parent_id.clone(),
            });
            folder_map.insert(key, new_id.clone());
            new_id
        };
        parent_id = Some(id);
    }
    parent_id
}

/// 计算活跃条目的判重摘要（带长度前缀的 SHA-256，避免在集合中复制明文口令）。
fn item_dedup_digest(item: &VaultItem) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for field in [
        item.account_id.as_str(),
        item.folder_id.as_deref().unwrap_or(""),
        item.name.as_str(),
        item.username.as_str(),
        item.password.as_str(),
    ] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.finalize().into()
}

/// 将导入摘要并入保险库：按 `(parent_id, name)` 复用既有文件夹并改写
/// `folder_id`（避免 `vault.merge_folders` 去重后产生悬空引用），并对同账户、
/// 同文件夹、同名、同用户名、同密码的既有活跃条目去重跳过。
pub fn merge_pass_import(vault: &mut Vault, summary: PassImportSummary) -> PassMergeResult {
    let mut existing: HashMap<(Option<String>, String), String> = vault
        .folders
        .iter()
        .map(|f| ((f.parent_id.clone(), f.name.clone()), f.id.clone()))
        .collect();
    let mut id_remap: HashMap<String, String> = HashMap::new();
    let mut new_folders = Vec::new();

    for folder in summary.folders {
        let remapped_parent = folder
            .parent_id
            .as_ref()
            .map(|p| id_remap.get(p).cloned().unwrap_or_else(|| p.clone()));
        let key = (remapped_parent.clone(), folder.name.clone());
        if let Some(existing_id) = existing.get(&key) {
            id_remap.insert(folder.id, existing_id.clone());
        } else {
            id_remap.insert(folder.id.clone(), folder.id.clone());
            existing.insert(key, folder.id.clone());
            new_folders.push(Folder {
                id: folder.id,
                name: folder.name,
                parent_id: remapped_parent,
            });
        }
    }

    let added_folders = new_folders.len();
    vault.merge_folders(new_folders);

    let mut seen: HashSet<[u8; 32]> = vault
        .items
        .iter()
        .filter(|it| !it.deleted)
        .map(item_dedup_digest)
        .collect();

    let mut added_items = 0;
    let mut skipped_duplicates = 0;
    for mut item in summary.items {
        item.folder_id = item
            .folder_id
            .as_ref()
            .map(|id| id_remap.get(id).cloned().unwrap_or_else(|| id.clone()));
        if seen.insert(item_dedup_digest(&item)) {
            vault.items.push(item);
            added_items += 1;
        } else {
            skipped_duplicates += 1;
        }
    }
    PassMergeResult {
        added_items,
        added_folders,
        skipped_duplicates,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_skips_git_and_rejects_escaping_symlink() {
        let root = tempfile::tempdir().expect("root tempdir");
        let outside = tempfile::tempdir().expect("outside tempdir");

        std::fs::create_dir_all(root.path().join(".git/objects")).expect("mkdir .git");
        std::fs::write(root.path().join(".git/HEAD.gpg"), b"ignore").expect("write git");
        std::fs::create_dir_all(root.path().join("Work/Sub")).expect("mkdir Work/Sub");
        std::fs::write(root.path().join("Work/Sub/github.gpg"), b"ok1").expect("write gpg1");
        std::fs::write(root.path().join("Work/.gpg-id"), b"ABC").expect("write gpg-id");
        std::fs::write(root.path().join("plain.txt"), b"nope").expect("write txt");
        std::fs::write(outside.path().join("leak.gpg"), b"outside").expect("write leak");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(outside.path().join("leak.gpg"), root.path().join("escape.gpg"))
                .expect("symlink escape file");
            symlink(outside.path(), root.path().join("escape_dir")).expect("symlink escape dir");
            symlink(root.path().join("Work"), root.path().join("Work/loop"))
                .expect("symlink dir loop");
            symlink(
                root.path().join("Work/Sub/github.gpg"),
                root.path().join("alias.gpg"),
            )
            .expect("symlink valid in-root");
        }

        let found = scan_pass_dir(root.path());
        assert!(found.iter().any(|p| p == Path::new("Work/Sub/github.gpg")));
        assert!(!found.iter().any(|p| p.to_string_lossy().contains(".git")));
        assert!(!found.iter().any(|p| p.ends_with(".gpg-id")));
        assert!(!found.iter().any(|p| p.ends_with("plain.txt")));
        #[cfg(unix)]
        {
            assert!(!found.iter().any(|p| p.ends_with("escape.gpg")));
            assert!(!found.iter().any(|p| p.ends_with("leak.gpg")));
            assert!(found.iter().any(|p| p == Path::new("alias.gpg")));
        }
    }

    #[test]
    fn parse_pass_plaintext_extracts_fields_and_folder_chain() {
        let text = " s3cr3t! \r\n\
                    UserName: alice@example.com\r\n\
                    email: secondary@example.com\r\n\
                    URL: https://github.com/login\r\n\
                    website: https://example.com\r\n\
                    otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\r\n\
                    otpauth://totp/broken\r\n\
                    recovery: keep me\r\n\
                    extra note\r\n\r\n";

        let (item, chain) = parse_pass_plaintext(Path::new("Work/Dev/github.com.gpg"), text);
        assert_eq!(chain, vec!["Work", "Dev"]);
        assert_eq!(item.name, "github.com");
        assert_eq!(item.password.as_str(), " s3cr3t! ");
        assert_eq!(item.username, "alice@example.com");
        assert_eq!(
            item.urls,
            vec!["https://github.com/login", "https://example.com"]
        );
        assert_eq!(
            item.totp.as_ref().map(|t| t.secret.as_str()),
            Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        );
        assert_eq!(
            item.notes,
            "email: secondary@example.com\notpauth://totp/broken\nrecovery: keep me\nextra note"
        );
    }

    #[test]
    fn import_pass_dir_binary_roundtrip_and_tolerates_bad_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kp = keyvault_gpg_tools::generate("Pass Test <pass@example.com>", Some("pw123"))
            .expect("generate");

        std::fs::create_dir_all(dir.path().join("Work/Infra")).expect("mkdir");
        let enc1 = keyvault_gpg_tools::encrypt_bytes(
            &[kp.armored_public.as_str()],
            "db-pass\nuser: admin\nurl: https://db.internal\n",
        )
        .expect("encrypt 1");
        let enc2 = keyvault_gpg_tools::encrypt_bytes(
            &[kp.armored_public.as_str()],
            "ssh-pass\njust a note\n",
        )
        .expect("encrypt 2");
        std::fs::write(dir.path().join("Work/Infra/db.gpg"), enc1).expect("write db");
        std::fs::write(dir.path().join("Work/bastion.gpg"), enc2).expect("write bastion");
        std::fs::write(dir.path().join("Work/corrupt.gpg"), b"not valid pgp").expect("write bad");

        let summary = import_pass_dir(dir.path(), &kp.armored_secret, Some("pw123"), "acc-1")
            .expect("import_pass_dir");
        assert_eq!(summary.imported, 2);
        assert_eq!(summary.items.len(), 2);
        assert_eq!(summary.failed.len(), 1);
        assert_eq!(summary.failed[0].0, "Work/corrupt.gpg");
        assert_eq!(summary.folders.len(), 2); // Work, Work/Infra

        // 合并到已有同名 Work 文件夹的 Vault：应复用旧 Work id 且无悬空引用。
        let mut vault = Vault::default();
        let existing_work = Folder {
            id: "existing-work".to_owned(),
            name: "Work".to_owned(),
            parent_id: None,
        };
        vault.folders.push(existing_work);
        let res = merge_pass_import(&mut vault, summary.clone());
        assert_eq!(res.added_items, 2);
        assert_eq!(res.added_folders, 1);
        assert_eq!(res.skipped_duplicates, 0);
        assert_eq!(vault.folders.len(), 2);

        // 重复导入同一份摘要：条目与文件夹均应去重跳过。
        let dup_res = merge_pass_import(&mut vault, summary);
        assert_eq!(dup_res.added_items, 0);
        assert_eq!(dup_res.added_folders, 0);
        assert_eq!(dup_res.skipped_duplicates, 2);
        assert_eq!(vault.items.len(), 2);

        let db = vault.items.iter().find(|i| i.name == "db").expect("db item");
        let infra = vault
            .folders
            .iter()
            .find(|f| f.name == "Infra")
            .expect("Infra folder");
        assert_eq!(infra.parent_id.as_deref(), Some("existing-work"));
        assert_eq!(db.folder_id.as_deref(), Some(infra.id.as_str()));
        assert_eq!(db.account_id, "acc-1");
        assert_eq!(db.username, "admin");
        assert_eq!(db.password.as_str(), "db-pass");
        let bastion = vault
            .items
            .iter()
            .find(|i| i.name == "bastion")
            .expect("bastion item");
        assert_eq!(bastion.folder_id.as_deref(), Some("existing-work"));

        // 错误口令不 panic，全部记为失败。
        let wrong = import_pass_dir(dir.path(), &kp.armored_secret, Some("nope"), "acc-1")
            .expect("import wrong pw");
        assert_eq!(wrong.imported, 0);
        assert_eq!(wrong.failed.len(), 3);
    }

    #[test]
    fn import_rejects_oversized_file_and_reports_depth_truncation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let kp = keyvault_gpg_tools::generate("Size Test <size@example.com>", None)
            .expect("generate");
        let huge = vec![0u8; (MAX_GPG_FILE_BYTES + 1) as usize];
        std::fs::write(dir.path().join("huge.gpg"), huge).expect("write huge");
        let summary = import_pass_dir(dir.path(), &kp.armored_secret, None, "acc-1")
            .expect("import oversized");
        assert_eq!(summary.imported, 0);
        assert_eq!(summary.failed.len(), 1);
        assert!(summary.failed[0].1.contains("过大"));
        assert!(!summary.truncated);

        // 构造超过 MAX_DEPTH 的嵌套目录，必须置 truncated = true。
        let mut deep = dir.path().to_path_buf();
        for i in 0..=(MAX_DEPTH + 1) {
            deep.push(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).expect("mkdir deep");
        std::fs::write(deep.join("leaf.gpg"), b"x").expect("write leaf");
        let (_found, truncated) = scan_pass_dir_checked(dir.path());
        assert!(truncated, "超过 MAX_DEPTH 必须标记 truncated");
    }
}

//! `import` 子命令：Bitwarden JSON / 1Password·Chrome·Firefox CSV → 主账户。
//!
//! - 文件读取为 UTF-8 文本（IO / 编码错误给清晰单行提示）；
//! - 复用 `keyvault_core::importers` 对应导入器（条目换新 UUID，
//!   `account_id` 传入主账户 id 即完成归一）；
//! - **folders 按名称去重合并**：主库已有同名 folder 时复用其 id，并把导入
//!   条目的 `folder_id` 改指向已有 id；不重名的 folder 保留导入器生成的新
//!   UUID 直接追加；
//! - `VaultFile::relock` 原子保存（与 `kdbx import` 同一惯用法）；
//! - 只输出计数，绝不打印条目内容 / 密码明文。

use std::collections::HashMap;
use std::path::Path;

use keyvault_core::importers::{self, ImportResult};
use keyvault_core::model::Vault;

use crate::ctx::{CliCtx, CliError};
use crate::ImportKind;

/// dispatch `import` 子命令，返回待打印文本。
pub fn dispatch(ctx: &CliCtx, kind: ImportKind, file: &Path) -> Result<String, CliError> {
    let vault_file = ctx.open()?;
    let mut vault = vault_file.unlock(&ctx.password)?;
    let account_id = vault
        .primary_account()
        .map(|acc| acc.id.clone())
        .ok_or_else(|| CliError::Message("保险库没有任何账户，无法导入".into()))?;

    let text = read_text(file)?;
    let result = run_importer(kind, &text, &account_id)?;
    let (items, folders) = merge_into(&mut vault, result);

    vault_file.relock(&vault, &ctx.password)?;
    Ok(format!(
        "已从 {} 导入 {} 条条目、{folders} 个文件夹（来源 {label}）→ {}",
        file.display(),
        items,
        ctx.vault_path.display(),
        label = kind.label(),
    ))
}

/// 按来源调对应导入器（`account_id` = 主账户，导入条目直接归一）。
fn run_importer(kind: ImportKind, text: &str, account_id: &str) -> Result<ImportResult, CliError> {
    Ok(match kind {
        ImportKind::Bitwarden => importers::import_bitwarden_json(text, account_id)?,
        ImportKind::OnePassword => importers::import_1password_csv(text, account_id)?,
        ImportKind::Chrome => importers::import_chrome_csv(text, account_id)?,
        ImportKind::Firefox => importers::import_firefox_csv(text, account_id)?,
    })
}

/// 读文件为 UTF-8 文本（IO / 编码错误带路径提示）。
fn read_text(file: &Path) -> Result<String, CliError> {
    let bytes = std::fs::read(file).map_err(|e| {
        CliError::Message(format!("读取导入文件失败：{}（{e}）", file.display()))
    })?;
    String::from_utf8(bytes)
        .map_err(|_| CliError::Message(format!("导入文件不是有效的 UTF-8 文本：{}", file.display())))
}

/// 把导入结果合并进主保险库，返回 `(新增条目数, 新增文件夹数)`。
///
/// 文件夹去重规则：按 `name` 精确比较，主库已有同名 folder（或本批更早出现的
/// 同名 folder）时复用其 id，导入条目的 `folder_id` 经「旧 id → 最终 id」映射
/// 改写；全新名称的 folder 保留导入器给的新 UUID 追加。
pub fn merge_into(vault: &mut Vault, result: ImportResult) -> (usize, usize) {
    // 名称 → 最终 id（先登记主库已有 folder）。
    let mut by_name: HashMap<String, String> = vault
        .folders
        .iter()
        .map(|f| (f.name.clone(), f.id.clone()))
        .collect();
    // 导入结果内 folder id → 复用 / 新建后的最终 id。
    let mut remap: HashMap<String, String> = HashMap::new();
    let mut new_folders = 0_usize;
    for folder in result.folders {
        if let Some(existing) = by_name.get(&folder.name).cloned() {
            remap.insert(folder.id, existing);
        } else {
            remap.insert(folder.id.clone(), folder.id.clone());
            by_name.insert(folder.name.clone(), folder.id.clone());
            vault.folders.push(folder);
            new_folders += 1;
        }
    }
    // 条目 folder_id 改写后追加（account_id 已在导入时归一为主账户）。
    let items = result.items.len();
    for mut item in result.items {
        item.folder_id = item.folder_id.as_ref().and_then(|old| remap.get(old).cloned());
        vault.items.push(item);
    }
    (items, new_folders)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyvault_core::model::{Folder, VaultItem};

    fn folder(id: &str, name: &str) -> Folder {
        Folder {
            id: id.into(),
            name: name.into(),
            parent_id: None,
        }
    }

    fn bare_item(id: &str, folder_id: Option<&str>) -> VaultItem {
        // VaultItem 无 Default：经 serde_json 构造（字段形态与
        // tests/common/mod.rs::make_item 一致，时间用固定 ISO 字符串）。
        serde_json::from_value(serde_json::json!({
            "id": id, "account_id": "acc", "name": "",
            "username": "", "password": "", "urls": [], "totp": null,
            "notes": "", "tags": [], "fields": [], "attachments": [],
            "kind": {"kind": "login", "app_hint": ""},
            "folder_id": folder_id, "favorite": false, "deleted": false,
            "deleted_at": null, "expires_at": null, "password_changed_at": null,
            "created_at": "2026-01-02T03:04:05Z", "updated_at": "2026-01-02T03:04:05Z",
        }))
        .expect("VaultItem 反序列化失败")
    }

    fn result(folders: Vec<Folder>, items: Vec<VaultItem>) -> ImportResult {
        ImportResult { items, folders }
    }

    #[test]
    fn same_name_folder_reuses_existing_id() {
        let mut vault = Vault::default();
        vault.folders.push(folder("keep-1", "工作"));
        let imported = result(
            vec![folder("new-1", "工作"), folder("new-2", "个人")],
            vec![bare_item("i1", Some("new-1")), bare_item("i2", Some("new-2"))],
        );
        let (items, folders) = merge_into(&mut vault, imported);
        assert_eq!((items, folders), (2, 1), "仅「个人」是新增文件夹");
        assert_eq!(vault.folders.len(), 2);
        assert!(vault.folders.iter().any(|f| f.id == "keep-1" && f.name == "工作"));
        // 条目 folder_id 改写：重名指向已有 id，新名指向新 UUID。
        assert_eq!(vault.items[0].folder_id.as_deref(), Some("keep-1"));
        assert_eq!(vault.items[1].folder_id.as_deref(), Some("new-2"));
    }

    #[test]
    fn duplicate_names_inside_one_import_collapse() {
        let mut vault = Vault::default();
        let imported = result(
            vec![folder("a", "社交"), folder("b", "社交")],
            vec![bare_item("i1", Some("b")), bare_item("i2", Some("a"))],
        );
        let (_, folders) = merge_into(&mut vault, imported);
        assert_eq!(folders, 1, "同批同名 folder 归并为一个");
        assert_eq!(vault.folders.len(), 1);
        assert_eq!(vault.items[0].folder_id, vault.items[1].folder_id);
    }

    #[test]
    fn folderless_items_keep_none() {
        let mut vault = Vault::default();
        let imported = result(vec![], vec![bare_item("i1", None), bare_item("i2", None)]);
        let (items, folders) = merge_into(&mut vault, imported);
        assert_eq!((items, folders), (2, 0));
        assert!(vault.items.iter().all(|i| i.folder_id.is_none()));
    }
}

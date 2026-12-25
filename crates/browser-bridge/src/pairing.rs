//! 浏览器配对（关联）持久化：JSON 落盘（Unix **0600 权限**；Windows 无
//! 文件模式位，由按用户目录 ACL 保证隐私）、XDG / `%APPDATA%` 默认路径
//! 与关联 ID 递推。
//!
//! 磁盘格式是 KeyVault 自家约定（snake_case 字段名），与协议报文的
//! `idKey` 等驼峰字段无关；`id_key` 即浏览器**永久识别公钥**（base64），
//! `key` 为配对时刻的会话公钥（base64），两者都只用于身份校验。

use std::collections::HashSet;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::BridgeError;

/// 配对文件权限：仅属主可读写。
///
/// Unix 文件模式位；Windows 下不编译（消除 Windows `constant is never
/// used` 警告）——Windows 的配对存当前用户 `%APPDATA%` / `%LOCALAPPDATA%`，
/// 目录 ACL 默认仅当前用户与管理员可访问，"仅属主可读写"的隐私目标由
/// 目录权限达成（0600 语义不适用）。
#[cfg(unix)]
const PAIRING_FILE_MODE: u32 = 0o600;

/// 已配对的浏览器客户端。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedClient {
    /// 服务端分配的关联 ID（如 `keyvault-browser-1`）。
    pub id: String,
    /// 浏览器永久识别公钥（base64）。
    pub id_key: String,
    /// 配对时的会话公钥（base64）。
    pub key: String,
    /// 人类可读名称（可空）。
    pub name: Option<String>,
    /// 配对时间。
    pub paired_at: DateTime<Utc>,
}

/// 加载配对列表：文件不存在 / 读失败 / JSON 损坏一律返回空列表
/// （配对存储属可重建的缓存性数据，不向上抛错）。
pub fn load_pairings(path: &Path) -> Vec<PairedClient> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// 保存配对列表：pretty JSON、父目录自动创建；Unix 下文件权限 **0600**
/// （配对键可唯一标识浏览器身份，视同秘密材料）——Windows 无文件模式位，
/// 同等隐私由 `%APPDATA%` / `%LOCALAPPDATA%` 按用户目录 ACL 保证
/// （权限设置整段为 `#[cfg(unix)]`，见下方）。
pub fn save_pairings(path: &Path, list: &[PairedClient]) -> Result<(), BridgeError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(list)
        .map_err(|e| BridgeError::Protocol(format!("配对列表序列化失败: {e}")))?;
    fs::write(path, json.as_bytes())?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(PAIRING_FILE_MODE))?;
    Ok(())
}

/// 默认配对存储路径：
/// - Unix：`$XDG_DATA_HOME/keyvault/browser-pairings.json`
///   （`$XDG_DATA_HOME` 缺省时回退 `$HOME/.local/share`，与 core 的
///   store.rs XDG 语义一致）；
/// - Windows：`%APPDATA%\KeyVault\browser-pairings.json`（未设置回退
///   `%LOCALAPPDATA%`，再回退 `%USERPROFILE%`；段名大小写对齐
///   `manifest::windows_manifest_path` 的 `KeyVault` 惯例）。
pub fn pairings_default_path() -> PathBuf {
    #[cfg(unix)]
    {
        data_home().join("keyvault").join("browser-pairings.json")
    }
    #[cfg(windows)]
    {
        data_home().join("KeyVault").join("browser-pairings.json")
    }
}

/// XDG 数据目录（`$XDG_DATA_HOME`，回退 `$HOME/.local/share`）。
#[cfg(unix)]
fn data_home() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".local").join("share")
}

/// Windows 数据目录：`%APPDATA%`（Roaming；未设置回退
/// `%LOCALAPPDATA%`，再回退 `%USERPROFILE%`——目录 ACL 默认仅当前
/// 用户可访问，配对隐私由此保证，见 [`PAIRING_FILE_MODE`] 文档）。
#[cfg(windows)]
fn data_home() -> PathBuf {
    if let Some(dir) = std::env::var_os("APPDATA")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Some(dir) = std::env::var_os("LOCALAPPDATA")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// 为新配对分配关联 ID：`keyvault-browser-<n>`（n 为从 1 起的首个未用序号，
/// 与列表大小无关——历史条目删除后序号会复用）。
pub fn next_id(list: &[PairedClient]) -> String {
    let used: HashSet<u32> = list.iter().filter_map(|c| parse_suffix(&c.id)).collect();
    let mut n: u32 = 1;
    while used.contains(&n) {
        n += 1;
    }
    format!("keyvault-browser-{n}")
}

/// 从 ID 提取数字序号（非本格式的 ID 返回 `None`）。
fn parse_suffix(id: &str) -> Option<u32> {
    id.strip_prefix("keyvault-browser-")?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use tempfile::TempDir;

    fn sample(count: usize) -> Vec<PairedClient> {
        (0..count)
            .map(|i| PairedClient {
                id: format!("keyvault-browser-{}", i + 1),
                id_key: format!("id-key-{i}"),
                key: format!("session-key-{i}"),
                name: if i % 2 == 0 { Some(format!("浏览器 {i}")) } else { None },
                paired_at: Utc::now(),
            })
            .collect()
    }

    /// save → load 往返（含 None 字段与时间戳精度）。
    #[test]
    fn save_load_roundtrip() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("browser-pairings.json");
        let list = sample(3);
        save_pairings(&path, &list).unwrap();
        let loaded = load_pairings(&path);
        assert_eq!(loaded, list);
    }

    /// 落盘文件权限为 0600。
    #[test]
    fn saved_file_has_mode_600() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("browser-pairings.json");
        save_pairings(&path, &sample(1)).unwrap();
        let mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// 文件不存在 → 空列表。
    #[test]
    fn missing_file_loads_empty() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nope.json");
        assert!(load_pairings(&path).is_empty());
    }

    /// 坏 JSON → 空列表（不报错）。
    #[test]
    fn bad_json_loads_empty() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bad.json");
        fs::write(&path, b"{ not json !!!").unwrap();
        assert!(load_pairings(&path).is_empty());
    }

    /// 嵌套父目录自动创建。
    #[test]
    fn save_creates_parent_dirs() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a/b/c/pairings.json");
        save_pairings(&path, &sample(1)).unwrap();
        assert!(path.is_file());
        let mode = fs::metadata(&path).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    /// next_id 序号递推：空 → 1；连续 → 下一个；空洞序号复用首个未用值；
    /// 非本格式的 ID 不参与占用。
    #[test]
    fn next_id_allocates_fresh_suffix() {
        assert_eq!(next_id(&[]), "keyvault-browser-1");
        let one = sample(1);
        assert_eq!(next_id(&one), "keyvault-browser-2");
        // 编号 [1, 3]：首个未用序号是 2。
        let mut list = sample(1);
        list.push(PairedClient {
            id: "keyvault-browser-3".to_owned(),
            id_key: "k3".to_owned(),
            key: "s3".to_owned(),
            name: None,
            paired_at: Utc::now(),
        });
        assert_eq!(next_id(&list), "keyvault-browser-2");
        // 别家 ID 格式不算占用。
        let mut foreign = sample(2);
        foreign.push(PairedClient {
            id: "keepassxc-browser-9".to_owned(),
            id_key: "k".to_owned(),
            key: "s".to_owned(),
            name: None,
            paired_at: Utc::now(),
        });
        assert_eq!(next_id(&foreign), "keyvault-browser-3");
    }
}
//! 一次性配对码 + 已配对设备表（含 Token 发放 / 闲置过期 / JSON 持久化）。
//!
//! 安全红线：
//! - 6 位配对码：`rand` 生成、5 分钟有效、**new 即作废旧码**、**验证成功即销毁**
//!   （错误尝试不销毁，由 ratelimit 挡爆破）；
//! - 会话 Token：32 随机字节 hex（256 bit 熵）；
//! - 闲置 `IDLE_TIMEOUT_SECS`（12 小时）自动失效，`last_seen` 每请求刷新；
//! - 持久化 JSON 权限 0600，目录自动创建，**加载失败 → 空表不崩**；
//! - 所有时间以参数注入，便于单测。

use std::collections::HashMap;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::LanDevice;

/// 设备 Token 闲置过期时限（秒）。
pub(crate) const IDLE_TIMEOUT_SECS: i64 = 12 * 3600;
/// 配对码有效期（秒）。
pub(crate) const CODE_TTL_SECS: i64 = 5 * 60;

// ---------------------------------------------------------------------------
// PairingState
// ---------------------------------------------------------------------------

/// 当前唯一有效的一次性配对码。
#[derive(Debug, Default)]
pub(crate) struct PairingState {
    active: Option<ActiveCode>,
}

#[derive(Debug)]
struct ActiveCode {
    code: String,
    expires_at: DateTime<Utc>,
}

impl PairingState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 生成新配对码（旧码即刻作废）。6 位十进制数字（允许 0 开头）。
    pub(crate) fn new_code(&mut self, now: DateTime<Utc>) -> crate::PairingCode {
        let code = format!("{:06}", rand::random_range(0..1_000_000u32));
        let expires_at = now + chrono::Duration::seconds(CODE_TTL_SECS);
        self.active = Some(ActiveCode {
            code: code.clone(),
            expires_at,
        });
        crate::PairingCode { code, expires_at }
    }

    /// 是否存在未过期配对码（daemon `lan status` 的 `code_active` 语义；
    /// Wave 5 内仅单测使用，daemon 侧接线后转正式调用方）。
    #[allow(dead_code)]
    pub(crate) fn has_active_code(&self, now: DateTime<Utc>) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| now < a.expires_at)
    }

    /// 验证配对码：正确且未过期 → 销毁并返回 `true`；错误保留码（等正确码）；
    /// 过期则惰性作废。
    pub(crate) fn verify(&mut self, now: DateTime<Utc>, presented: &str) -> bool {
        let Some(active) = self.active.as_ref() else {
            return false;
        };
        if now >= active.expires_at {
            self.active = None; // 惰性清理过期码
            return false;
        }
        if constant_time_eq::constant_time_eq(active.code.as_bytes(), presented.as_bytes()) {
            self.active = None; // 一次性：成功即销毁
            true
        } else {
            false
        }
    }
}

// ---------------------------------------------------------------------------
// DeviceRegistry
// ---------------------------------------------------------------------------

/// 持久化文件形状（版本化，向后兼容余地）。
#[derive(Serialize, Deserialize)]
struct Persisted {
    version: u16,
    devices: Vec<PersistedDevice>,
}

#[derive(Serialize, Deserialize)]
struct PersistedDevice {
    token: String,
    #[serde(flatten)]
    device: LanDevice,
}

/// 设备表：Token → 设备。`path = None` 时纯内存。
#[derive(Default)]
pub(crate) struct DeviceRegistry {
    inner: HashMap<String, LanDevice>,
    path: Option<PathBuf>,
    /// `last_seen` 刷盘节流（结构变更强制落盘，无需节流）。
    last_persist: Option<DateTime<Utc>>,
}

impl DeviceRegistry {
    /// 空表（serve 走 `load`；本构造器供单测与后续调用方使用）。
    #[allow(dead_code)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// 从磁盘加载（失败 → 空表，服务照常起）。
    pub(crate) fn load(path: Option<PathBuf>) -> Self {
        let inner = path
            .as_deref()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|raw| serde_json::from_slice::<Persisted>(&raw).ok())
            .map(|p| p.devices.into_iter().map(|d| (d.token, d.device)).collect())
            .unwrap_or_default();
        Self {
            inner,
            path,
            last_persist: None,
        }
    }

    /// 生成 32 随机字节 hex Token（64 字符 / 256 bit 熵）。
    fn new_token() -> String {
        let mut buf = [0u8; 32];
        rand::fill(&mut buf[..]);
        hex::encode(buf)
    }

    /// 配对成功：登记设备、发放 Token、立即落盘。
    pub(crate) fn pair(
        &mut self,
        name: &str,
        read_only: bool,
        hide_export: bool,
        now: DateTime<Utc>,
    ) -> (String, LanDevice) {
        let name = {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                "未命名设备".to_owned()
            } else {
                trimmed.chars().take(60).collect()
            }
        };
        let device = LanDevice {
            id: format!("d-{}", Uuid::new_v4().simple()),
            name,
            read_only,
            hide_export,
            paired_at: now,
            last_seen: None,
        };
        let token = Self::new_token();
        self.inner.insert(token.clone(), device.clone());
        self.persist();
        (token, device)
    }

    /// Token 鉴权：存在且未闲置过期 → 刷新 `last_seen` 返回设备快照；过期 → 移除并落盘。
    pub(crate) fn auth(&mut self, token: &str, now: DateTime<Utc>) -> Option<LanDevice> {
        let dev = self.inner.get(token)?;
        let reference = dev.last_seen.unwrap_or(dev.paired_at);
        if (now - reference).num_seconds() > IDLE_TIMEOUT_SECS {
            self.inner.remove(token);
            self.persist();
            return None; // 闲置过期
        }
        let mut dev = dev.clone();
        dev.last_seen = Some(now);
        self.inner.insert(token.to_owned(), dev.clone());
        // last_seen 刷盘节流：≥60 秒才落一次（TOTP 轮询不打爆磁盘）
        let should_persist = match self.last_persist {
            Some(lp) => (now - lp).num_seconds() >= 60,
            None => true,
        };
        if should_persist {
            self.persist();
            self.last_persist = Some(now);
        }
        Some(dev)
    }

    /// 主动登出（吊销自身 Token）。
    pub(crate) fn logout(&mut self, token: &str) {
        if self.inner.remove(token).is_some() {
            self.persist();
        }
    }

    /// 按设备 ID 撤销（幂等，返回是否存在）。
    pub(crate) fn revoke_device(&mut self, device_id: &str) -> bool {
        let before = self.inner.len();
        self.inner.retain(|_, d| d.id != device_id);
        let changed = self.inner.len() != before;
        if changed {
            self.persist();
        }
        changed
    }

    /// 修改设备权限（返回是否存在）。
    pub(crate) fn set_flags(
        &mut self,
        device_id: &str,
        read_only: bool,
        hide_export: bool,
    ) -> bool {
        let mut found = false;
        for d in self.inner.values_mut() {
            if d.id == device_id {
                d.read_only = read_only;
                d.hide_export = hide_export;
                found = true;
            }
        }
        if found {
            self.persist();
        }
        found
    }

    /// 已配对设备列表（按配对时间倒序）。
    pub(crate) fn list(&self) -> Vec<LanDevice> {
        let mut devs: Vec<LanDevice> = self.inner.values().cloned().collect();
        devs.sort_by_key(|d| std::cmp::Reverse(d.paired_at));
        devs
    }

    /// 落盘：临时文件 + rename（原子替换），权限 0600，目录自动创建；失败静默
    /// （内存表照常工作，服务不因磁盘故障崩溃）。
    fn persist(&self) {
        let Some(path) = self.path.as_deref() else {
            return;
        };
        let persisted = Persisted {
            version: 1,
            devices: self
                .inner
                .iter()
                .map(|(token, device)| PersistedDevice {
                    token: token.clone(),
                    device: device.clone(),
                })
                .collect(),
        };
        let Ok(raw) = serde_json::to_vec(&persisted) else {
            return;
        };
        let write_0600 = |p: &std::path::Path| -> std::io::Result<()> {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent)?;
            }
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(p)?
            };
            #[cfg(not(unix))]
            let mut f = std::fs::File::create(p)?;
            use std::io::Write;
            f.write_all(&raw)
        };
        let tmp = path.with_extension("json.tmp");
        if write_0600(&tmp).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

// ---------------------------------------------------------------------------
// 单元测试：码过期 / 一次性 / 重放 / 旧码作废；Token 闲置过期（时间注入）；持久化往返
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    #[test]
    fn pairing_code_shape_and_ttl() {
        let mut ps = PairingState::new();
        let c = ps.new_code(t(0));
        assert_eq!(c.code.len(), 6);
        assert!(c.code.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(c.expires_at, t(0) + chrono::Duration::seconds(CODE_TTL_SECS));
        assert!(ps.has_active_code(t(0)));
        assert!(!ps.has_active_code(t(CODE_TTL_SECS))); // 到期即失效
    }

    #[test]
    fn code_expires() {
        let mut ps = PairingState::new();
        let c = ps.new_code(t(0));
        assert!(!ps.verify(t(CODE_TTL_SECS), &c.code)); // 5 分钟整 → 过期
        assert!(!ps.has_active_code(t(CODE_TTL_SECS)));  // 惰性清理
    }

    #[test]
    fn code_is_one_shot_and_replay_rejected() {
        let mut ps = PairingState::new();
        let c = ps.new_code(t(0));
        assert!(ps.verify(t(1), &c.code));   // 首次正确 → 成功并销毁
        assert!(!ps.verify(t(2), &c.code));  // 重放同一码 → 拒绝
        assert!(!ps.has_active_code(t(2)));
    }

    #[test]
    fn wrong_code_kept_but_new_code_invalidates_old() {
        let mut ps = PairingState::new();
        let c1 = ps.new_code(t(0));
        assert!(!ps.verify(t(1), "000000")); // 错码不销毁
        assert!(ps.has_active_code(t(2)));
        let _c2 = ps.new_code(t(3));          // new 即作废旧码
        assert!(!ps.verify(t(4), &c1.code)); // 旧码已作废
    }

    #[test]
    fn token_idle_expiry_with_injected_time() {
        let mut reg = DeviceRegistry::new();
        let (token, _) = reg.pair("phone", true, true, t(0));
        assert!(reg.auth(&token, t(60)).is_some()); // 正常使用，last_seen=t(60)
        // 距上次请求恰好 12h → 仍有效（刷新 last_seen）
        assert!(reg.auth(&token, t(60 + IDLE_TIMEOUT_SECS)).is_some());
        // 距上次请求 12h + 1s → 闲置过期
        assert!(reg.auth(&token, t(60 + IDLE_TIMEOUT_SECS + IDLE_TIMEOUT_SECS + 1)).is_none());
        // 过期即移除：同 Token 再来也无效
        assert!(reg.auth(&token, t(60 + 3 * IDLE_TIMEOUT_SECS)).is_none());
    }

    #[test]
    fn never_used_device_expires_from_paired_at() {
        let mut reg = DeviceRegistry::new();
        let (token, _) = reg.pair("tab", false, false, t(0));
        // 从未请求：闲置计时以 paired_at 起算
        assert!(reg.auth(&token, t(IDLE_TIMEOUT_SECS)).is_some());
        let (token2, _) = reg.pair("tab2", false, false, t(0));
        assert!(reg.auth(&token2, t(IDLE_TIMEOUT_SECS + 1)).is_none());
    }

    #[test]
    fn revoke_and_flags_and_list_order() {
        let mut reg = DeviceRegistry::new();
        let (_t1, d1) = reg.pair("a", true, true, t(0));
        let (_t2, d2) = reg.pair("b", false, false, t(10));
        let list = reg.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, d2.id); // 配对时间倒序
        assert!(reg.set_flags(&d1.id, false, false));
        assert!(reg.revoke_device(&d1.id));
        assert!(!reg.revoke_device(&d1.id)); // 幂等
        assert_eq!(reg.list().len(), 1);
    }

    #[test]
    fn persistence_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("devices.json");
        let (tok_a, dev_a, tok_b) = {
            let mut reg = DeviceRegistry::load(Some(path.clone()));
            assert!(reg.list().is_empty());
            let (ta, da) = reg.pair("laptop", true, false, t(0));
            let (tb, _) = reg.pair("phone", false, true, t(5));
            (ta, da, tb)
        };
        // 重新加载：设备、Token、权限、配对时间全部还原
        let mut reg = DeviceRegistry::load(Some(path.clone()));
        let list = reg.list();
        assert_eq!(list.len(), 2);
        assert!(list.iter().any(|d| d.id == dev_a.id && d.read_only && !d.hide_export));
        let authed = reg.auth(&tok_a, t(30)).expect("旧 Token 重启后仍有效");
        assert_eq!(authed.name, "laptop");
        assert!(reg.auth(&tok_b, t(30)).is_some());
        // 加载损坏文件 → 空表不崩
        std::fs::write(&path, b"not json").unwrap();
        let reg2 = DeviceRegistry::load(Some(path.clone()));
        assert!(reg2.list().is_empty());
        // 路径不存在 → 空表
        let reg3 = DeviceRegistry::load(Some(dir.path().join("nope").join("x.json")));
        assert!(reg3.list().is_empty());
    }
}

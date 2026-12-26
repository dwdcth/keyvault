//! 密码库表格行快照缓存（Wave 11 性能 Sprint）。
//!
//! 命中条件涵盖修订号、锁定纪元、全部过滤/排序条件、体检报告签名、分钟桶、
//! Favicon 启用与版本、以及当前主题三色，保证零陈旧渲染同时跳过每帧
//! `by_id` 构建、过滤排序、`fmt_rel_time` 与 `favicons::get_or_queue`；
//! 锁定（`app_security::lock_now`）时立即经 [`clear_rows_cache`] 彻底清空。

use std::sync::{Arc, Mutex};

use cpui::{Bitmap, Color, IconName};
use keyvault_core::model::ItemKindTag;

/// 表格行渲染快照（`.show()` 闭包内只读；`Arc<Bitmap>` O(1) 克隆）。
pub(super) struct RowView {
    /// 条目 ID。
    pub(super) id: String,
    /// 名称。
    pub(super) name: String,
    /// 类型图标。
    pub(super) icon: IconName,
    /// 类型图标颜色（回收站条目偏红）。
    pub(super) icon_color: Color,
    /// 可选网站图标（启用 Favicon 且命中缓存时渲染）。
    pub(super) favicon: Option<Arc<Bitmap>>,
    /// 类型中文名。
    pub(super) kind_label: &'static str,
    /// 用户名（空显示为 —）。
    pub(super) username: String,
    /// 主 URL（空显示为 —）。
    pub(super) url: String,
    /// 是否含用户名（空则禁用快捷复制）。
    pub(super) has_username: bool,
    /// 是否含密码（仅非敏感布尔位，绝不缓存明文密码）。
    pub(super) has_password: bool,
    /// 是否收藏（驱动星标按钮提示文案）。
    pub(super) favorite: bool,
    /// 是否开启主密码重验（驱动快捷操作门控）。
    pub(super) reprompt: bool,
    /// 收藏星颜色。
    pub(super) star_color: Color,
    /// 相对更新时间。
    pub(super) updated: String,
    /// 是否回收站条目。
    pub(super) deleted: bool,
}

/// 缓存失效键（任一渲染输入变化即重算）。
#[derive(Debug, Clone, PartialEq)]
pub(super) struct RowsCacheKey {
    pub(super) vault_rev: u64,
    pub(super) lock_epoch: u64,
    pub(super) search: String,
    pub(super) filter_kind: ItemKindTag,
    pub(super) favorites_only: bool,
    pub(super) show_trash: bool,
    pub(super) folder: Option<String>,
    pub(super) tag: String,
    pub(super) account: String,
    pub(super) passkey_only: bool,
    pub(super) totp_only: bool,
    pub(super) wt_filter: String,
    pub(super) sort_key: String,
    pub(super) sort_desc: bool,
    pub(super) wt_stamp: Option<(usize, u32, u64)>,
    pub(super) minute_bucket: i64,
    pub(super) fav_enabled: bool,
    pub(super) fav_epoch: u64,
    pub(super) colors: (Color, Color, Color),
}

type CacheSlot = Option<(RowsCacheKey, Arc<Vec<RowView>>)>;

static ROWS_CACHE: Mutex<CacheSlot> = Mutex::new(None);

/// 命中则返回共享行快照（O(1) `Arc` 计数递增）。
pub(super) fn get(key: &RowsCacheKey) -> Option<Arc<Vec<RowView>>> {
    let guard = ROWS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some((cached_key, rows)) if cached_key == key => Some(Arc::clone(rows)),
        _ => None,
    }
}

/// 写入单槽行缓存（替换旧快照）。
pub(super) fn put(key: RowsCacheKey, rows: Arc<Vec<RowView>>) {
    *ROWS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((key, rows));
}

/// 锁定清理钩子（由 `app_security::lock_now` 调用）：释放全部缓存条目明文元数据。
pub(crate) fn clear_rows_cache() {
    *ROWS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_key() -> RowsCacheKey {
        RowsCacheKey {
            vault_rev: 1,
            lock_epoch: 0,
            search: String::new(),
            filter_kind: ItemKindTag::All,
            favorites_only: false,
            show_trash: false,
            folder: None,
            tag: String::new(),
            account: String::new(),
            passkey_only: false,
            totp_only: false,
            wt_filter: String::new(),
            sort_key: "updated".to_owned(),
            sort_desc: true,
            wt_stamp: Some((2, 90, 0)),
            minute_bucket: 1000,
            fav_enabled: false,
            fav_epoch: 0,
            colors: (Color::hex(0x64748B), Color::hex(0x3B82F6), Color::hex(0xEF4444)),
        }
    }

    #[test]
    fn rows_cache_hits_invalidates_and_clears() {
        let base = sample_key();
        let rows = Arc::new(Vec::new());
        put(base.clone(), Arc::clone(&rows));

        let hit = get(&base).expect("同键应命中");
        assert!(Arc::ptr_eq(&hit, &rows));

        let mut k_rev = base.clone();
        k_rev.vault_rev += 1;
        assert!(get(&k_rev).is_none());

        let mut k_fav = base.clone();
        k_fav.fav_epoch += 1;
        assert!(get(&k_fav).is_none());

        let mut k_col = base.clone();
        k_col.colors.0 = Color::hex(0x000000);
        assert!(get(&k_col).is_none());

        let mut k_min = base.clone();
        k_min.minute_bucket += 1;
        assert!(get(&k_min).is_none());

        clear_rows_cache();
        assert!(get(&base).is_none());
    }
}

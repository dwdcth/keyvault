//! 密码库表格行快照缓存（Wave 11 性能 Sprint）。
//!
//! 命中条件涵盖修订号、锁定纪元、全部过滤/排序条件、体检报告签名、分钟桶、
//! Favicon 启用与版本、以及当前主题三色，保证零陈旧渲染同时跳过每帧
//! `by_id` 构建、过滤排序、`fmt_rel_time` 与 `favicons::get_or_queue`；
//! 锁定（`app_security::lock_now`）时立即经 [`clear_rows_cache`] 彻底清空。

use std::sync::{Arc, Mutex};

use cpui::{Bitmap, Color, FontWeight, IconName, Ui};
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
    /// 可选条目图标（P2-20 解析顺序：自定义图标 → 联网 Favicon → 内置品牌徽章；
    /// 由 `vault_rev` 与 `fav_epoch` 共同驱动缓存失效）。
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
    /// 是否含 TOTP 动态验证码（仅非敏感布尔位，绝不缓存密钥或当前码）。
    pub(super) has_totp: bool,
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
    pub(super) is_en: bool,
    pub(super) colors: (Color, Color, Color),
}

/// 行快照与当前查询的高亮关键词集合（`Arc` O(1) 克隆，避免改动 `RowView` 字段）。
#[derive(Clone)]
pub(super) struct CachedRows {
    pub(super) rows: Arc<Vec<RowView>>,
    pub(super) highlight_terms: Arc<Vec<String>>,
}

type CacheSlot = Option<(RowsCacheKey, CachedRows)>;

static ROWS_CACHE: Mutex<CacheSlot> = Mutex::new(None);

/// 命中则返回共享行快照与高亮词（O(1) `Arc` 计数递增）。
pub(super) fn get(key: &RowsCacheKey) -> Option<CachedRows> {
    let guard = ROWS_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some((cached_key, cached)) if cached_key == key => Some(cached.clone()),
        _ => None,
    }
}

/// 写入单槽行缓存（替换旧快照）。
pub(super) fn put(key: RowsCacheKey, cached: CachedRows) {
    *ROWS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some((key, cached));
}

/// 自搜索框文本提取待高亮的普通关键词（仅缓存未命中时解析一次）。
pub(super) fn highlight_terms(search: &str) -> Arc<Vec<String>> {
    let trimmed = search.trim();
    if trimmed.is_empty() {
        return Arc::new(Vec::new());
    }
    let words: Vec<String> = keyvault_core::search_query::parse(trimmed)
        .keywords
        .into_iter()
        .filter(|w| !w.is_empty())
        .collect();
    Arc::new(words)
}

/// 渲染表格单元格单行文本：无命中时退化为普通 `ui.text`（零富文本开销），
/// 有命中时用 `ui.rich_text::<()>` 对匹配切片加粗并着高亮色。
pub(super) fn render_highlighted(
    ui: &mut Ui<'_>,
    text: &str,
    terms: &[String],
    base_color: Color,
    highlight_color: Color,
    mono: bool,
    bold_base: bool,
) {
    let spans = if terms.is_empty() {
        Vec::new()
    } else {
        keyvault_core::search::match_spans(text, terms)
    };
    if spans.is_empty() {
        let mut el = ui.text(text).text_sm().text_color(base_color).truncate().w_fill();
        if mono {
            el = el.mono();
        }
        if bold_base {
            el = el.font_semibold();
        }
        let _ = el;
        return;
    }
    ui.rich_text::<()>(|t| {
        let push_base = |t: &mut cpui::RichTextUi<'_, '_, ()>, slice: &str| {
            let mut run = t.text(slice).text_color(base_color);
            if mono {
                run = run.mono();
            }
            if bold_base {
                run = run.font_weight(FontWeight::SEMIBOLD);
            }
            let _ = run;
        };
        let mut cursor = 0;
        for span in spans {
            if cursor < span.start {
                push_base(t, &text[cursor..span.start]);
            }
            let mut hit = t.bold(&text[span.start..span.end]).text_color(highlight_color);
            if mono {
                hit = hit.mono();
            }
            let _ = hit;
            cursor = span.end;
        }
        if cursor < text.len() {
            push_base(t, &text[cursor..]);
        }
    })
    .text_sm()
    .text_color(base_color)
    .truncate()
    .w_fill();
}

/// 锁定清理钩子（由 `app_security::lock_now` 调用）：释放全部缓存条目明文元数据。
pub(crate) fn clear_rows_cache() {
    *ROWS_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 侧边栏快捷磁贴跳转到密码库的一次性筛选指令。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QuickView {
    All,
    Favorites,
    Passkeys,
}

static PENDING_QUICK_VIEW: Mutex<Option<QuickView>> = Mutex::new(None);

pub(crate) fn queue_quick_view(view: QuickView) {
    *PENDING_QUICK_VIEW.lock().unwrap_or_else(|e| e.into_inner()) = Some(view);
}

pub(super) fn take_quick_view() -> Option<QuickView> {
    PENDING_QUICK_VIEW.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// KPI 数值快照（自 `vault/mod.rs` 拆出，守行数红线）。
pub(super) struct Kpis {
    pub(super) total: String,
    pub(super) favorites: String,
    pub(super) trash: String,
    pub(super) weak: String,
}

/// 单次遍历统计存活 / 收藏 / 回收站 / 弱密码数。
pub(super) fn kpi_snapshot(
    vault: &keyvault_core::model::Vault,
    wt_report: Option<&keyvault_core::watchtower::WatchtowerReport>,
) -> Kpis {
    let (mut total, mut favorites, mut trash) = (0usize, 0usize, 0usize);
    for item in &vault.items {
        if item.deleted {
            trash += 1;
        } else {
            total += 1;
            if item.favorite {
                favorites += 1;
            }
        }
    }
    Kpis {
        total: total.to_string(),
        favorites: favorites.to_string(),
        trash: trash.to_string(),
        weak: wt_report
            .map(|r| r.count(keyvault_core::watchtower::Check::WeakPassword).to_string())
            .unwrap_or_else(|| "—".to_owned()),
    }
}

/// 类型标签 → 图标。
pub(super) fn kind_icon(tag: ItemKindTag) -> IconName {
    match tag {
        ItemKindTag::All => IconName::ShieldCheck,
        ItemKindTag::Login => IconName::Key,
        ItemKindTag::Card => IconName::Card,
        ItemKindTag::Identity => IconName::User,
        ItemKindTag::Note => IconName::FileText,
        ItemKindTag::SshKey => IconName::Terminal,
        ItemKindTag::Env => IconName::Braces,
        ItemKindTag::BankAccount => IconName::Card,
        ItemKindTag::DriversLicense => IconName::User,
        ItemKindTag::Passport => IconName::User,
        ItemKindTag::GpgKey => IconName::Key,
    }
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
            is_en: false,
            colors: (Color::hex(0x64748B), Color::hex(0x3B82F6), Color::hex(0xEF4444)),
        }
    }

    #[test]
    fn rows_cache_hits_invalidates_and_clears() {
        let base = sample_key();
        let rows = Arc::new(Vec::new());
        let terms = highlight_terms("user:alice GitHub -zoom");
        assert_eq!(*terms, ["GitHub"]);
        put(
            base.clone(),
            CachedRows {
                rows: Arc::clone(&rows),
                highlight_terms: Arc::clone(&terms),
            },
        );

        let hit = get(&base).expect("同键应命中");
        assert!(Arc::ptr_eq(&hit.rows, &rows));
        assert!(Arc::ptr_eq(&hit.highlight_terms, &terms));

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

        let mut k_lang = base.clone();
        k_lang.is_en = true;
        assert!(get(&k_lang).is_none());

        clear_rows_cache();
        assert!(get(&base).is_none());
    }
}

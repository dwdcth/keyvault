//! 密码库列表分页状态与分页栏（从 `vault/mod.rs` 拆出，守 800 行红线）。
//!
//! 分页在共享行快照 `Arc<Vec<RowView>>` 上做 O(1) 切片——翻页零重过滤、零重排序、
//! 零 `zxcvbn` / `fmt_rel_time` 开销；状态经 `ui.local_mut("vault_page_state")`
//! 在 `vault::render` 最外层作用域读写，保证宽屏分栏与窄屏切换不丢页码。

use std::collections::HashSet;
use std::ops::Range;

use cpui::{IconName, Style, Ui};
use crate::i18n::{is_en, tr};

/// 每页条数可选档位（`0` 表示不分页、全部展示）。
pub(super) const PAGE_SIZE_OPTS: [(usize, &str); 5] = [
    (20, "20 条/页"),
    (50, "50 条/页"),
    (100, "100 条/页"),
    (200, "200 条/页"),
    (0, "全部"),
];

/// 分页状态（跨帧保存在 `vault::render` 外层 `ui.local_mut`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PageState {
    /// 当前页码（0-based）。
    pub(super) page: usize,
    /// 每页条数（`0` = 全部；默认 20）。
    pub(super) page_size: usize,
    /// 过滤 / 排序 / 锁定纪元签名（变化时自动复位到首页）。
    pub(super) filter_sig: u64,
    /// 页码快速跳转输入缓冲（1-based 文本）。
    pub(super) jump_input: String,
}

impl Default for PageState {
    fn default() -> Self {
        Self {
            page: 0,
            page_size: 20,
            filter_sig: 0,
            jump_input: String::new(),
        }
    }
}

/// 总页数（空列表至少 1 页便于显示一致）。
pub(super) fn total_pages(total: usize, page_size: usize) -> usize {
    if total == 0 || page_size == 0 {
        return 1;
    }
    total.div_ceil(page_size)
}

/// 根据当前总数与过滤签名调和分页状态，并返回当前页切片区间。
///
/// - `filter_sig` 变化 → 自动回到第 1 页并清空跳转框；
/// - `total` 缩小导致页码越界 → 钳制到末页。
pub(super) fn reconcile(state: &mut PageState, total: usize, filter_sig: u64) -> Range<usize> {
    if state.filter_sig != filter_sig {
        state.filter_sig = filter_sig;
        state.page = 0;
        state.jump_input.clear();
    }
    if state.page_size == 0 || total == 0 {
        state.page = 0;
        return 0..total;
    }
    let pages = total_pages(total, state.page_size);
    if state.page >= pages {
        state.page = pages - 1;
    }
    let start = state.page * state.page_size;
    let end = (start + state.page_size).min(total);
    start..end
}

/// 解析 1-based 页码跳转输入，非法返回 `None`，越界钳制到 `[0, pages - 1]`。
pub(super) fn parse_jump_page(input: &str, pages: usize) -> Option<usize> {
    if pages == 0 {
        return None;
    }
    let n: usize = input.trim().parse().ok()?;
    if n == 0 {
        return None;
    }
    Some((n - 1).min(pages - 1))
}

/// 渲染分页栏（含本页全选/取消、每页条数切换、首/上/下/末页与页码跳转）；
/// 返回页码跳转框当前是否聚焦。
pub(super) fn render_bar(
    ui: &mut Ui<'_>,
    state: &mut PageState,
    total: usize,
    range: &Range<usize>,
    page_ids: &[&str],
    bulk_sel: &mut Vec<String>,
) -> bool {
    let t = ui.theme();
    let pages = total_pages(total, state.page_size);
    let shown_start = if total == 0 { 0 } else { range.start + 1 };
    let shown_end = range.end;
    let sel_set: HashSet<&str> = bulk_sel.iter().map(String::as_str).collect();
    let all_page_selected = !page_ids.is_empty() && page_ids.iter().all(|id| sel_set.contains(id));

    let mut toggle_page_sel = false;
    let mut jump_focused = false;
    ui.container(
        Style::column()
            .w_fill()
            .px(10)
            .py(6)
            .bg(t.surface)
            .border(1, t.border)
            .rounded(t.radius),
    )
    .children(|ui| {
        ui.flow().gap(8).items_center().children(|ui| {
            let shown = if is_en() {
                format!("Showing {shown_start}–{shown_end} of {total}")
            } else {
                format!("显示 {shown_start}–{shown_end} / 共 {total} 条")
            };
            ui.text(shown).text_sm().muted();
            ui.key("page_sel_toggle", |ui| {
                let label = if all_page_selected { tr("取消本页") } else { tr("全选本页") };
                if ui.button(label).ghost().small().disabled(page_ids.is_empty()).clicked() {
                    toggle_page_sel = true;
                }
            });
            ui.key("page_size_sel", |ui| {
                let opts: Vec<(usize, &str)> = PAGE_SIZE_OPTS.iter().map(|&(n, l)| (n, tr(l))).collect();
                if ui
                    .select(&mut state.page_size, &opts)
                    .w(112)
                    .small()
                    .tooltip(tr("切换每页显示条数"))
                    .changed()
                {
                    state.page = 0;
                    state.jump_input.clear();
                }
            });
            if pages > 1 {
                let at_first = state.page == 0;
                let at_last = state.page + 1 >= pages;
                ui.key("page_first", |ui| {
                    if ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::ChevronsLeft)
                        .tooltip(tr("首页"))
                        .disabled(at_first)
                        .clicked()
                    {
                        state.page = 0;
                    }
                });
                ui.key("page_prev", |ui| {
                    if ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::ChevronLeft)
                        .tooltip(tr("上一页"))
                        .disabled(at_first)
                        .clicked()
                    {
                        state.page = state.page.saturating_sub(1);
                    }
                });
                let page_txt = if is_en() {
                    format!("Page {} / {pages}", state.page + 1)
                } else {
                    format!("第 {} / {} 页", state.page + 1, pages)
                };
                ui.text(page_txt)
                    .text_sm()
                    .font_semibold();
                ui.key("page_next", |ui| {
                    if ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::ChevronRight)
                        .tooltip(tr("下一页"))
                        .disabled(at_last)
                        .clicked()
                    {
                        state.page = (state.page + 1).min(pages - 1);
                    }
                });
                ui.key("page_last", |ui| {
                    if ui
                        .button("")
                        .ghost()
                        .small()
                        .icon_only()
                        .icon(IconName::ChevronsRight)
                        .tooltip(tr("末页"))
                        .disabled(at_last)
                        .clicked()
                    {
                        state.page = pages - 1;
                    }
                });
                ui.key("page_jump", |ui| {
                    let resp = ui
                        .text_input(&mut state.jump_input)
                        .placeholder(tr("页码"))
                        .w(60)
                        .small()
                        .tooltip(tr("输入页码后按 Enter 跳转"))
                        .response();
                    jump_focused = resp.focused();
                    if resp.submitted() {
                        if let Some(target) = parse_jump_page(&state.jump_input, pages) {
                            state.page = target;
                        }
                        state.jump_input.clear();
                    }
                });
            }
        });
    });

    if toggle_page_sel {
        if all_page_selected {
            let page_set: HashSet<&str> = page_ids.iter().copied().collect();
            bulk_sel.retain(|id| !page_set.contains(id.as_str()));
        } else {
            let mut existing: HashSet<String> = bulk_sel.iter().cloned().collect();
            for &id in page_ids {
                if existing.insert(id.to_owned()) {
                    bulk_sel.push(id.to_owned());
                }
            }
        }
    }
    jump_focused
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_pages_handles_boundaries() {
        assert_eq!(total_pages(0, 20), 1);
        assert_eq!(total_pages(1, 20), 1);
        assert_eq!(total_pages(20, 20), 1);
        assert_eq!(total_pages(21, 20), 2);
        assert_eq!(total_pages(45, 20), 3);
        assert_eq!(total_pages(100, 0), 1);
    }

    #[test]
    fn reconcile_resets_on_filter_change_and_clamps_on_shrink() {
        let mut st = PageState {
            page: 2,
            page_size: 20,
            filter_sig: 10,
            jump_input: "3".to_owned(),
        };
        // 同签名、充足总数 → 保留当前页。
        assert_eq!(reconcile(&mut st, 45, 10), 40..45);
        assert_eq!(st.page, 2);

        // 总数缩小 → 钳制到末页。
        assert_eq!(reconcile(&mut st, 25, 10), 20..25);
        assert_eq!(st.page, 1);

        // 过滤条件变化 → 归零并清空跳转输入。
        assert_eq!(reconcile(&mut st, 25, 99), 0..20);
        assert_eq!(st.page, 0);
        assert!(st.jump_input.is_empty());

        // 全部模式（page_size == 0）。
        st.page_size = 0;
        st.page = 3;
        assert_eq!(reconcile(&mut st, 45, 99), 0..45);
        assert_eq!(st.page, 0);
    }

    #[test]
    fn parse_jump_page_validates_and_clamps() {
        assert_eq!(parse_jump_page("1", 5), Some(0));
        assert_eq!(parse_jump_page(" 3 ", 5), Some(2));
        assert_eq!(parse_jump_page("99", 5), Some(4));
        assert_eq!(parse_jump_page("0", 5), None);
        assert_eq!(parse_jump_page("-1", 5), None);
        assert_eq!(parse_jump_page("abc", 5), None);
        assert_eq!(parse_jump_page("", 5), None);
        assert_eq!(parse_jump_page("1", 0), None);
    }
}

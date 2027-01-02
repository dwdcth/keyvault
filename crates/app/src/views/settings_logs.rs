//! 设置页「应用日志」卡片（P2-17；由 `settings_dev.rs` 挂载）。
//!
//! 纪律：
//! - `ui.file_dialog_result("export_logs_path")` 在 [`render`] 顶部**每帧无条件**轮询；
//! - 级别筛选槽 `ui.local` / `ui.local_mut` 读写严格处于同一外层容器层级；
//! - 导出的 `.log` 文件已由 `log_buf::record` 自动脱敏且在 Unix 上以 `0o600` 原子写入。

use cpui::{FileDialog, IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::log_buf::{self, LogLevel};
use crate::theme::card_style;

/// 导出日志文件对话框键（顶部每帧无条件轮询）。
const DLG_EXPORT_LOGS: &str = "export_logs_path";
/// 级别筛选本地状态键（读写保持同一层级）。
const LOCAL_FILTER_KEY: &str = "settings_logs_filter";

/// 日志级别筛选选项。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum LogFilter {
    #[default]
    All,
    Info,
    Warn,
    Error,
}

impl LogFilter {
    const ALL: &[LogFilter] = &[
        LogFilter::All,
        LogFilter::Info,
        LogFilter::Warn,
        LogFilter::Error,
    ];

    const fn label(self) -> &'static str {
        match self {
            LogFilter::All => "全部",
            LogFilter::Info => "INFO",
            LogFilter::Warn => "WARN",
            LogFilter::Error => "ERROR",
        }
    }

    const fn level(self) -> Option<LogLevel> {
        match self {
            LogFilter::All => None,
            LogFilter::Info => Some(LogLevel::Info),
            LogFilter::Warn => Some(LogLevel::Warn),
            LogFilter::Error => Some(LogLevel::Error),
        }
    }
}

/// 渲染「应用日志」卡片。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // ===== 文件对话框轮询（每帧、无条件、任何容器/按钮分支之前）=====
    if let Some(target) = ui
        .file_dialog_result(DLG_EXPORT_LOGS)
        .and_then(|paths| paths.first().cloned())
    {
        match log_buf::export_to_file(&target) {
            Ok(count) => {
                log_buf::record(
                    LogLevel::Info,
                    "logs",
                    format!("exported {count} entries to {}", target.display()),
                );
                app.toast_ok(
                    tr("日志已导出"),
                    if is_en() {
                        format!(
                            "Exported {count} entries to {} (auto-redacted, Unix mode 0600)",
                            target.display()
                        )
                    } else {
                        format!(
                            "已导出 {count} 条日志至 {}（已自动脱敏，Unix 权限 0600）",
                            target.display()
                        )
                    },
                );
            }
            Err(e) => {
                app.toast_err(
                    tr("导出失败"),
                    if is_en() {
                        format!("Failed to write {}: {e}", target.display())
                    } else {
                        format!("写入 {} 失败：{e}", target.display())
                    },
                );
            }
        }
    }

    // 筛选状态读取（与底部 write 同处函数顶层作用域，防容器嵌套错位）。
    let filter = ui.local(LOCAL_FILTER_KEY, LogFilter::default);
    let mut next_filter = filter;
    let mut want_clear = false;
    let mut want_export = false;

    let total = log_buf::len();
    let entries = log_buf::entries(filter.level());
    let shown = entries.len();
    let t = ui.theme();
    let card = card_style(&t);
    let box_style = Style::column()
        .w_fill()
        .p(6)
        .bg(t.muted)
        .border(1, t.border)
        .rounded(t.radius_sm);

    ui.container(card).children(|ui| {
        // 标题行：名称 + 条数徽章 + 清空 / 导出按钮。
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.heading(tr("应用日志"));
            let count_label = if filter == LogFilter::All {
                if is_en() { format!("{total} entries") } else { format!("{total} 条") }
            } else if is_en() {
                format!("{shown} / {total} entries")
            } else {
                format!("{shown} / {total} 条")
            };
            ui.badge(count_label).tone(Tone::Neutral);
            ui.spacer();
            if ui
                .button(tr("清空日志"))
                .outline()
                .small()
                .icon(IconName::Trash)
                .disabled(total == 0)
                .clicked()
            {
                want_clear = true;
            }
            if ui
                .button(tr("导出日志…"))
                .outline()
                .small()
                .icon(IconName::Download)
                .clicked()
            {
                want_export = true;
            }
        });

        ui.text(tr("保留最近 500 条内存日志（自动脱敏密钥并截断超长消息），导出文件权限 0600。"))
            .text_sm()
            .muted();

        // 级别筛选胶囊条（ui.flow 自动换行 + ui.key 稳定标识）。
        ui.flow().gap(6).children(|ui| {
            for &opt in LogFilter::ALL {
                let active = next_filter == opt;
                ui.key(opt.label(), |ui| {
                    let btn = ui.button(tr(opt.label())).small();
                    let btn = if active { btn.primary() } else { btn.outline() };
                    if btn.clicked() {
                        next_filter = opt;
                    }
                });
            }
        });

        // 等宽滚动日志区（固定高度 240px，最新条目置顶）。
        ui.container(box_style).children(|ui| {
            ui.scroll().w_fill().h(240.0).scrollbar_gutter().pr(8).gap(4).children(|ui| {
                if entries.is_empty() {
                    let hint = tr(if total == 0 {
                        "暂无日志记录"
                    } else {
                        "当前筛选级别下暂无日志"
                    });
                    ui.container(
                        Style::row()
                            .w_fill()
                            .h(200.0)
                            .items_center()
                            .justify_center(),
                    )
                    .children(|ui| {
                        ui.text(hint).text_sm().muted();
                    });
                } else {
                    for (idx, entry) in entries.iter().enumerate() {
                        ui.key(idx, |ui| {
                            ui.row().w_fill().gap(8).items_start().children(|ui| {
                                ui.text(&entry.ts).text_sm().mono().muted();
                                match entry.level {
                                    LogLevel::Info => {
                                        ui.badge("INFO").primary();
                                    }
                                    LogLevel::Warn => {
                                        ui.badge("WARN").warning();
                                    }
                                    LogLevel::Error => {
                                        ui.badge("ERROR").danger();
                                    }
                                }
                                ui.text(&entry.target).text_sm().mono().muted();
                                ui.text(&entry.message).text_sm().mono().w_fill().selectable();
                            });
                        });
                    }
                }
            });
        });
    });

    // 筛选状态回写（与顶部 ui.local 保持完全一致的嵌套层级）。
    ui.local_mut(LOCAL_FILTER_KEY, LogFilter::default, |f| *f = next_filter);

    if want_clear {
        log_buf::clear();
        app.toast_ok(tr("日志已清空"), tr("内存日志缓冲区已重置"));
    }
    if want_export {
        let default_name = format!(
            "keyvault-{}.log",
            chrono::Local::now().format("%Y%m%d-%H%M%S")
        );
        ui.show_file_dialog(
            DLG_EXPORT_LOGS,
            FileDialog::save_file()
                .title(tr("导出应用日志"))
                .filter(tr("日志文件"), &["log", "txt"])
                .file_name(default_name),
        );
    }
}

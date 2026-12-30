//! 通用 TOTP 环形倒计时、分段格式化与临期预警配色组件。
//!
//! 用于详情页卡片、密码库表格内联列与专用「二次验证码」卡片视图；
//! 绘制完全基于 `cpui::Ui::canvas` 矢量路径（纯 CPU 抗锯齿圆弧，零外部资源）。

use std::f32::consts::{FRAC_PI_2, TAU};

use cpui::{Color, Font, LineCap, Path, StrokeStyle, Theme, Ui};

use crate::app::{KeyVaultApp, Tab};

/// 临期危险阈值（≤5 秒变红预警）。
pub(crate) const DANGER_SECS: u32 = 5;
/// 临期提醒阈值（≤10 秒变橙）。
pub(crate) const WARN_SECS: u32 = 10;

/// 格式化动态验证码展示（6 位拆为 `123 456`，8 位拆为 `1234 5678`；复制仍用原串）。
pub(crate) fn format_code(code: &str) -> String {
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        format!("{} {}", &code[..3], &code[3..])
    } else if code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit()) {
        format!("{} {}", &code[..4], &code[4..])
    } else {
        code.to_owned()
    }
}

/// 倒计时环颜色（≤5s 危险红，≤10s 警戒橙，其余绿色）。
pub(crate) fn expiry_color(t: &Theme, remaining: u32) -> Color {
    if remaining <= DANGER_SECS {
        t.danger
    } else if remaining <= WARN_SECS {
        t.warning
    } else {
        t.success
    }
}

/// 验证码数字颜色（≤5s 同步危险红预警，其余常规前景色）。
pub(crate) fn code_color(t: &Theme, remaining: u32) -> Color {
    if remaining <= DANGER_SECS {
        t.danger
    } else {
        t.foreground
    }
}

/// 计算归一化剩余比例（0.0..=1.0，`period == 0` 视为 30 秒防除零）。
pub(crate) fn progress_ratio(remaining: u32, period: u16) -> f32 {
    let p = f32::from(period.max(1));
    (remaining as f32 / p).clamp(0.0, 1.0)
}

/// 绘制矢量环形倒计时（圆环轨迹 + 顺时针进度弧 + 居中剩余秒数）。
pub(crate) fn render_ring(ui: &mut Ui<'_>, remaining: u32, period: u16, size: f32) {
    let ratio = progress_ratio(remaining, period);
    let label = remaining.to_string();
    let stroke_w = if size >= 28.0 { 2.6 } else { 2.1 };
    let font_size = if size >= 28.0 { 11.0 } else { 9.5 };
    ui.canvas(size, size).paint(move |p| {
        let color = expiry_color(p.theme(), remaining);
        let cx = size * 0.5;
        let cy = size * 0.5;
        let r = (size * 0.5 - stroke_w).max(2.0);

        p.circle((cx, cy), r, stroke_w, color.alpha(0.20));

        if ratio > 0.0 {
            let sweep = ratio * TAU;
            let segments = ((sweep / TAU) * 36.0).ceil().max(4.0) as usize;
            let mut path = Path::new();
            for i in 0..=segments {
                let angle = -FRAC_PI_2 + sweep * (i as f32 / segments as f32);
                let x = cx + r * angle.cos();
                let y = cy + r * angle.sin();
                if i == 0 {
                    path.move_to(x, y);
                } else {
                    path.line_to(x, y);
                }
            }
            p.stroke_path(
                &path,
                StrokeStyle::new(stroke_w).cap(LineCap::Round),
                color,
            );
        }

        let font = Font::mono(font_size).bold();
        let tw = p.measure(font, &label);
        let tx = (size - tw) * 0.5;
        let ty = (size - font_size) * 0.5 - 0.5;
        p.text(font, (tx, ty), &label, color);
    });
}

/// 当前界面是否需要每秒唤醒重绘以刷新 TOTP 倒计时。
pub(crate) fn should_tick_totp(app: &KeyVaultApp) -> bool {
    if app.locked {
        return false;
    }
    match app.tab {
        Tab::Totp | Tab::Vault => app.vault.as_ref().is_some_and(|v| {
            v.items.iter().any(|i| !i.deleted && i.has_totp())
        }),
        _ => app
            .item(app.vault_selected.as_deref())
            .is_some_and(|i| i.has_totp()),
    }
}

/// 表格内联 TOTP 快照（仅按当前分页切片现算，绝不写入 `ROWS_CACHE`）。
pub(crate) fn compute_page_totps(
    vault: Option<&keyvault_core::model::Vault>,
    row_ids: &[(&str, bool, bool)],
) -> Vec<Option<(String, u32, u16)>> {
    let Some(vault) = vault else {
        return vec![None; row_ids.len()];
    };
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    row_ids
        .iter()
        .map(|(id, has_totp, reprompt)| {
            if !*has_totp {
                return None;
            }
            let cfg = vault.item(id)?.totp.as_ref()?;
            let rem = keyvault_core::totp::remaining_secs(cfg, now);
            let disp = if *reprompt {
                "••• •••".to_owned()
            } else {
                format_code(&keyvault_core::totp::code(cfg, now))
            };
            Some((disp, rem, cfg.period))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_code_groups_digits() {
        assert_eq!(format_code("48291304"), "4829 1304");
        assert_eq!(format_code("123456"), "123 456");
        assert_eq!(format_code("12345"), "12345");
        assert_eq!(format_code("••• •••"), "••• •••");
    }

    #[test]
    fn progress_ratio_clamps_edges() {
        assert!((progress_ratio(15, 30) - 0.5).abs() < 1e-5);
        assert!((progress_ratio(99, 30) - 1.0).abs() < 1e-5);
        assert!((progress_ratio(0, 30) - 0.0).abs() < 1e-5);
        assert!((progress_ratio(1, 0) - 1.0).abs() < 1e-5);
    }

    #[test]
    fn should_tick_totp_skips_empty_totp_tab() {
        let mut app = crate::visual_tests::make_demo_app(Tab::Totp, false);
        app.vault = Some(keyvault_core::model::Vault::default());
        assert!(!should_tick_totp(&app));
    }
}

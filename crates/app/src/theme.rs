//! Design System Tokens 与通用复合组件。
//!
//! 三层表面（`background` / `surface` / `muted`）+ 六套强调色种子 + 统一几何节奏
//! （圆角 / 控件高度 / 行高），以及全站通用的卡片、页头、KPI 指标卡、空状态、
//! 分割线与品牌图标（纯 CPU `ui.canvas` 矢量绘制）。

use std::sync::OnceLock;

use cpui::{
    Align, Color, ColorStop, FillRule, FontKind, FontSet, FontSpec, FontStack, GradientShape,
    IconName, LineCap, LineJoin, Path, Rect, StrokeStyle, Style, Theme, Tone, Ui,
};

/// 注册到 `FontSet` 的自定义字体族句柄。
#[derive(Debug, Clone, Copy)]
struct AppFontKinds {
    sans: FontKind,
    serif: FontKind,
    mono: FontKind,
}

static FONT_KINDS: OnceLock<AppFontKinds> = OnceLock::new();

/// 构建应用字体集：注册 `sans` / `serif` / `mono` 三组跨平台回退字体栈。
pub fn build_font_set() -> FontSet {
    let mut fonts = FontSet::default();
    let sans = fonts.add(FontStack::proportional(vec![
        FontSpec::Name("Inter".into()),
        FontSpec::Name("SF Pro Text".into()),
        FontSpec::Name("Segoe UI".into()),
        FontSpec::Name("Noto Sans CJK SC".into()),
        FontSpec::Name("Noto Sans".into()),
        FontSpec::Name("DejaVu Sans".into()),
    ]));
    let serif = fonts.add(FontStack::proportional(vec![
        FontSpec::Name("Georgia".into()),
        FontSpec::Name("New York".into()),
        FontSpec::Name("Source Serif 4".into()),
        FontSpec::Name("Noto Serif CJK SC".into()),
        FontSpec::Name("Noto Serif".into()),
        FontSpec::Name("DejaVu Serif".into()),
        FontSpec::Name("Times New Roman".into()),
    ]));
    let mono = fonts.add(FontStack::monospaced(vec![
        FontSpec::Name("JetBrains Mono".into()),
        FontSpec::Name("SF Mono".into()),
        FontSpec::Name("Cascadia Mono".into()),
        FontSpec::Name("Menlo".into()),
        FontSpec::Name("Consolas".into()),
        FontSpec::Name("Noto Sans Mono CJK SC".into()),
        FontSpec::Name("DejaVu Sans Mono".into()),
    ]));
    let _ = FONT_KINDS.set(AppFontKinds { sans, serif, mono });
    fonts
}

/// 将 `display.font_family` 配置值映射为 `cpui::FontKind`。
pub fn app_font_kind(family: &str) -> FontKind {
    match family {
        "sans" => FONT_KINDS.get().map_or(FontKind::Ui, |k| k.sans),
        "serif" => FONT_KINDS.get().map_or(FontKind::Ui, |k| k.serif),
        "mono" => FONT_KINDS.get().map_or(FontKind::Mono, |k| k.mono),
        _ => FontKind::Ui,
    }
}

/// 一套强调色预设（种子 RGB）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccentPreset {
    /// 中文名。
    pub name: &'static str,
    /// 种子色 `0xRRGGBB`。
    pub seed: u32,
}

/// 六套精选强调色。
pub const ACCENT_PRESETS: &[AccentPreset] = &[
    AccentPreset { name: "经典蓝", seed: 0x3B63D6 },
    AccentPreset { name: "翡翠绿", seed: 0x0D9488 },
    AccentPreset { name: "星云紫", seed: 0x7C3AED },
    AccentPreset { name: "珊瑚红", seed: 0xE11D48 },
    AccentPreset { name: "琥珀橙", seed: 0xD97706 },
    AccentPreset { name: "石墨灰", seed: 0x475569 },
];

/// 构建主题：三层表面梯度 + 种子强调色 + 紧凑密度。
pub fn build_theme(dark: bool, seed_rgb: u32, compact: bool) -> Theme {
    build_theme_ext(dark, seed_rgb, compact, false)
}

/// 构建主题（扩展）：支持在深色模式下启用 AMOLED 纯黑表面。
pub fn build_theme_ext(dark: bool, seed_rgb: u32, compact: bool, amoled: bool) -> Theme {
    let accent = Color::hex(seed_rgb);
    let mut base = if dark {
        let (background, surface, muted, border, border_strong, foreground, muted_foreground) =
            if amoled {
                (
                    Color::hex(0x000000),
                    Color::hex(0x09090C),
                    Color::hex(0x121218),
                    Color::hex(0x262632),
                    Color::hex(0x3D3D4E),
                    Color::hex(0xF1F5F9),
                    Color::hex(0x94A3B8),
                )
            } else {
                // 暗色边框（Wave 5.6 对比度修正）：输入框静止边框取 `border`
                // （field_frame：hover 混向 border_strong、focus 混向 accent），
                // 旧值 0x283142 / 0x3B475E 相对 surface 0x161B24 每通道仅差
                // 18~29（发灰、辨识度不足）——加深为 0x364254 / 0x4A5874
                // （亮度 48→65 / 70→88，与背景差约 38 / 55），肉眼可辨且仍低于
                // 主流暗色库（zinc-600 ≈ 82）的亮度，低对比美学保持。
                (
                    Color::hex(0x0E1117),
                    Color::hex(0x161B24),
                    Color::hex(0x1E2532),
                    Color::hex(0x364254),
                    Color::hex(0x4A5874),
                    Color::hex(0xE8ECF4),
                    Color::hex(0x94A3B8),
                )
            };
        Theme {
            background,
            surface,
            muted,
            border,
            border_strong,
            foreground,
            muted_foreground,
            success: Color::hex(0x22C55E),
            warning: Color::hex(0xF59E0B),
            danger: Color::hex(0xEF4444),
            radius_sm: 6.0,
            radius: 9.0,
            radius_lg: 13.0,
            control_height_sm: 28.0,
            control_height: 34.0,
            control_height_lg: 40.0,
            row_height: 38.0,
            ..Theme::dark().with_accent(accent)
        }
    } else {
        Theme {
            background: Color::hex(0xF4F6FB),
            surface: Color::hex(0xFFFFFF),
            muted: Color::hex(0xECEFF6),
            border: Color::hex(0xDCE1EC),
            border_strong: Color::hex(0xC2CBDC),
            foreground: Color::hex(0x141A26),
            muted_foreground: Color::hex(0x5B667A),
            success: Color::hex(0x16A34A),
            warning: Color::hex(0xD97706),
            danger: Color::hex(0xDC2626),
            radius_sm: 6.0,
            radius: 9.0,
            radius_lg: 13.0,
            control_height_sm: 28.0,
            control_height: 34.0,
            control_height_lg: 40.0,
            row_height: 38.0,
            ..Theme::light().with_accent(accent)
        }
    };
    if compact {
        base = base.compact();
    }
    base
}

/// 全站统一的卡片容器样式。
pub fn card_style(t: &Theme) -> Style {
    Style::column()
        .w_fill()
        .p(18)
        .gap(12)
        .bg(t.surface)
        .border(1, t.border)
        .rounded(t.radius_lg)
}

/// 全宽 1px 水平分割线。
pub fn divider_h(ui: &mut Ui<'_>, border: Color) {
    ui.container(Style::row().w_fill().h(1).bg(border))
        .children(|_| {});
}

/// 页面头部：左侧标题 / 副标题，右侧动作按钮组，底部 1px 分割线。
pub fn page_header(
    ui: &mut Ui<'_>,
    title: &str,
    subtitle: &str,
    actions: impl FnOnce(&mut Ui<'_>),
) {
    let t = ui.theme();
    let surface = t.surface;
    let border = t.border;
    ui.column().w_fill().bg(surface).children(|ui| {
        ui.row()
            .w_fill()
            .px(24)
            .py(15)
            .items_center()
            .justify_between()
            .children(|ui| {
                ui.column().gap(2).children(|ui| {
                    ui.text(title).text_size(20).font_bold();
                    ui.text(subtitle).text_sm().muted();
                });
                ui.row().gap(8).items_center().children(actions);
            });
        divider_h(ui, border);
    });
}

/// KPI 指标卡：标签 + 柔和色底图标 + 大号 Mono 数值 + 截断副文本。
#[allow(clippy::too_many_arguments)]
pub fn stat_card(ui: &mut Ui<'_>, icon: IconName, label: &str, value: &str, sub: &str, tone: Tone) {
    let t = ui.theme();
    let icon_color = match tone {
        Tone::Accent => t.accent,
        Tone::Success => t.success,
        Tone::Warning => t.warning,
        Tone::Danger => t.danger,
        Tone::Neutral => t.muted_foreground,
    };
    ui.container(
        Style::column()
            .w_fill()
            .p(14)
            .gap(6)
            .bg(t.surface)
            .border(1, t.border)
            .rounded(t.radius_lg),
    )
    .children(|ui| {
        ui.row().w_fill().items_center().justify_between().children(|ui| {
            ui.text(label).text_sm().muted();
            ui.container(
                Style::row()
                    .w(28)
                    .h(28)
                    .items_center()
                    .justify_center()
                    .bg(icon_color.alpha(0.12))
                    .rounded(8),
            )
            .children(|ui| {
                ui.icon(icon).size(15).text_color(icon_color);
            });
        });
        ui.text(value).text_size(20).font_bold().mono();
        if !sub.is_empty() {
            ui.text(sub).text_sm().muted().truncate();
        }
    });
}

/// 空状态：52px 淡强调色圆底图标 + 标题 + 居中引导语。
pub fn empty_state(ui: &mut Ui<'_>, icon: IconName, title: &str, desc: &str) {
    let t = ui.theme();
    ui.container(
        Style::column()
            .w_fill()
            .py(44)
            .px(20)
            .gap(10)
            .items_center()
            .justify_center(),
    )
    .children(|ui| {
        ui.container(
            Style::row()
                .w(52)
                .h(52)
                .items_center()
                .justify_center()
                .bg(t.accent.alpha(0.10))
                .rounded(999),
        )
        .children(|ui| {
            ui.icon(icon).size(24).text_color(t.accent);
        });
        ui.text(title).text_size(15).font_semibold();
        ui.text(desc).text_sm().muted().text_align(Align::Center);
    });
}

/// 纯 CPU Canvas 矢量品牌图标：中式横梁铜锁（墨玉底 + 古铜横梁锁身 + 如意锁面 + 竖孔）。
pub fn brand_logo(ui: &mut Ui<'_>, size: f32) {
    ui.canvas(cpui::Sizing::Fixed(size), cpui::Sizing::Fixed(size))
        .paint(|p| {
            let (w, h) = p.size();
            let rx = w * 0.23;
            let rim = (w * 0.026).max(0.8);

            // 1. 墨玉圆角底 + 细古金镶边（双层嵌套圆角矩形，32px 依然锐利）。
            let rim_stops = [
                ColorStop::new(Color::hex(0xE8C87A).alpha(0.72), 0.0),
                ColorStop::new(Color::hex(0x7E5722).alpha(0.65), 1.0),
            ];
            p.fill_gradient(
                Rect::new(0.0, 0.0, w, h),
                rx,
                GradientShape::Linear(145.0),
                &rim_stops,
            );
            let bg_stops = [
                ColorStop::new(Color::hex(0x1C3A39), 0.0),
                ColorStop::new(Color::hex(0x102427), 0.55),
                ColorStop::new(Color::hex(0x0A1619), 1.0),
            ];
            p.fill_gradient(
                Rect::new(rim, rim, w - rim * 2.0, h - rim * 2.0),
                (rx - rim * 0.7).max(2.0),
                GradientShape::Linear(145.0),
                &bg_stops,
            );

            // 2. 顶部柔光（衬托铜锁金属轮廓）。
            p.fill_gradient(
                Rect::new(w * 0.14, h * 0.12, w * 0.72, h * 0.44),
                w * 0.22,
                GradientShape::Radial,
                &[
                    ColorStop::new(Color::hex(0xE8C26B).alpha(0.18), 0.0),
                    ColorStop::new(Color::hex(0xE8C26B).alpha(0.0), 1.0),
                ],
            );

            // 3. 中式宽拱锁梁（双肩竖柱 + 平缓弧梁 + 顶部高光脊线）。
            let mut shackle = Path::new();
            shackle
                .move_to(w * 0.255, h * 0.475)
                .line_to(w * 0.255, h * 0.355)
                .cubic_to(
                    w * 0.255,
                    h * 0.215,
                    w * 0.745,
                    h * 0.215,
                    w * 0.745,
                    h * 0.355,
                )
                .line_to(w * 0.745, h * 0.475);
            let sh_w = (w * 0.088).max(2.2);
            p.stroke_path(
                &shackle,
                StrokeStyle::new(sh_w + (w * 0.024).max(0.7))
                    .cap(LineCap::Round)
                    .join(LineJoin::Round),
                Color::hex(0x52320D),
            );
            p.stroke_path(
                &shackle,
                StrokeStyle::new(sh_w)
                    .cap(LineCap::Round)
                    .join(LineJoin::Round),
                Color::hex(0xDFB459),
            );
            // 锁梁顶弧高光。
            let mut shackle_hi = Path::new();
            shackle_hi
                .move_to(w * 0.31, h * 0.295)
                .quad_to(w * 0.50, h * 0.195, w * 0.69, h * 0.295);
            p.stroke_path(
                &shackle_hi,
                StrokeStyle::new((w * 0.026).max(0.7)).cap(LineCap::Round),
                Color::hex(0xFFF0BE).alpha(0.78),
            );

            // 锁梁入锁肩座（左右阶梯铜箍）。
            let col_w = w * 0.115;
            let col_h = h * 0.068;
            for cx in [w * 0.198, w * 0.687] {
                p.fill_gradient(
                    Rect::new(cx, h * 0.418, col_w, col_h),
                    w * 0.02,
                    GradientShape::Linear(90.0),
                    &[
                        ColorStop::new(Color::hex(0x9E6B24), 0.0),
                        ColorStop::new(Color::hex(0xF0CE7D), 0.45),
                        ColorStop::new(Color::hex(0x8C5B1B), 1.0),
                    ],
                );
            }

            // 4. 锁身投影。
            let bx = w * 0.135;
            let by = h * 0.465;
            let bw = w * 0.73;
            let bh = h * 0.335;
            let br = w * 0.062;
            p.rounded(
                Rect::new(bx + w * 0.012, by + h * 0.036, bw, bh),
                br,
                Color::hex(0x02080A).alpha(0.55),
            );

            // 5. 横梁古铜锁身（上下金属渐变 + 暗铜描边）。
            p.rounded(
                Rect::new(bx - rim * 0.45, by - rim * 0.45, bw + rim * 0.9, bh + rim * 0.9),
                br + rim * 0.35,
                Color::hex(0x4E2F0A),
            );
            p.fill_gradient(
                Rect::new(bx, by, bw, bh),
                br,
                GradientShape::Linear(180.0),
                &[
                    ColorStop::new(Color::hex(0xF6DC93), 0.0),
                    ColorStop::new(Color::hex(0xDFAF4F), 0.38),
                    ColorStop::new(Color::hex(0xB97E26), 0.80),
                    ColorStop::new(Color::hex(0x8D5817), 1.0),
                ],
            );

            // 左右包边铜带（古典横锁结构特征）。
            let cap_w = w * 0.088;
            let cap_stops = [
                ColorStop::new(Color::hex(0xBA862E), 0.0),
                ColorStop::new(Color::hex(0x7F4E14), 1.0),
            ];
            p.fill_gradient(
                Rect::new(bx, by, cap_w, bh),
                br,
                GradientShape::Linear(180.0),
                &cap_stops,
            );
            p.fill_gradient(
                Rect::new(bx + bw - cap_w, by, cap_w, bh),
                br,
                GradientShape::Linear(180.0),
                &cap_stops,
            );
            // 包边接缝暗线与亮线。
            let line_w = (w * 0.014).max(0.6);
            for sx in [bx + cap_w, bx + bw - cap_w] {
                p.line((sx, by + h * 0.015), (sx, by + bh - h * 0.015), line_w, Color::hex(0x52310B));
            }
            // 包边铜钉（上下成对，仅在尺寸够大时清晰点缀）。
            let rivet_r = (w * 0.016).max(0.6);
            for rx_c in [bx + cap_w * 0.5, bx + bw - cap_w * 0.5] {
                for ry_c in [by + bh * 0.24, by + bh * 0.76] {
                    p.circle((rx_c, ry_c), rivet_r, rivet_r * 2.0, Color::hex(0xF6DC93).alpha(0.9));
                }
            }

            // 锁身顶棱高光。
            p.line(
                (bx + cap_w + w * 0.01, by + h * 0.022),
                (bx + bw - cap_w - w * 0.01, by + h * 0.022),
                (w * 0.020).max(0.65),
                Color::hex(0xFFF3C8).alpha(0.8),
            );

            // 6. 中央如意匾额饰面（浅浮雕亮金面板）。
            let px = w * 0.295;
            let py = by + h * 0.045;
            let pw = w * 0.41;
            let ph = bh - h * 0.09;
            p.rounded(
                Rect::new(px - line_w, py - line_w, pw + line_w * 2.0, ph + line_w * 2.0),
                w * 0.042,
                Color::hex(0x6E4312).alpha(0.75),
            );
            p.fill_gradient(
                Rect::new(px, py, pw, ph),
                w * 0.036,
                GradientShape::Linear(175.0),
                &[
                    ColorStop::new(Color::hex(0xF8E2A1), 0.0),
                    ColorStop::new(Color::hex(0xE2B555), 0.55),
                    ColorStop::new(Color::hex(0xBF8629), 1.0),
                ],
            );

            // 如意四角菱形小纹样（仅在 ≥40px 时凸显精致感，32px 仍清爽不糊）。
            if w >= 40.0 {
                let mut diamond = Path::new();
                let d = w * 0.019;
                for (dx, dy) in [
                    (px + w * 0.048, py + h * 0.045),
                    (px + pw - w * 0.048, py + h * 0.045),
                    (px + w * 0.048, py + ph - h * 0.045),
                    (px + pw - w * 0.048, py + ph - h * 0.045),
                ] {
                    diamond
                        .move_to(dx, dy - d)
                        .line_to(dx + d, dy)
                        .line_to(dx, dy + d)
                        .line_to(dx - d, dy)
                        .close();
                }
                p.fill_path(&diamond, FillRule::NonZero, Color::hex(0x8D5A18).alpha(0.55));
            }

            // 7. 中式「丁/祥云」竖锁孔（深漆褐，极高对比）。
            let hole_col = Color::hex(0x221307);
            let bar_w = w * 0.145;
            let bar_h = h * 0.042;
            let stem_w = w * 0.056;
            let stem_h = h * 0.145;
            let bar_x = w * 0.5 - bar_w * 0.5;
            let bar_y = py + ph * 0.23;
            p.rounded(Rect::new(bar_x, bar_y, bar_w, bar_h), bar_h * 0.45, hole_col);
            p.rounded(
                Rect::new(w * 0.5 - stem_w * 0.5, bar_y + bar_h * 0.35, stem_w, stem_h),
                stem_w * 0.42,
                hole_col,
            );
            // 锁孔下沿细微反光（凹槽立体感）。
            p.line(
                (bar_x + bar_w * 0.15, bar_y + bar_h + line_w * 0.9),
                (bar_x + bar_w * 0.85, bar_y + bar_h + line_w * 0.9),
                line_w * 0.8,
                Color::hex(0xFFF1C1).alpha(0.45),
            );
        });
}

/// 相对时间格式化（`just now` / `N 分钟前` / `N 小时前` / `N 天前` / 日期）。
pub fn fmt_rel_time(at: chrono::DateTime<chrono::Utc>) -> String {
    let now = chrono::Utc::now();
    let secs = (now - at).num_seconds().max(0);
    if crate::i18n::is_en() {
        return match secs {
            0..=59 => "Just now".to_owned(),
            60..=3599 => format!("{}m ago", secs / 60),
            3600..=86_399 => format!("{}h ago", secs / 3600),
            86_400..=2_591_999 => format!("{}d ago", secs / 86_400),
            _ => at.format("%Y-%m-%d").to_string(),
        };
    }
    match secs {
        0..=59 => "刚刚".to_owned(),
        60..=3599 => format!("{} 分钟前", secs / 60),
        3600..=86_399 => format!("{} 小时前", secs / 3600),
        86_400..=2_591_999 => format!("{} 天前", secs / 86_400),
        _ => at.format("%Y-%m-%d").to_string(),
    }
}

/// 字节数人性化（`1.2 MB`）。
pub fn fmt_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * KB;
    const GB: u64 = MB * KB;
    match bytes {
        0..=1023 => format!("{bytes} B"),
        KB..MB => format!("{:.1} KB", bytes as f64 / KB as f64),
        MB..GB => format!("{:.1} MB", bytes as f64 / MB as f64),
        _ => format!("{:.1} GB", bytes as f64 / GB as f64),
    }
}

/// 熵值展示（`86.4 位 · 极佳`）。
pub fn fmt_entropy(bits: f64) -> String {
    let (label, _) = keyvault_core::generator::entropy_label(bits);
    if crate::i18n::is_en() {
        format!("{bits:.1} bits · {}", crate::i18n::tr(label))
    } else {
        format!("{bits:.1} 位 · {label}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amoled_only_affects_dark_theme() {
        let dark_amoled = build_theme_ext(true, 0x3B63D6, false, true);
        let dark_regular = build_theme(true, 0x3B63D6, false);
        let light_amoled = build_theme_ext(false, 0x3B63D6, false, true);
        let light_regular = build_theme(false, 0x3B63D6, false);

        assert_eq!(dark_amoled.background, Color::hex(0x000000));
        assert_eq!(dark_amoled.surface, Color::hex(0x09090C));
        assert_eq!(dark_amoled.muted, Color::hex(0x121218));
        assert_eq!(dark_amoled.border, Color::hex(0x262632));
        assert_eq!(dark_amoled.border_strong, Color::hex(0x3D3D4E));
        assert_eq!(dark_amoled.foreground, Color::hex(0xF1F5F9));
        assert_eq!(dark_amoled.muted_foreground, Color::hex(0x94A3B8));
        assert_ne!(dark_amoled.background, dark_regular.background);
        assert_eq!(dark_amoled.success, dark_regular.success);
        assert_eq!(dark_amoled.warning, dark_regular.warning);
        assert_eq!(dark_amoled.danger, dark_regular.danger);
        assert_ne!(light_amoled.background, Color::hex(0x000000));
        assert_eq!(light_amoled.background, light_regular.background);
    }

    #[test]
    fn font_set_registers_three_distinct_stacks() {
        let fonts = build_font_set();
        assert_eq!(fonts.stacks.len(), 3);
        let sans = app_font_kind("sans");
        let serif = app_font_kind("serif");
        let mono = app_font_kind("mono");
        assert_eq!(app_font_kind("system"), FontKind::Ui);
        assert_eq!(app_font_kind("unknown"), FontKind::Ui);
        assert_eq!(sans, FontKind::Custom(0));
        assert_eq!(serif, FontKind::Custom(1));
        assert_eq!(mono, FontKind::Custom(2));
        assert!(fonts.stacks[2].monospaced);
        assert!(!fonts.stacks[0].monospaced);
        assert!(!fonts.stacks[1].monospaced);
    }
}

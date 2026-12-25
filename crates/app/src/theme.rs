//! Design System Tokens 与通用复合组件。
//!
//! 三层表面（`background` / `surface` / `muted`）+ 六套强调色种子 + 统一几何节奏
//! （圆角 / 控件高度 / 行高），以及全站通用的卡片、页头、KPI 指标卡、空状态、
//! 分割线与品牌图标（纯 CPU `ui.canvas` 矢量绘制）。

use cpui::{Align, Color, IconName, Style, Theme, Tone, Ui};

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
    let accent = Color::hex(seed_rgb);
    let mut base = if dark {
        Theme {
            background: Color::hex(0x0E1117),
            surface: Color::hex(0x161B24),
            muted: Color::hex(0x1E2532),
            // 暗色边框（Wave 5.6 对比度修正）：输入框静止边框取 `border`
            // （field_frame：hover 混向 border_strong、focus 混向 accent），
            // 旧值 0x283142 / 0x3B475E 相对 surface 0x161B24 每通道仅差
            // 18~29（发灰、辨识度不足）——加深为 0x364254 / 0x4A5874
            // （亮度 48→65 / 70→88，与背景差约 38 / 55），肉眼可辨且仍低于
            // 主流暗色库（zinc-600 ≈ 82）的亮度，低对比美学保持。
            border: Color::hex(0x364254),
            border_strong: Color::hex(0x4A5874),
            foreground: Color::hex(0xE8ECF4),
            muted_foreground: Color::hex(0x94A3B8),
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

/// 纯 CPU Canvas 矢量品牌图标：盾牌 + 钥匙孔（零外部 SVG 依赖）。
pub fn brand_logo(ui: &mut Ui<'_>, size: f32) {
    ui.canvas(cpui::Sizing::Fixed(size), cpui::Sizing::Fixed(size))
        .paint(|p| {
            let (w, h) = p.size();
            let accent = p.theme().accent;
            let accent_fg = p.theme().accent_foreground;
            // 盾牌主体：圆角矩形 + 顶部内收（用大圆角近似）。
            p.rounded(cpui::Rect::new(0.0, 0.0, w, h), w * 0.28, accent);
            // 钥匙孔：上方圆 + 下方竖条，前景色。
            let circle_cx = w * 0.5;
            let circle_cy = h * 0.42;
            let r = w * 0.13;
            p.circle((circle_cx, circle_cy), r, r * 2.0, accent_fg);
            let stem_w = r * 1.3;
            p.rounded(
                cpui::Rect::new(
                    circle_cx - stem_w / 2.0,
                    circle_cy + r * 0.55,
                    stem_w,
                    h * 0.30,
                ),
                stem_w * 0.4,
                accent_fg,
            );
        });
}

/// 相对时间格式化（`just now` / `N 分钟前` / `N 小时前` / `N 天前` / 日期）。
pub fn fmt_rel_time(at: chrono::DateTime<chrono::Utc>) -> String {
    let now = chrono::Utc::now();
    let secs = (now - at).num_seconds().max(0);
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
    format!("{bits:.1} 位 · {label}")
}
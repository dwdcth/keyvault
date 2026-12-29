//! 显示与隐私外观配置（`[display]` 段，Wave 10.5）。
//!
//! 独立子模块保持 `config.rs` 不超过 800 行；所有字段均带 `#[serde(default)]`
//! 保证旧 `config.toml` 无缝向后兼容。缩放以整数百分比存储（`Eq` + TOML 清晰）。

use serde::{Deserialize, Serialize};

/// 缩放百分比下限（85%）。
pub const ZOOM_MIN_PCT: u16 = 85;
/// 缩放百分比上限（140%）。
pub const ZOOM_MAX_PCT: u16 = 140;

const fn default_pct_100() -> u16 {
    100
}

/// 把任意百分比钳制到安全范围（`0` 视为未设置回退 `100`）。
pub const fn clamp_zoom_pct(pct: u16) -> u16 {
    if pct == 0 {
        100
    } else if pct < ZOOM_MIN_PCT {
        ZOOM_MIN_PCT
    } else if pct > ZOOM_MAX_PCT {
        ZOOM_MAX_PCT
    } else {
        pct
    }
}

fn default_font_family() -> String {
    "system".to_owned()
}

/// 显示与图标隐私配置（`[display]` 段）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DisplayConfig {
    /// 深色模式下启用 AMOLED 纯黑背景（`#000000`）。
    pub amoled: bool,
    /// 全局界面缩放百分比（`85..=140`，默认 `100`）。
    #[serde(default = "default_pct_100")]
    pub ui_zoom_pct: u16,
    /// 全局字号缩放百分比（`85..=140`，默认 `100`）。
    #[serde(default = "default_pct_100")]
    pub text_scale_pct: u16,
    /// 是否联网拉取网站图标 Favicon（**默认关闭**，防止暴露已保存域名列表）。
    pub favicon_enabled: bool,
    /// 界面字体族（`"system"` / `"sans"` / `"serif"` / `"mono"`）。
    #[serde(default = "default_font_family")]
    pub font_family: String,
}

impl Default for DisplayConfig {
    fn default() -> Self {
        Self {
            amoled: false,
            ui_zoom_pct: 100,
            text_scale_pct: 100,
            favicon_enabled: false,
            font_family: default_font_family(),
        }
    }
}

impl DisplayConfig {
    /// 返回钳制后的界面缩放系数（`0.85..=1.40`）。
    pub fn ui_zoom_factor(&self) -> f32 {
        f32::from(clamp_zoom_pct(self.ui_zoom_pct)) / 100.0
    }

    /// 返回钳制后的字号缩放系数（`0.85..=1.40`）。
    pub fn text_scale_factor(&self) -> f32 {
        f32::from(clamp_zoom_pct(self.text_scale_pct)) / 100.0
    }
}

//! Wave 8 Track C 视觉验收补拍（离屏 PNG）。
//!
//! `main.rs` 已声明 `#[cfg(test)] mod visual_wave8_track_c;`。
//! 渲染 / 存盘断言与 `visual_tests.rs` 同一契约：`cpui::Offscreen`
//! 渲染两帧稳定 → `target/visual-review/` PNG 落盘，去重颜色数 > 15
//! 防空白帧。复用 `visual_tests::{make_demo_app, render_case_png, save_png}`。
//!
//! 用例（spec 验收点名）：settings_light / settings_dark（新分段子导航 +
//! 「常规」子页）、vault_light / vault_dark（1280 宽 → ≥1100px 主从分栏）、
//! lock_light（锁定页回归，不改行为仅留档）。

use std::path::Path;

use cpui::{Context, Offscreen};

use crate::app::Tab;

/// 补拍入口：五张 PNG → target/visual-review/。
#[test]
fn export_wave8_track_c_screenshots() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/visual-review");
    std::fs::create_dir_all(&out).expect("创建 visual-review 目录失败");

    // ===== 设置页 × 明暗（默认「常规」子页：分段子导航 + 外观 / 热键 / 工具）=====
    for dark in [false, true] {
        let mut app = crate::visual_tests::make_demo_app(Tab::Settings, dark);
        let file = out.join(format!("settings_{}.png", if dark { "dark" } else { "light" }));
        crate::visual_tests::render_case_png(&mut app, &file, dark);
    }

    // ===== 密码库页 × 明暗（1440 宽视口：内容区 1440-218(侧栏)-48(边距)
    // ≈ 1174 ≥ 1100 → 表格 + 详情左右分栏生效；1280 视口内容区不足 1100，
    // 分栏按设计不触发）=====
    for dark in [false, true] {
        let mut app = crate::visual_tests::make_demo_app(Tab::Vault, dark);
        let file = out.join(format!("vault_{}.png", if dark { "dark" } else { "light" }));
        let mut target = Offscreen::new(1440.0, 800.0, 1.0)
            .expect("离屏目标创建失败（需含 CJK 字体）");
        let mut ctx = Context::new(crate::theme::build_theme(
            dark,
            app.set_accent,
            app.set_compact,
        ));
        let _ = ctx.frame(&mut target, &mut app);
        let _ = ctx.frame(&mut target, &mut app);
        crate::visual_tests::save_png(target.snapshot(), &file);
        assert!(file.is_file());
    }

    // ===== 锁定页（浅色；回归留档）=====
    {
        let mut app = crate::visual_tests::make_demo_app(Tab::Vault, false);
        app.locked = true;
        let file = out.join("lock_light.png");
        let mut target = Offscreen::new(1280.0, 800.0, 1.0)
            .expect("离屏目标创建失败（需含 CJK 字体）");
        let mut ctx = Context::new(crate::theme::build_theme(
            false,
            app.set_accent,
            app.set_compact,
        ));
        let _ = ctx.frame(&mut target, &mut app);
        let _ = ctx.frame(&mut target, &mut app);
        crate::visual_tests::save_png(target.snapshot(), &file);
        assert!(file.is_file());
    }
}

//! Wave 8 Track B 视觉验收补拍（离屏 PNG）。
//!
//! `main.rs` 已声明 `#[cfg(test)] mod visual_wave8_track_b;`。
//! 渲染 / 存盘断言与 `visual_tests.rs` 同一契约：`cpui::Offscreen`
//! 渲染两帧稳定 → `target/visual-review/` PNG 落盘，去重颜色数 > 15
//! 防空白帧。复用 `visual_tests::{make_demo_app, render_case_png, save_png}`。
//!
//! 覆盖 Track B 改动面：锁定页（demo 按钮仅 first_run 显示后的常态锁定
//! 页）、首次创建页（含强度条 + 演示入口）、SSH 密钥编辑弹窗（私钥
//! textarea 化 + 按 kind_tag 裁剪基础字段后的形态）。

use std::path::Path;

use cpui::{Context, Offscreen};

use crate::app::{KeyVaultApp, Tab};
use crate::visual_tests::{make_demo_app, save_png};

/// 输出目录（与 `visual_tests.rs` 同一 target/visual-review/）。
fn out_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/visual-review")
}

/// 锁定页补拍（Wave 8 后：解锁卡片无「载入演示数据」按钮）。
#[test]
fn wave8b_lock_page_without_demo_button() {
    let out = out_dir();
    std::fs::create_dir_all(&out).expect("创建 visual-review 目录失败");
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        app.locked = true;
        app.first_run = false;
        let name = if dark { "wave8b_lock_dark.png" } else { "wave8b_lock_light.png" };
        crate::visual_tests::render_case_png(&mut app, &out.join(name), dark);
    }
}

/// 首次创建页补拍（demo 按钮仅在 first_run 显示 + zxcvbn 强度条 + 确认密码）。
#[test]
fn wave8b_first_run_create_page() {
    let out = out_dir();
    std::fs::create_dir_all(&out).expect("创建 visual-review 目录失败");
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        app.locked = true;
        app.first_run = true;
        // 输入密码让强度条呈现非空形态（zxcvbn 结果缓存于 ui.local，帧内计算）。
        app.lock_password = "Zx9!qL0#mK4@wT2$".to_owned();
        let name = if dark { "wave8b_first_run_dark.png" } else { "wave8b_first_run_light.png" };
        crate::visual_tests::render_case_png(&mut app, &out.join(name), dark);
    }
}

/// SSH 密钥编辑弹窗补拍（私钥 textarea 多行形态 + 裁剪后的基础字段）。
#[test]
fn wave8b_modal_edit_ssh_textarea() {
    let out = out_dir();
    std::fs::create_dir_all(&out).expect("创建 visual-review 目录失败");
    for dark in [false, true] {
        let mut app = make_demo_app(Tab::Vault, dark);
        let ssh_id = app
            .vault
            .as_ref()
            .and_then(|v| {
                v.items
                    .iter()
                    .find(|i| {
                        matches!(i.kind, keyvault_core::model::ItemKind::SshKey(_))
                    })
                    .map(|i| i.id.clone())
            })
            .expect("演示库应含 SSH 条目");
        app.open_edit(Some(&ssh_id));
        let name = if dark { "wave8b_edit_ssh_dark.png" } else { "wave8b_edit_ssh_light.png" };
        let mut target = Offscreen::new(1280.0, 800.0, 1.0)
            .expect("离屏目标创建失败（需含 CJK 字体）");
        let mut ctx = Context::new(crate::theme::build_theme(
            dark,
            app.set_accent,
            app.set_compact,
        ));
        // 首帧消费 modal_edit_open 触发器；等 500ms 跳过淡入半透明帧。
        let _ = ctx.frame(&mut target, &mut app);
        std::thread::sleep(std::time::Duration::from_millis(500));
        let _ = ctx.frame(&mut target, &mut app);
        let _ = ctx.frame(&mut target, &mut app);
        save_png(target.snapshot(), &out.join(name));
    }
}

/// 账户删除确认弹窗补拍（Wave 8 新增危险操作确认形态）。
#[test]
fn wave8b_modal_confirm_delete_account() {
    let out = out_dir();
    std::fs::create_dir_all(&out).expect("创建 visual-review 目录失败");
    let mut app: KeyVaultApp = make_demo_app(Tab::Accounts, false);
    let account_id = app
        .vault
        .as_ref()
        .and_then(|v| v.accounts.first().map(|a| a.id.clone()))
        .expect("演示库应有账户");
    app.modal_confirm_delete_account = Some(account_id);
    let mut target = Offscreen::new(1280.0, 800.0, 1.0)
        .expect("离屏目标创建失败（需含 CJK 字体）");
    let mut ctx = Context::new(crate::theme::build_theme(
        false,
        app.set_accent,
        app.set_compact,
    ));
    let _ = ctx.frame(&mut target, &mut app);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let _ = ctx.frame(&mut target, &mut app);
    let _ = ctx.frame(&mut target, &mut app);
    save_png(target.snapshot(), &out.join("wave8b_confirm_delete_account.png"));
}

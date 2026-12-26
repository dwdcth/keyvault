//! 生成器「用户名」页签的选项卡（Wave 10 P1-15 / P2-7）：模式 segmented
//! （词组 / 随机字符 / 邮箱前缀）+ 分模式控件。
//!
//! 选项经 `generator_state` 的会话内存静态槽跨帧承载（`regenerate` 无
//! `ui` 参数）；改动置 `dirty` 由调用方统一重新生成 + 持久化密码类参数。

use cpui::Ui;

use crate::generator_state::{UsernameMode, set_username_opts, username_opts};
use crate::theme::card_style;

/// 用户名选项卡（P1-15 / P2-7）：模式 segmented + 分模式控件。
///
/// 改动写回 `generator_state` 的会话内存静态槽并触发重新生成（经 `dirty`）。
pub(super) fn render_options(ui: &mut Ui<'_>, dirty: &mut bool) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut opts = username_opts();
    let mut mode = opts.mode;

    ui.container(card).children(|ui| {
        ui.heading("用户名选项");

        // 模式切换（三态 segmented）。
        let changed = ui.segmented(&mut mode).children(|group| {
            group.item(UsernameMode::Words, "词组");
            group.item(UsernameMode::RandomChars, "随机字符");
            group.item(UsernameMode::EmailAlias, "邮箱前缀");
        });
        if changed {
            opts.mode = mode;
            *dirty = true;
        }

        match mode {
            UsernameMode::Words => {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text("词数").text_sm().muted().w(72);
                    if ui.slider(&mut opts.words, 1..=8).w(160).changed() {
                        *dirty = true;
                    }
                    ui.text("数字后缀").text_sm().muted();
                    if ui.slider(&mut opts.digits, 0..=4).w(110).changed() {
                        *dirty = true;
                    }
                });
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text("分隔符").text_sm().muted().w(72);
                    let mut sep = opts.sep.clone();
                    let sep_opts: Vec<(String, &str)> = [
                        ("-".to_owned(), "连字符 -"),
                        (".".to_owned(), "句点 ."),
                        ("_".to_owned(), "下划线 _"),
                    ]
                    .into_iter()
                    .collect();
                    if ui.select(&mut sep, &sep_opts).w(150).changed() {
                        opts.sep = sep;
                        *dirty = true;
                    }
                });
            }
            UsernameMode::RandomChars => {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text("长度").text_sm().muted().w(72);
                    if ui.slider(&mut opts.length, 4..=32).w(160).changed() {
                        *dirty = true;
                    }
                    if ui.checkbox(&mut opts.upper, "含大写").changed() {
                        *dirty = true;
                    }
                    if ui.checkbox(&mut opts.use_digits, "含数字").changed() {
                        *dirty = true;
                    }
                });
            }
            UsernameMode::EmailAlias => {
                ui.text(
                    "plus-addressing：基础邮箱 + 标记 → user+tag@domain；\
                     catch-all：随机前缀 @ 自有域名。",
                )
                .text_sm()
                .muted();
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text("域名").text_sm().muted().w(72);
                    ui.text_input(&mut opts.domain)
                        .placeholder("example.com")
                        .w_fill();
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if opts.catch_all {
                        ui.text("模式").text_sm().muted().w(72);
                        ui.text("catch-all：随机前缀（无需本地部 / 标记）")
                            .text_sm()
                            .muted();
                    } else {
                        ui.text("本地部").text_sm().muted().w(72);
                        ui.text_input(&mut opts.local)
                            .placeholder("user（@ 前部分）")
                            .w_fill();
                        ui.text("标记").text_sm().muted();
                        ui.text_input(&mut opts.tag)
                            .placeholder("shop")
                            .w_fill();
                    }
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if ui
                        .checkbox(&mut opts.catch_all, "catch-all 模式（自有域名）")
                        .changed()
                    {
                        *dirty = true;
                    }
                });
            }
        }
    });

    set_username_opts(opts);
}

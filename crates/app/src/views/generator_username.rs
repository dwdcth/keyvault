//! 生成器「用户名」页签的选项卡（Wave 10 P1-15 / P2-7）：模式 segmented
//! （词组 / 随机字符 / 邮箱前缀）+ 分模式控件。
//!
//! 选项经 `generator_state` 的会话内存静态槽跨帧承载（`regenerate` 无
//! `ui` 参数）；改动置 `dirty` 由调用方统一重新生成 + 持久化密码类参数。

use cpui::Ui;

use crate::generator_state::{UsernameMode, set_username_opts, username_opts};
use crate::i18n::tr;
use crate::theme::card_style;

/// 用户名选项卡（P1-15 / P2-7）：模式 segmented + 分模式控件。
///
/// 改动写回 `generator_state` 的会话内存静态槽并触发重新生成（经 `dirty`）。
pub(super) fn render_options(ui: &mut Ui<'_>, dirty: &mut bool) {
    let t = ui.theme();
    let card = card_style(&t);
    let mut opts = username_opts();
    let prev = opts.clone();
    let mut mode = opts.mode;

    ui.container(card).children(|ui| {
        ui.heading(tr("用户名选项"));

        // 模式切换（三态 segmented）。
        let changed = ui.segmented(&mut mode).children(|group| {
            group.item(UsernameMode::Words, tr("词组"));
            group.item(UsernameMode::RandomChars, tr("随机字符"));
            group.item(UsernameMode::EmailAlias, tr("邮箱前缀"));
        });
        if changed {
            opts.mode = mode;
        }

        match mode {
            UsernameMode::Words => {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text(tr("词数")).text_sm().muted().w(72);
                    let _ = ui.slider(&mut opts.words, 1..=8).w(160).value_tooltip();
                    ui.text(tr("数字后缀")).text_sm().muted();
                    let _ = ui.slider(&mut opts.digits, 0..=4).w(110).value_tooltip();
                });
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text(tr("分隔符")).text_sm().muted().w(72);
                    let mut sep = opts.sep.clone();
                    let sep_opts: Vec<(String, &str)> = [
                        ("-".to_owned(), tr("连字符 -")),
                        (".".to_owned(), tr("句点 .")),
                        ("_".to_owned(), tr("下划线 _")),
                    ]
                    .into_iter()
                    .collect();
                    if ui.select(&mut sep, &sep_opts).w(150).changed() {
                        opts.sep = sep;
                    }
                });
            }
            UsernameMode::RandomChars => {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.text(tr("长度")).text_sm().muted().w(72);
                    let _ = ui.slider(&mut opts.length, 4..=32).w(160).value_tooltip();
                    let _ = ui.checkbox(&mut opts.upper, tr("含大写"));
                    let _ = ui.checkbox(&mut opts.use_digits, tr("含数字"));
                });
            }
            UsernameMode::EmailAlias => {
                let hint = if opts.subdomain {
                    tr("子域寻址：user@sub.domain（标签自动清洗为小写字母/数字/连字符；留空随机）。")
                } else {
                    tr("plus-addressing：user+tag@domain；catch-all：随机前缀 @ 自有域名。")
                };
                ui.text(hint).text_sm().muted();
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(tr("域名")).text_sm().muted().w(72);
                    ui.text_input(&mut opts.domain)
                        .placeholder("example.com")
                        .w_fill();
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if opts.subdomain {
                        ui.text(tr("本地部")).text_sm().muted().w(72);
                        ui.text_input(&mut opts.local)
                            .placeholder(tr("可选，留空随机"))
                            .w_fill();
                        ui.text(tr("子域标签")).text_sm().muted();
                        ui.text_input(&mut opts.tag)
                            .placeholder(tr("可选，留空随机"))
                            .w_fill();
                    } else if opts.catch_all {
                        ui.text(tr("模式")).text_sm().muted().w(72);
                        ui.text(tr("catch-all：随机前缀（无需本地部 / 标记）"))
                            .text_sm()
                            .muted();
                    } else {
                        ui.text(tr("本地部")).text_sm().muted().w(72);
                        ui.text_input(&mut opts.local)
                            .placeholder(tr("user（@ 前部分）"))
                            .w_fill();
                        ui.text(tr("标记")).text_sm().muted();
                        ui.text_input(&mut opts.tag)
                            .placeholder("shop")
                            .w_fill();
                    }
                });
                ui.flow().gap(12).children(|ui| {
                    if ui
                        .checkbox(&mut opts.catch_all, tr("catch-all 模式（自有域名）"))
                        .changed()
                        && opts.catch_all
                    {
                        opts.subdomain = false;
                    }
                    if ui
                        .checkbox(&mut opts.subdomain, tr("子域寻址模式（user@sub.domain）"))
                        .changed()
                        && opts.subdomain
                    {
                        opts.catch_all = false;
                    }
                });
            }
        }
    });

    if opts != prev {
        *dirty = true;
    }
    set_username_opts(opts);
}

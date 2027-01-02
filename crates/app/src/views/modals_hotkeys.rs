//! 快捷键速查弹窗（key = `"hotkey_help"`）：按「全局系统热键 / 窗口导航 /
//! 密码库列表 / 快速搜索面板」四组以键帽徽章清晰展示。

use cpui::{Style, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::tr;
use crate::platform;
use crate::views::keyboard::{close_window_key_hint, key_hint, shift_key_hint};

/// 快捷键速查弹窗（每帧无条件声明）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let mut close_clicked = false;
    ui.dialog("hotkey_help").title(tr("快捷键速查")).children(|ui| {
        ui.scroll().w_fill().h(440.0).scrollbar_gutter().pr(10).gap(8).children(|ui| {
            section_title(ui, tr("全局系统热键"));
        let show_disp = platform::shortcut_display(&app.cfg.hotkeys.show_app);
        let search_disp = platform::shortcut_display(&app.cfg.hotkeys.quick_search);
        let autotype_disp = platform::shortcut_display(&app.cfg.auto_type_hotkey);
        system_row(ui, tr("唤出主窗"), &show_disp, app.hotkey_show.is_some());
        system_row(ui, tr("快速搜索"), &search_disp, app.hotkey_search.is_some());
        system_row(ui, "Auto-Type", &autotype_disp, app.hotkey_autotype.is_some());

        ui.separator();
        section_title(ui, tr("窗口与全局导航"));
        let kh_nav = key_hint("1–7");
        let kh_k = key_hint("K");
        let kh_n = key_hint("N");
        let kh_l = key_hint("L");
        let kh_s = key_hint("S");
        let kh_r = key_hint("R");
        let sh_gen_c = shift_key_hint("C");
        let kh_help = format!("{} / ?", key_hint("/"));
        cheat_row(ui, &kh_nav, tr("切换侧栏页签（密码库 → 设置）"));
        cheat_row(ui, &kh_k, tr("打开快速搜索悬浮面板"));
        cheat_row(ui, &kh_n, tr("新建条目 / 账户 / 发送 / 重新生成"));
        cheat_row(ui, &kh_s, tr("保存设置或提交编辑弹窗"));
        cheat_row(ui, &kh_r, tr("重新生成结果 / 重新安全体检"));
        cheat_row(ui, &sh_gen_c, tr("复制当前生成结果（生成器页）"));
        cheat_row(ui, &kh_l, tr("立即锁定保险库"));
        cheat_row(ui, close_window_key_hint(), tr("关闭窗口（按设置最小化到托盘或退出）"));
        cheat_row(ui, &kh_help, tr("打开本快捷键速查"));

        ui.separator();
        section_title(ui, tr("密码库列表"));
        let kh_f = format!("{} / /", key_hint("F"));
        let kh_e = format!("Enter / {}", key_hint("E"));
        let sh_c = shift_key_hint("C");
        let sh_u = shift_key_hint("U");
        let sh_t = shift_key_hint("T");
        let kh_o = key_hint("O");
        let kh_d = key_hint("D");
        cheat_row(ui, &kh_f, tr("聚焦页内搜索框"));
        cheat_row(ui, "Tab", tr("在搜索框内采纳高亮过滤补全（↑/↓ 切换）"));
        cheat_row(ui, tr("↑ / ↓ 或 j / k"), tr("上下选中条目（支持自动跨页）"));
        cheat_row(ui, "[ / ] · PgUp / PgDn", tr("切换上一页 / 下一页"));
        cheat_row(ui, &kh_e, tr("编辑当前选中条目"));
        cheat_row(ui, tr("双击条目行"), tr("直接编辑该条目"));
        cheat_row(ui, &sh_c, tr("复制密码（开启重验时会先验证）"));
        cheat_row(ui, &sh_u, tr("复制用户名"));
        cheat_row(ui, &sh_t, tr("复制动态验证码（TOTP）"));
        cheat_row(ui, &kh_o, tr("在默认浏览器中打开网址"));
        cheat_row(ui, &kh_d, tr("复制为新条目草稿"));
        let kh_z = key_hint("Z");
        let kh_rz = shift_key_hint("Z");
        cheat_row(ui, &kh_z, tr("撤销最近一次条目操作"));
        cheat_row(ui, &kh_rz, tr("重做已撤销的条目操作"));
        cheat_row(ui, "Delete", tr("移入回收站或确认彻底删除"));
        cheat_row(ui, "Esc", tr("清空搜索 / 清空多选 / 关闭详情"));

        ui.separator();
        section_title(ui, tr("快速搜索面板"));
        let qs_auto = key_hint("Enter");
        let qs_t = key_hint("T");
        let qs_o = key_hint("O");
        let qs_e = key_hint("E");
        cheat_row(ui, "↑ / ↓", tr("在常用或匹配结果中移动"));
        cheat_row(ui, "Enter", tr("复制主字段（Auto-Type 模式下自动输入）"));
        cheat_row(ui, "Shift+Enter", tr("复制用户名"));
        cheat_row(ui, &qs_auto, tr("触发自动输入（Auto-Type）"));
        cheat_row(ui, &qs_t, tr("复制动态验证码（TOTP）"));
        cheat_row(ui, &qs_o, tr("打开条目网址"));
        cheat_row(ui, &qs_e, tr("编辑条目"));
        cheat_row(ui, "Esc", tr("关闭面板"));
        });

        ui.separator();
        ui.row().w_fill().gap(8).items_center().justify_between().children(|ui| {
            ui.text(tr("Wayland Portal 系统热键需安装 desktop 文件并完成授权。"))
                .text_sm()
                .muted()
                .truncate()
                .w_fill();
            if ui.button(tr("关闭")).outline().small().clicked() {
                close_clicked = true;
            }
        });
    });
    if close_clicked {
        ui.close_dialog("hotkey_help");
    }
}

fn section_title(ui: &mut Ui<'_>, title: &str) {
    ui.text(title).text_sm().font_semibold();
}

fn keycap(ui: &mut Ui<'_>, keys: &str) {
    let t = ui.theme();
    let (bg, border, radius) = (t.muted, t.border, t.radius_sm);
    ui.container(Style::row().px(6).py(2).bg(bg).border(1, border).rounded(radius))
        .children(|ui| {
            ui.text(keys).text_size(11).mono().font_semibold();
        });
}

fn system_row(ui: &mut Ui<'_>, label: &str, display: &str, registered: bool) {
    let shown = if display.trim().is_empty() {
        tr("未设置")
    } else {
        display
    };
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(96).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            keycap(ui, shown);
            if registered {
                ui.badge(tr("已注册")).success();
            } else {
                ui.badge(tr("未注册")).warning();
            }
        });
    });
}

fn cheat_row(ui: &mut Ui<'_>, keys: &str, desc: &str) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.container(Style::row().w(162).items_center()).children(|ui| {
            keycap(ui, keys);
        });
        ui.text(desc).text_sm().muted().w_fill();
    });
}

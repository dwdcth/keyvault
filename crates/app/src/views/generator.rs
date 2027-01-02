//! 生成器页：密码 / 助记词 / PIN / 用户名 / SSH 密钥 / 邮箱别名子页签。
//!
//! 结构：顶部 segmented 子页签（切换即重新生成）→ 结果卡（值 + 熵值 +
//! 复制 / 重新生成）→ 选项卡（改动当帧立即生效，经 `dirty` 延迟统一
//! 调 [`regenerate`]）→ 历史卡（倒序 8 条 + 立即清空）。
//!
//! SSH 密钥不随页签切换自动重建，由选项卡内「生成密钥对」按钮显式生成
//!（算法下拉：Ed25519 / ECDSA-P256 / RSA-4096，见 core `generate_ssh_keypair`
//! 的 feature 边界注记）；私钥显隐状态用 `ui.local_mut("gen_reveal_priv")`
//! 每帧局部状态。
//!
//! Wave 10（P2-9）：参数持久化到 `cfg.generator_opts`——首帧懒载入
//! `app.gen_*` 字段（app.rs 构造器不在本 Track 归属），改动时回写 +
//! `save_cfg`。用户名选项不在冻结的 `GeneratorOpts` 形状内，经会话内存
//! 静态槽 [`USERNAME_OPTS`] 承载（单窗口应用，无跨进程共享问题）。

use cpui::{FileDialog, IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::i18n::{is_en, tr};
use crate::generator_state::{
    GenTab, active_wordlist_len, app_wordlists_dir, clear_vault_history,
    generate_passphrase_value, handle_wordlist_import, invalidate_wordlist_cache,
    load_opts_into_app, persist_generator_opts, push_history, sync_history_to_vault, username_opts,
};
use crate::theme::{card_style, fmt_entropy, fmt_rel_time};

/// 详情 / 字段行的固定标签列宽。
const LABEL_W: f32 = 84.0;
/// 自定义词表导入对话框 key（每帧顶部无条件轮询）。
const PICK_WORDLIST_KEY: &str = "pick_wordlist";

/// 急切加载全部生成器参数（由 `KeyVaultApp::new` 调用；转发邮箱非秘密
/// 字段在 `generator_relay::render` 首帧自 `app.cfg.generator_opts` 载入）。
pub fn init_from_cfg(app: &mut KeyVaultApp) {
    load_opts_into_app(app);
}

/// 生成器页渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // P2-10：每帧无条件轮询自定义词表文件选择结果（置于任何提前 return 之前）。
    if let Some(paths) = ui.file_dialog_result(PICK_WORDLIST_KEY)
        && let Some(path) = paths.first()
        && handle_wordlist_import(app, path)
        && app.gen_tab == GenTab::Passphrase
    {
        regenerate(app);
    }

    // 首帧兜底载入（若宿主尚未调用 `init_from_cfg`）。
    let loaded: bool = ui.local_mut("gen_opts_loaded", || false, |v| *v);
    if !loaded {
        load_opts_into_app(app);
        ui.local_mut("gen_opts_loaded", || false, |v| *v = true);
    }

    // 懒初始化：非 SSH / 邮箱别名页签首次进入先补一个结果。
    // 每个页签只自动尝试一次（`ui.local_mut` 局部标志）：若生成 Err（如
    // PIN 12 位且不重复这类不可行组合），结果保持为空，避免逐帧重试
    // 轰炸 Toast；改选项或点「重新生成」仍会立即重试。
    if app.gen_tab != GenTab::SshKey && app.gen_tab != GenTab::EmailRelay {
        let tab_idx: u8 = app.gen_tab as u8;
        let attempted: bool = ui.local_mut(("gen_auto_init", tab_idx), || false, |v| *v);
        if !attempted && app.gen_result.is_empty() {
            regenerate(app);
            ui.local_mut(("gen_auto_init", tab_idx), || false, |v| *v = true);
        }
    }

    // 子页签切换 → 按新页签立即重新生成（SSH / 邮箱别名页签不自动重建）。
    let changed = ui.segmented(&mut app.gen_tab).children(|group| {
        group.item(GenTab::Password, tr("密码"));
        group.item(GenTab::Passphrase, tr("助记词"));
        group.item(GenTab::Pin, "PIN");
        group.item(GenTab::Username, tr("用户名"));
        group.item(GenTab::SshKey, tr("SSH 密钥"));
        group.item(GenTab::EmailRelay, tr("邮箱别名"));
    });
    if changed && app.gen_tab != GenTab::EmailRelay && app.gen_tab != GenTab::SshKey {
        regenerate(app);
    }

    // ===== 邮箱别名页签：整体委托独立视图（Wave 4） =====
    if app.gen_tab == GenTab::EmailRelay {
        super::generator_relay::render(app, ui);
        return;
    }

    // ===== 结果卡 =====
    result_card(app, ui);

    // ===== 选项卡（改动收集到 dirty，退出闭包后统一重新生成 + 持久化） =====
    let mut dirty = false;
    match app.gen_tab {
        GenTab::Password => password_options(app, ui, &mut dirty),
        GenTab::Passphrase => passphrase_options(app, ui, &mut dirty),
        GenTab::Pin => pin_options(app, ui, &mut dirty),
        GenTab::Username => super::generator_username::render_options(ui, &mut dirty),
        GenTab::SshKey => ssh_options(app, ui),
        // 邮箱别名页签在 render 顶部已整体委托并 return，此 arm 仅为穷尽性。
        GenTab::EmailRelay => {}
    }
    if dirty {
        // P2-9：改动同步持久化（含用户名选项与 SSH 注释），并按新参数重新生成。
        persist_generator_opts(app, None);
        regenerate_inner(app, false);
    }

    // ===== 历史卡 =====
    history_card(app, ui);
}

/// 按当前页签重新生成结果并记入历史（壳层页头按钮共用入口）。
pub fn regenerate(app: &mut KeyVaultApp) {
    regenerate_inner(app, true);
}

/// `toast_on_incomplete_alias = false` 时，输入邮箱前缀字段尚未填齐不弹报错 Toast。
fn regenerate_inner(app: &mut KeyVaultApp, toast_on_incomplete_alias: bool) {
    let tab = app.gen_tab;
    match tab {
        GenTab::Password => match keyvault_core::generator::generate_password(&app.gen_pw_opts) {
            Ok(value) => {
                app.gen_result = value.clone();
                push_history(app, tab, value);
            }
            Err(e) => app.toast_err(tr("生成失败"), e.to_string()),
        },
        GenTab::Passphrase => {
            let value = generate_passphrase_value(app);
            app.gen_result = value.clone();
            push_history(app, tab, value);
        }
        GenTab::Pin => {
            match keyvault_core::generator::generate_pin(app.gen_pin_len, app.gen_pin_norepeats) {
                Ok(value) => {
                    app.gen_result = value.clone();
                    push_history(app, tab, value);
                }
                Err(e) => app.toast_err(tr("生成失败"), e.to_string()),
            }
        }
        GenTab::Username => {
            let scheme = username_opts().to_scheme();
            match keyvault_core::generator::generate_username(&scheme) {
                Ok(value) => {
                    app.gen_result = value.clone();
                    push_history(app, tab, value);
                }
                Err(e) => {
                    let is_alias = matches!(
                        scheme,
                        keyvault_core::generator::UsernameScheme::EmailAlias { .. }
                            | keyvault_core::generator::UsernameScheme::EmailSubdomain { .. }
                    );
                    if toast_on_incomplete_alias || !is_alias {
                        app.toast_err(tr("生成失败"), e.to_string());
                    }
                }
            }
        }
        GenTab::SshKey | GenTab::EmailRelay => {}
    }
}

/// 结果卡：标题 + 值 + 熵值 + 复制 / 重新生成（SSH 页签展示密钥对信息）。
fn result_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        // 标题行 + 右侧按钮组。
        let mut save_as_entry = false;
        let mut copy_result_click = false;
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.heading(tr("生成结果")).w_fill();
            match app.gen_tab {
                GenTab::Password | GenTab::Passphrase | GenTab::Pin | GenTab::Username => {
                    // 复制（快照到本地再派发，避免 receiver/参数双重借用）。
                    let value = app.gen_result.clone();
                    if ui
                        .button(tr("存为新条目"))
                        .outline()
                        .small()
                        .icon(IconName::Plus)
                        .tooltip(tr("带入此结果新建密码库条目"))
                        .disabled(value.is_empty())
                        .clicked()
                    {
                        save_as_entry = true;
                    }
                    if ui
                        .button("")
                        .outline()
                        .small()
                        .icon_only()
                        .icon(IconName::Copy)
                        .tooltip(tr("复制结果"))
                        .clicked()
                    {
                        app.copy_secret(&value, tr("生成结果"));
                    }
                    if ui
                        .button(tr("重新生成"))
                        .primary()
                        .small()
                        .icon(IconName::Refresh)
                        .clicked()
                    {
                        regenerate(app);
                    }
                }
                // SSH 由选项卡内按钮生成；邮箱别名走独立视图（render 已提前返回，
                // 此 arm 仅为穷尽性）。
                GenTab::SshKey | GenTab::EmailRelay => {}
            }
        });

        match app.gen_tab {
            GenTab::Password | GenTab::Passphrase | GenTab::Pin | GenTab::Username => {
                let value = app.gen_result.clone();
                let entropy_line = fmt_entropy(entropy_bits(app));
                let (box_bg, box_rad) = (t.muted, t.radius);
                let (_, resp) = ui
                    .container(Style::row().w_fill().px(12).py(10).bg(box_bg).rounded(box_rad))
                    .children_with_response(|ui| {
                        ui.text(&value).mono().text_size(16).w_fill().line_clamp(3);
                    });
                ui.tooltip(&resp, tr("点击复制结果"));
                if resp.clicked() && !value.is_empty() {
                    copy_result_click = true;
                }
                ui.text(&entropy_line).text_sm().muted();
            }
            GenTab::SshKey => ssh_result(app, ui),
            GenTab::EmailRelay => {}
        }
        if copy_result_click {
            let value = app.gen_result.clone();
            app.copy_secret(&value, tr("生成结果"));
        }
        if save_as_entry {
            let value = app.gen_result.clone();
            let tab = app.gen_tab;
            app.open_edit(None);
            app.edit_draft.kind_tag = keyvault_core::model::ItemKindTag::Login;
            if tab == GenTab::Username {
                app.edit_draft.username = value;
            } else {
                app.edit_draft.password = value.clone();
                app.edit_draft.password_confirm = value;
            }
            app.tab = crate::app::Tab::Vault;
        }
    });
}

/// 当前页签结果的熵值位数。
fn entropy_bits(app: &KeyVaultApp) -> f64 {
    match app.gen_tab {
        GenTab::Password => keyvault_core::generator::password_entropy_bits(&app.gen_pw_opts),
        GenTab::Passphrase => {
            let size = active_wordlist_len(app).max(1) as f64;
            app.gen_pp_words as f64 * size.log2()
        }
        GenTab::Pin => app.gen_pin_len as f64 * (10.0_f64).log2(),
        GenTab::Username => {
            keyvault_core::generator::username_entropy_bits(&username_opts().to_scheme())
        }
        // SSH 密钥强度由算法保证（Ed25519 约 128 位），不在此展示；
        // 邮箱别名无熵值概念（由转发服务分配）。
        GenTab::SshKey | GenTab::EmailRelay => 0.0,
    }
}

/// SSH 页签结果区：公钥 / 指纹 / 私钥（遮蔽 + 显隐 + 复制）。
fn ssh_result(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 快照（避免与 `&mut app` 冲突）。
    let ssh = app.gen_ssh.as_ref().map(|pair| {
        (
            pair.public_key.clone(),
            pair.private_key.as_str().to_owned(),
            pair.fingerprint.clone(),
        )
    });
    match ssh {
        None => {
            ui.text(tr("尚未生成密钥对；在下方选项卡点击「生成密钥对」。"))
                .text_sm()
                .muted();
        }
        Some((public_key, private_key, fingerprint)) => {
            // 公钥。
            ui.column().gap(4).children(|ui| {
                ui.text(tr("公钥（OpenSSH 单行）")).text_sm().muted();
                ui.text(&public_key).mono().text_sm().w_fill().line_clamp(2);
                if ui
                    .button(tr("复制公钥"))
                    .outline()
                    .small()
                    .icon(IconName::Copy)
                    .clicked()
                {
                    app.copy_secret(&public_key, tr("SSH 公钥"));
                }
            });
            // 指纹。
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(tr("指纹")).text_sm().muted().w(LABEL_W);
                ui.text(&fingerprint).text_sm().mono().truncate().w_fill();
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::Copy)
                    .tooltip(tr("复制指纹"))
                    .clicked()
                {
                    app.copy_secret(&fingerprint, tr("SSH 指纹"));
                }
            });
            // 保存为条目（Wave 8）：以 SshKey 类型打开新建弹窗并预填密钥对。
            if ui
                .button(tr("保存为条目"))
                .primary()
                .small()
                .icon(IconName::Save)
                .clicked()
            {
                save_ssh_as_item(app, &public_key, &private_key, &fingerprint);
            }

            // 私钥（遮蔽 + 显隐切换 + 复制）。
            let revealed: bool = ui.local_mut("gen_reveal_priv", || false, |v| *v);
            let shown = if revealed {
                private_key.clone()
            } else {
                tr("●●● 私钥已妥善保管").to_owned()
            };
            let eye = if revealed {
                IconName::EyeOff
            } else {
                IconName::Eye
            };
            let mut want_toggle = false;
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text(tr("私钥")).text_sm().muted().w(LABEL_W);
                if revealed {
                    ui.text(tr("明文显示中（下方可滚动）")).text_sm().muted().w_fill();
                } else {
                    ui.text(&shown).text_sm().mono().w_fill().line_clamp(4);
                }
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(eye)
                    .tooltip(if revealed {
                        tr("隐藏私钥")
                    } else {
                        tr("显示私钥")
                    })
                    .clicked()
                {
                    want_toggle = true;
                }
                if ui
                    .button("")
                    .danger()
                    .small()
                    .icon_only()
                    .icon(IconName::Copy)
                    .tooltip(tr("复制私钥"))
                    .clicked()
                {
                    app.copy_secret(&private_key, tr("SSH 私钥"));
                }
            });
            // Wave 8：已显露私钥改可滚动等宽区（多行 PEM 不再被 4 行钳制）。
            if revealed {
                let t2 = ui.theme();
                let box_style = cpui::Style::column()
                    .w_fill()
                    .p(10)
                    .bg(t2.muted)
                    .border(1, t2.border)
                    .rounded(t2.radius_sm);
                let h = (private_key.lines().count() as f32 * 18.0).clamp(72.0, 220.0);
                ui.container(box_style).children(|ui| {
                    ui.scroll().w_fill().h(h).scrollbar_gutter().pr(8).children(|ui| {
                        ui.text(&private_key).text_sm().mono().w_fill().selectable();
                    });
                });
            }
            // 显隐切换在本行之后落盘（点击触发重绘，下一帧生效）。
            if want_toggle {
                ui.local_mut("gen_reveal_priv", || false, |v| *v = !*v);
            }
        }
    }
}

/// 密码选项卡：长度滑条 + 字符集复选框。
fn password_options(app: &mut KeyVaultApp, ui: &mut Ui<'_>, dirty: &mut bool) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("密码选项"));

        // 长度。
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text(tr("长度")).text_sm().muted().w(72);
            if ui
                .slider(&mut app.gen_pw_opts.length, 8..=64)
                .w(200)
                .changed()
            {
                *dirty = true;
            }
            let len_text = if is_en() {
                format!("8-64 chars, current {}", app.gen_pw_opts.length)
            } else {
                format!("8-64 位，当前 {}", app.gen_pw_opts.length)
            };
            ui.text(len_text).text_sm().mono();
        });

        // 字符集。
        ui.flow().gap(8).children(|ui| {
            if ui
                .checkbox(&mut app.gen_pw_opts.upper, tr("大写字母 A-Z"))
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(&mut app.gen_pw_opts.lower, tr("小写字母 a-z"))
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(&mut app.gen_pw_opts.digits, tr("数字 0-9"))
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(&mut app.gen_pw_opts.symbols, tr("符号 !@#$%&*"))
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(
                    &mut app.gen_pw_opts.exclude_ambiguous,
                    tr("排除易混淆字符（0 O 1 l I）"),
                )
                .changed()
            {
                *dirty = true;
            }
        });
    });
}

/// 助记词选项卡：词数 + 分隔符 + 首字母大写 + 自定义词表选择/导入/删除。
fn passphrase_options(app: &mut KeyVaultApp, ui: &mut Ui<'_>, dirty: &mut bool) {
    let wl_dir = app_wordlists_dir(app);
    let custom_lists = keyvault_core::wordlist::list_wordlists(&wl_dir);
    let active_name = app.cfg.generator_opts.wordlist.trim().to_owned();
    let active_label = if active_name.is_empty() { tr("EFF 词表") } else { active_name.as_str() };
    let active_size = active_wordlist_len(app);
    let mut selected_wl = if custom_lists.iter().any(|n| n == &active_name) { active_name.clone() } else { String::new() };
    let mut wl_opts: Vec<(String, String)> = vec![(String::new(), tr("EFF 长词表").to_owned())];
    wl_opts.extend(custom_lists.iter().map(|n| (n.clone(), n.clone())));
    let wl_refs: Vec<(String, &str)> = wl_opts.iter().map(|(k, v)| (k.clone(), v.as_str())).collect();
    let (mut want_import, mut want_delete) = (false, false);

    let t = ui.theme();
    ui.container(card_style(&t)).children(|ui| {
        ui.heading(tr("助记词选项"));
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text(tr("词数")).text_sm().muted().w(72);
            if ui.slider(&mut app.gen_pp_words, 3..=12).w(200).value_tooltip().changed() { *dirty = true; }
            let words_text = if is_en() {
                format!("Current: {} words · {active_label} ({active_size} words)", app.gen_pp_words)
            } else {
                format!("当前 {} 个词 · {active_label}（{active_size} 词）", app.gen_pp_words)
            };
            ui.text(words_text).text_sm().mono();
        });
        let mut sep = app.gen_pp_sep.clone();
        let sep_opts: [(String, &str); 4] = [
            ("-".to_owned(), tr("连字符 -")), ("_".to_owned(), tr("下划线 _")),
            (".".to_owned(), tr("句点 .")), (" ".to_owned(), tr("空格")),
        ];
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text(tr("分隔符")).text_sm().muted().w(72);
            if ui.select(&mut sep, &sep_opts).w(150).changed() { app.gen_pp_sep = sep; *dirty = true; }
            if ui.checkbox(&mut app.gen_pp_capitalize, tr("首字母大写")).changed() { *dirty = true; }
        });
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(tr("词表")).text_sm().muted().w(72);
            if ui.select(&mut selected_wl, &wl_refs).w(180).changed() {
                app.cfg.generator_opts.wordlist = selected_wl.clone();
                invalidate_wordlist_cache();
                *dirty = true;
            }
            if ui.button(tr("导入词表…")).outline().small().clicked() { want_import = true; }
            if ui.button(tr("删除词表")).danger().small().disabled(selected_wl.is_empty()).clicked() { want_delete = true; }
        });
    });

    if want_import {
        ui.show_file_dialog(PICK_WORDLIST_KEY, FileDialog::open_file().title(tr("选择自定义词表（每行一词，UTF-8）")));
    }
    if want_delete && !selected_wl.is_empty() {
        match keyvault_core::wordlist::delete_wordlist(&wl_dir, &selected_wl) {
            Ok(()) => {
                app.cfg.generator_opts.wordlist.clear();
                invalidate_wordlist_cache();
                let msg = if is_en() {
                    format!("Deleted \"{selected_wl}\"; switched back to EFF long wordlist")
                } else {
                    format!("已删除「{selected_wl}」，切回 EFF 长词表")
                };
                app.toast_ok(tr("词表已删除"), msg);
                *dirty = true;
            }
            Err(e) => app.toast_err(tr("删除词表失败"), e.to_string()),
        }
    }
}

/// PIN 选项卡：位数 + 数字不重复。
fn pin_options(app: &mut KeyVaultApp, ui: &mut Ui<'_>, dirty: &mut bool) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("PIN 选项"));

        // 位数。
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text(tr("位数")).text_sm().muted().w(72);
            if ui.slider(&mut app.gen_pin_len, 4..=12).w(200).value_tooltip().changed() {
                *dirty = true;
            }
            let pin_text = if is_en() {
                format!("4-12 digits, current {}", app.gen_pin_len)
            } else {
                format!("4-12 位，当前 {}", app.gen_pin_len)
            };
            ui.text(pin_text).text_sm().mono();
        });

        // 无重复数字。
        if ui
            .checkbox(&mut app.gen_pin_norepeats, tr("数字不重复"))
            .changed()
        {
            *dirty = true;
        }
    });
}

/// SSH 算法下拉选项（value = cfg.generator_opts.ssh_algorithm 持久化名）。
const SSH_ALGORITHMS: [(&str, &str); 3] = [
    ("ed25519", "Ed25519（推荐）"),
    ("ecdsa-p256", "ECDSA P-256"),
    ("rsa-4096", "RSA 4096"),
];

/// SSH 密钥选项卡：算法下拉 + 注释输入 + 显式生成按钮（P2-11 多算法；
/// ECDSA / RSA 在未启用 ssh-key feature 的构建会返回明确错误并 Toast）。
fn ssh_options(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let t = ui.theme();
    let card = card_style(&t);
    // 算法草稿（持久化名；未知历史值回退 ed25519）。
    let mut algorithm = if SSH_ALGORITHMS
        .iter()
        .any(|(value, _)| *value == app.cfg.generator_opts.ssh_algorithm)
    {
        app.cfg.generator_opts.ssh_algorithm.clone()
    } else {
        "ed25519".to_owned()
    };
    let mut want_generate = false;

    let prev_comment = app.gen_ssh_comment.clone();
    ui.container(card).children(|ui| {
        ui.heading(tr("SSH 密钥选项"));
        let algo_opts: Vec<(String, &str)> = SSH_ALGORITHMS
            .iter()
            .map(|(value, label)| ((*value).to_owned(), tr(label)))
            .collect();
        ui.column().gap(4).children(|ui| {
            ui.text(tr("算法")).text_sm().muted();
            ui.select(&mut algorithm, &algo_opts).w_fill();
        });
        ui.column().gap(4).children(|ui| {
            ui.text(tr("注释（公钥末尾）")).text_sm().muted();
            ui.text_input(&mut app.gen_ssh_comment)
                .placeholder("user@host")
                .w_fill();
        });
        let label = match algorithm.as_str() {
            "ecdsa-p256" => tr("生成 ECDSA P-256 密钥对"),
            "rsa-4096" => tr("生成 RSA 4096 密钥对"),
            _ => tr("生成 Ed25519 密钥对"),
        };
        if ui
            .button(label)
            .primary()
            .w_fill()
            .icon(IconName::Key)
            .clicked()
        {
            want_generate = true;
        }
    });

    // 算法或注释变化 → 持久化（P2-9）。
    if algorithm != app.cfg.generator_opts.ssh_algorithm || app.gen_ssh_comment != prev_comment {
        persist_generator_opts(app, Some(algorithm.clone()));
    }
    if want_generate {
        let comment = app.gen_ssh_comment.clone();
        match keyvault_core::generator::generate_ssh_keypair(&algorithm, &comment) {
            Ok(pair) => {
                let key_type = pair.key_type;
                let fingerprint = pair.fingerprint.clone();
                app.gen_ssh = Some(pair);
                push_history(app, GenTab::SshKey, format!("{key_type} · {fingerprint}"));
                let msg = if is_en() {
                    format!("{key_type} keypair is ready; keep the private key safe")
                } else {
                    format!("{key_type} 密钥对已就绪，请妥善保管私钥")
                };
                app.toast_ok(tr("密钥已生成"), msg);
            }
            Err(e) => app.toast_err(tr("生成失败"), e.to_string()),
        }
    }
}

/// 历史卡：加密持久化开关 + 倒序最近 8 条 + 立即清空（P2-8）。
fn history_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    let history: Vec<(String, &'static str, String, i64)> = app
        .gen_history
        .iter()
        .rev()
        .take(8)
        .map(|e| (e.value.clone(), e.tab.label(), fmt_rel_time(e.at), e.at.timestamp_millis()))
        .collect();
    let has_vault_history = app.vault.as_ref().is_some_and(|v| !v.gen_history.is_empty());
    let mut persist = app.cfg.generator_opts.persist_history;
    let (mut persist_changed, mut want_clear) = (false, false);
    let mut pending_copy: Option<(String, String)> = None;

    let t = ui.theme();
    ui.container(card_style(&t)).children(|ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.heading(tr("最近生成")).w_fill();
            if ui.switch(&mut persist, tr("加密保存历史记录")).changed() { persist_changed = true; }
            if ui.button(tr("清空历史")).danger().small().icon(IconName::Trash)
                .disabled(history.is_empty() && !has_vault_history).clicked() { want_clear = true; }
        });
        if history.is_empty() {
            let hint = if persist { tr("暂无生成记录；生成结果将加密保存至保险库。") } else { tr("暂无生成记录（仅内存保存，锁定即清空）。") };
            ui.text(hint).text_sm().muted();
        } else {
            ui.column().gap(2).children(|ui| {
                for (idx, (value, tab_label, rel, ts)) in history.into_iter().enumerate() {
                    let disp_tab = tr(tab_label);
                    let copy_label = if is_en() { format!("{disp_tab} result") } else { format!("{tab_label} 生成结果") };
                    ui.key(("gen_history", idx, ts), |ui| {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.badge(disp_tab).tone(Tone::Neutral);
                            let (_, resp) = ui.container(Style::row().w_fill().px(4).py(2).rounded(4))
                                .children_with_response(|ui| { ui.text(&value).mono().text_sm().truncate().w_fill(); });
                            ui.tooltip(&resp, tr("点击复制"));
                            if resp.clicked() { pending_copy = Some((value.clone(), copy_label.clone())); }
                            ui.text(&rel).text_sm().muted();
                            if ui.button("").ghost().small().icon_only().icon(IconName::Copy).tooltip(tr("复制")).clicked() {
                                pending_copy = Some((value.clone(), copy_label));
                            }
                        });
                    });
                }
            });
        }
    });
    if persist_changed {
        app.cfg.generator_opts.persist_history = persist;
        app.save_cfg();
        sync_history_to_vault(app);
    }
    if let Some((value, label)) = pending_copy { app.copy_secret(&value, &label); }
    if want_clear {
        app.gen_history.clear();
        clear_vault_history(app);
        app.toast_ok(tr("历史已清空"), tr("生成历史已从内存与保险库移除"));
    }
}

/// 把当前生成的 SSH 密钥对填入新建条目弹窗（SshKey 类型；Wave 8）。
fn save_ssh_as_item(app: &mut KeyVaultApp, public_key: &str, private_key: &str, fingerprint: &str) {
    let account_id = app
        .vault
        .as_ref()
        .and_then(|vault| vault.primary_account())
        .map(|account| account.id.clone())
        .unwrap_or_default();
    let comment = app.gen_ssh_comment.trim().to_owned();
    let name = if comment.is_empty() {
        tr("SSH 密钥").to_owned()
    } else if is_en() {
        format!("SSH Key ({comment})")
    } else {
        format!("SSH 密钥（{comment}）")
    };
    let mut draft = crate::edit::EditDraft::blank_with(account_id, keyvault_core::model::ItemKindTag::SshKey);
    draft.name = name;
    draft.notes = if is_en() { format!("Fingerprint {fingerprint}") } else { format!("指纹 {fingerprint}") };
    if let crate::edit::KindDraft::SshKey {
        public_key: pk,
        private_key: sk,
        key_type,
        fingerprint: fp,
        comment: cm,
    } = &mut draft.kind_draft
    {
        *pk = public_key.to_owned();
        *sk = private_key.to_owned();
        // P2-11：算法名跟随实际生成的密钥对（ed25519 / ecdsa / rsa）。
        *key_type = app
            .gen_ssh
            .as_ref()
            .map(|pair| pair.key_type.to_owned())
            .unwrap_or_else(|| "ssh-ed25519".to_owned());
        *fp = fingerprint.to_owned();
        *cm = comment;
    }
    app.edit_draft = draft;
    app.modal_edit_open = true;
}

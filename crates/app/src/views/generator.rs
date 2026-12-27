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

use cpui::{IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::generator_state::{GenHistoryEntry, GenTab, username_opts};
use crate::theme::{card_style, fmt_entropy, fmt_rel_time};

/// 详情 / 字段行的固定标签列宽。
const LABEL_W: f32 = 84.0;

/// 把当前 app.gen_* / 静态槽参数回写 `cfg.generator_opts` 并落盘（P2-9）。
fn persist_generator_opts(app: &mut KeyVaultApp, ssh_algorithm: Option<String>) {
    let g = &mut app.cfg.generator_opts;
    g.password_length = app.gen_pw_opts.length;
    g.password_upper = app.gen_pw_opts.upper;
    g.password_lower = app.gen_pw_opts.lower;
    g.password_digits = app.gen_pw_opts.digits;
    g.password_symbols = app.gen_pw_opts.symbols;
    g.password_exclude_ambiguous = app.gen_pw_opts.exclude_ambiguous;
    g.passphrase_words = app.gen_pp_words;
    g.passphrase_sep = app.gen_pp_sep.clone();
    g.passphrase_capitalize = app.gen_pp_capitalize;
    g.pin_length = app.gen_pin_len;
    g.pin_no_repeat = app.gen_pin_norepeats;
    if let Some(algorithm) = ssh_algorithm {
        g.ssh_algorithm = algorithm;
    }
    app.save_cfg();
}

/// 生成器页渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // P2-9 懒载入：首次进入把持久化的 generator_opts 灌入 app.gen_* 字段
    //（app.rs 构造器不在本 Track 归属，经首帧补载实现跨会话持久）。
    let loaded: bool = ui.local_mut("gen_opts_loaded", || false, |v| *v);
    if !loaded {
        let g = app.cfg.generator_opts.clone();
        app.gen_pw_opts = keyvault_core::generator::PasswordOptions {
            length: g.password_length,
            upper: g.password_upper,
            lower: g.password_lower,
            digits: g.password_digits,
            symbols: g.password_symbols,
            exclude_ambiguous: g.password_exclude_ambiguous,
        };
        app.gen_pp_words = g.passphrase_words;
        app.gen_pp_sep = g.passphrase_sep;
        app.gen_pp_capitalize = g.passphrase_capitalize;
        app.gen_pin_len = g.pin_length;
        app.gen_pin_norepeats = g.pin_no_repeat;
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
        group.item(GenTab::Password, "密码");
        group.item(GenTab::Passphrase, "助记词");
        group.item(GenTab::Pin, "PIN");
        group.item(GenTab::Username, "用户名");
        group.item(GenTab::SshKey, "SSH 密钥");
        group.item(GenTab::EmailRelay, "邮箱别名");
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
        // P2-9：改动同步持久化（用户名选项在静态槽内，不落盘）。
        persist_generator_opts(app, None);
        regenerate(app);
    }

    // ===== 历史卡 =====
    history_card(app, ui);
}

/// 按当前页签重新生成结果并记入历史（壳层页头按钮共用入口）。
pub fn regenerate(app: &mut KeyVaultApp) {
    let tab = app.gen_tab;
    match tab {
        GenTab::Password => match keyvault_core::generator::generate_password(&app.gen_pw_opts) {
            Ok(value) => {
                app.gen_result = value.clone();
                push_history(app, tab, value);
            }
            Err(e) => app.toast_err("生成失败", e.to_string()),
        },
        GenTab::Passphrase => {
            let words = app.gen_pp_words;
            let sep = app.gen_pp_sep.clone();
            // 分隔符为空时退化为连字符。
            let sep = if sep.is_empty() { "-".to_owned() } else { sep };
            let capitalize = app.gen_pp_capitalize;
            let value = keyvault_core::generator::generate_passphrase(words, &sep, capitalize);
            app.gen_result = value.clone();
            push_history(app, tab, value);
        }
        GenTab::Pin => {
            match keyvault_core::generator::generate_pin(app.gen_pin_len, app.gen_pin_norepeats) {
                Ok(value) => {
                    app.gen_result = value.clone();
                    push_history(app, tab, value);
                }
                Err(e) => app.toast_err("生成失败", e.to_string()),
            }
        }
        GenTab::Username => {
            let scheme = username_opts().to_scheme();
            match keyvault_core::generator::generate_username(&scheme) {
                Ok(value) => {
                    app.gen_result = value.clone();
                    push_history(app, tab, value);
                }
                Err(e) => app.toast_err("生成失败", e.to_string()),
            }
        }
        // SSH 密钥由选项卡内按钮显式生成；邮箱别名由独立视图生成，切页签不自动重建。
        GenTab::SshKey | GenTab::EmailRelay => {}
    }
}

/// 记入历史并裁剪到 32 条。
fn push_history(app: &mut KeyVaultApp, tab: GenTab, value: String) {
    app.gen_history.push(GenHistoryEntry {
        tab,
        value,
        at: chrono::Utc::now(),
    });
    if app.gen_history.len() > 32 {
        let overflow = app.gen_history.len() - 32;
        app.gen_history.drain(..overflow);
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
            ui.heading("生成结果").w_fill();
            match app.gen_tab {
                GenTab::Password | GenTab::Passphrase | GenTab::Pin | GenTab::Username => {
                    // 复制（快照到本地再派发，避免 receiver/参数双重借用）。
                    let value = app.gen_result.clone();
                    if ui
                        .button("存为新条目")
                        .outline()
                        .small()
                        .icon(IconName::Plus)
                        .tooltip("带入此结果新建密码库条目")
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
                        .tooltip("复制结果")
                        .clicked()
                    {
                        app.copy_secret(&value, "生成结果");
                    }
                    if ui
                        .button("重新生成")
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
                ui.tooltip(&resp, "点击复制结果");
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
            app.copy_secret(&value, "生成结果");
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
        GenTab::Passphrase => keyvault_core::generator::passphrase_entropy_bits(app.gen_pp_words),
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
            ui.text("尚未生成密钥对；在下方选项卡点击「生成密钥对」。")
                .text_sm()
                .muted();
        }
        Some((public_key, private_key, fingerprint)) => {
            // 公钥。
            ui.column().gap(4).children(|ui| {
                ui.text("公钥（OpenSSH 单行）").text_sm().muted();
                ui.text(&public_key).mono().text_sm().w_fill().line_clamp(2);
                if ui
                    .button("复制公钥")
                    .outline()
                    .small()
                    .icon(IconName::Copy)
                    .clicked()
                {
                    app.copy_secret(&public_key, "SSH 公钥");
                }
            });
            // 指纹。
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text("指纹").text_sm().muted().w(LABEL_W);
                ui.text(&fingerprint).text_sm().mono().truncate().w_fill();
                if ui
                    .button("")
                    .ghost()
                    .small()
                    .icon_only()
                    .icon(IconName::Copy)
                    .tooltip("复制指纹")
                    .clicked()
                {
                    app.copy_secret(&fingerprint, "SSH 指纹");
                }
            });
            // 保存为条目（Wave 8）：以 SshKey 类型打开新建弹窗并预填密钥对。
            if ui
                .button("保存为条目")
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
                "●●● 私钥已妥善保管".to_owned()
            };
            let eye = if revealed {
                IconName::EyeOff
            } else {
                IconName::Eye
            };
            let mut want_toggle = false;
            ui.row().w_fill().gap(10).items_center().children(|ui| {
                ui.text("私钥").text_sm().muted().w(LABEL_W);
                if revealed {
                    ui.text("明文显示中（下方可滚动）").text_sm().muted().w_fill();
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
                        "隐藏私钥"
                    } else {
                        "显示私钥"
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
                    .tooltip("复制私钥")
                    .clicked()
                {
                    app.copy_secret(&private_key, "SSH 私钥");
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
                    ui.scroll().w_fill().h(h).children(|ui| {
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
        ui.heading("密码选项");

        // 长度。
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text("长度").text_sm().muted().w(72);
            if ui
                .slider(&mut app.gen_pw_opts.length, 8..=64)
                .w(200)
                .changed()
            {
                *dirty = true;
            }
            ui.text(format_args!("8-64 位，当前 {}", app.gen_pw_opts.length))
                .text_sm()
                .mono();
        });

        // 字符集。
        ui.flow().gap(8).children(|ui| {
            if ui
                .checkbox(&mut app.gen_pw_opts.upper, "大写字母 A-Z")
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(&mut app.gen_pw_opts.lower, "小写字母 a-z")
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(&mut app.gen_pw_opts.digits, "数字 0-9")
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(&mut app.gen_pw_opts.symbols, "符号 !@#$%&*")
                .changed()
            {
                *dirty = true;
            }
            if ui
                .checkbox(
                    &mut app.gen_pw_opts.exclude_ambiguous,
                    "排除易混淆字符（0 O 1 l I）",
                )
                .changed()
            {
                *dirty = true;
            }
        });
    });
}

/// 助记词选项卡：词数 + 分隔符 + 首字母大写。
fn passphrase_options(app: &mut KeyVaultApp, ui: &mut Ui<'_>, dirty: &mut bool) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("助记词选项");

        // 词数。
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text("词数").text_sm().muted().w(72);
            if ui.slider(&mut app.gen_pp_words, 3..=12).w(200).changed() {
                *dirty = true;
            }
            ui.text(format_args!("当前 {} 个词 · EFF 词表", app.gen_pp_words))
                .text_sm()
                .mono();
        });

        // 分隔符 + 首字母大写。
        let mut sep = app.gen_pp_sep.clone();
        let sep_opts: [(String, &str); 4] = [
            ("-".to_owned(), "连字符 -"),
            ("_".to_owned(), "下划线 _"),
            (".".to_owned(), "句点 ."),
            (" ".to_owned(), "空格"),
        ];
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text("分隔符").text_sm().muted().w(72);
            if ui.select(&mut sep, &sep_opts).w(150).changed() {
                app.gen_pp_sep = sep;
                *dirty = true;
            }
            if ui
                .checkbox(&mut app.gen_pp_capitalize, "首字母大写")
                .changed()
            {
                *dirty = true;
            }
        });
    });
}

/// PIN 选项卡：位数 + 数字不重复。
fn pin_options(app: &mut KeyVaultApp, ui: &mut Ui<'_>, dirty: &mut bool) {
    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("PIN 选项");

        // 位数。
        ui.row().w_fill().gap(10).items_center().children(|ui| {
            ui.text("位数").text_sm().muted().w(72);
            if ui.slider(&mut app.gen_pin_len, 4..=12).w(200).changed() {
                *dirty = true;
            }
            ui.text(format_args!("4-12 位，当前 {}", app.gen_pin_len))
                .text_sm()
                .mono();
        });

        // 无重复数字。
        if ui
            .checkbox(&mut app.gen_pin_norepeats, "数字不重复")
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

    ui.container(card).children(|ui| {
        ui.heading("SSH 密钥选项");

        // 算法下拉。
        let algo_opts: Vec<(String, &str)> = SSH_ALGORITHMS
            .iter()
            .map(|(value, label)| ((*value).to_owned(), *label))
            .collect();
        ui.column().gap(4).children(|ui| {
            ui.text("算法").text_sm().muted();
            ui.select(&mut algorithm, &algo_opts).w_fill();
        });

        // 注释（公钥末尾标识）。
        ui.column().gap(4).children(|ui| {
            ui.text("注释（公钥末尾）").text_sm().muted();
            ui.text_input(&mut app.gen_ssh_comment)
                .placeholder("user@host")
                .w_fill();
        });

        // 生成密钥对（同步生成，完成后入历史 + Toast）。
        let label = match algorithm.as_str() {
            "ecdsa-p256" => "生成 ECDSA P-256 密钥对",
            "rsa-4096" => "生成 RSA 4096 密钥对",
            _ => "生成 Ed25519 密钥对",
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

    // 算法变化 → 持久化（P2-9）。
    if algorithm != app.cfg.generator_opts.ssh_algorithm {
        app.cfg.generator_opts.ssh_algorithm = algorithm.clone();
        app.save_cfg();
    }
    if want_generate {
        let comment = app.gen_ssh_comment.clone();
        match keyvault_core::generator::generate_ssh_keypair(&algorithm, &comment) {
            Ok(pair) => {
                let key_type = pair.key_type;
                let fingerprint = pair.fingerprint.clone();
                app.gen_ssh = Some(pair);
                push_history(app, GenTab::SshKey, format!("{key_type} · {fingerprint}"));
                app.toast_ok("密钥已生成", format!("{key_type} 密钥对已就绪，请妥善保管私钥"));
            }
            Err(e) => app.toast_err("生成失败", e.to_string()),
        }
    }
}

/// 历史卡：倒序最近 8 条（子页签徽章 + 值 + 复制 + 相对时间）。
fn history_card(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    if app.gen_history.is_empty() {
        return;
    }
    // 快照（循环内只读，复制交互延迟派发）。
    let history: Vec<(String, &'static str, String, i64)> = app
        .gen_history
        .iter()
        .rev()
        .take(8)
        .map(|entry| {
            (
                entry.value.clone(),
                entry.tab.label(),
                fmt_rel_time(entry.at),
                entry.at.timestamp_millis(),
            )
        })
        .collect();
    let mut pending_copy: Option<(String, String)> = None;
    let mut want_clear = false;

    let t = ui.theme();
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.heading("最近生成").w_fill();
            if ui
                .button("清空历史")
                .danger()
                .small()
                .icon(IconName::Trash)
                .clicked()
            {
                want_clear = true;
            }
        });
        ui.column().gap(2).children(|ui| {
            for (idx, (value, tab_label, rel, ts)) in history.into_iter().enumerate() {
                ui.key(("gen_history", idx, ts), |ui| {
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.badge(tab_label).tone(Tone::Neutral);
                        let (_, resp) = ui
                            .container(Style::row().w_fill().px(4).py(2).rounded(4))
                            .children_with_response(|ui| {
                                ui.text(&value).mono().text_sm().truncate().w_fill();
                            });
                        ui.tooltip(&resp, "点击复制");
                        if resp.clicked() {
                            let label = format!("{tab_label} 生成结果");
                            pending_copy = Some((value.clone(), label));
                        }
                        ui.text(&rel).text_sm().muted();
                        if ui
                            .button("")
                            .ghost()
                            .small()
                            .icon_only()
                            .icon(IconName::Copy)
                            .tooltip("复制")
                            .clicked()
                        {
                            let label = format!("{tab_label} 生成结果");
                            pending_copy = Some((value.clone(), label));
                        }
                    });
                });
            }
        });
    });
    if let Some((value, label)) = pending_copy {
        app.copy_secret(&value, &label);
    }
    // P2-8：立即清空（生成历史含敏感值，清空即从内存移除）。
    if want_clear {
        app.gen_history.clear();
        app.toast_ok("历史已清空", "生成历史已从内存移除");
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
        "SSH 密钥".to_owned()
    } else {
        format!("SSH 密钥（{comment}）")
    };
    let mut draft = crate::edit::EditDraft::blank_with(account_id, keyvault_core::model::ItemKindTag::SshKey);
    draft.name = name;
    draft.notes = format!("指纹 {fingerprint}");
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

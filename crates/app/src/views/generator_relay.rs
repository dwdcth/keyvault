//! 生成器「邮箱别名」分段视图（Wave 4）：转发服务商选择、API Key 输入
//! （仅会话内存，`SecretString` Drop 擦除，不落盘）、一键生成别名并复制 /
//! 记入生成历史。
//!
//! 集成契约（`views/generator.rs` 调用）：`GenTab::EmailRelay` 分支整体委托
//! 本模块 [`render`]。服务商与 base_url 草稿回写 `app.cfg.email_relay`
//! （随退出统一 `save_cfg` 持久化）；API Key 与生成结果走 `ui.local_mut`。
//!
//! 布局：两张卡 —— 「转发服务配置卡」（服务商 / 端点 / API Key / 备注）
//! 与「生成邮箱别名卡」（生成按钮 + 结果区：复制 / 填入新条目）。

use cpui::{IconName, Ui};

use keyvault_core::email_relay::{RelayConfig, RelayProvider, create_alias, default_base_url};
use keyvault_core::model::{ItemKindTag, SecretString};

use crate::app::KeyVaultApp;
use crate::edit::EditDraft;
use crate::generator_state::{GenHistoryEntry, GenTab};
use crate::theme::card_style;

/// 服务商下拉选项（value = 持久化名，标签 = 官方显示名）。
const PROVIDERS: [(&str, &str); 4] = [
    ("simplelogin", "SimpleLogin"),
    ("addy", "Addy.io"),
    ("firefox", "Firefox Relay"),
    ("duck", "DuckDuckGo"),
];

/// 邮箱别名视图的跨帧局部状态（`ui.local_mut("gen_relay_local")` 承载）。
///
/// API Key 与生成结果仅在本会话内存中驻留（不写入 `app.cfg` / 磁盘）；
/// 服务商与 base_url 由调用方回写到 `app.cfg.email_relay`。
#[derive(Debug, Clone, Default)]
struct RelayLocal {
    /// 服务商持久化名（`simplelogin` / `addy` / `firefox` / `duck`）。
    provider: String,
    /// 自定义 API 基地址（空串 = 官方默认端点）。
    base_url: String,
    /// API Key（仅会话内存驻留；不落盘）。
    api_key: String,
    /// 别名备注（可选，上报给服务商作为描述）。
    label: String,
    /// 最近一次成功生成的别名。
    result: String,
}

/// `RelayProvider` → 持久化名（与 [`PROVIDERS`] 的 value 一致）。
fn provider_key(provider: RelayProvider) -> &'static str {
    match provider {
        RelayProvider::SimpleLogin => "simplelogin",
        RelayProvider::AddyIo => "addy",
        RelayProvider::FirefoxRelay => "firefox",
        RelayProvider::DuckDuckGo => "duck",
    }
}

/// 邮箱别名分段视图渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 局部状态：读克隆 → 渲染期间就地改写 → 末尾写回（`ui.local_mut` 跨帧持久）。
    let mut state: RelayLocal =
        ui.local_mut("gen_relay_local", RelayLocal::default, |s| s.clone());

    // 首帧初始化：provider / base_url 从持久化配置载入（local provider 为空时）。
    if state.provider.is_empty() {
        state.provider = RelayProvider::parse(&app.cfg.email_relay.provider)
            .map(provider_key)
            .unwrap_or_else(|| provider_key(RelayProvider::default()))
            .to_owned();
        state.base_url = app.cfg.email_relay.base_url.clone();
    }

    // 下拉选项（每次渲染从常量映射为 `(String, &str)` 以满足 select 的 V 类型）。
    let provider_opts: Vec<(String, &'static str)> = PROVIDERS
        .iter()
        .map(|(value, label)| ((*value).to_owned(), *label))
        .collect();
    let provider = RelayProvider::parse(&state.provider).unwrap_or_default();
    let default_url = default_base_url(provider);

    let t = ui.theme();

    // ===== 卡 1：服务配置 =====
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("转发服务配置");

        // 服务商。
        ui.column().gap(4).children(|ui| {
            ui.text("服务商").text_sm().muted();
            ui.select(&mut state.provider, &provider_opts).w_fill();
        });

        // 自定义 API 端点。
        ui.column().w_fill().gap(4).children(|ui| {
            ui.text("API 端点（可选）").text_sm().muted();
            ui.text_input(&mut state.base_url)
                .placeholder("留空使用官方默认端点")
                .mono()
                .w_fill();
            ui.text(format_args!("官方默认端点：{default_url}"))
                .text_sm()
                .muted();
        });

        // API Key（遮蔽输入 + 会话内存说明）。
        ui.column().w_fill().gap(4).children(|ui| {
            ui.text("API Key").text_sm().muted();
            ui.text_input(&mut state.api_key)
                .placeholder("粘贴服务商 API Key / Token")
                .password()
                .revealable()
                .mono()
                .w_fill();
            ui.text("仅本会话内存驻留（SecretString Drop 擦除），关闭即擦除，不写盘。")
                .text_sm()
                .muted();
        });

        // 备注（可选）。
        ui.column().w_fill().gap(4).children(|ui| {
            ui.text("备注（可选）").text_sm().muted();
            ui.text_input(&mut state.label)
                .placeholder("例如：购物站 / GitHub 专用")
                .w_fill();
        });
    });

    // ===== 卡 2：生成别名 + 结果区 =====
    let mut want_generate = false;
    let mut want_copy = false;
    let mut want_fill = false;

    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("生成邮箱别名");

        if ui
            .button("生成邮箱别名")
            .primary()
            .w_fill()
            .icon(IconName::Plus)
            .clicked()
        {
            want_generate = true;
        }

        if state.result.is_empty() {
            ui.text("填写 API Key 后点击上方按钮；生成的别名会自动复制到剪贴板并记入生成历史。")
                .text_sm()
                .muted();
        } else {
            ui.column().gap(6).children(|ui| {
                ui.text("最新别名").text_sm().muted();
                ui.text(&state.result)
                    .mono()
                    .text_size(15)
                    .w_fill()
                    .line_clamp(2);
                ui.row().gap(8).items_center().children(|ui| {
                    if ui
                        .button("复制")
                        .outline()
                        .small()
                        .icon(IconName::Copy)
                        .clicked()
                    {
                        want_copy = true;
                    }
                    if ui
                        .button("填入新条目")
                        .primary()
                        .small()
                        .icon(IconName::Edit)
                        .clicked()
                    {
                        want_fill = true;
                    }
                });
            });
        }
    });

    // 回写非敏感配置草稿（不调 save_cfg：退出时统一保存）。
    app.cfg.email_relay.provider = state.provider.clone();
    app.cfg.email_relay.base_url = state.base_url.clone();

    // 结果区「复制」。
    if want_copy {
        let alias = state.result.clone();
        app.copy_secret(&alias, "邮箱别名");
    }

    // 结果区「填入新条目」：打开新建登录条目弹窗并预填别名。
    if want_fill {
        let alias = state.result.clone();
        let account_id = app
            .vault
            .as_ref()
            .and_then(|vault| vault.primary_account())
            .map(|account| account.id.clone())
            .unwrap_or_default();
        app.edit_draft = EditDraft::blank_with(account_id, ItemKindTag::Login);
        app.edit_draft.name = format!("邮箱别名 {alias}");
        app.edit_draft.username = alias;
        app.modal_edit_open = true;
    }

    // 生成（同步阻塞调用，HTTP 超时 15 秒）。
    if want_generate {
        let api_key = state.api_key.trim().to_owned();
        if api_key.is_empty() {
            app.toast_err("请先填写 API Key", "API Key 仅本会话内存驻留，不写入磁盘");
        } else {
            let config = RelayConfig {
                provider: RelayProvider::parse(&state.provider).unwrap_or_default(),
                base_url: state.base_url.trim().to_owned(),
                api_key: SecretString::new(api_key),
                timeout_secs: 15,
            };
            let label_text = state.label.trim().to_owned();
            let label = (!label_text.is_empty()).then_some(label_text.as_str());
            match create_alias(&config, label) {
                Ok(alias) => {
                    state.result = alias.clone();
                    app.copy_secret(&alias, "邮箱别名");
                    // 等价于 generator::push_history（该函数为模块私有）。
                    app.gen_history.push(GenHistoryEntry {
                        tab: GenTab::EmailRelay,
                        value: alias,
                        at: chrono::Utc::now(),
                    });
                    if app.gen_history.len() > 32 {
                        let overflow = app.gen_history.len() - 32;
                        app.gen_history.drain(..overflow);
                    }
                    app.toast_ok("别名已生成", format!("{} 已复制到剪贴板", state.result));
                }
                Err(e) => app.toast_err("别名生成失败", e.to_string()),
            }
        }
    }

    // 写回局部状态（API Key / 生成结果仅会话内存）。
    ui.local_mut("gen_relay_local", RelayLocal::default, |s| *s = state);
}

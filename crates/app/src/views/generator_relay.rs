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

use std::sync::Mutex;

use cpui::{IconName, Ui};
use zeroize::Zeroizing;

use keyvault_core::email_relay::{RelayConfig, RelayProvider, create_alias, default_base_url};
use keyvault_core::model::{ItemKindTag, SecretString};

use crate::app::KeyVaultApp;
use crate::bus::AppMsg;
use crate::edit::EditDraft;
use crate::generator_state::{GenTab, push_history};
use crate::i18n::{is_en, tr};
use crate::theme::card_style;

/// 后台创建回报槽（worker → UI 线程下一帧取用；drain 即清）。
///
/// P1-5：携带 `(发起时的 lock_epoch, Result)`——视图采纳前核对纪元，
/// 锁定后（含锁定期间完成、解锁后回来才渲染的）陈旧结果一律丢弃，
/// 绝不把别名写进新会话的历史 / 剪贴板；`Err` 也走本槽（视图据此解除
/// busy，失败不再卡死生成按钮）。
static RELAY_RESULT: Mutex<Option<(u64, Result<String, String>)>> = Mutex::new(None);

/// 锁定清理（`app_security::lock_now` 接线调用）：丢弃在途结果，防止
/// 锁定期间完成的请求在解锁后被误采纳。
pub fn clear_pending() {
    *RELAY_RESULT.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 服务商下拉选项（value = 持久化名，标签 = 官方显示名）。
const PROVIDERS: [(&str, &str); 11] = [
    ("simplelogin", "SimpleLogin"),
    ("addy", "Addy.io"),
    ("firefox", "Firefox Relay"),
    ("duck", "DuckDuckGo"),
    ("fastmail", "Fastmail"),
    ("forwardemail", "Forward Email"),
    ("cloudflare", "Cloudflare"),
    ("improvmx", "ImprovMX"),
    ("mailcow", "Mailcow（自建）"),
    ("migadu", "Migadu"),
    ("stalwart", "Stalwart（自建）"),
];

/// 邮箱别名视图的跨帧局部状态（`ui.local_mut("gen_relay_local")` 承载）。
///
/// API Key 与生成结果仅在本会话内存中驻留（不写入 `app.cfg` / 磁盘）；
/// 服务商与 base_url 由调用方回写到 `app.cfg.email_relay`。
#[derive(Clone, Default)]
struct RelayLocal {
    /// 服务商持久化名（`simplelogin` / `addy` / `firefox` / `duck`）。
    provider: String,
    /// 自定义 API 基地址（空串 = 官方默认端点）。
    base_url: String,
    /// API Key（Wave 8：`Zeroizing` Drop 擦除；锁定纪元失效时整值换新，
    /// 旧值 Drop 即覆写。仅会话内存驻留不落盘）。
    api_key: Zeroizing<String>,
    /// 别名备注（可选，上报给服务商作为描述）。
    label: String,
    /// 自有域名（P1-16 按服务商必填 / 可选）。
    domain: String,
    /// 期望别名本地部（空 = 随机）。
    local_part: String,
    /// 转发目标邮箱。
    destination: String,
    /// Cloudflare Zone ID。
    zone_id: String,
    /// Migadu 账户邮箱（Basic 用户名）。
    account: String,
    /// 最近一次成功生成的别名。
    result: String,
    /// 本状态最近对齐的锁定纪元（`app.lock_epoch` 变化即清空密钥与结果）。
    epoch: u64,
    /// 后台创建进行中（按钮禁用防重入）。
    busy: bool,
    /// 是否已从持久化配置完成首帧初始化。
    initialized: bool,
}

/// `RelayProvider` → 持久化名（与 [`PROVIDERS`] 的 value 一致）。
fn provider_key(provider: RelayProvider) -> &'static str {
    match provider {
        RelayProvider::SimpleLogin => "simplelogin",
        RelayProvider::AddyIo => "addy",
        RelayProvider::FirefoxRelay => "firefox",
        RelayProvider::DuckDuckGo => "duck",
        RelayProvider::Fastmail => "fastmail",
        RelayProvider::ForwardEmail => "forwardemail",
        RelayProvider::Cloudflare => "cloudflare",
        RelayProvider::ImprovMx => "improvmx",
        RelayProvider::Mailcow => "mailcow",
        RelayProvider::Migadu => "migadu",
        RelayProvider::Stalwart => "stalwart",
    }
}

/// 该服务商需要的附加配置（控制条件字段渲染）。
#[derive(Clone, Copy, PartialEq, Eq)]
struct ProviderNeeds {
    /// 自有域名（Forward Email / Cloudflare / ImprovMX / Mailcow / Migadu；
    /// Fastmail 可选作 forDomain）。
    domain: bool,
    /// 转发目标邮箱（Cloudflare / ImprovMX / Mailcow / Migadu）。
    destination: bool,
    /// Cloudflare Zone ID。
    zone_id: bool,
    /// Migadu 账户邮箱（Basic 认证用户名）。
    account: bool,
    /// 自建服务（必须显式填写 API 端点）。
    self_hosted: bool,
}

/// 按服务商返回附加字段需求。
fn provider_needs(provider: RelayProvider) -> ProviderNeeds {
    match provider {
        RelayProvider::ForwardEmail => ProviderNeeds {
            domain: true,
            destination: false,
            zone_id: false,
            account: false,
            self_hosted: false,
        },
        RelayProvider::Cloudflare => ProviderNeeds {
            domain: true,
            destination: true,
            zone_id: true,
            account: false,
            self_hosted: false,
        },
        RelayProvider::ImprovMx => ProviderNeeds {
            domain: true,
            destination: true,
            zone_id: false,
            account: false,
            self_hosted: false,
        },
        RelayProvider::Mailcow => ProviderNeeds {
            domain: true,
            destination: true,
            zone_id: false,
            account: false,
            self_hosted: true,
        },
        RelayProvider::Migadu => ProviderNeeds {
            domain: true,
            destination: true,
            zone_id: false,
            account: true,
            self_hosted: false,
        },
        // Fastmail：domain 可选（作为 forDomain 上报）。
        RelayProvider::Fastmail => ProviderNeeds {
            domain: true,
            destination: false,
            zone_id: false,
            account: false,
            self_hosted: false,
        },
        // Stalwart：自建 JMAP，account 可选（空则 Bearer），domain 可选（forDomain）。
        RelayProvider::Stalwart => ProviderNeeds {
            domain: true,
            destination: false,
            zone_id: false,
            account: true,
            self_hosted: true,
        },
        _ => ProviderNeeds {
            domain: false,
            destination: false,
            zone_id: false,
            account: false,
            self_hosted: false,
        },
    }
}

/// 邮箱别名分段视图渲染。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 局部状态：读克隆 → 渲染期间就地改写 → 末尾写回（`ui.local_mut` 跨帧持久）。
    let mut state: RelayLocal =
        ui.local_mut("gen_relay_local", RelayLocal::default, |s| s.clone());

    // ===== 锁定纪元失效：密钥与生成结果自清空（Wave 8）=====
    // P1-5：必须先于结果槽采纳执行——锁定后到达的陈旧结果不得进历史 /
    // 剪贴板（spawn 纪元 ≠ 当前纪元同样丢弃，见下方采纳分支）。
    if state.epoch != app.lock_epoch {
        state.epoch = app.lock_epoch;
        // 换新即擦除：旧 `Zeroizing` 值在 Drop 时原位覆写。
        state.api_key = Zeroizing::default();
        state.result.clear();
        state.busy = false;
    }

    // ===== 后台创建回报采纳（Wake 已触发重绘）=====
    let done = {
        let mut slot = RELAY_RESULT.lock().unwrap_or_else(|e| e.into_inner());
        slot.take()
    };
    if let Some((spawn_epoch, outcome)) = done {
        // 无论成败先解除 busy（P1-5：失败路径不得卡死按钮）。
        state.busy = false;
        if spawn_epoch != app.lock_epoch {
            // 陈旧结果（锁定后完成 / 解锁后新会话）：丢弃，不入历史不出剪贴板。
        } else if let Ok(alias) = outcome {
            state.result = alias.clone();
            push_history(app, GenTab::EmailRelay, alias.clone());
            // 复制即一条 Toast（成功 / 失败提示均由 app_run 的 RelayCreated 臂出，
            // 视图不重复 Toast——失败也无需停留本页即可看到提示）。
            app.copy_secret(&alias, tr("邮箱别名"));
        }
    }

    // 首帧初始化：非秘密配置从 `cfg.email_relay` + `cfg.generator_opts` 载入（绝不存 API Key）。
    if !state.initialized {
        state.provider = RelayProvider::parse(&app.cfg.email_relay.provider)
            .map(provider_key)
            .unwrap_or_else(|| provider_key(RelayProvider::default()))
            .to_owned();
        state.base_url = app.cfg.email_relay.base_url.clone();
        state.domain = app.cfg.generator_opts.relay_domain.clone();
        state.destination = app.cfg.generator_opts.relay_destination.clone();
        state.zone_id = app.cfg.generator_opts.relay_zone_id.clone();
        state.account = app.cfg.generator_opts.relay_account.clone();
        state.initialized = true;
    }

    // 下拉选项（每次渲染从常量映射为 `(String, &str)` 以满足 select 的 V 类型）。
    let provider_opts: Vec<(String, &'static str)> = PROVIDERS
        .iter()
        .map(|(value, label)| ((*value).to_owned(), tr(label)))
        .collect();
    let provider = RelayProvider::parse(&state.provider).unwrap_or_default();
    let default_url = default_base_url(provider);

    let t = ui.theme();

    // ===== 卡 1：服务配置 =====
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("转发服务配置"));

        // 服务商。
        ui.column().gap(4).children(|ui| {
            ui.text(tr("服务商")).text_sm().muted();
            ui.select(&mut state.provider, &provider_opts).w_fill();
        });

        // 自定义 API 端点。
        ui.column().w_fill().gap(4).children(|ui| {
            ui.text(tr("API 端点（可选）")).text_sm().muted();
            ui.text_input(&mut state.base_url)
                .placeholder(tr("留空使用官方默认端点"))
                .mono()
                .w_fill();
            let hint = if default_url.is_empty() {
                tr("无（自建服务，请填写上方 API 端点）").to_owned()
            } else {
                default_url.to_owned()
            };
            let ep_line = if is_en() {
                format!("Official default endpoint: {hint}")
            } else {
                format!("官方默认端点：{hint}")
            };
            ui.text(ep_line).text_sm().muted();
        });

        // API Key（遮蔽输入 + 会话内存说明）。
        ui.column().w_fill().gap(4).children(|ui| {
            ui.text("API Key").text_sm().muted();
            ui.text_input(&mut state.api_key)
                .placeholder(tr("粘贴服务商 API Key / Token"))
                .password()
                .revealable()
                .mono()
                .w_fill();
            ui.text(tr("仅本会话内存驻留（SecretString Drop 擦除），关闭即擦除，不写盘。"))
                .text_sm()
                .muted();
        });

        // ===== P1-16：按服务商的附加字段 =====
        let needs = provider_needs(provider);
        if needs.zone_id {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.text(tr("Zone ID（必填）")).text_sm().muted();
                ui.text_input(&mut state.zone_id)
                    .placeholder(tr("Cloudflare Zone 标识（仪表盘域名概览页）"))
                    .mono()
                    .w_fill();
            });
        }
        if needs.account {
            ui.column().w_fill().gap(4).children(|ui| {
                let (title, ph) = if provider == RelayProvider::Stalwart {
                    (tr("账户名（可选，留空用 Bearer Token）"), tr("admin（留空则使用 Bearer Token）"))
                } else {
                    (tr("Migadu 账户邮箱（必填）"), tr("admin@example.com（Basic 认证用户名）"))
                };
                ui.text(title).text_sm().muted();
                ui.text_input(&mut state.account)
                    .placeholder(ph)
                    .w_fill();
            });
        }
        if needs.domain {
            ui.column().w_fill().gap(4).children(|ui| {
                let title = if matches!(provider, RelayProvider::Fastmail | RelayProvider::Stalwart) {
                    tr("站点域名（可选，作为 forDomain 上报）")
                } else {
                    tr("自有域名（必填）")
                };
                ui.text(title).text_sm().muted();
                ui.text_input(&mut state.domain)
                    .placeholder("example.com")
                    .w_fill();
            });
        }
        if needs.destination {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.text(tr("转发目标邮箱（必填）")).text_sm().muted();
                ui.text_input(&mut state.destination)
                    .placeholder("your-name@gmail.com")
                    .w_fill();
            });
        }
        // 期望本地部（除 Fastmail / Stalwart 外统一可选提供）。
        if provider != RelayProvider::Fastmail && provider != RelayProvider::Stalwart {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.text(tr("别名本地部（可选，留空随机）")).text_sm().muted();
                ui.text_input(&mut state.local_part)
                    .placeholder("shop")
                    .w_fill();
            });
        }

        // 备注（可选）。
        ui.column().w_fill().gap(4).children(|ui| {
            ui.text(tr("备注（可选）")).text_sm().muted();
            ui.text_input(&mut state.label)
                .placeholder(tr("例如：购物站 / GitHub 专用"))
                .w_fill();
        });
    });

    // ===== 卡 2：生成别名 + 结果区 =====
    let mut want_generate = false;
    let mut want_copy = false;
    let mut want_fill = false;

    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("生成邮箱别名"));

        let mut gen_btn = ui.button(tr("生成邮箱别名")).primary().w_fill().icon(IconName::Plus);
        if state.busy {
            gen_btn = gen_btn.disabled(true).tooltip(tr("正在请求转发服务…"));
        }
        if gen_btn.clicked() {
            want_generate = true;
        }
        if state.busy {
            ui.row().gap(6).items_center().children(|ui| {
                ui.spinner();
                ui.text(tr("后台请求中（HTTP 超时 15 秒）")).text_sm().muted();
            });
        }

        if state.result.is_empty() {
            ui.text(tr("填写 API Key 后点击上方按钮；生成的别名会自动复制到剪贴板并记入生成历史。"))
                .text_sm()
                .muted();
        } else {
            ui.column().gap(6).children(|ui| {
                ui.text(tr("最新别名")).text_sm().muted();
                ui.text(&state.result)
                    .mono()
                    .text_size(15)
                    .w_fill()
                    .line_clamp(2);
                ui.row().gap(8).items_center().children(|ui| {
                    if ui
                        .button(tr("复制"))
                        .outline()
                        .small()
                        .icon(IconName::Copy)
                        .clicked()
                    {
                        want_copy = true;
                    }
                    if ui
                        .button(tr("填入新条目"))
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

    // 持久化非秘密配置（provider/base_url + domain/destination/zone_id/account；绝不存 api_key）。
    let cfg_changed = app.cfg.email_relay.provider != state.provider
        || app.cfg.email_relay.base_url != state.base_url
        || app.cfg.generator_opts.relay_domain != state.domain
        || app.cfg.generator_opts.relay_destination != state.destination
        || app.cfg.generator_opts.relay_zone_id != state.zone_id
        || app.cfg.generator_opts.relay_account != state.account;
    if cfg_changed {
        app.cfg.email_relay.provider = state.provider.clone();
        app.cfg.email_relay.base_url = state.base_url.clone();
        app.cfg.generator_opts.relay_domain = state.domain.clone();
        app.cfg.generator_opts.relay_destination = state.destination.clone();
        app.cfg.generator_opts.relay_zone_id = state.zone_id.clone();
        app.cfg.generator_opts.relay_account = state.account.clone();
        app.save_cfg();
    }

    // 结果区「复制」。
    if want_copy {
        let alias = state.result.clone();
        app.copy_secret(&alias, tr("邮箱别名"));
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
        app.edit_draft.name = if is_en() {
            format!("Email alias {alias}")
        } else {
            format!("邮箱别名 {alias}")
        };
        app.edit_draft.username = alias;
        app.modal_edit_open = true;
    }

    // 生成（Wave 8：经 UiBus 后台执行，HTTP 超时 15 秒不卡 UI 线程；
    // 成功经 RELAY_RESULT 槽回填 + RelayCreated Toast，失败仅 Toast）。
    if want_generate {
        let provider = RelayProvider::parse(&state.provider).unwrap_or_default();
        let api_key = state.api_key.trim().to_owned();
        let needs = provider_needs(provider);
        let missing = match provider {
            _ if api_key.is_empty() => Some(tr("请先填写 API Key（仅会话内存驻留，不写盘）")),
            _ if needs.self_hosted && state.base_url.trim().is_empty() => {
                Some(tr("自建服务必须填写 API 端点（如 https://mail.example.com）"))
            }
            _ if needs.zone_id && state.zone_id.trim().is_empty() => Some(tr("请填写 Cloudflare Zone ID")),
            _ if needs.account && provider != RelayProvider::Stalwart && state.account.trim().is_empty() => {
                Some(tr("请填写 Migadu 账户邮箱"))
            }
            _ if needs.domain && !matches!(provider, RelayProvider::Fastmail | RelayProvider::Stalwart) && state.domain.trim().is_empty() => {
                Some(tr("请填写自有域名"))
            }
            _ if needs.destination && state.destination.trim().is_empty() => {
                Some(tr("请填写转发目标邮箱"))
            }
            _ => None,
        };
        if let Some(message) = missing {
            app.toast_err(tr("配置不完整"), message);
        } else if let Some(bus) = app.bus.clone() {
            state.busy = true;
            let config = RelayConfig {
                provider,
                base_url: state.base_url.trim().to_owned(),
                api_key: SecretString::new(api_key),
                timeout_secs: 15,
                account: state.account.trim().to_owned(),
                zone_id: state.zone_id.trim().to_owned(),
                domain: state.domain.trim().to_owned(),
                local_part: state.local_part.trim().to_owned(),
                destination: state.destination.trim().to_owned(),
            };
            let label_text = state.label.trim().to_owned();
            let label = (!label_text.is_empty()).then_some(label_text);
            // P1-5：记录发起纪元——结果回来时若已锁定（纪元推进）则整体丢弃。
            let spawn_epoch = app.lock_epoch;
            bus.spawn(move |bus| {
                let outcome = create_alias(&config, label.as_deref()).map_err(|e| e.to_string());
                RELAY_RESULT
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .replace((spawn_epoch, outcome.clone()));
                match outcome {
                    Ok(alias) => {
                        let msg = if is_en() { format!("Alias created: {alias}") } else { format!("别名已生成：{alias}") };
                        bus.send(AppMsg::RelayCreated(Ok(msg)));
                    }
                    Err(message) => {
                        // busy 由视图消费结果槽时解除；此处 Toast 即时反馈。
                        let msg = if is_en() { format!("Failed to create alias: {message}") } else { format!("别名生成失败：{message}") };
                        bus.send(AppMsg::RelayCreated(Err(msg)));
                    }
                }
            });
        }
    }

    // 写回局部状态（API Key / 生成结果仅会话内存）。
    ui.local_mut("gen_relay_local", RelayLocal::default, |s| *s = state);
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    /// 擦除原语（Wave 8）：`Zeroize` 原位清空——`api_key` 的 `Zeroizing`
    /// 换新 / Drop 走同一保证。
    #[test]
    fn zeroize_clears_in_place() {
        let mut key = String::from("sk-secret-123456");
        key.zeroize();
        assert!(key.is_empty());
        // Zeroizing 换新路径：旧值 Drop，新值可正常读写。
        let mut wrapped = Zeroizing::new(String::from("sk-another"));
        assert_eq!(wrapped.as_str(), "sk-another");
        wrapped = Zeroizing::default();
        assert!(wrapped.is_empty());
    }

    /// P1-5 回归：结果槽语义——Err 入槽（供视图解 busy）、clear_pending
    /// 丢弃在途结果、take 一次性消费。
    #[test]
    fn relay_result_slot_semantics() {
        clear_pending();
        // Err 也入槽（视图消费时解除 busy 并 Toast）。
        RELAY_RESULT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace((7, Err("HTTP 500".to_owned())));
        let taken = RELAY_RESULT.lock().unwrap_or_else(|e| e.into_inner()).take();
        assert_eq!(taken, Some((7, Err("HTTP 500".to_owned()))));
        // drain 即清：二次 take 为空。
        assert!(RELAY_RESULT.lock().unwrap_or_else(|e| e.into_inner()).take().is_none());
        // 再次入槽 → clear_pending 清掉（lock_now 接线路径）。
        RELAY_RESULT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace((7, Ok("a@b.test".to_owned())));
        clear_pending();
        assert!(RELAY_RESULT.lock().unwrap_or_else(|e| e.into_inner()).take().is_none());
    }
}

//! 设置页「后台服务」与「局域网共享」卡片（Wave 5）：keyvaultd 控制 IPC 薄 UI。
//!
//! 纪律：
//! - 跨帧状态全部经 `ui.local_mut("settings_service_local")`（[`ServiceLocal`]）
//!   局部承载，**严禁**向 app.rs 增加字段；
//! - 网络调用同步阻塞（客户端读写超时 2s；探测 ~500ms），失败一律
//!   `app.toast_err`，绝不 panic；
//! - 按钮操作在容器闭包外统一派发（借用铁律照 views/mod.rs 头注释：
//!   先取 theme、闭包外收集 pending、循环内 `ui.key`）；
//! - LAN 启用开关 / 新设备权限开关 changed 即写 `app.cfg.lan.*` 并
//!   `save_cfg()`（照浏览器卡的立即持久化模式）；bind 草稿在「启动共享」
//!   时落盘；服务模式偏好开关直写 `app.cfg.daemon.enabled` + `save_cfg()`。

use std::time::{Duration, Instant};

use cpui::{IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::daemon_client::{self, DaemonClient, LanInfo, PairingInfo, StatusInfo};
use crate::theme::{card_style, fmt_rel_time};

/// 探测缓存自动刷新间隔（超过即重探测）。
const PROBE_INTERVAL: Duration = Duration::from_secs(10);

/// 卡片跨帧局部状态（`ui.local_mut` 承载；两卡共用一份）。
#[derive(Debug, Clone, Default)]
struct ServiceLocal {
    /// 最近一次 status 探测结果（None = 未运行 / 探测失败）。
    status: Option<StatusInfo>,
    /// 最近探测时刻（>10s 自动重探测）。
    last_probe: Option<Instant>,
    /// 「解锁服务」主密码草稿（仅会话内存，派发后即清）。
    unlock_pw: String,
    /// LAN 监听地址草稿（首帧从 `cfg.lan.bind` 载入）。
    lan_bind: String,
    /// bind 草稿是否已从 cfg 载入（一次性）。
    lan_bind_loaded: bool,
    /// 最近生成的一次性配对码。
    pairing: Option<PairingInfo>,
}

/// 整体刷新：连接默认 socket + status（~500ms 预算，失败 → None）。
fn refresh(local: &mut ServiceLocal) {
    local.status = daemon_client::probe_default();
    if local.status.as_ref().is_none_or(|s| s.locked || !s.lan.enabled) {
        local.pairing = None;
    }
    local.last_probe = Some(Instant::now());
}

/// 探测缓存是否过期（从未探测或 >10s）。
fn stale(local: &ServiceLocal) -> bool {
    local.last_probe.is_none_or(|t| t.elapsed() > PROBE_INTERVAL)
}

/// 操作后局部刷新 LAN 状态（缓存缺失时退化为整体探测）。
fn refresh_lan(local: &mut ServiceLocal) {
    if local.status.is_none() {
        refresh(local);
        return;
    }
    if let Ok(mut client) = DaemonClient::connect(&daemon_client::default_socket_path())
        && let Ok(lan) = client.lan_status()
        && let Some(status) = &mut local.status
    {
        if !lan.enabled {
            local.pairing = None;
        }
        status.lan = lan;
    }
}

/// 将 lan 操作直接返回的最新状态合入探测缓存（免整轮重连）。
fn merge_lan(local: &mut ServiceLocal, lan: LanInfo) {
    if let Some(status) = &mut local.status {
        status.lan = lan;
    }
}

/// RFC 3339 时间串 → Utc（解析失败回退 epoch，不 panic）。
fn parse_ts(s: &str) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&chrono::Utc))
        .unwrap_or_default()
}

/// 「后台服务 / 局域网共享」卡片渲染（壳层已包 `ui.scroll`）。
pub fn render(app: &mut KeyVaultApp, ui: &mut Ui<'_>) {
    // 局部状态：读克隆 → 渲染期间就地改写 → 末尾写回（跨帧持久）。
    let mut local: ServiceLocal =
        ui.local_mut("settings_service_local", ServiceLocal::default, |s| s.clone());

    // LAN bind 草稿一次性载入 + 过期自动重探测。
    if !local.lan_bind_loaded {
        local.lan_bind_loaded = true;
        local.lan_bind = app.cfg.lan.bind.clone();
    }
    if stale(&local) {
        refresh(&mut local);
    }

    let t = ui.theme();
    let card = card_style(&t);
    let socket_path = daemon_client::default_socket_path();
    // LAN 当前状态快照（探测缓存内的 lan 段的克隆，避免后续借用交叉）。
    let lan: Option<LanInfo> = local.status.as_ref().map(|s| s.lan.clone());
    let lan_running = lan.as_ref().is_some_and(|l| l.enabled);
    let running_locked = matches!(&local.status, Some(s) if s.locked);
    let running_unlocked = matches!(&local.status, Some(s) if !s.locked);

    // 延迟派发收集（容器闭包外统一处理）。
    let mut want_refresh = false;
    let mut want_unlock = false;
    let mut want_lock = false;
    let mut want_lan_enable = false;
    let mut want_lan_disable = false;
    let mut want_new_code = false;
    let mut want_copy_fp: Option<String> = None;
    let mut pending_revoke: Option<String> = None;

    // ===== 卡 1：后台服务 =====
    ui.container(card).children(|ui| {
        ui.heading("后台服务");
        ui.text("keyvaultd 后台常驻：关闭本界面后继续服务浏览器插件、SSH Agent 与定时备份。")
            .text_sm()
            .muted();

        form_row(ui, "Socket 路径", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(socket_path.display().to_string())
                    .text_sm()
                    .mono()
                    .truncate()
                    .w_fill();
                if ui.button("刷新")
                    .outline()
                    .small()
                    .icon(IconName::Refresh)
                    .clicked()
                {
                    want_refresh = true;
                }
            });
        });

        form_row(ui, "服务状态", |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                match &local.status {
                    None => {
                        ui.badge("未运行").tone(Tone::Neutral);
                    }
                    Some(s) if s.locked => {
                        ui.badge("运行中 · 已锁定").warning();
                    }
                    Some(s) => {
                        ui.badge(format!("运行中 · 已解锁 {} 条目", s.item_count)).success();
                    }
                }
                if let Some(s) = &local.status {
                    ui.text(format_args!("keyvaultd v{}", s.version))
                        .text_sm()
                        .muted();
                }
            });
        });

        // 服务模式偏好：changed 即持久化（照浏览器卡做法）。
        form_row(ui, "服务模式偏好", |ui| {
            if ui.switch(&mut app.cfg.daemon.enabled, "偏好服务模式（启动时探测 keyvaultd）")
                .changed()
            {
                app.save_cfg();
            }
        });

        // 运行中：解锁（锁定态）或锁定（已解锁态）。
        if running_locked {
            form_row(ui, "主密码", |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    let submitted = ui
                        .text_input(&mut local.unlock_pw)
                        .placeholder("输入主密码解锁后台服务")
                        .password()
                        .revealable()
                        .mono()
                        .w_fill()
                        .response()
                        .submitted();
                    let pw_empty = local.unlock_pw.is_empty();
                    if ui.button("解锁服务")
                        .primary()
                        .small()
                        .icon(IconName::Unlock)
                        .disabled(pw_empty)
                        .clicked()
                        || (submitted && !pw_empty)
                    {
                        want_unlock = true;
                    }
                });
            });
        } else if running_unlocked {
            form_row(ui, "服务解锁", |ui| {
                if ui.button("锁定服务")
                    .outline()
                    .small()
                    .icon(IconName::Lock)
                    .clicked()
                {
                    want_lock = true;
                }
            });
        }
    });

    // ===== 卡 2：局域网共享 =====
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading("局域网共享");
        // 危险色警示行（先提取颜色再调 ui.text）。
        let danger = ui.theme().danger;
        ui.text("默认关闭。仅在你信任的局域网内启用；新设备配对时务必核对本机 TLS 指纹一致。")
            .text_sm()
            .text_color(danger);

        // 启用开关：Wave 8 起不再 changed 即持久化——持久化推迟到
        // `lan_enable` 成功之后（见 want_lan_enable 派发），失败即回滚
        // 内存态，避免「配置说已启用、服务实际没起来」的错觉状态。
        form_row(ui, "启用共享", |ui| {
            if ui.switch(&mut app.cfg.lan.enabled, "启用局域网 HTTPS 共享").changed() {
                if app.cfg.lan.enabled {
                    want_lan_enable = true;
                } else {
                    want_lan_disable = true;
                }
            }
        });

        // 监听地址草稿（「启动共享」或回车时落盘并启动）。
        form_row(ui, "监听地址", |ui| {
            let submitted = ui
                .text_input(&mut local.lan_bind)
                .placeholder("192.168.1.5:8443")
                .mono()
                .w_fill()
                .response()
                .submitted();
            if submitted && !lan_running {
                want_lan_enable = true;
            }
        });

        // 新设备默认权限：changed 即写 cfg + 立即持久化。
        form_row(ui, "新设备权限", |ui| {
            ui.row().w_fill().gap(16).items_center().children(|ui| {
                if ui.switch(&mut app.cfg.lan.read_only, "默认只读").changed() {
                    app.save_cfg();
                }
                if ui.switch(&mut app.cfg.lan.hide_export, "默认隐藏导出").changed() {
                    app.save_cfg();
                }
            });
        });

        // 启停按钮。
        if !lan_running {
            if ui.button("启动共享").primary().icon(IconName::Wifi).clicked() {
                want_lan_enable = true;
            }
        } else {
            if ui.button("停止共享").danger().icon(IconName::WifiOff).clicked() {
                want_lan_disable = true;
            }
        }

        // 运行中状态区：bind / TLS 指纹 / 一次性配对码 / 已配对设备。
        if let Some(l) = &lan
            && l.enabled
        {
            form_row(ui, "监听", |ui| {
                ui.text(&l.bind).text_sm().mono();
            });

            // TLS SHA-256 指纹：mono 展示 + 一键整段复制（供配对端核对）。
            form_row(ui, "TLS 指纹", |ui| {
                ui.column().gap(4).children(|ui| {
                    ui.text("新设备输入配对码前，请核对此 SHA-256 指纹与本机一致。")
                        .text_sm()
                        .muted();
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(&l.tls_sha256).text_sm().mono().truncate().w_fill();
                        if ui.button("复制指纹")
                            .ghost()
                            .small()
                            .icon(IconName::Copy)
                            .clicked()
                        {
                            want_copy_fp = Some(l.tls_sha256.clone());
                        }
                    });
                });
            });

            // 一次性配对码区（「生成新配对码」→ 6 位码 + 过期时间）。
            form_row(ui, "配对码", |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if let Some(p) = &local.pairing {
                        ui.text(&p.code).mono().text_size(16);
                        ui.text(format_args!("过期：{}", p.expires_at))
                            .text_sm()
                            .muted();
                    } else {
                        ui.text("无活跃配对码").text_sm().muted();
                    }
                    if ui.button("生成新配对码")
                        .outline()
                        .small()
                        .icon(IconName::Plus)
                        .clicked()
                    {
                        want_new_code = true;
                    }
                });
            });

            // 已配对设备列表：名称 / 权限徽章 / 时间 / 撤销（延迟派发）。
            if l.devices.is_empty() {
                ui.text("尚无已配对设备。").text_sm().muted();
            } else {
                ui.text("已配对设备").text_sm().muted();
                for dev in &l.devices {
                    let mut revoke = false;
                    ui.key(&dev.id, |ui| {
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            ui.text(&dev.name).text_sm();
                            if dev.read_only {
                                ui.badge("只读").tone(Tone::Neutral);
                            } else {
                                ui.badge("可写").warning();
                            }
                            if dev.hide_export {
                                ui.badge("隐藏导出").tone(Tone::Neutral);
                            }
                            ui.text(fmt_rel_time(parse_ts(&dev.paired_at)))
                                .text_sm()
                                .muted()
                                .truncate();
                            if ui.button("")
                                .danger()
                                .small()
                                .icon(IconName::Trash)
                                .icon_only()
                                .tooltip("撤销设备")
                                .clicked()
                            {
                                revoke = true;
                            }
                        });
                    });
                    if revoke {
                        pending_revoke = Some(dev.id.clone());
                    }
                }
            }
        }
    });

    // ===== 循环外统一派发（网络调用同步阻塞 ≤2s；失败 toast）=====
    if want_refresh {
        refresh(&mut local);
    }
    if want_unlock {
        let pw = std::mem::take(&mut local.unlock_pw);
        match DaemonClient::connect(&socket_path).and_then(|mut c| c.unlock(&pw)) {
            Ok(()) => {
                app.toast_ok("服务已解锁", "keyvaultd 已解密保险库，开始服务后台请求");
                refresh(&mut local);
            }
            Err(e) => app.toast_err("解锁服务失败", e),
        }
    }
    if want_lock {
        match DaemonClient::connect(&socket_path).and_then(|mut c| c.lock()) {
            Ok(()) => {
                app.toast_ok("服务已锁定", "keyvaultd 内存明文已擦除");
                refresh(&mut local);
            }
            Err(e) => app.toast_err("锁定服务失败", e),
        }
    }
    if want_lan_enable {
        let bind = local.lan_bind.trim().to_owned();
        if bind.is_empty() {
            // 回滚开关内存态（未持久化过，无需写盘）。
            app.cfg.lan.enabled = false;
            app.toast_err("请填写监听地址", "形如 192.168.1.5:8443");
        } else {
            // Wave 8：先起服务，成功后才持久化 `cfg.lan.enabled = true` 与 `bind`；
            // 失败不改写内存中的 `cfg.lan.bind` 并回滚开关（配置文件无残留）。
            let (read_only, hide_export) = (app.cfg.lan.read_only, app.cfg.lan.hide_export);
            match DaemonClient::connect(&socket_path).and_then(|mut c| {
                c.lan_enable(&bind, read_only, hide_export)
            }) {
                Ok(info) => {
                    app.cfg.lan.bind = bind;
                    app.cfg.lan.enabled = true;
                    app.save_cfg();
                    app.toast_ok("局域网共享已启动", format!("监听 {}", info.bind));
                    merge_lan(&mut local, info);
                }
                Err(e) => {
                    app.cfg.lan.enabled = false;
                    app.toast_err("启动共享失败", e);
                }
            }
        }
    }
    if want_lan_disable {
        app.cfg.lan.enabled = false;
        app.save_cfg();
        match DaemonClient::connect(&socket_path).and_then(|mut c| c.lan_disable()) {
            Ok(()) => {
                local.pairing = None;
                app.toast_ok("局域网共享已停止", "LAN 监听已关闭");
                refresh_lan(&mut local);
            }
            Err(e) => app.toast_err("停止共享失败", e),
        }
    }
    if want_new_code {
        match DaemonClient::connect(&socket_path).and_then(|mut c| c.lan_new_code()) {
            Ok(p) => {
                app.toast_ok("已生成新配对码", format!("{}，过期 {}", p.code, p.expires_at));
                local.pairing = Some(p);
            }
            Err(e) => app.toast_err("生成配对码失败", e),
        }
    }
    if let Some(device) = pending_revoke {
        match DaemonClient::connect(&socket_path).and_then(|mut c| c.lan_revoke(&device)) {
            Ok(()) => {
                app.toast_ok("已撤销设备", "该设备的访问令牌已吊销");
                refresh_lan(&mut local);
            }
            Err(e) => app.toast_err("撤销设备失败", e),
        }
    }
    if let Some(fp) = want_copy_fp {
        if crate::platform::copy_text(&fp) {
            app.toast_ok(
                "已复制",
                "TLS 指纹已进入剪贴板（不启动自动清空倒计时）",
            );
        } else {
            app.toast_err("复制失败", "剪贴板不可用");
        }
    }

    // 写回局部状态。
    ui.local_mut("settings_service_local", ServiceLocal::default, |s| *s = local);
}

/// 表单行：固定宽 156 标签列 + 填充控件区（与 settings.rs 同规范）。
fn form_row(ui: &mut Ui<'_>, label: &str, control: impl FnOnce(&mut Ui<'_>)) {
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.container(Style::row().w(156).items_center()).children(|ui| {
            ui.text(label).text_sm().muted();
        });
        ui.column().w_fill().children(|ui| control(ui));
    });
}

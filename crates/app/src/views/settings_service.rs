//! 设置页「后台服务」与「局域网共享」卡片（Wave 5 + Wave 9 异步 IPC 与 PQC 开关）：
//! keyvaultd 控制 IPC 薄 UI。
//!
//! 纪律：
//! - 跨帧状态全部经 `ui.local_mut("settings_service_local")`（[`ServiceLocal`]）
//!   局部承载，**严禁**向 app.rs 增加字段；
//! - 探测与全部 IPC 操作一律投递后台线程执行，结果写入静态 [`SERVICE_OUTCOMES`]，
//!   通过 `app.bus` 唤醒重绘后在每帧顶部 drain，避免慢 daemon 阻塞 UI 线程；
//! - 按钮操作在容器闭包外统一派发（借用铁律：先取 theme、闭包外收集 pending、
//!   循环内 `ui.key`）；
//! - LAN 启用开关失败时回滚内存态；新设备权限、`pqc_tls` 与 `secret_service`
//!   开关 changed 即写 `app.cfg` 并 `save_cfg()`。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use cpui::{IconName, Style, Tone, Ui};

use crate::app::KeyVaultApp;
use crate::bus::{AppMsg, UiBus};
use crate::daemon_client::{self, DaemonClient, LanInfo, PairingInfo, StatusInfo};
use crate::i18n::{is_en, tr};
use crate::theme::{card_style, fmt_rel_time};

/// 探测缓存自动刷新间隔（超过即异步重探测）。
const PROBE_INTERVAL: Duration = Duration::from_secs(10);

/// 后台 IPC 结果交接槽（worker → UI 线程每帧 drain）。
static SERVICE_OUTCOMES: Mutex<Vec<ServiceOutcome>> = Mutex::new(Vec::new());

/// 后台 IPC 操作完成结果。
enum ServiceOutcome {
    Probed(Option<StatusInfo>),
    Unlocked(Result<(), String>),
    Locked(Result<(), String>),
    BackedUp(Result<String, String>),
    Quit(Result<(), String>),
    LanStatus(Result<LanInfo, String>),
    LanEnabled {
        bind: String,
        result: Result<LanInfo, String>,
    },
    LanDisabled(Result<(), String>),
    NewCode(Result<PairingInfo, String>),
    Revoked(Result<(), String>),
}

/// 卡片跨帧局部状态（`ui.local_mut` 承载；两卡共用一份）。
#[derive(Debug, Clone, Default)]
struct ServiceLocal {
    /// 最近一次 status 探测结果（None = 未运行 / 探测失败）。
    status: Option<StatusInfo>,
    /// 最近探测发起时刻（>10s 自动异步重探测）。
    last_probe: Option<Instant>,
    /// 后台 status 探测是否在途。
    probing: bool,
    /// 后台控制 IPC 操作是否在途（禁用操作按钮防重入）。
    busy: bool,
    /// 「解锁服务」主密码草稿（仅会话内存，派发后即清）。
    unlock_pw: String,
    /// LAN 监听地址草稿（首帧从 `cfg.lan.bind` 载入）。
    lan_bind: String,
    /// bind 草稿是否已从 cfg 载入（一次性）。
    lan_bind_loaded: bool,
    /// 最近生成的一次性配对码。
    pairing: Option<PairingInfo>,
    /// 最近对齐的锁定纪元（变化时擦除 `unlock_pw` 草稿）。
    epoch: u64,
}

/// 投递后台 IPC 线程并在完成后经 `UiBus` 唤醒 UI 线程重绘。
fn spawn_ipc(bus: Option<UiBus>, job: impl FnOnce() -> ServiceOutcome + Send + 'static) {
    std::thread::spawn(move || {
        let outcome = job();
        SERVICE_OUTCOMES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(outcome);
        if let Some(b) = bus {
            // 复用空操作变体仅作 Waker 重绘唤醒，避免触发 DaemonProbed 接管分支。
            b.send(AppMsg::BiometricCacheUpdated);
        }
    });
}

/// 异步整体探测：默认 socket + status（~500ms 预算，失败 → None）。
fn spawn_probe(bus: Option<UiBus>, local: &mut ServiceLocal) {
    if local.probing {
        return;
    }
    local.probing = true;
    local.last_probe = Some(Instant::now());
    spawn_ipc(bus, || ServiceOutcome::Probed(daemon_client::probe_default()));
}

/// 操作后异步刷新 LAN 状态（缓存缺失时退化为整体探测）。
fn spawn_refresh_lan(bus: Option<UiBus>, local: &mut ServiceLocal) {
    if local.status.is_none() {
        spawn_probe(bus, local);
        return;
    }
    let path = daemon_client::default_socket_path();
    spawn_ipc(bus, move || {
        let res = DaemonClient::connect(&path).and_then(|mut c| c.lan_status());
        ServiceOutcome::LanStatus(res)
    });
}

/// 探测缓存是否过期（从未探测或 >10s）。
fn stale(local: &ServiceLocal) -> bool {
    !local.probing && local.last_probe.is_none_or(|t| t.elapsed() > PROBE_INTERVAL)
}

/// 将 lan 操作直接返回的最新状态合入探测缓存（免整轮重连）。
fn merge_lan(local: &mut ServiceLocal, lan: LanInfo) {
    if !lan.enabled {
        local.pairing = None;
    }
    if let Some(status) = &mut local.status {
        status.lan = lan;
    }
}

/// 每帧 drain 后台 IPC 结果并回写状态 / Toast。
fn drain_outcomes(app: &mut KeyVaultApp, local: &mut ServiceLocal) {
    let outcomes: Vec<ServiceOutcome> = std::mem::take(
        &mut *SERVICE_OUTCOMES.lock().unwrap_or_else(|e| e.into_inner()),
    );
    let bus = app.bus.clone();
    for outcome in outcomes {
        match outcome {
            ServiceOutcome::Probed(status) => {
                local.probing = false;
                local.status = status;
                if local.status.as_ref().is_none_or(|s| s.locked || !s.lan.enabled) {
                    local.pairing = None;
                }
            }
            ServiceOutcome::Unlocked(res) => {
                local.busy = false;
                match res {
                    Ok(()) => {
                        app.toast_ok(tr("服务已解锁"), tr("keyvaultd 已解密保险库，开始服务后台请求"));
                        spawn_probe(bus.clone(), local);
                    }
                    Err(e) => app.toast_err(tr("解锁服务失败"), e),
                }
            }
            ServiceOutcome::Locked(res) => {
                local.busy = false;
                match res {
                    Ok(()) => {
                        app.toast_ok(tr("服务已锁定"), tr("keyvaultd 内存明文已擦除"));
                        spawn_probe(bus.clone(), local);
                    }
                    Err(e) => app.toast_err(tr("锁定服务失败"), e),
                }
            }
            ServiceOutcome::BackedUp(res) => {
                local.busy = false;
                match res {
                    Ok(path) => app.toast_ok(tr("后台备份完成"), if is_en() { format!("Written to {path}") } else { format!("已写入 {path}") }),
                    Err(e) => app.toast_err(tr("后台备份失败"), e),
                }
            }
            ServiceOutcome::Quit(res) => {
                local.busy = false;
                match res {
                    Ok(()) => {
                        local.status = None;
                        local.pairing = None;
                        local.unlock_pw.clear();
                        app.toast_ok(tr("后台服务已停止"), tr("keyvaultd 正在优雅退出"));
                    }
                    Err(e) => app.toast_err(tr("停止后台服务失败"), e),
                }
            }
            ServiceOutcome::LanStatus(res) => {
                if let Ok(lan) = res {
                    merge_lan(local, lan);
                }
            }
            ServiceOutcome::LanEnabled { bind, result } => {
                local.busy = false;
                match result {
                    Ok(info) => {
                        app.cfg.lan.bind = bind;
                        app.cfg.lan.enabled = true;
                        app.save_cfg();
                        app.toast_ok(tr("局域网共享已启动"), if is_en() { format!("Listening on {}", info.bind) } else { format!("监听 {}", info.bind) });
                        merge_lan(local, info);
                    }
                    Err(e) => {
                        app.cfg.lan.enabled = false;
                        app.toast_err(tr("启动共享失败"), e);
                    }
                }
            }
            ServiceOutcome::LanDisabled(res) => {
                local.busy = false;
                match res {
                    Ok(()) => {
                        local.pairing = None;
                        app.toast_ok(tr("局域网共享已停止"), tr("LAN 监听已关闭"));
                        spawn_refresh_lan(bus.clone(), local);
                    }
                    Err(e) => app.toast_err(tr("停止共享失败"), e),
                }
            }
            ServiceOutcome::NewCode(res) => {
                local.busy = false;
                match res {
                    Ok(p) => {
                        app.toast_ok(tr("已生成新配对码"), if is_en() { format!("{}, expires {}", p.code, p.expires_at) } else { format!("{}，过期 {}", p.code, p.expires_at) });
                        local.pairing = Some(p);
                    }
                    Err(e) => app.toast_err(tr("生成配对码失败"), e),
                }
            }
            ServiceOutcome::Revoked(res) => {
                local.busy = false;
                match res {
                    Ok(()) => {
                        app.toast_ok(tr("已撤销设备"), tr("该设备的访问令牌已吊销"));
                        spawn_refresh_lan(bus.clone(), local);
                    }
                    Err(e) => app.toast_err(tr("撤销设备失败"), e),
                }
            }
        }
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
    let mut local: ServiceLocal =
        ui.local_mut("settings_service_local", ServiceLocal::default, |s| s.clone());

    if local.epoch != app.lock_epoch {
        local.epoch = app.lock_epoch;
        local.unlock_pw.clear();
    }
    drain_outcomes(app, &mut local);
    if !local.lan_bind_loaded {
        local.lan_bind_loaded = true;
        local.lan_bind = app.cfg.lan.bind.clone();
    }
    if stale(&local) {
        spawn_probe(app.bus.clone(), &mut local);
    }

    let t = ui.theme();
    let card = card_style(&t);
    let socket_path = daemon_client::default_socket_path();
    let lan: Option<LanInfo> = local.status.as_ref().map(|s| s.lan.clone());
    let lan_running = lan.as_ref().is_some_and(|l| l.enabled);
    let running_locked = matches!(&local.status, Some(s) if s.locked);
    let running_unlocked = matches!(&local.status, Some(s) if !s.locked);
    let busy = local.busy;
    let probing = local.probing;

    // 延迟派发收集（容器闭包外统一处理）。
    let mut want_refresh = false;
    let mut want_unlock = false;
    let mut want_lock = false;
    let mut want_backup = false;
    let mut want_quit = false;
    let mut want_lan_enable = false;
    let mut want_lan_disable = false;
    let mut want_new_code = false;
    let mut want_copy_fp: Option<String> = None;
    let mut pending_revoke: Option<String> = None;

    // ===== 卡 1：后台服务 =====
    ui.container(card).children(|ui| {
        ui.heading(tr("后台服务"));
        ui.text(tr("keyvaultd 后台常驻：关闭本界面后继续服务浏览器插件、SSH Agent 与定时备份。"))
            .text_sm()
            .muted();

        form_row(ui, tr("Socket 路径"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(socket_path.display().to_string())
                    .text_sm()
                    .mono()
                    .truncate()
                    .w_fill();
                if ui.button(tr("刷新"))
                    .outline()
                    .small()
                    .icon(IconName::Refresh)
                    .disabled(probing)
                    .clicked()
                {
                    want_refresh = true;
                }
            });
        });

        form_row(ui, tr("服务状态"), |ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                match &local.status {
                    None => { ui.badge(tr("未运行")).tone(Tone::Neutral); }
                    Some(s) if s.locked => { ui.badge(tr("运行中 · 已锁定")).warning(); }
                    Some(s) => {
                        ui.badge(if is_en() { format!("Running · Unlocked ({} items)", s.item_count) } else { format!("运行中 · 已解锁 {} 条目", s.item_count) }).success();
                    }
                }
                if let Some(s) = &local.status {
                    ui.text(format_args!("keyvaultd v{}", s.version))
                        .text_sm()
                        .muted();
                }
                if probing || busy {
                    ui.spinner();
                    ui.text(tr(if busy { "处理中…" } else { "探测中…" }))
                        .text_sm()
                        .muted();
                }
            });
        });

        form_row(ui, tr("服务模式偏好"), |ui| {
            if ui.switch(&mut app.cfg.daemon.enabled, tr("偏好服务模式（启动时探测 keyvaultd）"))
                .changed()
            {
                app.save_cfg();
            }
        });

        form_row(ui, tr("Linux 密钥环服务"), |ui| {
            ui.column().gap(4).children(|ui| {
                if ui
                    .switch(
                        &mut app.cfg.daemon.secret_service,
                        tr("Linux 密钥环服务（org.freedesktop.secrets）"),
                    )
                    .changed()
                {
                    app.save_cfg();
                }
                ui.text(tr("keyvaultd 重启生效，纯 Rust zbus，零 libdbus。"))
                    .text_sm()
                    .muted();
            });
        });

        if running_locked {
            form_row(ui, tr("主密码"), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    let submitted = ui
                        .text_input(&mut local.unlock_pw)
                        .placeholder(tr("输入主密码解锁后台服务"))
                        .password()
                        .revealable()
                        .mono()
                        .w_fill()
                        .response()
                        .submitted();
                    let pw_empty = local.unlock_pw.is_empty();
                    if ui.button(tr("解锁服务"))
                        .primary()
                        .small()
                        .icon(IconName::Unlock)
                        .disabled(pw_empty || busy)
                        .clicked()
                        || (submitted && !pw_empty && !busy)
                    {
                        want_unlock = true;
                    }
                    if ui.button(tr("停止服务"))
                        .danger()
                        .small()
                        .disabled(busy)
                        .clicked()
                    {
                        want_quit = true;
                    }
                });
            });
        } else if running_unlocked {
            form_row(ui, tr("服务控制"), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if ui.button(tr("锁定服务"))
                        .outline()
                        .small()
                        .icon(IconName::Lock)
                        .disabled(busy)
                        .clicked()
                    {
                        want_lock = true;
                    }
                    if ui.button(tr("立即备份"))
                        .outline()
                        .small()
                        .icon(IconName::Save)
                        .disabled(busy)
                        .clicked()
                    {
                        want_backup = true;
                    }
                    if ui.button(tr("停止服务"))
                        .danger()
                        .small()
                        .disabled(busy)
                        .clicked()
                    {
                        want_quit = true;
                    }
                });
            });
        }
    });

    // ===== 卡 2：局域网共享 =====
    let card = card_style(&t);
    ui.container(card).children(|ui| {
        ui.heading(tr("局域网共享"));
        let danger = ui.theme().danger;
        ui.text(tr("默认关闭。仅在你信任的局域网内启用；新设备配对时务必核对本机 TLS 指纹一致。"))
            .text_sm()
            .text_color(danger);

        form_row(ui, tr("启用共享"), |ui| {
            if ui.switch(&mut app.cfg.lan.enabled, tr("启用局域网 HTTPS 共享")).changed() {
                if app.cfg.lan.enabled {
                    want_lan_enable = true;
                } else {
                    want_lan_disable = true;
                }
            }
        });

        form_row(ui, tr("监听地址"), |ui| {
            let submitted = ui
                .text_input(&mut local.lan_bind)
                .placeholder("192.168.1.5:8443")
                .mono()
                .w_fill()
                .response()
                .submitted();
            if submitted && !lan_running && !busy {
                want_lan_enable = true;
            }
        });

        form_row(ui, tr("新设备权限"), |ui| {
            ui.row().w_fill().gap(16).items_center().children(|ui| {
                if ui.switch(&mut app.cfg.lan.read_only, tr("默认只读")).changed() {
                    app.save_cfg();
                }
                if ui.switch(&mut app.cfg.lan.hide_export, tr("默认隐藏导出")).changed() {
                    app.save_cfg();
                }
            });
        });

        form_row(ui, tr("混合后量子 TLS"), |ui| {
            ui.column().gap(4).children(|ui| {
                if ui
                    .switch(
                        &mut app.cfg.lan.pqc_tls,
                        tr("抗量子混合 TLS（X25519MLKEM768）"),
                    )
                    .changed()
                {
                    app.save_cfg();
                }
                ui.text(tr("启动或重启局域网共享后生效。"))
                    .text_sm()
                    .muted();
            });
        });

        ui.row().w_fill().gap(8).items_center().children(|ui| {
            if !lan_running {
                if ui.button(tr("启动共享"))
                    .primary()
                    .icon(IconName::Wifi)
                    .disabled(busy)
                    .clicked()
                {
                    want_lan_enable = true;
                }
            } else if ui.button(tr("停止共享"))
                .danger()
                .icon(IconName::WifiOff)
                .disabled(busy)
                .clicked()
            {
                want_lan_disable = true;
            }
            if busy {
                ui.spinner();
                ui.text(tr("后台通信中…")).text_sm().muted();
            }
        });

        // 运行中状态区：bind / PQC 徽章 / TLS 指纹 / 一次性配对码 / 已配对设备。
        if let Some(l) = &lan
            && l.enabled
        {
            form_row(ui, tr("监听"), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    ui.text(&l.bind).text_sm().mono();
                    if l.pqc_tls {
                        ui.badge(tr("PQC 混合 TLS"))
                            .success()
                            .tooltip(tr("X25519MLKEM768 混合密钥交换已激活"));
                    } else {
                        ui.badge(tr("传统 TLS"))
                            .tone(Tone::Neutral)
                            .tooltip(tr("未启用 X25519MLKEM768 混合密钥交换"));
                    }
                });
            });

            form_row(ui, tr("TLS 指纹"), |ui| {
                ui.column().gap(4).children(|ui| {
                    ui.text(tr("新设备输入配对码前，请核对此 SHA-256 指纹与本机一致。"))
                        .text_sm()
                        .muted();
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        ui.text(&l.tls_sha256).text_sm().mono().truncate().w_fill();
                        if ui.button(tr("复制指纹"))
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

            form_row(ui, tr("配对码"), |ui| {
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    if let Some(p) = &local.pairing {
                        ui.text(&p.code).mono().text_size(16);
                        ui.text(if is_en() { format!("Expires: {}", p.expires_at) } else { format!("过期：{}", p.expires_at) })
                            .text_sm()
                            .muted();
                    } else {
                        ui.text(tr("无活跃配对码")).text_sm().muted();
                    }
                    if ui.button(tr("生成新配对码"))
                        .outline()
                        .small()
                        .icon(IconName::Plus)
                        .disabled(busy)
                        .clicked()
                    {
                        want_new_code = true;
                    }
                });
            });

            if l.devices.is_empty() {
                ui.text(tr("尚无已配对设备。")).text_sm().muted();
            } else {
                ui.text(tr("已配对设备")).text_sm().muted();
                for dev in &l.devices {
                    let mut revoke = false;
                    ui.key(&dev.id, |ui| {
                        ui.row().w_fill().gap(10).items_center().children(|ui| {
                            ui.text(&dev.name).text_sm();
                            if dev.read_only {
                                ui.badge(tr("只读")).tone(Tone::Neutral);
                            } else {
                                ui.badge(tr("可写")).warning();
                            }
                            if dev.hide_export {
                                ui.badge(tr("隐藏导出")).tone(Tone::Neutral);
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
                                .disabled(busy)
                                .tooltip(tr("撤销设备"))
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

    // ===== 循环外统一派发（全部后台异步执行，零 UI 线程 socket 阻塞）=====
    let bus = app.bus.clone();
    if want_refresh {
        spawn_probe(bus.clone(), &mut local);
    }
    if want_unlock && !local.busy {
        let pw = std::mem::take(&mut local.unlock_pw);
        let path = socket_path.clone();
        local.busy = true;
        spawn_ipc(bus.clone(), move || {
            let res = DaemonClient::connect(&path).and_then(|mut c| c.unlock(&pw));
            ServiceOutcome::Unlocked(res)
        });
    }
    if want_lock && !local.busy {
        let path = socket_path.clone();
        local.busy = true;
        spawn_ipc(bus.clone(), move || {
            let res = DaemonClient::connect(&path).and_then(|mut c| c.lock());
            ServiceOutcome::Locked(res)
        });
    }
    if want_backup && !local.busy {
        let path = socket_path.clone();
        local.busy = true;
        spawn_ipc(bus.clone(), move || {
            let res = DaemonClient::connect(&path).and_then(|mut c| c.backup_now());
            ServiceOutcome::BackedUp(res)
        });
    }
    if want_quit && !local.busy {
        let path = socket_path.clone();
        local.busy = true;
        spawn_ipc(bus.clone(), move || {
            let res = DaemonClient::connect(&path)
                .and_then(|mut c| c.request(serde_json::json!({ "op": "quit" })).map(|_| ()));
            ServiceOutcome::Quit(res)
        });
    }
    if want_lan_enable && !local.busy {
        let bind = local.lan_bind.trim().to_owned();
        if bind.is_empty() {
            app.cfg.lan.enabled = false;
            app.toast_err(tr("请填写监听地址"), tr("形如 192.168.1.5:8443"));
        } else {
            let (read_only, hide_export, pqc_tls) =
                (app.cfg.lan.read_only, app.cfg.lan.hide_export, app.cfg.lan.pqc_tls);
            let path = socket_path.clone();
            local.busy = true;
            spawn_ipc(bus.clone(), move || {
                let result = DaemonClient::connect(&path)
                    .and_then(|mut c| c.lan_enable(&bind, read_only, hide_export, pqc_tls));
                ServiceOutcome::LanEnabled { bind, result }
            });
        }
    }
    if want_lan_disable && !local.busy {
        app.cfg.lan.enabled = false;
        app.save_cfg();
        let path = socket_path.clone();
        local.busy = true;
        spawn_ipc(bus.clone(), move || {
            let res = DaemonClient::connect(&path).and_then(|mut c| c.lan_disable());
            ServiceOutcome::LanDisabled(res)
        });
    }
    if want_new_code && !local.busy {
        let path = socket_path.clone();
        local.busy = true;
        spawn_ipc(bus.clone(), move || {
            let res = DaemonClient::connect(&path).and_then(|mut c| c.lan_new_code());
            ServiceOutcome::NewCode(res)
        });
    }
    if let Some(device) = pending_revoke
        && !local.busy
    {
        let path = socket_path;
        local.busy = true;
        spawn_ipc(bus, move || {
            let res = DaemonClient::connect(&path).and_then(|mut c| c.lan_revoke(&device));
            ServiceOutcome::Revoked(res)
        });
    }
    if let Some(fp) = want_copy_fp {
        if crate::platform::copy_text(&fp) {
            app.toast_ok(tr("已复制"), tr("TLS 指纹已进入剪贴板（不启动自动清空倒计时）"));
        } else {
            app.toast_err(tr("复制失败"), tr("剪贴板不可用"));
        }
    }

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

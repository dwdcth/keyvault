//! keyvaultd 控制 IPC 薄客户端（Wave 5）：**行分帧 JSON** 协议的 app 侧镜像。
//!
//! 契约来源：`crates/daemon/src/proto.rs`（冻结）。本文件**不依赖** daemon
//! crate，独立镜像解析：请求 `{"id":N,"op":…}`（id 自增）单行写 `\n`，
//! 响应 `{"id":N,"ok":bool,"error"?,"result"?}` 单行读；`ok:false` →
//! `Err(error 文案)`。挂载：`main.rs` 由主代理接线（`mod daemon_client;`）。
//!
//! 附加职责：`--prompt <id>` 薄客户端审批窗（[`run_prompt_dialog`]，
//! 独立迷你 cpui App；UI 不可用时退化为 [`prompt_flow`] 纯协议往返）。

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(windows)]
use keyvault_browser_bridge::win_pipe::PipeStream;

use serde::Deserialize;
use serde_json::{Value, json};

use cpui::{App, AppControl, Options, Style, Ui};
use std::cell::RefCell;
use std::rc::Rc;

/// 控制 IPC 默认 socket 路径（镜像 `daemon::default_socket_path` 语义）：
/// Unix `$XDG_RUNTIME_DIR/keyvaultd.sock`，XDG 缺失回退 `$TMPDIR` / `/tmp`；
/// Windows 当前用户专属命名管道 `\\.\pipe\keyvaultd_<USERNAME>`
/// （`browser-bridge` `win_pipe::user_pipe_path`）。
pub fn default_socket_path() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(keyvault_browser_bridge::win_pipe::user_pipe_path("keyvaultd"))
    }
    #[cfg(not(windows))]
    {
        fn base() -> PathBuf {
            if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR")
                && !dir.is_empty()
            {
                return PathBuf::from(dir);
            }
            if let Some(tmp) = std::env::var_os("TMPDIR")
                && !tmp.is_empty()
            {
                return PathBuf::from(tmp);
            }
            PathBuf::from("/tmp")
        }
        base().join("keyvaultd.sock")
    }
}

// ===== 镜像载荷结构（字段名与 proto.rs 严格一致；仅 Deserialize）=====

/// `status` 的 result 载荷（proto.rs `StatusInfo` 镜像）。
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct StatusInfo {
    /// 保险库是否锁定。
    pub locked: bool,
    /// 保险库文件路径。
    pub vault_path: String,
    /// 条目总数（锁定时 0）。
    pub item_count: usize,
    /// 自动锁定分钟数。
    pub auto_lock_minutes: u32,
    /// LAN 服务状态。
    pub lan: LanInfo,
    /// 协议 / 服务版本。
    pub version: String,
}

/// LAN 状态（proto.rs `LanInfo` 镜像）。
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct LanInfo {
    /// 是否启用。
    pub enabled: bool,
    /// 监听地址（未启用为空串）。
    pub bind: String,
    /// 证书 SHA-256 指纹（未启用为空串）。
    pub tls_sha256: String,
    /// 是否存在未过期配对码。
    pub code_active: bool,
    /// 是否启用抗量子混合 TLS（X25519MLKEM768）。
    #[serde(default)]
    pub pqc_tls: bool,
    /// 已配对设备（按配对时间倒序）。
    pub devices: Vec<DeviceInfo>,
}

/// 已配对设备（proto.rs `DeviceInfo` 镜像）。
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct DeviceInfo {
    /// 设备 ID。
    pub id: String,
    /// 设备名。
    pub name: String,
    /// 只读模式。
    pub read_only: bool,
    /// 隐藏导出。
    pub hide_export: bool,
    /// 配对时刻（RFC 3339）。
    pub paired_at: String,
    /// 最近请求时刻（RFC 3339；从未请求为 `None`）。
    #[serde(default)]
    pub last_seen: Option<String>,
}

/// `lan new_code` 的 result 载荷（proto.rs `PairingInfo` 镜像）。
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PairingInfo {
    /// 6 位数字码。
    pub code: String,
    /// 过期时刻（RFC 3339）。
    pub expires_at: String,
}

/// 审批提示摘要（`prompt list` 元素 / `prompt get` 载荷镜像）。
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct PromptSummary {
    /// 提示 ID。
    pub id: String,
    /// 种类：`browser_pair` / `ssh_sign`。
    pub kind: String,
    /// 人读摘要。
    pub summary: String,
}

/// 服务端响应镜像（仅本侧需要的字段）。
#[derive(Debug, Deserialize)]
struct WireResponse {
    /// 回显请求序号。
    #[serde(default)]
    id: u64,
    /// 是否成功。
    ok: bool,
    /// 失败原因。
    #[serde(default)]
    error: Option<String>,
    /// 成功载荷。
    #[serde(default)]
    result: Option<Value>,
}

/// `Value` → 镜像结构解析辅助（app 侧统一错误文案）。
pub fn from_value<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, String> {
    serde_json::from_value(value).map_err(|e| format!("解析 daemon 响应失败：{e}"))
}

/// 组装并编码单行请求（注入 `id`；`body` 为 op 字段集，键覆盖合并）。
fn encode_request(id: u64, body: &Value) -> Result<String, String> {
    let mut req = json!({ "id": id });
    if let (Some(dst), Some(src)) = (req.as_object_mut(), body.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    serde_json::to_string(&req).map_err(|e| format!("请求编码失败：{e}"))
}

/// keyvaultd 控制连接（一问一答锁步；每请求读写超时 2 秒）。Unix 走
/// `UnixStream`；Windows 走命名管道 `\\.\pipe\keyvaultd_<USERNAME>`
/// （`browser-bridge` `win_pipe::PipeStream`，与 daemon `ipc_win` 对端）。
pub struct DaemonClient {
    #[cfg(unix)]
    stream: UnixStream,
    #[cfg(windows)]
    stream: PipeStream,
    next_id: u64,
}

/// Windows：管道名即路径文本（默认路径出自 `user_pipe_path`，恒为
/// ASCII 合法管道名；配置路径经 `to_string_lossy` 容错转换）。
#[cfg(windows)]
fn pipe_name(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// 设置读写超时（Unix socket 与 Windows 管道句柄同语义：到点后读写
/// 返回 `TimedOut` 错误，连接保持可重试）。
#[cfg(unix)]
fn apply_io_timeouts(stream: &mut UnixStream, timeout: Duration) -> Result<(), String> {
    stream.set_read_timeout(Some(timeout)).map_err(|e| format!("设置读超时失败：{e}"))?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| format!("设置写超时失败：{e}"))
}

#[cfg(windows)]
fn apply_io_timeouts(stream: &mut PipeStream, timeout: Duration) -> Result<(), String> {
    stream.set_read_timeout(Some(timeout)).map_err(|e| format!("设置读超时失败：{e}"))?;
    stream.set_write_timeout(Some(timeout)).map_err(|e| format!("设置写超时失败：{e}"))
}

impl DaemonClient {
    /// 连接控制 socket（读写超时 2s；Unix `UnixStream::connect`，Windows
    /// `win_pipe::PipeStream::connect`）。
    pub fn connect(path: &Path) -> Result<Self, String> {
        #[cfg(unix)]
        let mut stream = UnixStream::connect(path)
            .map_err(|e| format!("连接 keyvaultd 失败（{}）：{e}", path.display()))?;
        #[cfg(windows)]
        let mut stream = PipeStream::connect(&pipe_name(path))
            .map_err(|e| format!("连接 keyvaultd 失败（{}）：{e}", path.display()))?;
        apply_io_timeouts(&mut stream, Duration::from_secs(2))?;
        Ok(Self { stream, next_id: 1 })
    }

    /// 探测连接（总预算 ~500ms）：Unix `connect`（UDS 连接失败即时）后
    /// 覆写 500ms 读写超时；Windows `connect_timeout(500ms)`
    /// （`WaitNamedPipeW` 有界探测，绝不无限等不存在 / 繁忙管道）+
    /// 500ms 读写超时。
    fn probe_connect(path: &Path) -> Result<Self, String> {
        #[cfg(windows)]
        {
            let mut stream =
                PipeStream::connect_timeout(&pipe_name(path), Duration::from_millis(500))
                    .map_err(|e| format!("连接 keyvaultd 失败（{}）：{e}", path.display()))?;
            apply_io_timeouts(&mut stream, Duration::from_millis(500))?;
            Ok(Self { stream, next_id: 1 })
        }
        #[cfg(not(windows))]
        {
            let mut client = Self::connect(path)?;
            apply_io_timeouts(&mut client.stream, Duration::from_millis(500))?;
            Ok(client)
        }
    }

    /// 单请求-单响应：注入自增 id、单行写（`\n` 结尾）、单行读、校验回显
    /// 序号；`ok:false` → `Err(error 文案)`，`ok:true` → `Ok(result)`
    /// （交换核心为平台无关 [`exchange`]）。
    pub fn request(&mut self, body: Value) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        exchange(id, &mut self.stream, &body)
    }
    /// 状态探测（永远可应答）。
    pub fn status(&mut self) -> Result<StatusInfo, String> {
        from_value(self.request(json!({ "op": "status" }))?)
    }

    /// 以主密码解锁（错误密码 → `ok:false`）。
    pub fn unlock(&mut self, password: &str) -> Result<(), String> {
        self.request(json!({ "op": "unlock", "password": password }))
            .map(|_| ())
    }

    /// 立即锁定（幂等）。
    pub fn lock(&mut self) -> Result<(), String> {
        self.request(json!({ "op": "lock" })).map(|_| ())
    }

    /// 启用 LAN 共享（bind 形如 `192.168.1.5:8443`）。
    pub fn lan_enable(&mut self, bind: &str, read_only: bool, hide_export: bool, pqc_tls: bool) -> Result<LanInfo, String> {
        from_value(self.request(json!({
            "op": "lan", "action": "enable",
            "bind": bind, "read_only": read_only, "hide_export": hide_export, "pqc_tls": pqc_tls,
        }))?)
    }

    /// 停用 LAN 共享。
    pub fn lan_disable(&mut self) -> Result<(), String> {
        self.request(json!({ "op": "lan", "action": "disable" })).map(|_| ())
    }

    /// LAN 状态（设备表 / 配对码 / TLS 指纹）。
    pub fn lan_status(&mut self) -> Result<LanInfo, String> {
        from_value(self.request(json!({ "op": "lan", "action": "status" }))?)
    }

    /// 生成新一次性配对码（旧码作废）。
    pub fn lan_new_code(&mut self) -> Result<PairingInfo, String> {
        from_value(self.request(json!({ "op": "lan", "action": "new_code" }))?)
    }

    /// 撤销设备（吊销 Token）。
    pub fn lan_revoke(&mut self, device: &str) -> Result<(), String> {
        self.request(json!({ "op": "lan", "action": "revoke", "device": device }))
            .map(|_| ())
    }

    /// 待决审批提示列表。
    pub fn prompt_list(&mut self) -> Result<Vec<PromptSummary>, String> {
        from_value(self.request(json!({ "op": "prompt", "action": "list" }))?)
    }

    /// 取单条审批提示详情（不存在 / 已超时 → `ok:false`）。
    pub fn prompt_get(&mut self, prompt: &str) -> Result<PromptSummary, String> {
        from_value(self.request(json!({
            "op": "prompt", "action": "get", "prompt": prompt,
        }))?)
    }

    /// 应答审批提示（批准 / 拒绝）。
    pub fn prompt_respond(&mut self, prompt: &str, approved: bool) -> Result<(), String> {
        self.request(json!({
            "op": "prompt", "action": "respond", "prompt": prompt, "approved": approved,
        }))
        .map(|_| ())
    }

    /// UI 在场声明（抑制 daemon `--prompt` 拉起 120 秒）。
    pub fn attach(&mut self) -> Result<(), String> {
        self.request(json!({ "op": "attach" })).map(|_| ())
    }
}

/// 单次请求-响应交换（平台无关核心：`Read` + `Write` 泛型——Unix
/// `UnixStream` 与 Windows `win_pipe::PipeStream` 以 `&mut` 形态传入，
/// 协议行为与原 Unix 版逐行一致：单行写 → 单行读 → 回显序号校验）。
///
/// Wave 8 P0-3 加固：读行上限 1 MiB（`Read::take`）——超长响应按协议
/// 错误处理，恶意 / 异常 daemon 不能用无限行耗尽本进程内存。
fn exchange<S: std::io::Read + std::io::Write>(
    id: u64,
    mut stream: S,
    body: &Value,
) -> Result<Value, String> {
    /// 单行响应字节上限（1 MiB；`status` / `lan` 等合法载荷远小于此）。
    const MAX_LINE_BYTES: u64 = 1024 * 1024;
    let mut wire = encode_request(id, body)?;
    wire.push('\n');
    stream
        .write_all(wire.as_bytes())
        .map_err(|e| format!("发送请求失败：{e}"))?;
    stream.flush().map_err(|e| format!("发送请求失败：{e}"))?;
    let mut buf = String::new();
    // take 限额后交给 BufReader 读整行（S 为 `&mut` 形态，按值移入本函数，
    // move 的只是引用本身）；达到限额仍未读到换行 → 按超限报错。
    let n = BufReader::new(stream.take(MAX_LINE_BYTES))
        .read_line(&mut buf)
        .map_err(|e| format!("读取响应失败：{e}"))?;
    if n == 0 {
        return Err("keyvaultd 关闭了连接".to_owned());
    }
    if buf.len() as u64 >= MAX_LINE_BYTES && !buf.ends_with('\n') {
        return Err(format!("响应行超过 {} 字节上限，已拒绝", MAX_LINE_BYTES));
    }
    let resp: WireResponse = serde_json::from_str(buf.trim_end())
        .map_err(|e| format!("解析响应失败：{e}"))?;
    if resp.id != id {
        return Err(format!("响应序号不匹配（期望 {id}，收到 {}）", resp.id));
    }
    match (resp.ok, resp.error) {
        (false, Some(err)) => Err(err),
        (false, None) => Err("未知错误".to_owned()),
        (true, _) => Ok(resp.result.unwrap_or(Value::Null)),
    }
}

/// 连接 + `status` 探测（总超时 ~500ms；失败 → `None`，绝不 panic）。
/// 平台差异收敛在 [`DaemonClient::probe_connect`]（Unix `connect` 即时
/// 失败；Windows `connect_timeout` 有界探测）。
pub fn probe(path: &Path) -> Option<StatusInfo> {
    let mut client = DaemonClient::probe_connect(path).ok()?;
    client.status().ok()
}

/// 默认 socket 路径探测。
pub fn probe_default() -> Option<StatusInfo> {
    probe(&default_socket_path())
}

/// 纯协议版审批流（无 UI）：`get` 校验存在 → `respond(true)` 批准。
/// 仅供协议往返测试与诊断脚本使用——**绝不**作为审批窗的失败兜底
/// （UI 失败一律拒绝，见 [`decision_on_ui_failure`]）。
#[cfg(test)]
pub fn prompt_flow(path: &Path, id: &str) -> Result<bool, String> {
    let mut client = DaemonClient::connect(path)?;
    client.prompt_get(id)?;
    client.prompt_respond(id, true)?;
    Ok(true)
}

// ===== `--prompt <id>` 薄客户端审批窗 =====

/// 审批窗结论（`Rc<RefCell>` 内共享：cpui::run 消费 App 后仍可读取）。
#[derive(Debug, Default)]
struct DialogOutcome {
    /// `None` = 窗口关闭时未决策（调用方回绝）。
    decision: Option<bool>,
}

/// 审批窗迷你 App（自有状态结构；不依赖 KeyVaultApp）。
struct PromptDialogApp {
    socket: PathBuf,
    prompt_id: String,
    kind: String,
    summary: String,
    outcome: Rc<RefCell<DialogOutcome>>,
    /// 应答失败详情（显示在窗内供重试）。
    error_text: String,
    /// 已应答，待 update 退出。
    quit: bool,
}

/// 审批种类中文标签。
fn kind_label(kind: &str) -> &'static str {
    match kind {
        "browser_pair" => "浏览器配对审批",
        "ssh_sign" => "SSH 签名审批",
        _ => "审批请求",
    }
}

/// 审批窗窗口选项（~480x240，标题「KeyVault 审批请求」）。
fn prompt_window_options() -> Options {
    Options::new(crate::i18n::tr("玄钥 审批请求"))
        .size(480.0, 240.0)
        .min_size(420.0, 200.0)
        .app_id(crate::platform::APP_ID)
        .pause_loading_when_unfocused(true)
}

impl App for PromptDialogApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        // 帧内收集按钮决定 → local_mut 传递 → 末尾统一派发。
        let mut want: Option<bool> = None;
        ui.container(Style::column().p(20).gap(14)).children(|ui| {
            ui.heading(kind_label(&self.kind));
            ui.text(&self.summary).text_sm().line_clamp(4).w_fill();
            if !self.error_text.is_empty() {
                let danger = ui.theme().danger;
                ui.text(format_args!("应答失败：{}", self.error_text))
                    .text_sm()
                    .text_color(danger);
            }
            ui.row().gap(10).children(|ui| {
                if ui.button("批准").primary().clicked() {
                    want = Some(true);
                }
                if ui.button("拒绝").danger().clicked() {
                    want = Some(false);
                }
            });
            ui.text("请核对请求来源后决策；直接关闭窗口视为拒绝。")
                .text_sm()
                .muted();
            ui.text(format_args!("提示 ID：{}", self.prompt_id))
                .text_sm()
                .muted()
                .truncate();
        });

        // 决定经 ui.local_mut 跨帧传递（未派发的决定保留到下一帧）。
        let pending: Option<bool> = ui.local_mut(
            "prompt_dialog_pending",
            || None::<bool>,
            |s: &mut Option<bool>| {
                if want.is_some() {
                    *s = want;
                }
                *s
            },
        );
        if let Some(approved) = pending {
            // 派发即清除（失败走窗内错误提示，可重试）。
            ui.local_mut("prompt_dialog_pending", || None::<bool>, |s| *s = None);
            match DaemonClient::connect(&self.socket)
                .and_then(|mut c| c.prompt_respond(&self.prompt_id, approved))
            {
                Ok(()) => {
                    self.outcome.borrow_mut().decision = Some(approved);
                    self.quit = true;
                }
                Err(e) => self.error_text = e,
            }
        }
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        // 参照 app_run.rs 的 should_quit 处理：应答完成后优雅退出。
        if self.quit {
            app.quit();
        }
    }
}

/// UI 失败（无法起窗 / 无显示环境）时的审批兜底决策：**一律拒绝**
/// （fail-closed）。
///
/// Wave 8 P0-3 纯函数锚点：此前 `run_prompt_dialog` 的 UI 失败兜底走
/// `prompt_flow`（**自动批准**），任何显示层故障都会演变为对未知请求的
/// 静默放行——这是审批通道的严重安全缺陷。零参纯函数，供单测钉死语义。
const fn decision_on_ui_failure() -> bool {
    false
}

/// `--prompt <id>` 薄客户端审批窗：get 详情（不存在 → 报错返回）→ 迷你
/// cpui 窗口（批准 / 拒绝）→ 应答后退出；未决策关窗 → 回绝；UI 不可用
/// （无显示环境）→ **回绝**（`decision_on_ui_failure`，绝不自动批准）。
pub fn run_prompt_dialog(id: &str) -> Result<(), String> {
    let socket = default_socket_path();
    let socket_fallback = socket.clone();
    // 先取详情：不存在 / 已超时直接报错返回，不起窗口。
    let detail = DaemonClient::connect(&socket).and_then(|mut c| c.prompt_get(id))?;
    let outcome = Rc::new(RefCell::new(DialogOutcome::default()));
    let app = PromptDialogApp {
        socket,
        prompt_id: id.to_owned(),
        kind: detail.kind,
        summary: detail.summary,
        outcome: outcome.clone(),
        error_text: String::new(),
        quit: false,
    };
    match cpui::run(prompt_window_options(), app) {
        Ok(()) => {
            if outcome.borrow().decision.is_some() {
                // UI 内已应答。
                Ok(())
            } else {
                // 窗口未决策被关闭 → 回绝（不悬挂请求端）。
                DaemonClient::connect(&socket_fallback)
                    .and_then(|mut c| c.prompt_respond(id, false))
            }
        }
        // UI 不可用（如无显示环境的测试）→ 兜底决策 = 拒绝（fail-closed）。
        Err(_) => {
            let approved = decision_on_ui_failure();
            DaemonClient::connect(&socket_fallback)
                .and_then(|mut c| c.prompt_respond(id, approved))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// status 成功载荷样本（与 proto.rs `result_payloads_parse_from_value` 同形）。
    pub(super) fn status_json() -> Value {
        json!({
            "locked": true,
            "vault_path": "/tmp/v.kvlt",
            "item_count": 0,
            "auto_lock_minutes": 15,
            "lan": {
                "enabled": false, "bind": "", "tls_sha256": "",
                "code_active": false, "devices": []
            },
            "version": "0.1.0"
        })
    }

    /// 请求 JSON 形状锚点（与 proto.rs `wire_shapes_are_stable` 的锚点一致）。
    ///
    /// 注：app 构建图的 serde_json 未启用 `preserve_order`，`json!` 值序列化
    /// 按字典序排键，多键请求无法字节级复现 proto 锚点串（JSON 对象键序
    /// 语义无关，daemon 侧按字段名解析）——故多键锚点以「解析回 Value
    /// 等值」校验字段名 / tag / 载荷形状；单键序巧合的 status 保持原文。
    #[test]
    fn request_shapes_match_proto_anchors() {
        // status：字典序与声明序恰好一致，直接比对锚点串原文。
        assert_eq!(
            encode_request(1, &json!({ "op": "status" })).unwrap(),
            r#"{"id":1,"op":"status"}"#
        );
        // get 锚点（proto.rs：{"id":7,"op":"get","item":"x"}）。
        let line = encode_request(7, &json!({ "op": "get", "item": "x" })).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({ "id": 7, "op": "get", "item": "x" })
        );
        // lan revoke 锚点（proto.rs：{"id":3,"op":"lan","action":"revoke","device":"d"}）。
        let line = encode_request(
            3,
            &json!({ "op": "lan", "action": "revoke", "device": "d" }),
        )
        .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({ "id": 3, "op": "lan", "action": "revoke", "device": "d" })
        );
        // 单行分帧约束。
        assert!(!line.contains('\n'));
    }

    /// 镜像结构从 Value 解析（字段名与 proto.rs 严格一致）。
    #[test]
    fn mirror_structs_parse() {
        let status: StatusInfo = from_value(status_json()).expect("StatusInfo 解析");
        assert!(status.locked);
        assert_eq!(status.vault_path, "/tmp/v.kvlt");
        assert_eq!(status.auto_lock_minutes, 15);
        assert_eq!(status.lan.devices.len(), 0);
        let lan: LanInfo = from_value(json!({
            "enabled": true, "bind": "192.168.1.5:8443",
            "tls_sha256": "AA:BB", "code_active": true,
            "devices": [{
                "id": "d-1", "name": "Pixel 9", "read_only": true,
                "hide_export": false, "paired_at": "2026-12-25T00:00:00Z"
            }]
        }))
        .expect("LanInfo 解析");
        assert!(lan.enabled);
        assert!(!lan.pqc_tls);
        assert_eq!(lan.devices.len(), 1);
        assert_eq!(lan.devices[0].name, "Pixel 9");
        // last_seen 缺省 → None（#[serde(default)]）。
        assert_eq!(lan.devices[0].last_seen, None);
        let pairing: PairingInfo =
            from_value(json!({ "code": "123456", "expires_at": "2026-12-25T01:00:00Z" }))
                .expect("PairingInfo 解析");
        assert_eq!(pairing.code, "123456");
        let prompt: PromptSummary = from_value(json!({
            "id": "p-1", "kind": "ssh_sign", "summary": "SSH 签名：SHA256:abc"
        }))
        .expect("PromptSummary 解析");
        assert_eq!(prompt.kind, "ssh_sign");
    }

    /// P0-3 安全锚点：UI 失败的兜底决策必须是**拒绝**（fail-closed）。
    #[test]
    fn ui_failure_fallback_decision_is_reject() {
        assert!(
            !decision_on_ui_failure(),
            "UI 失败兜底绝不能演变为自动批准"
        );
    }
}

/// UDS 回环端到端测试（Linux 宿主跑；Windows 无 `UnixStream`，整个模块
/// 跳过——Windows 命名管道侧端到端待实机 / CI `windows-latest` 验证，
/// 见 `WAVE6_WINDOWS_IPC_SPEC` §2.5）。
#[cfg(all(test, unix))]
mod tests_unix {
    use super::tests::status_json;
    use super::*;

    use std::io::Write;
    use std::os::unix::net::UnixListener;

    /// 一次性伪 daemon：锁步处理多轮「读一行请求 → 断言（Value 等值，容忍
    /// 键序）→ 回一行响应」。返回 socket 路径与线程句柄。
    fn fake_daemon(
        dir: &Path,
        name: &str,
        rounds: Vec<(Value, String)>,
    ) -> (PathBuf, std::thread::JoinHandle<()>) {
        let path = dir.join(name);
        let listener = UnixListener::bind(&path).expect("bind 伪 daemon");
        let handle = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            for (expect, reply) in rounds {
                let mut line = String::new();
                let mut reader = BufReader::new(&conn);
                reader.read_line(&mut line).expect("读请求");
                let got: Value =
                    serde_json::from_str(line.trim_end()).expect("请求行是合法 JSON");
                assert_eq!(got, expect, "请求形状不一致：{line}");
                conn.write_all(format!("{reply}\n").as_bytes()).expect("写响应");
                conn.flush().expect("flush");
            }
        });
        (path, handle)
    }

    /// 端到端：status 往返（分帧 / id 回显 / 镜像解析）。
    #[test]
    fn roundtrip_status() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reply = json!({ "id": 1, "ok": true, "result": status_json() }).to_string();
        let (path, handle) =
            fake_daemon(dir.path(), "status.sock", vec![(json!({ "id": 1, "op": "status" }), reply)]);
        let mut client = DaemonClient::connect(&path).expect("连接伪 daemon");
        let status = client.status().expect("status 应答");
        assert!(status.locked);
        assert_eq!(status.version, "0.1.0");
        handle.join().expect("伪 daemon 线程");
    }

    /// 端到端：unlock 失败路径（ok:false → Err(error 文案)）。
    #[test]
    fn roundtrip_unlock_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reply = r#"{"id":1,"ok":false,"error":"主密码错误"}"#.to_owned();
        let (path, handle) = fake_daemon(
            dir.path(),
            "unlock.sock",
            vec![(json!({ "id": 1, "op": "unlock", "password": "pw" }), reply)],
        );
        let mut client = DaemonClient::connect(&path).expect("连接伪 daemon");
        let err = client.unlock("pw").expect_err("应返回错误");
        assert_eq!(err, "主密码错误");
        handle.join().expect("伪 daemon 线程");
    }

    /// 端到端：lan_enable 载荷形状（bind / read_only / hide_export / pqc_tls）。
    #[test]
    fn roundtrip_lan_enable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reply = json!({
            "id": 1, "ok": true,
            "result": { "enabled": true, "bind": "192.168.1.5:8443",
                        "tls_sha256": "AA:BB", "code_active": false, "pqc_tls": true, "devices": [] }
        })
        .to_string();
        let (path, handle) = fake_daemon(
            dir.path(),
            "lan.sock",
            vec![(
                json!({ "id": 1, "op": "lan", "action": "enable",
                        "bind": "192.168.1.5:8443", "read_only": true, "hide_export": false, "pqc_tls": true }),
                reply,
            )],
        );
        let mut client = DaemonClient::connect(&path).expect("连接伪 daemon");
        let lan = client.lan_enable("192.168.1.5:8443", true, false, true).expect("lan_enable 应答");
        assert!(lan.enabled && lan.pqc_tls);
        assert_eq!(lan.bind, "192.168.1.5:8443");
        handle.join().expect("伪 daemon 线程");
    }

    /// 端到端：prompt_flow 两轮（get → respond(true)）。
    #[test]
    fn roundtrip_prompt_flow() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, handle) = fake_daemon(
            dir.path(),
            "prompt.sock",
            vec![
                (
                    json!({ "id": 1, "op": "prompt", "action": "get", "prompt": "p-1" }),
                    json!({ "id": 1, "ok": true, "result": {
                        "id": "p-1", "kind": "browser_pair",
                        "summary": "浏览器请求配对：id-key 前 8 位 ab12cd34" } })
                    .to_string(),
                ),
                (
                    json!({ "id": 2, "op": "prompt", "action": "respond",
                            "prompt": "p-1", "approved": true }),
                    json!({ "id": 2, "ok": true, "result": {} }).to_string(),
                ),
            ],
        );
        assert_eq!(prompt_flow(&path, "p-1"), Ok(true));
        handle.join().expect("伪 daemon 线程");
    }

    /// 探测：socket 不存在 → None（不 panic）。
    #[test]
    fn probe_missing_socket_is_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("nope.sock");
        assert_eq!(probe(&missing), None);
    }

    /// P0-3 加固：超过 1 MiB 的单行响应被拒绝（防异常 daemon 无限行耗尽内存）。
    #[test]
    fn oversized_response_line_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        // 1 MiB + 64 字节的超长行（fake_daemon 会追加 '\n'，读端在限额处
        // 被截断且读不到换行 → 超限错误）。
        let huge = "x".repeat(1024 * 1024 + 64);
        let (path, handle) = fake_daemon(
            dir.path(),
            "huge.sock",
            vec![(
                json!({ "id": 1, "op": "status" }),
                format!(r#"{{"id":1,"ok":true,"result":"{huge}"}}"#),
            )],
        );
        let mut client = DaemonClient::connect(&path).expect("连接伪 daemon");
        let err = client.status().expect_err("超长行应报错");
        assert!(err.contains("上限"), "应为超限错误，实际：{err}");
        handle.join().expect("伪 daemon 线程");
    }

    /// id 自增：连续请求 id 递增且响应回显校验生效。
    #[test]
    fn ids_increment_and_echo_checked() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (path, handle) = fake_daemon(
            dir.path(),
            "ids.sock",
            vec![
                (json!({ "id": 1, "op": "status" }),
                    json!({ "id": 1, "ok": true, "result": status_json() }).to_string()),
                (json!({ "id": 2, "op": "lock" }),
                    json!({ "id": 2, "ok": true, "result": {} }).to_string()),
            ],
        );
        let mut client = DaemonClient::connect(&path).expect("连接伪 daemon");
        assert!(client.status().is_ok());
        assert!(client.lock().is_ok());
        assert_eq!(client.next_id, 3);
        handle.join().expect("伪 daemon 线程");
    }
}

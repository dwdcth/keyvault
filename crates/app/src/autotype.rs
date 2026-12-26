//! 跨平台自动输入（Auto-Type）引擎（Wave 9）。
//!
//! 安全红线：敏感文本**绝不出现在子进程命令行参数**（`ps` 可见）——
//! Linux X11 走 `xdotool -` stdin、Wayland 走 `ydotool type --file -` /
//! `wtype -` stdin、macOS 走 `osascript -` stdin、Windows 走 Win32 `SendInput`
//! （`KEYEVENTF_UNICODE`）；载荷以 [`Zeroizing<String>`] 承载且 `Debug` 遮蔽。

use std::collections::HashSet;
use std::time::Duration;

use keyvault_core::model::{ItemKind, Vault, VaultItem};
use zeroize::Zeroizing;

use crate::app::{KeyVaultApp, ToastTone};

/// 默认登录条目自动输入序列。
const DEFAULT_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
/// 触发后等待目标窗口重新聚焦的延时（毫秒）。
const SETTLE_DELAY_MS: u64 = 350;
/// 单个 `{DELAY <ms>}` 令牌的最大允许时长（毫秒，防恶意超长挂起）。
pub const MAX_DELAY_MS: u64 = 10_000;

/// 返回默认自动输入序列（`{USERNAME}{TAB}{PASSWORD}{ENTER}`）。
pub fn default_sequence() -> &'static str { DEFAULT_SEQUENCE }

/// 解析后的自动输入序列令牌。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Username,
    Password,
    Tab,
    Enter,
    Space,
    Backspace,
    ClearField,
    DelayMs(u64),
    Literal(String),
}

/// 展开后的执行步骤（敏感文本以 `Zeroizing` 承载，`Debug` 恒遮蔽）。
#[derive(Clone, PartialEq, Eq)]
pub enum TypeStep {
    Text(Zeroizing<String>),
    Tab,
    Enter,
    Space,
    Backspace,
    ClearField,
    DelayMs(u64),
}

impl std::fmt::Debug for TypeStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(_) => f.write_str("Text(«已遮蔽»)"),
            Self::Tab => f.write_str("Tab"),
            Self::Enter => f.write_str("Enter"),
            Self::Space => f.write_str("Space"),
            Self::Backspace => f.write_str("Backspace"),
            Self::ClearField => f.write_str("ClearField"),
            Self::DelayMs(ms) => f.debug_tuple("DelayMs").field(ms).finish(),
        }
    }
}

/// 解析自动输入序列为令牌列表。
/// 支持 `{USERNAME}`、`{PASSWORD}`、`{TAB}`、`{ENTER}`、`{SPACE}`、
/// `{BACKSPACE}`、`{CLEARFIELD}`、`{DELAY <ms>}`、`{{` → `{`、`}}` → `}` 及字面量。
pub fn parse_sequence(seq: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut literal = String::new();
    let mut chars = seq.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '{' => {
                if chars.peek() == Some(&'{') {
                    chars.next();
                    literal.push('{');
                    continue;
                }
                if !literal.is_empty() {
                    tokens.push(Token::Literal(std::mem::take(&mut literal)));
                }
                let mut body = String::new();
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '}' {
                        closed = true;
                        break;
                    }
                    body.push(inner);
                }
                if !closed {
                    return Err("自动输入序列存在未闭合的 '{'".to_owned());
                }
                tokens.push(parse_token(&body)?);
            }
            '}' => {
                if chars.peek() == Some(&'}') {
                    chars.next();
                    literal.push('}');
                } else {
                    return Err("自动输入序列存在未转义的 '}'".to_owned());
                }
            }
            other => literal.push(other),
        }
    }
    if !literal.is_empty() {
        tokens.push(Token::Literal(literal));
    }
    Ok(tokens)
}

fn parse_token(raw: &str) -> Result<Token, String> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "USERNAME" => Ok(Token::Username),
        "PASSWORD" => Ok(Token::Password),
        "TAB" => Ok(Token::Tab),
        "ENTER" => Ok(Token::Enter),
        "SPACE" => Ok(Token::Space),
        "BACKSPACE" => Ok(Token::Backspace),
        "CLEARFIELD" => Ok(Token::ClearField),
        _ => {
            let mut parts = trimmed.split_whitespace();
            if let (Some(cmd), Some(val), None) = (parts.next(), parts.next(), parts.next())
                && cmd.eq_ignore_ascii_case("DELAY")
            {
                let ms = val
                    .parse::<u64>()
                    .map_err(|_| format!("无效的延时参数：{{DELAY {val}}}"))?;
                return Ok(Token::DelayMs(ms.min(MAX_DELAY_MS)));
            }
            Err(format!("不支持的自动输入占位符：{{{raw}}}"))
        }
    }
}

/// 将令牌列表与条目字段展开为执行步骤（跳过空文本段）。
pub fn resolve_steps(tokens: &[Token], item: &VaultItem) -> Vec<TypeStep> {
    let mut steps = Vec::with_capacity(tokens.len());
    for token in tokens {
        match token {
            Token::Username if !item.username.is_empty() => {
                steps.push(TypeStep::Text(Zeroizing::new(item.username.clone())));
            }
            Token::Password if !item.password.is_empty() => {
                steps.push(TypeStep::Text(Zeroizing::new(item.password.as_str().to_owned())));
            }
            Token::Literal(text) if !text.is_empty() => {
                steps.push(TypeStep::Text(Zeroizing::new(text.clone())));
            }
            Token::Username | Token::Password | Token::Literal(_) => {}
            Token::Tab => steps.push(TypeStep::Tab),
            Token::Enter => steps.push(TypeStep::Enter),
            Token::Space => steps.push(TypeStep::Space),
            Token::Backspace => steps.push(TypeStep::Backspace),
            Token::ClearField => steps.push(TypeStep::ClearField),
            Token::DelayMs(ms) => steps.push(TypeStep::DelayMs((*ms).min(MAX_DELAY_MS))),
        }
    }
    steps
}

/// 按活动窗口标题匹配条目（大小写不敏感；跳过已删除与已锁定账户条目）。
#[cfg_attr(not(test), allow(dead_code))]
pub fn match_item_for_window<'a>(vault: &'a Vault, title: &str) -> Option<&'a VaultItem> {
    let title_lower = title.trim().to_lowercase();
    if title_lower.is_empty() {
        return None;
    }
    let locked_accounts: HashSet<&str> = vault
        .accounts
        .iter()
        .filter(|acc| acc.locked)
        .map(|acc| acc.id.as_str())
        .collect();
    vault
        .items
        .iter()
        .filter(|item| !item.deleted && !locked_accounts.contains(item.account_id.as_str()))
        .filter_map(|item| {
            let (tier, match_len) = window_match_score(item, &title_lower)?;
            let is_login = matches!(item.kind, ItemKind::Login(_));
            Some(((tier, match_len, is_login, !item.username.is_empty(), item.updated_at), item))
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, item)| item)
}

#[cfg_attr(not(test), allow(dead_code))]
fn window_match_score(item: &VaultItem, title_lower: &str) -> Option<(u8, usize)> {
    let mut best: Option<(u8, usize)> = None;
    let name = item.name.trim().to_lowercase();
    if !name.is_empty() {
        if title_lower == name {
            best = best.max(Some((3, name.len())));
        } else if title_lower.contains(&name) {
            best = best.max(Some((2, name.len())));
        }
    }
    for raw_url in &item.urls {
        if let Some(host) = extract_host_lower(raw_url) {
            if title_lower.contains(&host) {
                best = best.max(Some((2, host.len())));
            }
            if let Some(stripped) = host.strip_prefix("www.")
                && stripped.contains('.')
                && title_lower.contains(stripped)
            {
                best = best.max(Some((2, stripped.len())));
            }
        }
    }
    best
}

#[cfg_attr(not(test), allow(dead_code))]
fn extract_host_lower(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok().or_else(|| {
        if !trimmed.contains("://") && !trimmed.contains(' ') && trimmed.contains('.') {
            url::Url::parse(&format!("https://{trimmed}")).ok()
        } else {
            None
        }
    })?;
    parsed.host_str().filter(|h| !h.is_empty()).map(|h| h.to_ascii_lowercase())
}

/// 条目生效序列：自定义字段 `auto-type-sequence` 优先，否则内置默认
/// （逻辑见 `autotype_ui::effective_sequence`）。
fn sequence_for_item(item: &VaultItem) -> String {
    crate::autotype_ui::effective_sequence(item)
}

/// 探测当前平台的自动输入后端名称。
pub fn probe_backend() -> &'static str {
    #[cfg(target_os = "macos")]
    { if crate::platform::probe_tool(&["osascript"]).is_some() { "osascript" } else { "unavailable" } }
    #[cfg(windows)]
    { "sendinput" }
    #[cfg(target_os = "linux")]
    { linux_backend_name() }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    { "unavailable" }
}

fn preflight_backend() -> Result<&'static str, String> {
    let backend = probe_backend();
    match backend {
        "osascript" | "sendinput" | "xdotool" | "ydotool" | "wtype" => Ok(backend),
        "wayland-unavailable" => Err(
            "检测到 Wayland 会话，自动输入需要安装 ydotool（需运行 ydotoold）或 wtype".to_owned(),
        ),
        "x11-unavailable" => Err("未找到 xdotool，请先安装 xdotool 以启用 X11 自动输入".to_owned()),
        _ => Err("当前平台暂未检测到可用的自动输入后端".to_owned()),
    }
}

/// 触发指定条目的自动输入（UI 线程预检 → 后台等待 350ms → 模拟键入）。
pub fn trigger(app: &mut KeyVaultApp, item_id: &str) {
    let Some(vault) = app.vault.as_ref() else {
        app.toast_err("无法自动输入", "保险库未解锁");
        return;
    };
    let Some(item) = vault.item(item_id) else {
        app.toast_err("无法自动输入", "未找到指定条目");
        return;
    };
    if item.deleted {
        app.toast_err("无法自动输入", "回收站中的条目不支持自动输入");
        return;
    }
    if vault.accounts.iter().any(|acc| acc.id == item.account_id && acc.locked) {
        app.toast_err("账户已锁定", "请先解锁该条目所属账户后再自动输入");
        return;
    }
    if let Err(msg) = preflight_backend() {
        app.toast_err("自动输入不可用", msg);
        return;
    }
    let tokens = match parse_sequence(&sequence_for_item(item)) {
        Ok(tokens) => tokens,
        Err(err) => {
            app.toast_err("自动输入序列错误", err);
            return;
        }
    };
    let steps = resolve_steps(&tokens, item);
    if !steps.iter().any(|s| matches!(s, TypeStep::Text(t) if !t.is_empty())) {
        app.toast_err("无可用内容", "该条目没有可自动输入的用户名或密码");
        return;
    }
    let name = item.name.clone();
    app.push_toast(
        ToastTone::Info,
        "即将自动输入",
        format!("将在 {SETTLE_DELAY_MS}ms 后自动输入「{name}」，请切换至目标输入框"),
    );
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(SETTLE_DELAY_MS));
        if let Err(err) = execute_steps(&steps) {
            eprintln!("[keyvault] 自动输入失败：{err}");
        }
    });
}

// ===== 跨平台脚本生成器（Linux / macOS 与全平台单测共用） =====

#[cfg(any(target_os = "macos", test))]
fn build_applescript(steps: &[TypeStep]) -> Zeroizing<String> {
    let mut script = Zeroizing::new(String::new());
    if steps.is_empty() {
        return script;
    }
    script.push_str("tell application \"System Events\"\n");
    for step in steps {
        match step {
            TypeStep::Text(text) => push_applescript_text(&mut script, text),
            TypeStep::Tab => script.push_str("  key code 48\n"),
            TypeStep::Enter => script.push_str("  key code 36\n"),
            TypeStep::Space => script.push_str("  key code 49\n"),
            TypeStep::Backspace => script.push_str("  key code 51\n"),
            TypeStep::ClearField => {
                script.push_str("  keystroke \"a\" using command down\n  key code 51\n");
            }
            TypeStep::DelayMs(ms) => {
                // 整数除法避免小数点受系统区域设置影响。
                script.push_str(&format!("  delay ({} / 1000)\n", (*ms).min(MAX_DELAY_MS)));
            }
        }
    }
    script.push_str("end tell\n");
    script
}

#[cfg(any(target_os = "macos", test))]
fn push_applescript_text(out: &mut String, text: &str) {
    let mut chunk = Zeroizing::new(String::new());
    let mut chars = text.chars().peekable();
    let flush = |out: &mut String, buf: &mut Zeroizing<String>| {
        if !buf.is_empty() {
            out.push_str("  keystroke \"");
            out.push_str(buf);
            out.push_str("\"\n");
            buf.clear();
        }
    };
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => chunk.push_str("\\\\"),
            '"' => chunk.push_str("\\\""),
            '\r' => {
                if chars.peek() == Some(&'\n') { chars.next(); }
                flush(out, &mut chunk);
                out.push_str("  key code 36\n");
            }
            '\n' => { flush(out, &mut chunk); out.push_str("  key code 36\n"); }
            '\t' => { flush(out, &mut chunk); out.push_str("  key code 48\n"); }
            c if c.is_control() => {}
            other => chunk.push(other),
        }
    }
    flush(out, &mut chunk);
}

/// 生成 `xdotool -` stdin 脚本；对 `'` / `\` / 控制符拆分为安全 `key` 指令，
/// `--` 防止以 `-` 开头的密码被误解析为选项。
#[cfg(any(target_os = "linux", test))]
fn build_xdotool_script(steps: &[TypeStep]) -> Zeroizing<String> {
    let mut script = Zeroizing::new(String::new());
    for step in steps {
        match step {
            TypeStep::Text(text) => push_xdotool_text(&mut script, text),
            TypeStep::Tab => script.push_str("key --clearmodifiers Tab\n"),
            TypeStep::Enter => script.push_str("key --clearmodifiers Return\n"),
            TypeStep::Space => script.push_str("key --clearmodifiers space\n"),
            TypeStep::Backspace => script.push_str("key --clearmodifiers BackSpace\n"),
            TypeStep::ClearField => script.push_str("key --clearmodifiers ctrl+a BackSpace\n"),
            TypeStep::DelayMs(ms) => {
                script.push_str(&format!("sleep {:.3}\n", (*ms).min(MAX_DELAY_MS) as f64 / 1000.0));
            }
        }
    }
    script
}

#[cfg(any(target_os = "linux", test))]
fn push_xdotool_text(out: &mut String, text: &str) {
    let mut chunk = Zeroizing::new(String::new());
    let mut chars = text.chars().peekable();
    let flush = |out: &mut String, buf: &mut Zeroizing<String>| {
        if !buf.is_empty() {
            out.push_str("type --clearmodifiers -- '");
            out.push_str(buf);
            out.push_str("'\n");
            buf.clear();
        }
    };
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers apostrophe\n"); }
            '\\' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers backslash\n"); }
            '\r' => {
                if chars.peek() == Some(&'\n') { chars.next(); }
                flush(out, &mut chunk);
                out.push_str("key --clearmodifiers Return\n");
            }
            '\n' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers Return\n"); }
            '\t' => { flush(out, &mut chunk); out.push_str("key --clearmodifiers Tab\n"); }
            c if c.is_control() => {}
            other => chunk.push(other),
        }
    }
    flush(out, &mut chunk);
}

// ===== 平台执行实现 =====

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_with_stdin(program: &str, args: &[&str], payload: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动输入工具失败：{e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload).map_err(|e| format!("写入输入数据失败：{e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| format!("等待输入工具退出失败：{e}"))?;
    if !output.status.success() {
        let code = output.status.code().map_or_else(|| "signal".to_owned(), |c| c.to_string());
        return Err(format!("输入工具返回非零状态：{code}"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn execute_steps(steps: &[TypeStep]) -> Result<(), String> {
    let bin = crate::platform::probe_tool(&["osascript"])
        .ok_or_else(|| "未找到 osascript".to_owned())?;
    run_with_stdin(&bin, &["-"], build_applescript(steps).as_bytes())
}

#[cfg(target_os = "linux")]
fn linux_backend_name() -> &'static str {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
    if wayland {
        if crate::platform::probe_tool(&["ydotool"]).is_some() {
            "ydotool"
        } else if crate::platform::probe_tool(&["wtype"]).is_some() {
            "wtype"
        } else {
            "wayland-unavailable"
        }
    } else if crate::platform::probe_tool(&["xdotool"]).is_some() {
        "xdotool"
    } else {
        "x11-unavailable"
    }
}

#[cfg(target_os = "linux")]
fn execute_steps(steps: &[TypeStep]) -> Result<(), String> {
    match linux_backend_name() {
        "xdotool" => {
            let bin = crate::platform::probe_tool(&["xdotool"])
                .ok_or_else(|| "未找到 xdotool".to_owned())?;
            run_with_stdin(&bin, &["-"], build_xdotool_script(steps).as_bytes())
        }
        "ydotool" => {
            let bin = crate::platform::probe_tool(&["ydotool"])
                .ok_or_else(|| "未找到 ydotool".to_owned())?;
            execute_wayland(&bin, steps, true)
        }
        "wtype" => {
            let bin = crate::platform::probe_tool(&["wtype"])
                .ok_or_else(|| "未找到 wtype".to_owned())?;
            execute_wayland(&bin, steps, false)
        }
        "wayland-unavailable" => Err(
            "检测到 Wayland 会话，请安装 ydotool（并启动 ydotoold）或 wtype 后重试".to_owned(),
        ),
        _ => Err("未找到 xdotool，请安装后重试".to_owned()),
    }
}

/// Wayland 执行（`use_ydotool`: true → `ydotool`，false → `wtype`）；文本仅走 stdin。
#[cfg(target_os = "linux")]
fn execute_wayland(bin: &str, steps: &[TypeStep], use_ydotool: bool) -> Result<(), String> {
    for step in steps {
        match step {
            TypeStep::Text(text) => {
                let args: &[&str] = if use_ydotool { &["type", "--file", "-"] } else { &["-"] };
                run_with_stdin(bin, args, text.as_bytes())?;
            }
            TypeStep::Tab => run_with_stdin(
                bin,
                if use_ydotool { &["key", "15:1", "15:0"] } else { &["-k", "Tab"] },
                &[],
            )?,
            TypeStep::Enter => run_with_stdin(
                bin,
                if use_ydotool { &["key", "28:1", "28:0"] } else { &["-k", "Return"] },
                &[],
            )?,
            TypeStep::Space => run_with_stdin(
                bin,
                if use_ydotool { &["key", "57:1", "57:0"] } else { &["-k", "space"] },
                &[],
            )?,
            TypeStep::Backspace => run_with_stdin(
                bin,
                if use_ydotool { &["key", "14:1", "14:0"] } else { &["-k", "BackSpace"] },
                &[],
            )?,
            TypeStep::ClearField => run_with_stdin(
                bin,
                if use_ydotool {
                    &["key", "29:1", "30:1", "30:0", "29:0", "14:1", "14:0"]
                } else {
                    &["-M", "ctrl", "-k", "a", "-m", "ctrl", "-k", "BackSpace"]
                },
                &[],
            )?,
            TypeStep::DelayMs(ms) => {
                std::thread::sleep(Duration::from_millis((*ms).min(MAX_DELAY_MS)));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn execute_steps(steps: &[TypeStep]) -> Result<(), String> { win32::execute_steps(steps) }

#[cfg(windows)]
mod win32 {
    use super::{MAX_DELAY_MS, TypeStep};
    use std::time::Duration;

    const INPUT_KEYBOARD: u32 = 1;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;
    const VK_BACK: u16 = 0x08;
    const VK_TAB: u16 = 0x09;
    const VK_RETURN: u16 = 0x0D;
    const VK_CONTROL: u16 = 0x11;
    const VK_SPACE: u16 = 0x20;
    const VK_A: u16 = 0x41;

    /// 仅用于撑足 Win32 `INPUT` 联合体尺寸（64 位 40B / 32 位 28B）。
    #[repr(C)]
    #[derive(Clone, Copy)]
    #[allow(dead_code)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    union InputUnion {
        ki: KeybdInput,
        #[allow(dead_code)]
        mi: MouseInput,
    }

    #[repr(C)]
    struct Input { kind: u32, u: InputUnion }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<Input>() == 40);
    #[cfg(target_pointer_width = "32")]
    const _: () = assert!(std::mem::size_of::<Input>() == 28);

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
    }

    fn key_event(w_vk: u16, w_scan: u16, dw_flags: u32) -> Input {
        Input {
            kind: INPUT_KEYBOARD,
            u: InputUnion { ki: KeybdInput { w_vk, w_scan, dw_flags, time: 0, dw_extra_info: 0 } },
        }
    }

    fn push_vk(buf: &mut Vec<Input>, vk: u16) {
        buf.push(key_event(vk, 0, 0));
        buf.push(key_event(vk, 0, KEYEVENTF_KEYUP));
    }

    fn send_inputs(inputs: &[Input]) -> Result<(), String> {
        if inputs.is_empty() {
            return Ok(());
        }
        let count = u32::try_from(inputs.len()).map_err(|_| "输入事件过多".to_owned())?;
        let cb_size = i32::try_from(std::mem::size_of::<Input>())
            .map_err(|_| "INPUT 结构体尺寸无效".to_owned())?;
        // SAFETY: `inputs` 为已初始化 `#[repr(C)]` Win32 `INPUT` 连续切片，尺寸已编译期断言。
        let sent = unsafe { SendInput(count, inputs.as_ptr(), cb_size) };
        if sent != count {
            return Err(format!("SendInput 仅发送 {sent}/{count} 个事件（可能被权限隔离阻止）"));
        }
        Ok(())
    }

    pub fn execute_steps(steps: &[TypeStep]) -> Result<(), String> {
        let mut batch = Vec::new();
        for step in steps {
            match step {
                TypeStep::Text(text) => {
                    let mut chars = text.chars().peekable();
                    while let Some(ch) = chars.next() {
                        match ch {
                            '\r' => {
                                if chars.peek() == Some(&'\n') { chars.next(); }
                                push_vk(&mut batch, VK_RETURN);
                            }
                            '\n' => push_vk(&mut batch, VK_RETURN),
                            '\t' => push_vk(&mut batch, VK_TAB),
                            c if c.is_control() => {}
                            other => {
                                let mut utf16 = [0u16; 2];
                                for code in other.encode_utf16(&mut utf16) {
                                    batch.push(key_event(0, *code, KEYEVENTF_UNICODE));
                                    batch.push(key_event(0, *code, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
                                }
                            }
                        }
                    }
                }
                TypeStep::Tab => push_vk(&mut batch, VK_TAB),
                TypeStep::Enter => push_vk(&mut batch, VK_RETURN),
                TypeStep::Space => push_vk(&mut batch, VK_SPACE),
                TypeStep::Backspace => push_vk(&mut batch, VK_BACK),
                TypeStep::ClearField => {
                    batch.push(key_event(VK_CONTROL, 0, 0));
                    push_vk(&mut batch, VK_A);
                    batch.push(key_event(VK_CONTROL, 0, KEYEVENTF_KEYUP));
                    push_vk(&mut batch, VK_BACK);
                }
                TypeStep::DelayMs(ms) => {
                    send_inputs(&batch)?;
                    batch.clear();
                    std::thread::sleep(Duration::from_millis((*ms).min(MAX_DELAY_MS)));
                }
            }
        }
        send_inputs(&batch)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn execute_steps(_steps: &[TypeStep]) -> Result<(), String> {
    Err("当前平台暂不支持自动输入".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use keyvault_core::model::{Account, AccountKind, LoginData, SecretString};

    fn make_item(id: &str, account_id: &str, name: &str, urls: Vec<&str>, ts: i64) -> VaultItem {
        let at = DateTime::from_timestamp(ts, 0).expect("timestamp");
        VaultItem {
            id: id.to_owned(), account_id: account_id.to_owned(), name: name.to_owned(),
            username: "alice".to_owned(), password: SecretString::new("s3cr3t'\"\\-pw"),
            urls: urls.into_iter().map(str::to_owned).collect(),
            totp: None, notes: String::new(), tags: Vec::new(), fields: Vec::new(),
            attachments: Vec::new(), kind: ItemKind::Login(LoginData::default()),
            folder_id: None, favorite: false, deleted: false, deleted_at: None,
            expires_at: None, password_changed_at: None, created_at: at, updated_at: at,
        reprompt: false,
        archived_at: None,
        password_history: Vec::new(),
        uri_match_modes: Default::default(),
        }
    }

    fn make_account(id: &str, locked: bool) -> Account {
        let at = Utc::now();
        Account {
            id: id.to_owned(), label: id.to_owned(), kind: AccountKind::Local,
            color_seed: 0, locked, created_at: at, updated_at: at, last_sync_at: None,
        }
    }

    #[test]
    fn parse_default_and_all_tokens() {
        assert_eq!(
            parse_sequence(default_sequence()).expect("默认序列"),
            vec![Token::Username, Token::Tab, Token::Password, Token::Enter]
        );
        let all = parse_sequence(
            "hi {{x}} {clearfield}{username}{tab}{password}{space}{backspace}{delay 250}{enter} }}",
        )
        .expect("全令牌");
        assert_eq!(
            all,
            vec![
                Token::Literal("hi {x} ".to_owned()), Token::ClearField, Token::Username,
                Token::Tab, Token::Password, Token::Space, Token::Backspace,
                Token::DelayMs(250), Token::Enter, Token::Literal(" }".to_owned()),
            ]
        );
        assert_eq!(
            parse_sequence("{{{USERNAME}}}").expect("转义嵌套"),
            vec![Token::Literal("{".to_owned()), Token::Username, Token::Literal("}".to_owned())]
        );
    }

    #[test]
    fn parse_clamps_delay_and_rejects_malformed() {
        assert_eq!(parse_sequence("{DELAY 999999}").expect("clamp"), vec![Token::DelayMs(MAX_DELAY_MS)]);
        for bad in ["{DELAY abc}", "{DELAY}", "{UNKNOWN}", "{USERNAME", "bad}"] {
            assert!(parse_sequence(bad).is_err(), "应拒绝：{bad}");
        }
    }

    #[test]
    fn type_step_debug_redacts_secrets() {
        let item = make_item("i1", "a1", "GitHub", vec!["https://github.com"], 100);
        let steps = resolve_steps(&parse_sequence(default_sequence()).expect("parse"), &item);
        let dbg = format!("{steps:?}");
        assert!(!dbg.contains("alice") && !dbg.contains("s3cr3t") && dbg.contains("«已遮蔽»"));
    }

    #[test]
    fn escaping_for_xdotool_and_applescript() {
        let steps = vec![
            TypeStep::Text(Zeroizing::new("-a'b\"c\\d\ne\tf\r\ng\x07".to_owned())),
            TypeStep::Tab, TypeStep::Enter, TypeStep::Space, TypeStep::Backspace,
            TypeStep::ClearField, TypeStep::DelayMs(500),
        ];
        let xdo = build_xdotool_script(&steps);
        for pat in [
            "type --clearmodifiers -- '-a'\n", "key --clearmodifiers apostrophe\n",
            "type --clearmodifiers -- 'b\"c'\n", "key --clearmodifiers backslash\n",
            "key --clearmodifiers Return\n", "key --clearmodifiers Tab\n",
            "key --clearmodifiers ctrl+a BackSpace\n", "sleep 0.500\n",
        ] {
            assert!(xdo.contains(pat), "xdotool 缺少：{pat}");
        }
        assert!(!xdo.contains('\x07'));

        let osa = build_applescript(&steps);
        assert!(osa.starts_with("tell application \"System Events\"\n"));
        for pat in [
            "keystroke \"-a'b\\\"c\\\\d\"\n", "key code 36\n", "key code 48\n",
            "key code 49\n", "key code 51\n", "keystroke \"a\" using command down\n",
            "delay (500 / 1000)\n",
        ] {
            assert!(osa.contains(pat), "applescript 缺少：{pat}");
        }
        assert!(!osa.contains('\x07'));
    }

    #[test]
    fn window_matching_skips_deleted_and_locked_and_prefers_best() {
        let mut deleted = make_item("del", "open", "GitHub", vec!["https://github.com"], 999);
        deleted.deleted = true;
        let locked_item = make_item("lck", "locked", "GitHub", vec!["https://github.com"], 999);
        let short_item = make_item("git", "open", "Git", vec![], 100);
        let exact_host = make_item("gh", "open", "Code Host", vec!["https://www.github.com/login"], 200);
        let vault = Vault {
            accounts: vec![make_account("open", false), make_account("locked", true)],
            items: vec![deleted, locked_item, short_item, exact_host],
            ..Vault::default()
        };
        assert!(match_item_for_window(&vault, "   ").is_none());
        assert_eq!(match_item_for_window(&vault, "Sign in · github.com - Firefox").expect("host").id, "gh");
        assert_eq!(match_item_for_window(&vault, "CODE HOST Console").expect("name").id, "gh");
    }
}

//! 更新检查（Wave 10 P1-28b）：按需拉取 GitHub Releases `latest` JSON。
//!
//! 红线：**默认绝不自动联网**——仅设置页「检查更新」按钮显式触发
//! [`begin_check`]（后台线程 `reqwest` blocking，15 秒超时，结果经
//! `AppMsg::UpdateCheckDone` 回 UI 线程）。
//!
//! semver 比较手写三段（主.次.修订，数字逐段比较——`1.10.0 > 1.2.0`，
//! 绝不做字符串比较）；`v` 前缀与 `-prerelease` 后缀容忍（预发布后缀
//! 不参与比较，见 [`parse_semver`] 文档）。
//!
//! 结果落模块级静态槽 [`CheckState`]（`settings_rules::on_backup_list_ready`
//! 先例），`settings_desktop.rs` 渲染时快照读取。

use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;

use crate::bus::{AppMsg, UiBus};

/// GitHub 仓库坐标（`owner/repo`）。
pub const KEYVAULT_REPO: &str = "dwdcth/keyvault";

/// 单次检查超时。
const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// 响应体大小上限（Releases latest JSON 正常 < 64 KiB；防异常超大响应 OOM）。
const MAX_BODY_BYTES: u64 = 1024 * 1024;

/// Releases `latest` API 端点。
pub fn releases_api_url() -> String {
    format!("https://api.github.com/repos/{KEYVAULT_REPO}/releases/latest")
}

/// 当前构建版本（Cargo 包版本）。
pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// 解析后的 Release 元数据（仅取展示所需字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    /// 版本标签（如 `v1.4.2`）。
    pub tag: String,
    /// Release 标题（缺省回退标签）。
    pub name: String,
    /// 下载页链接（`https`）。
    pub html_url: String,
    /// 发布时间（ISO 8601 原文）。
    pub published_at: String,
}

/// 检查流程状态（模块级静态槽；UI 每帧快照）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckState {
    /// 未检查（默认）。
    Idle,
    /// 检查进行中（防重复触发）。
    Busy,
    /// 检查完成（`Ok` = 最新 Release；`Err` = 中文错误提示）。
    Done(Result<ReleaseInfo, String>),
}

static STATE: Mutex<CheckState> = Mutex::new(CheckState::Idle);

/// 触发一次更新检查（设置页按钮；Busy 中重复点击为 no-op）。
///
/// 网络请求在 `UiBus` 后台线程执行，结果经 `AppMsg::UpdateCheckDone`
/// 回主循环（接线点见文件尾注释 / 任务报告）。
pub fn begin_check(bus: &UiBus) {
    {
        let mut state = STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if matches!(*state, CheckState::Busy) {
            return;
        }
        *state = CheckState::Busy;
    }
    bus.spawn(|bus| {
        let result = fetch_latest_release();
        bus.send(AppMsg::UpdateCheckDone(result));
    });
}

/// 后台结果回写（`app_run.rs` 消息臂调用：`UpdateCheckDone(result)` → 本函数）。
pub fn on_result(result: Result<ReleaseInfo, String>) {
    *STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = CheckState::Done(result);
}

/// 当前状态快照（渲染用）。
pub fn snapshot() -> CheckState {
    STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
}

/// 后台拉取 + 解析（blocking；仅由 [`begin_check`] 的后台线程调用）。
fn fetch_latest_release() -> Result<ReleaseInfo, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .build()
        .map_err(|e| format!("构建 HTTP 客户端失败：{e}"))?;
    // GitHub API 强制要求 User-Agent。
    let response = client
        .get(releases_api_url())
        .header("User-Agent", format!("KeyVault/{} update-check", current_version()))
        .header("Accept", "application/vnd.github+json")
        .send()
        .map_err(|e| format!("网络请求失败：{e}"))?;
    let status = response.status();
    if status.as_u16() == 403 || status.as_u16() == 429 {
        return Err("GitHub API 限流（HTTP 403/429），请稍后再试".to_owned());
    }
    if !status.is_success() {
        return Err(format!("GitHub API 返回 HTTP {}", status.as_u16()));
    }
    if let Some(len) = response.content_length()
        && len > MAX_BODY_BYTES
    {
        return Err(format!("响应异常过大（{len} 字节），已拒绝"));
    }
    // P1-8 同款：take(max + 1) + read_to_end——chunked 传输无 Content-Length
    // 时同样封顶（读到 max+1 字节即判超限），防异常超大响应 OOM。
    let mut response = response.take(MAX_BODY_BYTES + 1);
    let mut body = Vec::new();
    std::io::Read::read_to_end(&mut response, &mut body)
        .map_err(|e| format!("读取响应失败：{e}"))?;
    if body.len() as u64 > MAX_BODY_BYTES {
        return Err(format!("响应异常过大（已读 {} 字节仍未结束），已拒绝", body.len()));
    }
    let text = String::from_utf8_lossy(&body).into_owned();
    parse_release_json(&text)
}

/// 解析 Releases `latest` JSON（`tag_name` / `html_url` 必需，`name` /
/// `published_at` 可选回退）。
///
/// P2：`html_url` 用 `url::Url` 解析并校验 host 必须是 `github.com`——该
/// 链接会被 UI 直接拉起浏览器，被篡改的响应不得把用户引去钓鱼站。
pub fn parse_release_json(text: &str) -> Result<ReleaseInfo, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|e| format!("响应不是合法 JSON：{e}"))?;
    let str_field = |key: &str| value.get(key).and_then(|v| v.as_str()).map(str::to_owned);
    let tag = str_field("tag_name").filter(|t| !t.trim().is_empty())
        .ok_or_else(|| "响应缺少 tag_name 字段".to_owned())?;
    let html_url = str_field("html_url")
        .filter(|u| is_github_url(u))
        .ok_or_else(|| "响应缺少有效的 html_url 字段（须为 github.com 的 https 链接）".to_owned())?;
    Ok(ReleaseInfo {
        name: str_field("name").filter(|n| !n.trim().is_empty()).unwrap_or_else(|| tag.clone()),
        tag,
        html_url,
        published_at: str_field("published_at").unwrap_or_default(),
    })
}

/// 链接是否 `https://github.com/...`（host 精确 github.com，且无 userinfo——
/// `https://user:pw@github.com` 这类凭据伪装形态一并拒收）。
fn is_github_url(candidate: &str) -> bool {
    url::Url::parse(candidate)
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| {
                u.scheme() == "https"
                    && h.eq_ignore_ascii_case("github.com")
                    && u.username().is_empty()
                    && u.password().is_none()
            })
        })
        .unwrap_or(false)
}

/// 解析三段语义化版本：容忍 `v`/`V` 前缀、`-prerelease` 后缀与 `+build`
/// 后缀（两者**均不参与比较**——同版本号的正式 / 预发布 / 构建元数据视为
/// 相等）；缺次 / 修订号补 0；非数字段或超过三段 → `None`。
pub fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let core = tag
        .trim()
        .trim_start_matches(['v', 'V'])
        .split(['-', '+'])
        .next()?;
    if core.is_empty() {
        return None;
    }
    let mut parts = [0_u64; 3];
    let mut seen = 0;
    for part in core.split('.') {
        if seen == 3 {
            return None;
        }
        if part.is_empty() && seen > 0 {
            return None;
        }
        parts[seen] = if part.is_empty() { 0 } else { part.parse().ok()? };
        seen += 1;
    }
    (seen > 0).then_some((parts[0], parts[1], parts[2]))
}

/// 候选版本是否比当前新（任一侧解析失败 → `false`：绝不因脏标签误报升级）。
pub fn is_newer(candidate_tag: &str, current_version: &str) -> bool {
    match (parse_semver(candidate_tag), parse_semver(current_version)) {
        (Some(candidate), Some(current)) => candidate > current,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 三段版本解析：前缀 / 后缀 / 缺段 / 脏数据。
    #[test]
    fn semver_parse_variants() {
        assert_eq!(parse_semver("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_semver("V2.0.0-beta.1"), Some((2, 0, 0)));
        // P2：`+build` 元数据后缀剥除（不参与比较）。
        assert_eq!(parse_semver("1.2.3+build.42"), Some((1, 2, 3)));
        assert_eq!(parse_semver("v3.1.4-rc.1+20261226"), Some((3, 1, 4)));
        assert_eq!(parse_semver("1.4"), Some((1, 4, 0)));
        assert_eq!(parse_semver("2"), Some((2, 0, 0)));
        assert_eq!(parse_semver(""), None, "空串必须拒绝");
        assert_eq!(parse_semver("abc"), None);
        assert_eq!(parse_semver("1.x.3"), None);
        assert_eq!(parse_semver("1.2.3.4"), None, "超过三段必须拒绝");
    }

    /// 数字逐段比较：`1.10.0 > 1.2.0`（字符串比较会判反——本测试是
    /// 该陷阱的回归锚点）；相等 / 更旧 / 脏标签均不触发升级提示。
    #[test]
    fn semver_numeric_compare_not_string() {
        assert!(is_newer("v1.10.0", "1.2.0"), "1.10.0 必须大于 1.2.0");
        assert!(is_newer("1.2.1", "v1.2.0"));
        assert!(is_newer("2.0.0", "1.99.99"));
        assert!(!is_newer("v1.2.0", "1.2.0"), "相等不算新");
        assert!(!is_newer("1.2.0", "1.3.0"), "更旧不算新");
        assert!(!is_newer("garbage", "1.2.0"), "脏候选标签不算新");
        assert!(!is_newer("1.3.0", "not-a-version"), "脏当前版本不算新");
    }

    /// Releases JSON 解析：完整字段 / `name` 缺省回退标签 / 缺关键字段报错。
    #[test]
    fn release_json_parse() {
        let full = r#"{
            "tag_name": "v1.4.2",
            "name": "KeyVault 1.4.2",
            "html_url": "https://github.com/o/r/releases/tag/v1.4.2",
            "published_at": "2026-12-01T00:00:00Z",
            "draft": false, "prerelease": false, "assets": []
        }"#;
        let info = parse_release_json(full).expect("完整 JSON");
        assert_eq!(info.tag, "v1.4.2");
        assert_eq!(info.name, "KeyVault 1.4.2");
        assert_eq!(info.html_url, "https://github.com/o/r/releases/tag/v1.4.2");
        assert_eq!(info.published_at, "2026-12-01T00:00:00Z");

        let no_name = r#"{"tag_name":"v2.0.0","html_url":"https://github.com/o/r/x"}"#;
        let info = parse_release_json(no_name).expect("name 缺省可解析");
        assert_eq!(info.name, "v2.0.0", "name 缺省回退标签");

        for bad in [
            r#"{"html_url":"https://x"}"#,
            r#"{"tag_name":"v1","html_url":"http://insecure.example"}"#,
            r#"{"tag_name":"","html_url":"https://x"}"#,
            "not json",
        ] {
            assert!(parse_release_json(bad).is_err(), "应拒绝：{bad}");
        }

        // P2：html_url 的 host 必须精确 github.com——仿冒域 / 子域 Tricks 拒收
        //（严格口径：www.github.com 也不放行，规范域只有 github.com）。
        for evil in [
            r#"{"tag_name":"v1","html_url":"https://github.com.evil.example/r"}"#,
            r#"{"tag_name":"v1","html_url":"https://evil-github.com/r"}"#,
            r#"{"tag_name":"v1","html_url":"https://user:pw@github.com/r"}"#,
            r#"{"tag_name":"v1","html_url":"https://www.github.com/o/r"}"#,
        ] {
            assert!(parse_release_json(evil).is_err(), "仿冒链接应拒绝：{evil}");
        }
    }

    /// 结果槽回写 + 快照（全局静态槽；串行单测不与他人并行冲突）。
    #[test]
    fn result_slot_roundtrip() {
        on_result(Err("网络请求失败".to_owned()));
        assert_eq!(snapshot(), CheckState::Done(Err("网络请求失败".to_owned())));
        let info = ReleaseInfo {
            tag: "v9.9.9".to_owned(),
            name: "v9.9.9".to_owned(),
            html_url: "https://github.com/o/r/x".to_owned(),
            published_at: String::new(),
        };
        on_result(Ok(info.clone()));
        assert_eq!(snapshot(), CheckState::Done(Ok(info)));
        // 收尾复位，避免影响同进程其它依赖初始 Idle 的测试。
        *STATE.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = CheckState::Idle;
    }
}

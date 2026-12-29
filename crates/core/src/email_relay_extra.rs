//! 邮箱别名转发适配器·扩展七家（Wave 10 / Wave C P1-16）：
//! Fastmail / Forward Email / Cloudflare / ImprovMX / Mailcow / Migadu / Stalwart。
//!
//! 经 `email_relay.rs` 顶部 `#[path]` 挂载为 `email_relay::extra`。
//!
//! ## 请求形状来源（全部 2026-12 按各家公开文档实测核验，严禁凭印象改动）
//!
//! - **Fastmail**（JMAP MaskedEmail）：`GET {base}/jmap/session`（Bearer）
//!   取 `apiUrl` 与 `primaryAccounts["https://www.fastmail.com/dev/maskedemail"]`
//!   → `POST {apiUrl}` `using:["urn:ietf:params:jmap:core", capability]`、
//!   `methodCalls:[["MaskedEmail/set", {accountId, create:{k1:{forDomain,
//!   description, state:"enabled"}}}, "c0"]]` → 响应
//!   `methodResponses[0][1].created.k1.email`（规范：fastmail.com/dev/
//!   "Masked Email API" 节）。
//! - **Forward Email**：`POST {base}/v1/domains/{domain}/aliases`，Basic 认证
//!   （API token 作用户名、密码空），体 `{name?, description?, recipients?}`
//!   （文档：forwardemail.net/en/email-api "Create new domain alias"）。
//! - **Cloudflare Email Routing**：`POST {base}/zones/{zone_id}/email/routing/
//!   rules`（Bearer），体 `{enabled, name, matchers:[{type:"literal",
//!   field:"to", value:"别名@域名"}], actions:[{type:"forward",
//!   value:["目标邮箱"]}]}`（OpenAPI：email_rule_matcher / email_rule_action）。
//! - **ImprovMX**（v4）：`POST {base}/domains/{domain}/aliases`，Basic
//!   （用户名固定 `api`，密码 = API key），体 `{alias, forward}`，响应
//!   `{alias:{alias,...}}`（文档：improvmx.com/api "Add alias"）。
//! - **Mailcow**：`POST {base}/api/v1/add/alias`，头 `X-API-Key`，体
//!   `{active, address, goto}`（文档：mailcow-go CreateAliasRequest）。
//! - **Migadu**：`POST {base}/domains/{domain}/aliases`，Basic（用户名 =
//!   账户邮箱，密码 = API key），体 `{local_part, destinations}`，响应含
//!   `{address}`（文档：migadu.com/api "Aliases/CREATE"）。

use std::time::Duration;

use serde_json::{Value, json};

use crate::error::CoreError;

use super::RelayConfig;

/// Fastmail MaskedEmail JMAP capability URI（规范冻结值）。
const FASTMAIL_MASKED_CAPABILITY: &str = "https://www.fastmail.com/dev/maskedemail";
/// JMAP Core capability URI。
const JMAP_CORE_CAPABILITY: &str = "urn:ietf:params:jmap:core";
/// Stalwart JMAP 扩展 capability URI。
const STALWART_JMAP_CAPABILITY: &str = "urn:stalwart:jmap";

/// 扩展七家统一入口（`email_relay::create_alias` 分发）。
pub fn create_alias(
    cfg: &RelayConfig,
    label: Option<&str>,
    provider: super::RelayProvider,
) -> Result<String, CoreError> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
        // P1-5：禁用跨域重定向——恶意 / 被劫持端点 302 到攻击者域名时，
        // 凭据头（Bearer / Basic / X-API-Key）绝不能跟着跳过去。
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| CoreError::Other(e.to_string()))?;
    match provider {
        super::RelayProvider::Fastmail => create_fastmail(&client, cfg, label),
        super::RelayProvider::ForwardEmail => create_forward_email(&client, cfg, label),
        super::RelayProvider::Cloudflare => create_cloudflare(&client, cfg, label),
        super::RelayProvider::ImprovMx => create_improvmx(&client, cfg),
        super::RelayProvider::Mailcow => create_mailcow(&client, cfg),
        super::RelayProvider::Migadu => create_migadu(&client, cfg),
        super::RelayProvider::Stalwart => create_alias_stalwart(&client, cfg, label),
        _ => Err(CoreError::Format("该服务商未在扩展适配范围内".into())),
    }
}

/// `base_url` 为空 → 服务商默认端点；否则去尾 `/`。
///
/// P1-5：非回环地址强制 `https://`（明文 http 只在指向回环——本机自建 /
/// 测试 mock——时放行），防 API Key 明文出网。
fn resolve_base(cfg: &RelayConfig) -> Result<String, CoreError> {
    let default = super::default_base_url(cfg.provider);
    if cfg.base_url.trim().is_empty() {
        if default.is_empty() {
            return Err(CoreError::Format(
                "该服务商为自建服务，必须填写 API 基地址".into(),
            ));
        }
        return Ok(default.to_owned());
    }
    let trimmed = cfg.base_url.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| CoreError::Format(format!("API 基地址无法解析：{e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CoreError::Format(format!(
            "API 基地址必须使用 http(s)://（当前 {scheme}）",
            scheme = parsed.scheme()
        )));
    }
    if parsed.scheme() != "https" && !is_loopback_url(&parsed) {
        return Err(CoreError::Format(format!(
            "API 基地址必须使用 https://（当前 {scheme}；仅回环地址允许明文 http）",
            scheme = parsed.scheme()
        )));
    }
    Ok(trimmed.to_owned())
}

/// URL 的 host 是否回环（`localhost` / `127.0.0.0/8` / `::1`）。
fn is_loopback_url(parsed: &url::Url) -> bool {
    matches!(parsed.host_str(), Some("localhost"))
        || parsed
            .host()
            .is_some_and(|host| match host {
                url::Host::Ipv4(ip) => ip.is_loopback(),
                url::Host::Ipv6(ip) => ip.is_loopback(),
                _ => false,
            })
}

/// P0-3：JMAP `apiUrl` 与会话 `base` 同源校验（scheme + host + 有效端口
/// 全等）。Fastmail 会话响应里的 `apiUrl` 是服务端可控字段——不校验直接
/// POST 会把 Bearer Token 发往任意地址（SSRF + 凭据泄漏）。回环 http 仅当
/// `base` 本身是回环 http 时放行（同源判定的自然推论，测试 mock 依赖）。
fn require_same_origin(base: &str, api_url: &str, provider_label: &str) -> Result<(), CoreError> {
    let (base, api) = (
        url::Url::parse(base.trim()),
        url::Url::parse(api_url.trim()),
    );
    let (Ok(base), Ok(api)) = (base, api) else {
        return Err(CoreError::Format(format!(
            "{provider_label} 会话的 apiUrl 无法解析"
        )));
    };
    if !matches!(api.scheme(), "http" | "https") {
        return Err(CoreError::Format(format!(
            "{provider_label} 会话返回的 apiUrl 不是有效的 http(s) URL"
        )));
    }
    let origin_eq = base.scheme() == api.scheme()
        && base.host_str().is_some()
        && base.host_str() == api.host_str()
        && effective_port(&base) == effective_port(&api);
    if !origin_eq {
        return Err(CoreError::Format(format!(
            "{provider_label} 会话返回的 apiUrl（{api_url}）与 API 基地址（{base}）不同源，\
             已拒绝请求以防 Token 泄漏"
        )));
    }
    Ok(())
}

/// URL 的有效端口（显式端口或 scheme 已知缺省端口）。
fn effective_port(parsed: &url::Url) -> Option<u16> {
    parsed.port_or_known_default()
}

/// P1-5：拼进 URL 路径的段值校验（domain / zone_id）——拒绝 `/` `\` `?`
/// `#`、任意空白、控制字符与 `..`，防路径穿越 / 追加查询参数注入。
fn safe_path_segment(value: &str, what: &str) -> Result<String, CoreError> {
    let trimmed = require(value, what)?;
    if trimmed.chars().any(|c| matches!(c, '/' | '\\' | '?' | '#') || c.is_whitespace() || c.is_control())
        || trimmed.contains("..")
    {
        return Err(CoreError::Format(format!(
            "{what} 含非法字符（路径分隔符 / 空白 / `..`）：{trimmed:?}"
        )));
    }
    Ok(trimmed)
}

/// 必填非空字段校验（缺失 → `Format`，带中文提示）。
fn require(value: &str, what: &str) -> Result<String, CoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CoreError::Format(format!("缺少必填配置：{what}")));
    }
    Ok(trimmed.to_owned())
}

/// 随机别名本地部：EFF 词表 1 词 + 2 位数字（小写字母数字）。
fn random_local_part() -> Result<String, CoreError> {
    let word = crate::generator::generate_passphrase(1, "", false);
    let digits = crate::generator::generate_pin(2, false)?;
    Ok(format!("{word}{digits}"))
}

/// 期望本地部（配置为空则随机）。
fn local_or_random(cfg: &RelayConfig) -> Result<String, CoreError> {
    let local = cfg.local_part.trim().to_owned();
    if local.is_empty() {
        random_local_part()
    } else {
        Ok(local)
    }
}

/// 发送 JSON 请求并解析为 JSON 响应（非 2xx → `Format` 带状态码）。
fn send_json(
    request: reqwest::blocking::RequestBuilder,
) -> Result<Value, CoreError> {
    let response = request.send().map_err(|e| CoreError::Other(e.to_string()))?;
    let status = response.status();
    if !status.is_success() {
        return Err(CoreError::Format(format!("转发服务返回 HTTP {status}")));
    }
    response.json().map_err(|e| CoreError::Other(e.to_string()))
}

/// JSON 字符串字段读取。
fn str_field(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(|v| v.as_str()).map(str::to_owned)
}

// ============================ Fastmail（JMAP 两段式） ============================

fn create_fastmail(
    client: &reqwest::blocking::Client,
    cfg: &RelayConfig,
    label: Option<&str>,
) -> Result<String, CoreError> {
    let base = resolve_base(cfg)?;
    let token = cfg.api_key.as_str();
    // ① 会话发现：取 apiUrl 与 MaskedEmail 主账户 ID。
    let session = send_json(client.get(format!("{base}/jmap/session")).bearer_auth(token))?;
    let api_url = str_field(&session, "apiUrl")
        .ok_or_else(|| CoreError::Format("Fastmail 会话缺少 apiUrl".into()))?;
    // P0-3：apiUrl 必须与 base 同源（服务端可控字段，防 SSRF + Bearer 泄漏）。
    require_same_origin(&base, &api_url, "Fastmail")?;
    let account_id = session
        .get("primaryAccounts")
        .and_then(|p| p.get(FASTMAIL_MASKED_CAPABILITY))
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        // 回退：accounts 映射中第一个账户的 accountId。
        .or_else(|| {
            session.get("accounts").and_then(|accounts| {
                accounts.as_object().and_then(|map| {
                    map.values()
                        .find_map(|account| str_field(account, "accountId"))
                })
            })
        })
        .ok_or_else(|| CoreError::Format("Fastmail 会话缺少账户 ID".into()))?;
    // ② MaskedEmail/set 创建：state=enabled 立即生效（对齐官方 CLI 默认）。
    let mut create = json!({
        "state": "enabled",
        "description": label.unwrap_or(""),
    });
    let domain = cfg.domain.trim();
    if !domain.is_empty() {
        create["forDomain"] = json!(domain);
    }
    let body = json!({
        "using": ["urn:ietf:params:jmap:core", FASTMAIL_MASKED_CAPABILITY],
        "methodCalls": [[
            "MaskedEmail/set",
            { "accountId": account_id, "create": { "k1": create } },
            "c0"
        ]],
    });
    let response = send_json(client.post(api_url).bearer_auth(token).json(&body))?;
    // methodResponses[0] = ["MaskedEmail/set", {created:{k1:{email}}}, "c0"]。
    let method = response
        .get("methodResponses")
        .and_then(|m| m.as_array())
        .and_then(|list| list.first())
        .ok_or_else(|| CoreError::Format("Fastmail 响应缺少 methodResponses".into()))?;
    if method.get(0).and_then(|n| n.as_str()) == Some("error") {
        let description = method
            .get(1)
            .and_then(|arg| str_field(arg, "description"))
            .unwrap_or_else(|| "未知错误".into());
        return Err(CoreError::Format(format!("Fastmail 创建失败：{description}")));
    }
    let email = method
        .get(1)
        .and_then(|arg| arg.get("created"))
        .and_then(|c| c.get("k1"))
        .and_then(|k| str_field(k, "email"))
        .ok_or_else(|| CoreError::Format("Fastmail 响应缺少 created.k1.email".into()))?;
    Ok(email)
}

// ============================ Forward Email ============================

fn create_forward_email(
    client: &reqwest::blocking::Client,
    cfg: &RelayConfig,
    label: Option<&str>,
) -> Result<String, CoreError> {
    let base = resolve_base(cfg)?;
    let domain = safe_path_segment(&cfg.domain, "自有域名（domain）")?;
    let mut body = json!({});
    let local = cfg.local_part.trim();
    if !local.is_empty() {
        body["name"] = json!(local);
    }
    if let Some(label) = label.filter(|l| !l.is_empty()) {
        body["description"] = json!(label);
    }
    let destination = cfg.destination.trim();
    if !destination.is_empty() {
        body["recipients"] = json!(destination);
    }
    let response = send_json(
        client
            .post(format!("{base}/v1/domains/{domain}/aliases"))
            // Basic：API token 作用户名、密码为空（官方文档 `-u API_TOKEN:`）。
            .basic_auth(cfg.api_key.as_str(), Some(""))
            .json(&body),
    )?;
    // 响应别名对象：优先完整地址字段，回退 name + domain 组合
    //（domain 为字符串或 {name} 对象两种形态）。
    if let Some(full) = str_field(&response, "full_email") {
        return Ok(full);
    }
    let name = str_field(&response, "name")
        .ok_or_else(|| CoreError::Format("Forward Email 响应缺少别名 name".into()))?;
    let dom = response
        .get("domain")
        .and_then(|d| match d {
            Value::String(s) => Some(s.clone()),
            other => str_field(other, "name"),
        })
        .unwrap_or(domain);
    Ok(format!("{name}@{dom}"))
}

// ============================ Cloudflare Email Routing ============================

fn create_cloudflare(
    client: &reqwest::blocking::Client,
    cfg: &RelayConfig,
    label: Option<&str>,
) -> Result<String, CoreError> {
    let base = resolve_base(cfg)?;
    let zone_id = safe_path_segment(&cfg.zone_id, "Cloudflare Zone ID")?;
    let domain = safe_path_segment(&cfg.domain, "自有域名（domain）")?;
    let destination = require(&cfg.destination, "转发目标邮箱（destination）")?;
    let local = local_or_random(cfg)?;
    let address = format!("{local}@{domain}");
    let body = json!({
        "enabled": true,
        "name": label.filter(|l| !l.is_empty()).unwrap_or(&address),
        "matchers": [{ "type": "literal", "field": "to", "value": address }],
        "actions": [{ "type": "forward", "value": [destination] }],
    });
    let response = send_json(
        client
            .post(format!("{base}/zones/{zone_id}/email/routing/rules"))
            .bearer_auth(cfg.api_key.as_str())
            .json(&body),
    )?;
    if response.get("success").and_then(|s| s.as_bool()) == Some(false) {
        return Err(CoreError::Format(format!(
            "Cloudflare 创建失败：{}",
            serde_json::to_string(response.get("errors").unwrap_or(&Value::Null))
                .unwrap_or_else(|_| "未知".into())
        )));
    }
    let matched = response
        .get("result")
        .and_then(|r| r.get("matchers"))
        .and_then(|m| m.as_array())
        .and_then(|list| list.first())
        .and_then(|m| str_field(m, "value"));
    match matched {
        Some(address) => Ok(address),
        // 响应未回显 matcher 时回退构造地址（请求体即事实来源）。
        None => Ok(address),
    }
}

// ============================ ImprovMX ============================

fn create_improvmx(client: &reqwest::blocking::Client, cfg: &RelayConfig) -> Result<String, CoreError> {
    let base = resolve_base(cfg)?;
    let domain = safe_path_segment(&cfg.domain, "自有域名（domain）")?;
    let destination = require(&cfg.destination, "转发目标邮箱（destination）")?;
    let alias = local_or_random(cfg)?;
    let body = json!({ "alias": alias, "forward": destination });
    let response = send_json(
        client
            .post(format!("{base}/domains/{domain}/aliases"))
            // Basic：用户名固定 "api"，密码 = API key（v4 文档）。
            .basic_auth("api", Some(cfg.api_key.as_str()))
            .json(&body),
    )?;
    // 响应 {alias: {alias: "...", forward, id}}：地址 = alias.alias @ domain。
    let local = response
        .get("alias")
        .and_then(|a| str_field(a, "alias"))
        .unwrap_or(alias);
    Ok(format!("{local}@{domain}"))
}

// ============================ Mailcow ============================

fn create_mailcow(client: &reqwest::blocking::Client, cfg: &RelayConfig) -> Result<String, CoreError> {
    let base = resolve_base(cfg)?;
    let domain = safe_path_segment(&cfg.domain, "自有域名（domain）")?;
    let destination = require(&cfg.destination, "转发目标邮箱（destination）")?;
    let local = local_or_random(cfg)?;
    let address = format!("{local}@{domain}");
    let body = json!({ "active": true, "address": address, "goto": destination });
    // 响应为结果对象数组（如 [{type:"success"...}] 或 [{type:"danger",
    // msg:[...]}]）——P1-5：逐元素识别 `error` / `danger` 形态，绝不把
    // 失败当成功；地址以请求体为准。
    let response = send_json(
        client
            .post(format!("{base}/api/v1/add/alias"))
            .header("X-API-Key", cfg.api_key.as_str())
            .json(&body),
    )?;
    if let Some(failure) = mailcow_failure(&response) {
        return Err(CoreError::Format(format!("Mailcow 创建失败：{failure}")));
    }
    Ok(address)
}

/// Mailcow 响应数组中的首个 `error` / `danger` 元素描述（无 → `None`）。
fn mailcow_failure(response: &Value) -> Option<String> {
    let items = response.as_array()?;
    for item in items {
        let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(kind, "error" | "danger") {
            let msg = item.get("msg");
            let detail = match msg {
                Some(Value::String(s)) => s.clone(),
                Some(other) => serde_json::to_string(other).unwrap_or_default(),
                None => String::new(),
            };
            return Some(if detail.is_empty() {
                kind.to_owned()
            } else {
                format!("{kind}: {detail}")
            });
        }
    }
    None
}

// ============================ Migadu ============================

fn create_migadu(client: &reqwest::blocking::Client, cfg: &RelayConfig) -> Result<String, CoreError> {
    let base = resolve_base(cfg)?;
    let domain = safe_path_segment(&cfg.domain, "自有域名（domain）")?;
    let destination = require(&cfg.destination, "转发目标邮箱（destination）")?;
    let account = require(&cfg.account, "Migadu 账户邮箱（account）")?;
    let local = local_or_random(cfg)?;
    let body = json!({ "local_part": local, "destinations": destination });
    let response = send_json(
        client
            .post(format!("{base}/domains/{domain}/aliases"))
            // Basic：用户名 = 账户邮箱，密码 = API key。
            .basic_auth(account, Some(cfg.api_key.as_str()))
            .json(&body),
    )?;
    str_field(&response, "address")
        .ok_or_else(|| CoreError::Format("Migadu 响应缺少 address 字段".into()))
}

// ============================ Stalwart（JMAP x:MaskedEmail/set） ============================

/// Stalwart 鉴权：账户名非空时用 HTTP Basic `(account, api_key)`，否则用 Bearer Token。
fn apply_stalwart_auth(
    request: reqwest::blocking::RequestBuilder,
    cfg: &RelayConfig,
) -> reqwest::blocking::RequestBuilder {
    let account = cfg.account.trim();
    if !account.is_empty() {
        request.basic_auth(account, Some(cfg.api_key.as_str()))
    } else {
        request.bearer_auth(cfg.api_key.as_str())
    }
}

/// Stalwart 自建 JMAP 掩码邮箱创建（两段式：`/.well-known/jmap` + `x:MaskedEmail/set`）。
fn create_alias_stalwart(
    client: &reqwest::blocking::Client,
    cfg: &RelayConfig,
    label: Option<&str>,
) -> Result<String, CoreError> {
    let base = resolve_base(cfg)?;
    let session = send_json(apply_stalwart_auth(
        client.get(format!("{base}/.well-known/jmap")),
        cfg,
    ))?;
    let api_url = str_field(&session, "apiUrl")
        .ok_or_else(|| CoreError::Format("Stalwart 会话缺少 apiUrl".into()))?;
    // 验证 apiUrl 为 http(s) 且与 base 同源（允许测试回环 http://127.0.0.1）。
    require_same_origin(&base, &api_url, "Stalwart")?;
    let account_id = session
        .get("primaryAccounts")
        .and_then(|p| {
            p.get(STALWART_JMAP_CAPABILITY)
                .or_else(|| p.get(JMAP_CORE_CAPABILITY))
        })
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .ok_or_else(|| CoreError::Format("Stalwart 会话缺少账户 ID".into()))?;

    let mut create = json!({ "state": "enabled" });
    let domain = cfg.domain.trim();
    if !domain.is_empty() {
        create["forDomain"] = json!(domain);
    }
    if let Some(desc) = label.filter(|l| !l.is_empty()) {
        create["description"] = json!(desc);
    }
    let body = json!({
        "using": [JMAP_CORE_CAPABILITY, STALWART_JMAP_CAPABILITY],
        "methodCalls": [[
            "x:MaskedEmail/set",
            { "accountId": account_id, "create": { "k1": create } },
            "c1"
        ]],
    });
    let response = send_json(apply_stalwart_auth(client.post(api_url), cfg).json(&body))?;
    let method = response
        .get("methodResponses")
        .and_then(|m| m.as_array())
        .and_then(|list| list.first())
        .ok_or_else(|| CoreError::Format("Stalwart 响应缺少 methodResponses".into()))?;
    if method.get(0).and_then(|n| n.as_str()) == Some("error") {
        let description = method
            .get(1)
            .and_then(|arg| str_field(arg, "description"))
            .unwrap_or_else(|| "未知错误".into());
        return Err(CoreError::Format(format!("Stalwart 创建失败：{description}")));
    }
    if let Some(not_created) = method
        .get(1)
        .and_then(|arg| arg.get("notCreated"))
        .and_then(|nc| nc.get("k1"))
    {
        let detail = str_field(not_created, "description")
            .or_else(|| str_field(not_created, "type"))
            .unwrap_or_else(|| {
                serde_json::to_string(not_created).unwrap_or_else(|_| "未知错误".into())
            });
        return Err(CoreError::Format(format!("Stalwart 创建失败：{detail}")));
    }
    method
        .get(1)
        .and_then(|arg| arg.get("created"))
        .and_then(|c| c.get("k1"))
        .and_then(|k| str_field(k, "email"))
        .ok_or_else(|| CoreError::Format("Stalwart 响应缺少 created.k1.email".into()))
}

// 内联测试整体拆分至独立文件（行数红线；`#[path]` 挂载为
// `email_relay::extra::tests`，`use super::*` 语义不变）。
#[cfg(test)]
#[path = "email_relay_extra_tests.rs"]
mod tests;

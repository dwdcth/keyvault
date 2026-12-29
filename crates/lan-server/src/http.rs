//! HTTP 层：axum Router、全部 handler、Bearer Token 鉴权。
//!
//! 安全红线落实：
//! - 所有 `/api/*` 响应带 `Cache-Control: no-store`（含 4xx/429/404 回退）；
//! - **不设任何 CORS 头**（默认同源，无预检泄漏）；
//! - 鉴权失败一律 `401 {"error":"未授权"}`（不区分 Token 不存在 / 已吊销 / 闲置过期）；
//! - `read_only` 设备：`GET /api/items/{id}` → 403；`hide_export` **或** `read_only`：
//!   `GET /api/export` → 403；TOTP 与生成器任何设备可用。

use axum::body::Bytes;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::{header, request::Parts, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::{ItemSummary, LanConfig, LanShared, VaultBackend};

const INDEX_HTML: &str = include_str!("../assets/index.html");
const APP_CSS: &str = include_str!("../assets/app.css");
const APP_JS: &str = include_str!("../assets/app.js");

/// 每连接状态（peer 地址随连接注入，供按 IP 限速）。
#[derive(Clone)]
pub(crate) struct ConnState {
    pub shared: Arc<Mutex<LanShared>>,
    pub backend: Arc<dyn VaultBackend>,
    pub peer: SocketAddr,
}

/// 路由表（`with_state(ConnState)` 后即可服务）。
pub(crate) fn base_router() -> Router<ConnState> {
    Router::new()
        .route("/", get(index))
        .route("/app.css", get(css))
        .route("/app.js", get(js))
        .route("/api/pair", post(pair))
        .route("/api/me", get(me))
        .route("/api/items", get(items))
        .route("/api/items/{id}", get(item_detail))
        .route("/api/items/{id}/totp", get(item_totp))
        .route("/api/generate", post(generate))
        .route("/api/export", get(export))
        .route("/api/logout", post(logout))
        .fallback(not_found)
}

// ---------------------------------------------------------------------------
// 响应助手（统一 no-store，绝不设 CORS 头）
// ---------------------------------------------------------------------------

/// Wave 8 P0-12 安全响应头（防嗅探 MIME / 点击劫持 / 内容注入）：
/// `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`、
/// `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`。
fn apply_security_headers(resp: &mut Response) {
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
}

/// JSON 成功响应（no-store）。
fn api_json<T: Serialize + ?Sized>(status: StatusCode, val: &T) -> Response {
    let mut resp = Response::new(axum::body::Body::from(serde_json::to_vec(val).unwrap_or_default()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    apply_security_headers(&mut resp);
    resp
}

/// 统一错误体 `{"error":"…"}`（no-store）。
fn api_error(status: StatusCode, msg: &str) -> Response {
    api_json(status, &serde_json::json!({ "error": msg }))
}

fn unauthorized() -> Response {
    api_error(StatusCode::UNAUTHORIZED, "未授权")
}

fn static_resp(body: &'static str, ctype: &'static str) -> Response {
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

// ---------------------------------------------------------------------------
// 静态资源
// ---------------------------------------------------------------------------

async fn index() -> Response {
    static_resp(INDEX_HTML, "text/html; charset=utf-8")
}

async fn css() -> Response {
    static_resp(APP_CSS, "text/css; charset=utf-8")
}

async fn js() -> Response {
    static_resp(APP_JS, "application/javascript; charset=utf-8")
}

async fn not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "未找到")
}

// ---------------------------------------------------------------------------
// 鉴权
// ---------------------------------------------------------------------------

/// Bearer Token 鉴权结果（设备快照 + 自身 Token，登出用）。
pub(crate) struct Authed {
    pub token: String,
    pub device: crate::LanDevice,
}

impl FromRequestParts<ConnState> for Authed {
    type Rejection = Response;

    fn from_request_parts(
        parts: &mut Parts,
        state: &ConnState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned);
        let shared = state.shared.clone();
        async move {
            let Some(token) = token else {
                return Err(unauthorized());
            };
            if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(unauthorized());
            }
            let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
            match guard.devices.auth(&token, chrono::Utc::now()) {
                Some(device) => Ok(Authed { token, device }),
                None => Err(unauthorized()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct PairBody {
    code: String,
    name: Option<String>,
}

#[derive(Serialize)]
struct PairOk {
    token: String,
    read_only: bool,
    hide_export: bool,
}

/// `POST /api/pair`：限速只作用于本端点的失败路径；成功清零退避。
async fn pair(State(st): State<ConnState>, body: Bytes) -> Response {
    let req: PairBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "请求体格式错误"),
    };
    let now = chrono::Utc::now();
    let ip = st.peer.ip();
    let mut guard = st.shared.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(retry_after) = guard.ratelimit.check(now, ip) {
        guard.ratelimit.refresh_window(now, ip); // 被拒请求顺延窗口
        let mut resp = api_error(StatusCode::TOO_MANY_REQUESTS, "请求过于频繁，请稍后再试");
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }
    if guard.pairing.verify(now, &req.code) {
        guard.ratelimit.record_success(ip);
        let cfg: LanConfig = guard.cfg.clone().unwrap_or(LanConfig {
            read_only: true,
            hide_export: true,
            pqc_tls: false,
        });
        let (token, dev) = guard
            .devices
            .pair(req.name.as_deref().unwrap_or(""), cfg.read_only, cfg.hide_export, now);
        api_json(
            StatusCode::OK,
            &PairOk {
                token,
                read_only: dev.read_only,
                hide_export: dev.hide_export,
            },
        )
    } else {
        guard.ratelimit.record_fail(now, ip);
        api_error(StatusCode::UNAUTHORIZED, "配对码错误")
    }
}

#[derive(Serialize)]
struct MeOk {
    read_only: bool,
    hide_export: bool,
    device_name: String,
}

async fn me(State(_st): State<ConnState>, auth: Authed) -> Response {
    api_json(
        StatusCode::OK,
        &MeOk {
            read_only: auth.device.read_only,
            hide_export: auth.device.hide_export,
            device_name: auth.device.name,
        },
    )
}

#[derive(serde::Deserialize, Default)]
struct ItemsQuery {
    q: Option<String>,
    limit: Option<usize>,
}

async fn items(
    State(st): State<ConnState>,
    auth: Authed,
    q: Result<Query<ItemsQuery>, QueryRejection>,
) -> Response {
    let Query(q) = match q {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "查询参数格式错误"),
    };
    let _ = auth; // 列表任何已配对设备可用（仅摘要，无明文）
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let found: Vec<ItemSummary> = st.backend.list(q.q.as_deref().unwrap_or(""), limit);
    api_json(StatusCode::OK, &serde_json::json!({ "items": found }))
}

async fn item_detail(
    State(st): State<ConnState>,
    auth: Authed,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let Path(id) = match id {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "路径参数格式错误"),
    };
    if auth.device.read_only {
        return api_error(StatusCode::FORBIDDEN, "只读设备无权查看密码详情");
    }
    match st.backend.get(&id) {
        Some(detail) => api_json(StatusCode::OK, &detail),
        None => api_error(StatusCode::NOT_FOUND, "条目不存在"),
    }
}

async fn item_totp(
    State(st): State<ConnState>,
    _auth: Authed,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let Path(id) = match id {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "路径参数格式错误"),
    };
    match st.backend.totp(&id) {
        // 只读设备也可用 TOTP（v1 边界：元数据 + TOTP）
        Some(t) => api_json(StatusCode::OK, &t),
        None => api_error(StatusCode::NOT_FOUND, "条目无 TOTP"),
    }
}

/// lan 侧密码生成长度上限（Wave 8 P0-12：比 core 的 1024 更紧——
/// 局域网共享场景 128 已远超合理密码长度，同时天然限制响应体放大）。
const MAX_GENERATE_LEN: usize = 128;

/// 生成参数长度校验（`1..=128`；纯函数便于单测）。
fn validate_generate_length(length: usize) -> Result<(), &'static str> {
    if length == 0 || length > MAX_GENERATE_LEN {
        return Err("密码长度必须在 1..=128");
    }
    Ok(())
}

async fn generate(State(st): State<ConnState>, _auth: Authed, body: Bytes) -> Response {
    let params: crate::GenerateParams = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "请求体格式错误"),
    };
    if let Err(msg) = validate_generate_length(params.length) {
        return api_error(StatusCode::BAD_REQUEST, msg);
    }
    let backend = std::sync::Arc::clone(&st.backend);
    match tokio::task::spawn_blocking(move || backend.generate(&params)).await {
        Ok(Ok(value)) => api_json(StatusCode::OK, &serde_json::json!({ "value": value })),
        Ok(Err(msg)) => api_error(StatusCode::BAD_REQUEST, &msg),
        Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "密码生成任务中断"),
    }
}

/// `GET /api/export`：批量 `export_all` 经 `spawn_blocking` 单次取全，
/// 避免大库 JSON 序列化与全量读取阻塞 tokio worker。
async fn export(State(st): State<ConnState>, auth: Authed) -> Response {
    if auth.device.read_only || auth.device.hide_export {
        return api_error(StatusCode::FORBIDDEN, "无导出权限");
    }
    let backend = std::sync::Arc::clone(&st.backend);
    match tokio::task::spawn_blocking(move || backend.export_all()).await {
        Ok(items) => api_json(StatusCode::OK, &items),
        Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "导出任务中断"),
    }
}

/// `POST /api/logout`：吊销自身 Token → 204。
async fn logout(State(st): State<ConnState>, auth: Authed) -> Response {
    let mut guard = st.shared.lock().unwrap_or_else(|e| e.into_inner());
    guard.devices.logout(&auth.token);
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::NO_CONTENT;
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ItemDetail, TotpNow};

    /// P0-12：生成长度上限 1..=128（0 与 129 拒绝；1 与 128 放行）。
    #[test]
    fn generate_length_bounds() {
        assert_eq!(validate_generate_length(0), Err("密码长度必须在 1..=128"));
        assert_eq!(validate_generate_length(MAX_GENERATE_LEN + 1), Err("密码长度必须在 1..=128"));
        assert_eq!(validate_generate_length(usize::MAX), Err("密码长度必须在 1..=128"));
        assert!(validate_generate_length(1).is_ok());
        assert!(validate_generate_length(64).is_ok());
        assert!(validate_generate_length(MAX_GENERATE_LEN).is_ok());
    }

    /// P0-12：JSON 与静态响应都携带三个安全头 + no-store。
    #[test]
    fn security_headers_present_on_all_response_kinds() {
        let required = [
            ("content-security-policy", "default-src 'none'; frame-ancestors 'none'"),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", "DENY"),
        ];
        for resp in [
            api_json(StatusCode::OK, &serde_json::json!({ "value": "x" })),
            api_error(StatusCode::FORBIDDEN, "无导出权限"),
            static_resp("<html></html>", "text/html; charset=utf-8"),
        ] {
            for (name, expect) in required {
                let got = resp
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                assert_eq!(got, expect, "响应应带 {name}: {expect}");
            }
            assert_eq!(
                resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
        }
    }

    /// P0-12：`VaultBackend::export_all` 默认实现 = list + get 全量收集
    ///（覆盖单遍实现的 daemon 走自己的路径，见 daemon 侧测试）。
    #[test]
    fn export_all_default_collects_every_item() {
        struct FakeBackend(Vec<ItemDetail>);
        impl crate::VaultBackend for FakeBackend {
            fn list(&self, _query: &str, _limit: usize) -> Vec<ItemSummary> {
                self.0
                    .iter()
                    .map(|d| ItemSummary {
                        id: d.id.clone(),
                        name: d.name.clone(),
                        username: d.username.clone(),
                        url: d.url.clone(),
                        has_totp: d.totp_uri.is_some(),
                        favorite: false,
                    })
                    .collect()
            }
            fn get(&self, id: &str) -> Option<ItemDetail> {
                self.0.iter().find(|d| d.id == id).cloned()
            }
            fn totp(&self, _id: &str) -> Option<TotpNow> {
                None
            }
            fn generate(&self, _params: &crate::GenerateParams) -> Result<String, String> {
                Ok("pw".to_owned())
            }
        }
        let details: Vec<ItemDetail> = (0..5)
            .map(|i| ItemDetail {
                id: format!("item-{i}"),
                name: format!("条目{i}"),
                username: format!("user{i}"),
                password: format!("pw{i}"),
                url: Some(format!("https://example.com/{i}")),
                notes: String::new(),
                totp_uri: None,
                tags: vec![],
                updated_at: "2026-01-01T00:00:00Z".to_owned(),
            })
            .collect();
        let backend = FakeBackend(details);
        // 单次调用取全（数量与 id 全集一致）。
        let exported = crate::VaultBackend::export_all(&backend);
        assert_eq!(exported.len(), 5, "应一次取全 5 条: {exported:?}");
        assert!(exported.iter().all(|d| d.id.starts_with("item-")));
    }
}

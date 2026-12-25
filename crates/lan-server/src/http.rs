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

use crate::{ItemDetail, ItemSummary, LanConfig, LanShared, VaultBackend};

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

async fn generate(State(st): State<ConnState>, _auth: Authed, body: Bytes) -> Response {
    let params: crate::GenerateParams = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "请求体格式错误"),
    };
    match st.backend.generate(&params) {
        Ok(value) => api_json(StatusCode::OK, &serde_json::json!({ "value": value })),
        Err(msg) => api_error(StatusCode::BAD_REQUEST, &msg),
    }
}

/// `GET /api/export`：全量条目 JSON（逐条 `backend.get`）；`read_only` **或**
/// `hide_export` → 403。
async fn export(State(st): State<ConnState>, auth: Authed) -> Response {
    if auth.device.read_only || auth.device.hide_export {
        return api_error(StatusCode::FORBIDDEN, "无导出权限");
    }
    let summaries = st.backend.list("", usize::MAX);
    let items: Vec<ItemDetail> = summaries
        .iter()
        .filter_map(|s| st.backend.get(&s.id))
        .collect();
    api_json(StatusCode::OK, &items)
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
    resp
}

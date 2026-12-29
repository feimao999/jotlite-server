//! Axum HTTP router and API handlers for `jot-server` (v1).

use std::str::FromStr;
use std::sync::{Arc, RwLock};

use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::header::{
    HeaderMap, CONTENT_SECURITY_POLICY, CONTENT_TYPE, IF_MATCH, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jot_model::{
    now_ms, AuthProvidersResponse, BatchItemResult, BatchOp, BatchRequest, BatchResponse,
    ConflictResponse, CreateShareRequest, DeleteItemResponse, DeltaResponse, GetItemResponse,
    ItemEnvelope, JotId, LoginRequest, OidcPollResponse, OidcProviderInfo, OidcStartResponse,
    PutItemResponse, SessionResponse, ShareInfo, SyncInfo,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::db::{RuntimeServerSettings, ServerDbError, ServerStore, ShareResourceData, UserRecord};
use crate::oidc::{render_callback_html, OidcCallbackOutcome, OidcFlowMode, OidcManager};
use crate::shares::{render_not_found_page, render_public_share_page, render_shared_markdown};
use crate::web;

#[derive(Clone)]
pub struct RuntimeAuthState {
    pub settings: RuntimeServerSettings,
    pub oidc: Option<Arc<OidcManager>>,
    pub public_base_url: String,
    pub default_quota_bytes: i64,
}

impl RuntimeAuthState {
    pub fn from_settings(settings: RuntimeServerSettings) -> Self {
        let oidc = settings
            .to_oidc_config()
            .map(|o| Arc::new(OidcManager::new(o)));
        let public_base_url = settings
            .oidc_public_base_url
            .trim()
            .trim_end_matches('/')
            .to_string();
        let default_quota_bytes = (settings.default_quota_mb as i64).saturating_mul(1024 * 1024);
        Self {
            settings,
            oidc,
            public_base_url,
            default_quota_bytes,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<ServerStore>,
    pub runtime: Arc<RwLock<RuntimeAuthState>>,
    pub started_at: i64,
    pub oidc_admin_emails: Vec<String>,
    pub timezone: chrono_tz::Tz,
    pub timezone_label: String,
}

impl AppState {
    pub fn new(store: Arc<ServerStore>, cfg: &Config) -> Self {
        let settings = store
            .load_or_seed_runtime_settings(cfg)
            .unwrap_or_else(|_| RuntimeServerSettings::from_config(cfg));
        let runtime = Arc::new(RwLock::new(RuntimeAuthState::from_settings(settings)));
        let (timezone, timezone_label) = match cfg.timezone.trim().parse::<chrono_tz::Tz>() {
            Ok(tz) => (tz, tz.name().to_string()),
            Err(_) => {
                tracing::warn!(
                    tz = %cfg.timezone,
                    "unrecognized TZ value, falling back to UTC"
                );
                (chrono_tz::UTC, "UTC".to_string())
            }
        };
        Self {
            store,
            runtime,
            started_at: now_ms(),
            oidc_admin_emails: cfg.oidc_admin_emails.clone(),
            timezone,
            timezone_label,
        }
    }

    pub fn runtime_snapshot(&self) -> RuntimeAuthState {
        match self.runtime.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    pub fn reload_runtime_settings(&self, settings: RuntimeServerSettings) {
        let next = RuntimeAuthState::from_settings(settings);
        match self.runtime.write() {
            Ok(mut g) => *g = next,
            Err(p) => *p.into_inner() = next,
        }
    }
}

/// Authenticated user extracted from the `X-API-AUTH` request header.
pub struct AuthUser {
    pub user: UserRecord,
    pub token: String,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get("X-API-AUTH")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ApiError::Unauthorized)?;

        let user = state
            .store
            .verify_session(token)
            .map_err(|_| ApiError::Unauthorized)?;

        Ok(AuthUser {
            user,
            token: token.to_string(),
        })
    }
}

#[derive(Debug)]
pub enum ApiError {
    Unauthorized,
    BadRequest(String),
    NotFound(String),
    PayloadTooLarge(String),
    Conflict {
        id: JotId,
        current_rev: i64,
        deleted: bool,
    },
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                Json(ErrorBody {
                    error: "unauthorized".to_string(),
                }),
            )
                .into_response(),
            ApiError::BadRequest(msg) => {
                (StatusCode::BAD_REQUEST, Json(ErrorBody { error: msg })).into_response()
            }
            ApiError::NotFound(msg) => {
                (StatusCode::NOT_FOUND, Json(ErrorBody { error: msg })).into_response()
            }
            ApiError::PayloadTooLarge(msg) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(ErrorBody { error: msg }),
            )
                .into_response(),
            ApiError::Conflict {
                id,
                current_rev,
                deleted,
            } => (
                StatusCode::PRECONDITION_FAILED,
                Json(ConflictResponse {
                    id,
                    current_rev,
                    deleted,
                    message: "revision mismatch".to_string(),
                }),
            )
                .into_response(),
            ApiError::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorBody { error: msg }),
            )
                .into_response(),
        }
    }
}

/// Builds the complete Axum router for `jot-server`.
pub fn build_router(state: AppState, cfg: &Config) -> Router {
    let body_limit = cfg.max_body_mb.saturating_mul(1024 * 1024);

    let mut router = Router::new()
        .route("/api/ping", get(ping))
        .route("/api/auth/providers", get(auth_providers))
        .route("/api/auth/oidc/start", post(oidc_start))
        .route("/api/auth/oidc/callback", get(oidc_callback))
        .route("/api/auth/oidc/poll/{flow_id}", get(oidc_poll))
        .route("/api/sessions", post(login))
        .route("/api/sessions/current", delete(logout))
        .route("/api/info", get(get_info).put(put_info))
        .route("/api/items/delta", get(get_delta))
        .route(
            "/api/items/{id}",
            get(get_item).put(put_item).delete(delete_item),
        )
        .route("/api/batch", post(batch))
        .route(
            "/api/blobs/{id}",
            get(get_blob).put(put_blob).delete(delete_blob),
        )
        .route("/api/shares", get(list_shares).post(create_share))
        .route("/api/shares/{share_id}", delete(delete_share))
        .route("/s/{share_id}", get(public_share_page))
        .route("/s/{share_id}/r/{resource_id}", get(public_share_resource))
        .merge(web::web_routes())
        .layer(RequestBodyLimitLayer::new(body_limit))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    if let Some(origin) = &cfg.cors_origin {
        let cors = if origin == "*" {
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
                .allow_headers(Any)
        } else if let Ok(val) = HeaderValue::from_str(origin) {
            CorsLayer::new()
                .allow_origin(val)
                .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
                .allow_headers(Any)
        } else {
            CorsLayer::new()
        };
        router = router.layer(cors);
    }

    router
}

async fn ping() -> &'static str {
    "JotLite Server OK"
}

// ----------------------------------------------------------------------------
// Authentik / OIDC Auth Endpoints (P5)
// ----------------------------------------------------------------------------

async fn auth_providers(State(state): State<AppState>) -> Json<AuthProvidersResponse> {
    let rt = state.runtime_snapshot();
    let oidc = match &rt.oidc {
        Some(mgr) => OidcProviderInfo {
            enabled: true,
            display_name: Some(mgr.display_name()),
        },
        None => OidcProviderInfo {
            enabled: false,
            display_name: None,
        },
    };
    Json(AuthProvidersResponse {
        password: true,
        oidc,
    })
}

async fn oidc_start(State(state): State<AppState>) -> Result<Json<OidcStartResponse>, ApiError> {
    let rt = state.runtime_snapshot();
    let Some(mgr) = rt.oidc else {
        return Err(ApiError::BadRequest(
            "OIDC login is not configured on this server".to_string(),
        ));
    };
    let resp = mgr.start_flow().await.map_err(ApiError::Internal)?;
    Ok(Json(resp))
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

async fn oidc_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<OidcCallbackQuery>,
) -> Response {
    let rt = state.runtime_snapshot();
    let Some(mgr) = rt.oidc else {
        return (
            StatusCode::BAD_REQUEST,
            Html(render_callback_html(
                false,
                "未启用 OIDC 登录",
                "服务器未配置 Authentik / OIDC 参数。",
            )),
        )
            .into_response();
    };

    let label = web::user_agent_label(&headers, "OIDC");
    match mgr
        .handle_callback(
            &state.store,
            q.code.as_deref(),
            q.state.as_deref(),
            q.error.as_deref(),
            q.error_description.as_deref(),
            rt.default_quota_bytes,
            &state.oidc_admin_emails,
            &label,
        )
        .await
    {
        Ok(OidcCallbackOutcome::ClientCompleted { email }) => (
            StatusCode::OK,
            Html(render_callback_html(
                true,
                "登录成功",
                &format!("已通过 SSO 登录为 {email}，可以关闭此页面并返回 JotLite。"),
            )),
        )
            .into_response(),
        Ok(OidcCallbackOutcome::WebCompleted {
            token, expires_at, ..
        }) => web::make_web_login_redirect_response(&state, &headers, &token, expires_at, "/home"),
        Err((OidcFlowMode::WebBrowser, err)) => {
            axum::response::Redirect::to(&format!("/login?err={}", urlencoding_simple(&err)))
                .into_response()
        }
        Err((OidcFlowMode::ClientPoll, err)) => (
            StatusCode::BAD_REQUEST,
            Html(render_callback_html(false, "登录失败", &err)),
        )
            .into_response(),
    }
}

fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

async fn oidc_poll(
    State(state): State<AppState>,
    Path(flow_id): Path<String>,
) -> Result<Json<OidcPollResponse>, ApiError> {
    let rt = state.runtime_snapshot();
    let Some(mgr) = rt.oidc else {
        return Err(ApiError::BadRequest(
            "OIDC login is not configured on this server".to_string(),
        ));
    };
    Ok(Json(mgr.poll(&flow_id)))
}

// ----------------------------------------------------------------------------
// Public Note Sharing Endpoints (P5)
// ----------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListSharesQuery {
    note_id: Option<String>,
}

async fn list_shares(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<ListSharesQuery>,
) -> Result<Json<Vec<ShareInfo>>, ApiError> {
    let note_id = match q.note_id.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => Some(JotId::from_str(raw).map_err(|e| ApiError::BadRequest(e.to_string()))?),
        None => None,
    };
    let shares = state
        .store
        .list_shares(&auth.user.id, note_id)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(shares))
}

async fn create_share(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateShareRequest>,
) -> Result<Json<ShareInfo>, ApiError> {
    let share_id = match state
        .store
        .find_share_id_for_note(&auth.user.id, req.note_id)
        .map_err(|e| ApiError::Internal(e.to_string()))?
    {
        Some(existing) => existing,
        None => {
            let mut bytes = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            URL_SAFE_NO_PAD.encode(bytes)
        }
    };

    let (rendered_html, has_math, has_mermaid) = render_shared_markdown(&share_id, &req.body_md);

    let mut resources = Vec::with_capacity(req.resources.len());
    for res in req.resources {
        let decoded = STANDARD.decode(res.data_base64.trim()).map_err(|e| {
            ApiError::BadRequest(format!("invalid base64 for resource {}: {e}", res.id))
        })?;
        resources.push(ShareResourceData {
            id: res.id,
            filename: res.filename,
            mime: res.mime,
            bytes: decoded,
        });
    }

    let expires_at = req
        .expires_in_secs
        .filter(|secs| *secs > 0)
        .map(|secs| now_ms().saturating_add(secs.saturating_mul(1000)));

    let info = state
        .store
        .upsert_share(
            &auth.user.id,
            &share_id,
            req.note_id,
            &req.title,
            &req.body_md,
            &rendered_html,
            has_math,
            has_mermaid,
            expires_at,
            &resources,
        )
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    Ok(Json(info))
}

async fn delete_share(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(share_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state
        .store
        .delete_share(&auth.user.id, &share_id)
        .map_err(|e| match e {
            ServerDbError::NotFound(m) => ApiError::NotFound(m),
            other => ApiError::Internal(other.to_string()),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn public_share_page(
    State(state): State<AppState>,
    Path(share_id): Path<String>,
) -> Response {
    match state.store.get_public_share(&share_id) {
        Ok(record) => (StatusCode::OK, Html(render_public_share_page(&record))).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, Html(render_not_found_page())).into_response(),
    }
}

async fn public_share_resource(
    State(state): State<AppState>,
    Path((share_id, raw_res_id)): Path<(String, String)>,
) -> Response {
    let Ok(res_id) = JotId::from_str(&raw_res_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match state.store.get_public_share_resource(&share_id, res_id) {
        Ok((_filename, mime, bytes)) => {
            let ct = HeaderValue::from_str(&mime)
                .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
            (
                StatusCode::OK,
                [
                    (CONTENT_TYPE, ct),
                    (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
                    (
                        CONTENT_SECURITY_POLICY,
                        HeaderValue::from_static("default-src 'none'; sandbox"),
                    ),
                ],
                Bytes::from(bytes),
            )
                .into_response()
        }
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoginRequest>,
) -> Result<Json<SessionResponse>, ApiError> {
    let label = web::user_agent_label(&headers, "JotLite Client");
    let (user, token, _csrf, expires_at) = state
        .store
        .authenticate_with_meta(&req.email, &req.password, "api", &label)
        .map_err(|_| ApiError::Unauthorized)?;

    Ok(Json(SessionResponse {
        token,
        user_id: user.id,
        email: user.email,
        expires_at,
    }))
}

async fn logout(State(state): State<AppState>, auth: AuthUser) -> Result<StatusCode, ApiError> {
    state
        .store
        .revoke_session(&auth.token)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get_info(
    State(state): State<AppState>,
    auth: AuthUser,
) -> Result<Json<SyncInfo>, ApiError> {
    let info = state
        .store
        .get_sync_info(&auth.user.id)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(info))
}

async fn put_info(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(info): Json<SyncInfo>,
) -> Result<Json<SyncInfo>, ApiError> {
    let saved = state
        .store
        .put_sync_info(&auth.user.id, &info)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(saved))
}

#[derive(Deserialize)]
struct DeltaQuery {
    #[serde(default)]
    cursor: i64,
    #[serde(default = "default_delta_limit")]
    limit: usize,
}

fn default_delta_limit() -> usize {
    200
}

async fn get_delta(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<DeltaQuery>,
) -> Result<Json<DeltaResponse>, ApiError> {
    let page = state
        .store
        .get_delta(&auth.user.id, q.cursor, q.limit)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(page))
}

async fn get_item(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
) -> Result<Json<GetItemResponse>, ApiError> {
    let id = JotId::from_str(&raw_id).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let stored = state
        .store
        .get_item(&auth.user.id, id)
        .map_err(|e| match e {
            ServerDbError::NotFound(m) => ApiError::NotFound(m),
            other => ApiError::Internal(other.to_string()),
        })?;

    Ok(Json(GetItemResponse {
        id: stored.id,
        item_type: stored.item_type,
        rev: stored.rev,
        updated: stored.updated,
        envelope: stored.envelope,
    }))
}

async fn put_item(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
    Json(envelope): Json<ItemEnvelope>,
) -> Result<Json<PutItemResponse>, ApiError> {
    let id = JotId::from_str(&raw_id).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let expected_rev = parse_if_match(&headers)?;

    let out = state
        .store
        .put_item(&auth.user.id, id, expected_rev, &envelope)
        .map_err(|e| match e {
            ServerDbError::Conflict {
                current_rev,
                deleted,
            } => ApiError::Conflict {
                id,
                current_rev,
                deleted,
            },
            ServerDbError::QuotaExceeded { used, limit } => ApiError::PayloadTooLarge(format!(
                "storage quota exceeded ({used} / {limit} bytes)"
            )),
            other => ApiError::Internal(other.to_string()),
        })?;

    Ok(Json(PutItemResponse {
        id: out.id,
        rev: out.rev,
        updated: out.updated,
    }))
}

async fn delete_item(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<DeleteItemResponse>, ApiError> {
    let id = JotId::from_str(&raw_id).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let expected_rev = parse_if_match(&headers)?;

    let out = state
        .store
        .delete_item(&auth.user.id, id, expected_rev)
        .map_err(|e| match e {
            ServerDbError::NotFound(m) => ApiError::NotFound(m),
            ServerDbError::Conflict {
                current_rev,
                deleted,
            } => ApiError::Conflict {
                id,
                current_rev,
                deleted,
            },
            ServerDbError::QuotaExceeded { used, limit } => ApiError::PayloadTooLarge(format!(
                "storage quota exceeded ({used} / {limit} bytes)"
            )),
            other => ApiError::Internal(other.to_string()),
        })?;

    Ok(Json(DeleteItemResponse {
        id: out.id,
        rev: out.rev,
        deleted: true,
    }))
}

async fn batch(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<BatchRequest>,
) -> Result<Json<BatchResponse>, ApiError> {
    if req.ops.len() > 500 {
        return Err(ApiError::BadRequest(
            "batch supports at most 500 operations per request".to_string(),
        ));
    }

    let mut results = Vec::with_capacity(req.ops.len());
    for op in req.ops {
        match op {
            BatchOp::Put {
                id,
                expected_rev,
                envelope,
            } => match state
                .store
                .put_item(&auth.user.id, id, expected_rev, &envelope)
            {
                Ok(out) => results.push(BatchItemResult::Ok {
                    id: out.id,
                    rev: out.rev,
                    updated: out.updated,
                }),
                Err(ServerDbError::Conflict {
                    current_rev,
                    deleted,
                }) => results.push(BatchItemResult::Conflict {
                    id,
                    current_rev,
                    deleted,
                }),
                Err(e) => results.push(BatchItemResult::Error {
                    id,
                    message: e.to_string(),
                }),
            },
            BatchOp::Delete { id, expected_rev } => {
                match state.store.delete_item(&auth.user.id, id, expected_rev) {
                    Ok(out) => results.push(BatchItemResult::Ok {
                        id: out.id,
                        rev: out.rev,
                        updated: jot_model::now_ms(),
                    }),
                    Err(ServerDbError::NotFound(_)) => {
                        results.push(BatchItemResult::NotFound { id })
                    }
                    Err(ServerDbError::Conflict {
                        current_rev,
                        deleted,
                    }) => results.push(BatchItemResult::Conflict {
                        id,
                        current_rev,
                        deleted,
                    }),
                    Err(e) => results.push(BatchItemResult::Error {
                        id,
                        message: e.to_string(),
                    }),
                }
            }
        }
    }

    Ok(Json(BatchResponse { results }))
}

#[derive(Serialize)]
struct BlobUploadResponse {
    id: JotId,
    size: i64,
    sha256: String,
}

async fn put_blob(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
    body: Bytes,
) -> Result<Json<BlobUploadResponse>, ApiError> {
    let id = JotId::from_str(&raw_id).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let (size, sha256) = state
        .store
        .put_blob(&auth.user.id, id, &body)
        .map_err(|e| match e {
            ServerDbError::QuotaExceeded { used, limit } => ApiError::PayloadTooLarge(format!(
                "storage quota exceeded ({used} / {limit} bytes)"
            )),
            other => ApiError::Internal(other.to_string()),
        })?;
    Ok(Json(BlobUploadResponse { id, size, sha256 }))
}

async fn get_blob(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
) -> Result<Bytes, ApiError> {
    let id = JotId::from_str(&raw_id).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let bytes = state
        .store
        .get_blob(&auth.user.id, id)
        .map_err(|e| match e {
            ServerDbError::NotFound(m) => ApiError::NotFound(m),
            other => ApiError::Internal(other.to_string()),
        })?;
    Ok(Bytes::from(bytes))
}

async fn delete_blob(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(raw_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let id = JotId::from_str(&raw_id).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    state
        .store
        .delete_blob(&auth.user.id, id)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

fn parse_if_match(headers: &HeaderMap) -> Result<Option<i64>, ApiError> {
    let Some(val) = headers.get(IF_MATCH) else {
        return Ok(None);
    };
    let s = val
        .to_str()
        .map_err(|_| ApiError::BadRequest("invalid If-Match header".to_string()))?
        .trim()
        .trim_matches('"');
    if s.is_empty() || s == "*" {
        return Ok(None);
    }
    let rev = s.parse::<i64>().map_err(|_| {
        ApiError::BadRequest(format!("If-Match must be an integer revision, got '{s}'"))
    })?;
    Ok(Some(rev))
}

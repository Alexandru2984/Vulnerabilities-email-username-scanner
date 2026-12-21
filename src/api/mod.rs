mod rate_limit;

use crate::core::{CancelScanError, Engine, ScanScope, StartScanError};
use crate::models::{AuditEvent, Finding, Scan, ScanProgress, ScanSummary};
use crate::reports::{ExportFormat, render_export};
use crate::sqlx::PgPool;
use axum::{
    Json, Router,
    extract::{Extension, Path, Query, Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderName,
            REFERRER_POLICY, STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rate_limit::RateLimiter;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tower::limit::ConcurrencyLimitLayer;
use tower_http::{
    cors::CorsLayer,
    limit::RequestBodyLimitLayer,
    services::{ServeDir, ServeFile},
    timeout::TimeoutLayer,
    trace::TraceLayer,
};
use tracing::{error, warn};
use uuid::Uuid;

const MAX_RESULTS_PER_RESPONSE: i64 = 1_000;
const RESULTS_TRUNCATED_HEADER: &str = "x-results-truncated";
/// Maximum time a single HTTP request may spend before it is aborted.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// In-app rate limit for scan creation: requests allowed per client IP per window.
const SCAN_RATE_LIMIT: u32 = 10;
const SCAN_RATE_WINDOW: Duration = Duration::from_secs(60);
const AUTH_FAILURE_RATE_LIMIT: u32 = 20;
const AUTH_FAILURE_RATE_WINDOW: Duration = Duration::from_secs(5 * 60);
const DEFAULT_SCAN_HISTORY_LIMIT: u32 = 20;
const MAX_SCAN_HISTORY_LIMIT: u32 = 50;
const MAX_SCAN_CURSOR_LENGTH: usize = 128;
const DEFAULT_AUDIT_LIMIT: u32 = 50;
const MAX_AUDIT_LIMIT: u32 = 100;
const REQUEST_ID_HEADER: &str = "x-request-id";
const DELETE_CONFIRMATION_HEADER: &str = "x-confirm-scan-delete";

struct AppState {
    engine: Arc<Engine>,
    pool: PgPool,
    api_key: String,
    scan_rate_limiter: RateLimiter,
    auth_failure_rate_limiter: RateLimiter,
    scope_mode: &'static str,
    scope_enforced: bool,
    actor_id: String,
    metrics: OperationalMetrics,
}

struct OperationalMetrics {
    started_at: Instant,
    auth_failures_total: AtomicU64,
    scan_rate_limit_denials_total: AtomicU64,
    scans_started_total: AtomicU64,
    scan_scope_denials_total: AtomicU64,
    scans_cancelled_total: AtomicU64,
    scans_deleted_total: AtomicU64,
    audit_write_failures_total: AtomicU64,
}

impl OperationalMetrics {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            auth_failures_total: AtomicU64::new(0),
            scan_rate_limit_denials_total: AtomicU64::new(0),
            scans_started_total: AtomicU64::new(0),
            scan_scope_denials_total: AtomicU64::new(0),
            scans_cancelled_total: AtomicU64::new(0),
            scans_deleted_total: AtomicU64::new(0),
            audit_write_failures_total: AtomicU64::new(0),
        }
    }
}

#[derive(Clone, Debug)]
struct RequestId(String);

#[derive(Deserialize)]
struct ScanRequest {
    target: String,
}

#[derive(Serialize)]
struct ScanResponse {
    scan_id: Uuid,
    message: String,
}

#[derive(Deserialize)]
struct ScanHistoryQuery {
    cursor: Option<String>,
    limit: Option<u32>,
}

#[derive(Serialize)]
struct ScanHistoryResponse {
    scans: Vec<ScanSummary>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct CancelScanResponse {
    status: &'static str,
}

#[derive(Serialize)]
struct DeleteScanResponse {
    status: &'static str,
}

#[derive(Deserialize)]
struct AuditEventsQuery {
    limit: Option<u32>,
}

#[derive(Deserialize)]
struct ExportQuery {
    format: Option<String>,
}

#[derive(Serialize)]
struct ScanStatusResponse {
    #[serde(flatten)]
    scan: Scan,
    #[serde(skip_serializing_if = "Option::is_none")]
    progress: Option<ScanProgress>,
}

#[derive(Serialize)]
struct HealthResponse {
    status: String,
}

#[derive(Serialize)]
struct ReadyResponse {
    status: String,
    database: String,
}

#[derive(Serialize)]
struct AuthCheckResponse {
    authenticated: bool,
}

#[derive(Serialize)]
struct CapabilitiesResponse {
    scope_mode: &'static str,
    scope_enforced: bool,
    supported_target_types: [&'static str; 4],
    scan_timeout_seconds: u64,
    max_findings_per_scan: usize,
    max_username_sites: usize,
    max_username_requests_per_scan: usize,
}

#[derive(Serialize)]
struct MetricsResponse {
    uptime_seconds: u64,
    active_scans: usize,
    auth_failures_total: u64,
    scan_rate_limit_denials_total: u64,
    scans_started_total: u64,
    scan_scope_denials_total: u64,
    scans_cancelled_total: u64,
    scans_deleted_total: u64,
    scan_budget_exhaustions_total: u64,
    audit_write_failures_total: u64,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

pub fn create_router(pool: PgPool, scan_scope: ScanScope, actor_id: String) -> Router {
    let api_key = std::env::var("API_KEY").expect("API_KEY must be set before creating the router");
    build_router(pool, api_key, scan_scope, actor_id)
}

fn build_router(pool: PgPool, api_key: String, scan_scope: ScanScope, actor_id: String) -> Router {
    let scope_mode = scan_scope.mode_name();
    let scope_enforced = scan_scope.is_enforced();
    let engine = Arc::new(Engine::new(pool.clone(), scan_scope));

    let state = Arc::new(AppState {
        engine,
        pool,
        api_key,
        scan_rate_limiter: RateLimiter::new(SCAN_RATE_LIMIT, SCAN_RATE_WINDOW),
        auth_failure_rate_limiter: RateLimiter::new(
            AUTH_FAILURE_RATE_LIMIT,
            AUTH_FAILURE_RATE_WINDOW,
        ),
        scope_mode,
        scope_enforced,
        actor_id,
        metrics: OperationalMetrics::new(),
    });

    // Public routes (no auth)
    let public_routes = Router::new()
        .route("/health", get(health_check))
        .route("/ready", get(readiness_check));

    // Scan creation carries an extra per-client rate limit that the polling
    // endpoints must not share (the dashboard polls status every couple seconds).
    let scan_route =
        Router::new()
            .route("/scan", post(start_scan))
            .route_layer(middleware::from_fn_with_state(
                state.clone(),
                scan_rate_limit_middleware,
            ));

    // Protected API routes (require API key)
    let protected_routes = Router::new()
        .route("/auth/check", get(auth_check))
        .route("/capabilities", get(capabilities))
        .route("/metrics", get(metrics))
        .route("/audit-events", get(list_audit_events))
        .merge(scan_route)
        .route("/scans", get(list_scans))
        .route("/scans/{id}", get(get_scan_status).delete(delete_scan))
        .route("/scans/{id}/cancel", post(cancel_scan))
        .route("/scans/{id}/results", get(get_scan_results))
        .route("/scans/{id}/export", get(export_scan))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(RequestBodyLimitLayer::new(1024)); // Max 1KB request body

    let api_routes = Router::new()
        .merge(public_routes)
        .merge(protected_routes)
        .with_state(state)
        .layer(ConcurrencyLimitLayer::new(10)); // Max 10 concurrent API requests

    // Serve frontend static files
    let frontend_service =
        ServeDir::new("frontend").not_found_service(ServeFile::new("frontend/index.html"));

    Router::new()
        .nest("/api", api_routes)
        .fallback_service(frontend_service)
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(CorsLayer::new()) // Default: restrictive same-origin only
        // Bound total request handling time; return 408 on timeout.
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(TraceLayer::new_for_http())
        .layer(middleware::from_fn(request_id_middleware))
}

/// API key authentication middleware.
/// Checks for X-API-Key header on all protected routes.
async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    match headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        Some(key) if constant_time_eq(key.as_bytes(), state.api_key.as_bytes()) => {
            next.run(request).await
        }
        Some(_) => {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let ip = client_ip(&headers);
            if !state.auth_failure_rate_limiter.check(ip, Instant::now()) {
                warn!(client_ip = %ip, "Authentication failure rate limit exceeded");
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ErrorResponse {
                        error: "Too many authentication attempts. Try again later.".to_string(),
                    }),
                )
                    .into_response();
            }

            warn!(client_ip = %ip, "Invalid API key provided");
            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Invalid API key.".to_string(),
                }),
            )
                .into_response()
        }
        None => {
            state
                .metrics
                .auth_failures_total
                .fetch_add(1, Ordering::Relaxed);
            let ip = client_ip(&headers);
            if !state.auth_failure_rate_limiter.check(ip, Instant::now()) {
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(ErrorResponse {
                        error: "Too many authentication attempts. Try again later.".to_string(),
                    }),
                )
                    .into_response();
            }

            (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "Missing X-API-Key header.".to_string(),
                }),
            )
                .into_response()
        }
    }
}

async fn auth_check() -> Json<AuthCheckResponse> {
    Json(AuthCheckResponse {
        authenticated: true,
    })
}

async fn capabilities(State(state): State<Arc<AppState>>) -> Json<CapabilitiesResponse> {
    let limits = state.engine.scan_limits();
    Json(CapabilitiesResponse {
        scope_mode: state.scope_mode,
        scope_enforced: state.scope_enforced,
        supported_target_types: ["domain", "email", "ipv4", "username"],
        scan_timeout_seconds: limits.timeout.as_secs(),
        max_findings_per_scan: limits.max_findings,
        max_username_sites: limits.max_username_sites,
        max_username_requests_per_scan: limits.max_username_sites.saturating_mul(2),
    })
}

async fn metrics(State(state): State<Arc<AppState>>) -> Json<MetricsResponse> {
    Json(MetricsResponse {
        uptime_seconds: state.metrics.started_at.elapsed().as_secs(),
        active_scans: state.engine.active_scan_count().await,
        auth_failures_total: state.metrics.auth_failures_total.load(Ordering::Relaxed),
        scan_rate_limit_denials_total: state
            .metrics
            .scan_rate_limit_denials_total
            .load(Ordering::Relaxed),
        scans_started_total: state.metrics.scans_started_total.load(Ordering::Relaxed),
        scan_scope_denials_total: state
            .metrics
            .scan_scope_denials_total
            .load(Ordering::Relaxed),
        scans_cancelled_total: state.metrics.scans_cancelled_total.load(Ordering::Relaxed),
        scans_deleted_total: state.metrics.scans_deleted_total.load(Ordering::Relaxed),
        scan_budget_exhaustions_total: state.engine.budget_exhaustions(),
        audit_write_failures_total: state
            .metrics
            .audit_write_failures_total
            .load(Ordering::Relaxed),
    })
}

/// Per-client rate limit for scan creation. Runs after auth, so only
/// authenticated callers are counted.
async fn scan_rate_limit_middleware(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    request: Request,
    next: Next,
) -> Response {
    let ip = client_ip(&headers);
    if state.scan_rate_limiter.check(ip, Instant::now()) {
        next.run(request).await
    } else {
        state
            .metrics
            .scan_rate_limit_denials_total
            .fetch_add(1, Ordering::Relaxed);
        warn!(client_ip = %ip, "Scan rate limit exceeded");
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "Rate limit exceeded. Try again later.".to_string(),
            }),
        )
            .into_response()
    }
}

async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let request_id = request
        .headers()
        .get(REQUEST_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_request_id(value))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    request
        .extensions_mut()
        .insert(RequestId(request_id.clone()));
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        HeaderName::from_static(REQUEST_ID_HEADER),
        HeaderValue::from_str(&request_id).expect("validated request ID is a safe header value"),
    );
    response
}

fn valid_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// Best-effort client IP for rate limiting. Trusts headers set by the reverse
/// proxy documented in `deploy/nginx-cloudflare.conf.example`: `X-Real-IP`
/// (overwritten by nginx, so not client-spoofable) and, as a fallback, the last
/// entry of `X-Forwarded-For` (the hop nginx appended). Falls back to a shared
/// bucket, which only ever tightens the limit.
fn client_ip(headers: &HeaderMap) -> IpAddr {
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }

    if let Some(ip) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit(',').next())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }

    IpAddr::from([0, 0, 0, 0])
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();

    for i in 0..max_len {
        let left = a.get(i).copied().unwrap_or(0);
        let right = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(left ^ right);
    }

    diff == 0
}

async fn security_headers_middleware(request: Request, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/");
    let mut response = next.run(request).await;
    let headers = response.headers_mut();

    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        HeaderName::from_static("x-permitted-cross-domain-policies"),
        HeaderValue::from_static("none"),
    );
    headers.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow, noarchive, nosnippet"),
    );

    if is_api {
        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("no-store, private, max-age=0"),
        );
        headers
            .entry(CONTENT_TYPE)
            .or_insert_with(|| HeaderValue::from_static("application/json"));
    } else {
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'self'; connect-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'",
            ),
        );
    }

    response
}

/// Health check endpoint — public, no auth required
async fn health_check() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_string(),
    })
}

async fn readiness_check(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ReadyResponse>, (StatusCode, Json<ErrorResponse>)> {
    crate::sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
        .map_err(|e| {
            error!("Database readiness check failed: {}", e);
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrorResponse {
                    error: "Service is not ready.".to_string(),
                }),
            )
        })?;

    Ok(Json(ReadyResponse {
        status: "ready".to_string(),
        database: "ok".to_string(),
    }))
}

/// Handler to start a scan — sanitizes all error messages
async fn start_scan(
    State(state): State<Arc<AppState>>,
    Extension(request_id): Extension<RequestId>,
    Json(payload): Json<ScanRequest>,
) -> Result<Json<ScanResponse>, (StatusCode, Json<ErrorResponse>)> {
    if payload.target.trim().is_empty() {
        record_audit_event(&state, "scan.start.invalid", "denied", None, &request_id).await;
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Target cannot be empty.".to_string(),
            }),
        ));
    }

    match state.engine.start_scan(payload.target.clone()).await {
        Ok(scan_id) => {
            state
                .metrics
                .scans_started_total
                .fetch_add(1, Ordering::Relaxed);
            record_audit_event(&state, "scan.start", "accepted", Some(scan_id), &request_id).await;
            Ok(Json(ScanResponse {
                scan_id,
                message: "Scan started successfully.".to_string(),
            }))
        }
        Err(error) => {
            let (event_type, outcome) = match &error {
                StartScanError::InvalidTarget(_) => ("scan.start.invalid", "denied"),
                StartScanError::OutOfScope => {
                    state
                        .metrics
                        .scan_scope_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    ("scan.start.scope_denied", "denied")
                }
                StartScanError::Capacity => ("scan.start.capacity", "denied"),
                StartScanError::Internal(_) => ("scan.start", "error"),
            };
            record_audit_event(&state, event_type, outcome, None, &request_id).await;
            Err(map_start_scan_error(error))
        }
    }
}

fn map_start_scan_error(error: StartScanError) -> (StatusCode, Json<ErrorResponse>) {
    match error {
        StartScanError::InvalidTarget(message) => (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse { error: message }),
        ),
        StartScanError::OutOfScope => (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: StartScanError::OutOfScope.to_string(),
            }),
        ),
        StartScanError::Capacity => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: StartScanError::Capacity.to_string(),
            }),
        ),
        StartScanError::Internal(source) => {
            error!(error = ?source, "Internal error starting scan");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "An internal error occurred. Please try again later.".to_string(),
                }),
            )
        }
    }
}

async fn list_scans(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ScanHistoryQuery>,
) -> Result<Json<ScanHistoryResponse>, (StatusCode, Json<ErrorResponse>)> {
    let limit = query.limit.unwrap_or(DEFAULT_SCAN_HISTORY_LIMIT);
    if !(1..=MAX_SCAN_HISTORY_LIMIT).contains(&limit) {
        return Err(bad_request(format!(
            "History limit must be between 1 and {MAX_SCAN_HISTORY_LIMIT}."
        )));
    }

    let (before_at, before_id) = match query.cursor.as_deref() {
        Some(cursor) => {
            let (created_at, id) = parse_scan_cursor(cursor).map_err(bad_request)?;
            (Some(created_at), Some(id))
        }
        None => (None, None),
    };

    let mut scans = crate::sqlx::query_as::<_, ScanSummary>(
        r#"
        SELECT
            scans.id,
            scans.target,
            scans.status,
            scans.created_at,
            scans.completed_at,
            (SELECT COUNT(*) FROM findings WHERE findings.scan_id = scans.id) AS finding_count
        FROM scans
        WHERE ($1::timestamptz IS NULL OR (scans.created_at, scans.id) < ($1::timestamptz, $2::uuid))
        ORDER BY scans.created_at DESC, scans.id DESC
        LIMIT $3
        "#,
    )
    .bind(before_at)
    .bind(before_id)
    .bind(i64::from(limit) + 1)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        error!(error = ?error, "Database error listing scan history");
        internal_error()
    })?;

    let has_more = scans.len() > limit as usize;
    if has_more {
        scans.truncate(limit as usize);
    }
    let next_cursor = has_more && !scans.is_empty();
    let next_cursor =
        next_cursor.then(|| make_scan_cursor(scans.last().expect("checked non-empty")));

    Ok(Json(ScanHistoryResponse { scans, next_cursor }))
}

async fn cancel_scan(
    State(state): State<Arc<AppState>>,
    Extension(request_id): Extension<RequestId>,
    Path(id): Path<Uuid>,
) -> Result<Json<CancelScanResponse>, (StatusCode, Json<ErrorResponse>)> {
    match state.engine.cancel_scan(id).await {
        Ok(()) => {
            state
                .metrics
                .scans_cancelled_total
                .fetch_add(1, Ordering::Relaxed);
            record_audit_event(&state, "scan.cancel", "accepted", Some(id), &request_id).await;
        }
        Err(error) => {
            let outcome = if matches!(&error, CancelScanError::Internal(_)) {
                "error"
            } else {
                "denied"
            };
            record_audit_event(&state, "scan.cancel", outcome, Some(id), &request_id).await;
            return Err(match error {
                CancelScanError::NotFound => (
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: CancelScanError::NotFound.to_string(),
                    }),
                ),
                CancelScanError::NotRunning => (
                    StatusCode::CONFLICT,
                    Json(ErrorResponse {
                        error: CancelScanError::NotRunning.to_string(),
                    }),
                ),
                CancelScanError::Internal(source) => {
                    error!(error = ?source, scan_id = %id, "Internal error cancelling scan");
                    internal_error()
                }
            });
        }
    }

    Ok(Json(CancelScanResponse {
        status: "cancelled",
    }))
}

async fn delete_scan(
    State(state): State<Arc<AppState>>,
    Extension(request_id): Extension<RequestId>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<DeleteScanResponse>, (StatusCode, Json<ErrorResponse>)> {
    if !delete_confirmation_matches(&headers, id) {
        record_audit_event(&state, "scan.delete", "denied", Some(id), &request_id).await;
        return Err(bad_request(format!(
            "Set {DELETE_CONFIRMATION_HEADER} to the scan UUID to confirm permanent deletion."
        )));
    }

    // The delete and its durable audit record are one PostgreSQL statement. If
    // the audit insert fails, PostgreSQL rolls back the delete as well.
    let deleted_id = crate::sqlx::query_scalar::<_, Uuid>(
        r#"
        WITH deleted AS (
            DELETE FROM scans
            WHERE id = $1
              AND status IN ('completed', 'partial', 'failed', 'cancelled')
            RETURNING id
        )
        INSERT INTO audit_events
            (id, event_type, outcome, scan_id, actor_id, request_id, occurred_at)
        SELECT $2, 'scan.delete', 'accepted', id, $3, $4, $5
        FROM deleted
        RETURNING scan_id
        "#,
    )
    .bind(id)
    .bind(Uuid::new_v4())
    .bind(&state.actor_id)
    .bind(&request_id.0)
    .bind(OffsetDateTime::now_utc())
    .fetch_optional(&state.pool)
    .await;

    match deleted_id {
        Ok(Some(_)) => {
            state.engine.forget_scan_progress(id);
            state
                .metrics
                .scans_deleted_total
                .fetch_add(1, Ordering::Relaxed);
            Ok(Json(DeleteScanResponse { status: "deleted" }))
        }
        Ok(None) => {
            let status = match crate::sqlx::query_scalar::<_, String>(
                "SELECT status FROM scans WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&state.pool)
            .await
            {
                Ok(status) => status,
                Err(source) => {
                    error!(error = ?source, scan_id = %id, "Database error checking scan deletion state");
                    record_audit_event(&state, "scan.delete", "error", Some(id), &request_id).await;
                    return Err(internal_error());
                }
            };

            record_audit_event(&state, "scan.delete", "denied", Some(id), &request_id).await;
            match status.as_deref() {
                Some("running") => Err((
                    StatusCode::CONFLICT,
                    Json(ErrorResponse {
                        error: "Cancel the running scan before deleting it.".to_string(),
                    }),
                )),
                Some(_) => Err((
                    StatusCode::CONFLICT,
                    Json(ErrorResponse {
                        error: "Scan state changed; retry the deletion.".to_string(),
                    }),
                )),
                None => Err((
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: "Scan not found.".to_string(),
                    }),
                )),
            }
        }
        Err(source) => {
            error!(error = ?source, scan_id = %id, "Atomic scan deletion failed");
            record_audit_event(&state, "scan.delete", "error", Some(id), &request_id).await;
            Err(internal_error())
        }
    }
}

fn delete_confirmation_matches(headers: &HeaderMap, id: Uuid) -> bool {
    let expected = id.to_string();
    headers
        .get(DELETE_CONFIRMATION_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected)
}

async fn list_audit_events(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AuditEventsQuery>,
) -> Result<Json<Vec<AuditEvent>>, (StatusCode, Json<ErrorResponse>)> {
    let limit = query.limit.unwrap_or(DEFAULT_AUDIT_LIMIT);
    if !(1..=MAX_AUDIT_LIMIT).contains(&limit) {
        return Err(bad_request(format!(
            "Audit event limit must be between 1 and {MAX_AUDIT_LIMIT}."
        )));
    }

    let events = crate::sqlx::query_as::<_, AuditEvent>(
        r#"
        SELECT id, event_type, outcome, scan_id, actor_id, request_id, occurred_at
        FROM audit_events
        ORDER BY occurred_at DESC, id DESC
        LIMIT $1
        "#,
    )
    .bind(i64::from(limit))
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        error!(error = ?error, "Database error listing audit events");
        internal_error()
    })?;

    Ok(Json(events))
}

async fn record_audit_event(
    state: &AppState,
    event_type: &'static str,
    outcome: &'static str,
    scan_id: Option<Uuid>,
    request_id: &RequestId,
) {
    let result = crate::sqlx::query(
        r#"
        INSERT INTO audit_events
            (id, event_type, outcome, scan_id, actor_id, request_id, occurred_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(event_type)
    .bind(outcome)
    .bind(scan_id)
    .bind(&state.actor_id)
    .bind(&request_id.0)
    .bind(OffsetDateTime::now_utc())
    .execute(&state.pool)
    .await;

    if let Err(source) = result {
        state
            .metrics
            .audit_write_failures_total
            .fetch_add(1, Ordering::Relaxed);
        error!(error = ?source, event_type, "Failed to write audit event");
    }
}

fn parse_scan_cursor(cursor: &str) -> Result<(OffsetDateTime, Uuid), String> {
    if cursor.is_empty() || cursor.len() > MAX_SCAN_CURSOR_LENGTH {
        return Err("Invalid scan history cursor.".to_string());
    }
    let (timestamp, id) = cursor
        .split_once('|')
        .ok_or_else(|| "Invalid scan history cursor.".to_string())?;
    let created_at = OffsetDateTime::parse(timestamp, &Rfc3339)
        .map_err(|_| "Invalid scan history cursor.".to_string())?
        .to_offset(UtcOffset::UTC);
    let id = Uuid::parse_str(id).map_err(|_| "Invalid scan history cursor.".to_string())?;
    Ok((created_at, id))
}

fn make_scan_cursor(scan: &ScanSummary) -> String {
    let timestamp = scan
        .created_at
        .to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .expect("UTC timestamp always formats as RFC 3339");
    format!("{timestamp}|{}", scan.id)
}

fn bad_request(message: String) -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::BAD_REQUEST,
        Json(ErrorResponse { error: message }),
    )
}

fn internal_error() -> (StatusCode, Json<ErrorResponse>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(ErrorResponse {
            error: "An internal error occurred. Please try again later.".to_string(),
        }),
    )
}

/// Handler to get scan status and live/recent per-plugin progress
async fn get_scan_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanStatusResponse>, (StatusCode, Json<ErrorResponse>)> {
    let scan = crate::sqlx::query_as::<_, Scan>(
        r#"
        SELECT id, target, status, created_at, completed_at
        FROM scans
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        error!("Database error fetching scan status: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "An internal error occurred.".to_string(),
            }),
        )
    })?;

    match scan {
        Some(scan) => {
            let progress = state.engine.scan_progress(id).await;
            Ok(Json(ScanStatusResponse { scan, progress }))
        }
        None => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Scan not found.".to_string(),
            }),
        )),
    }
}

/// Handler to export scan report in JSON, CSV, or SARIF 2.1.0 format
async fn export_scan(
    State(state): State<Arc<AppState>>,
    Extension(request_id): Extension<RequestId>,
    Path(id): Path<Uuid>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let format = match ExportFormat::parse(query.format.as_deref()) {
        Ok(format) => format,
        Err(message) => {
            record_audit_event(&state, "scan.export", "denied", Some(id), &request_id).await;
            return Err(bad_request(message.to_string()));
        }
    };

    let scan = crate::sqlx::query_as::<_, Scan>(
        r#"
        SELECT id, target, status, created_at, completed_at
        FROM scans
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        error!("Database error fetching scan for export: {}", e);
        internal_error()
    })?;

    let Some(scan) = scan else {
        record_audit_event(&state, "scan.export", "denied", Some(id), &request_id).await;
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Scan not found.".to_string(),
            }),
        ));
    };

    let mut findings = crate::sqlx::query_as::<_, Finding>(
        r#"
        SELECT id, scan_id, plugin_name, finding_type, data, severity, created_at
        FROM findings
        WHERE scan_id = $1
        ORDER BY created_at DESC
        LIMIT $2
        "#,
    )
    .bind(id)
    .bind(MAX_RESULTS_PER_RESPONSE + 1)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        error!("Database error fetching findings for export: {}", e);
        internal_error()
    })?;

    let truncated = findings.len() > MAX_RESULTS_PER_RESPONSE as usize;
    if truncated {
        findings.truncate(MAX_RESULTS_PER_RESPONSE as usize);
    }

    let body = render_export(format, &scan, &findings, truncated).map_err(|e| {
        error!("Failed to render scan export: {}", e);
        internal_error()
    })?;

    record_audit_event(&state, "scan.export", "accepted", Some(id), &request_id).await;

    let disposition = format!(
        "attachment; filename=\"recon-scan-{}.{}\"",
        scan.id,
        format.file_extension()
    );

    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(format.content_type()),
    );
    headers.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).expect("UUID-based filename is a valid header value"),
    );
    headers.insert(
        HeaderName::from_static(RESULTS_TRUNCATED_HEADER),
        HeaderValue::from_static(if truncated { "true" } else { "false" }),
    );

    Ok((StatusCode::OK, headers, body).into_response())
}

/// Handler to get scan results
async fn get_scan_results(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Response, (StatusCode, Json<ErrorResponse>)> {
    let mut findings = crate::sqlx::query_as::<_, Finding>(
        r#"
        SELECT id, scan_id, plugin_name, finding_type, data, severity, created_at
        FROM findings
        WHERE scan_id = $1
        ORDER BY created_at DESC
        LIMIT $2
        "#,
    )
    .bind(id)
    .bind(MAX_RESULTS_PER_RESPONSE + 1)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        error!("Database error fetching scan results: {}", e);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "An internal error occurred.".to_string(),
            }),
        )
    })?;

    let truncated = findings.len() > MAX_RESULTS_PER_RESPONSE as usize;
    if truncated {
        findings.truncate(MAX_RESULTS_PER_RESPONSE as usize);
    }

    let headers = [(
        HeaderName::from_static(RESULTS_TRUNCATED_HEADER),
        HeaderValue::from_static(if truncated { "true" } else { "false" }),
    )];

    Ok((headers, Json(findings)).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_matches_equal_values_only() {
        assert!(constant_time_eq(b"same-secret", b"same-secret"));
        assert!(!constant_time_eq(b"same-secret", b"same-secreu"));
        assert!(!constant_time_eq(b"same-secret", b"same-secret-longer"));
    }

    #[test]
    fn start_scan_errors_are_mapped_by_type() {
        let (capacity_status, Json(capacity_body)) = map_start_scan_error(StartScanError::Capacity);
        assert_eq!(capacity_status, StatusCode::TOO_MANY_REQUESTS);
        assert!(capacity_body.error.contains("Too many scans"));

        let (invalid_status, Json(invalid_body)) = map_start_scan_error(
            StartScanError::InvalidTarget("Target is outside scope.".to_string()),
        );
        assert_eq!(invalid_status, StatusCode::BAD_REQUEST);
        assert_eq!(invalid_body.error, "Target is outside scope.");

        let (scope_status, Json(scope_body)) = map_start_scan_error(StartScanError::OutOfScope);
        assert_eq!(scope_status, StatusCode::FORBIDDEN);
        assert!(scope_body.error.contains("authorized scope"));

        let (internal_status, Json(internal_body)) = map_start_scan_error(
            StartScanError::Internal(anyhow::anyhow!("database secret detail")),
        );
        assert_eq!(internal_status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!internal_body.error.contains("database secret detail"));
    }

    #[test]
    fn result_limit_fetches_one_extra_row_for_truncation_detection() {
        assert_eq!(MAX_RESULTS_PER_RESPONSE + 1, 1_001);
    }

    #[test]
    fn scan_deletion_requires_the_exact_uuid_confirmation() {
        let id = Uuid::parse_str("8f45daf3-03a4-4ac4-ac4a-a720399df892").unwrap();
        let mut headers = HeaderMap::new();
        assert!(!delete_confirmation_matches(&headers, id));

        headers.insert(
            DELETE_CONFIRMATION_HEADER,
            HeaderValue::from_static("8f45daf3-03a4-4ac4-ac4a-a720399df891"),
        );
        assert!(!delete_confirmation_matches(&headers, id));

        headers.insert(
            DELETE_CONFIRMATION_HEADER,
            HeaderValue::from_static("8f45daf3-03a4-4ac4-ac4a-a720399df892"),
        );
        assert!(delete_confirmation_matches(&headers, id));
    }

    #[test]
    fn scan_history_cursor_round_trips_and_rejects_bad_input() {
        let created_at = OffsetDateTime::parse("2026-11-02T00:30:00.123Z", &Rfc3339)
            .unwrap()
            .to_offset(UtcOffset::UTC);
        let id = Uuid::parse_str("8f45daf3-03a4-4ac4-ac4a-a720399df892").unwrap();
        let summary = ScanSummary {
            id,
            target: "example.com".to_string(),
            status: crate::models::ScanStatus::Completed,
            created_at,
            completed_at: None,
            finding_count: 0,
        };
        let cursor = make_scan_cursor(&summary);

        assert_eq!(parse_scan_cursor(&cursor).unwrap(), (created_at, id));
        assert_eq!(
            parse_scan_cursor(&format!("2026-11-02T02:30:00.123+02:00|{id}")).unwrap(),
            (created_at, id)
        );
        let serialized = serde_json::to_value(&summary).unwrap();
        assert_eq!(serialized["created_at"], "2026-11-02T00:30:00.123Z");
        assert!(parse_scan_cursor("").is_err());
        assert!(parse_scan_cursor("not-a-cursor").is_err());
        assert!(parse_scan_cursor(&"x".repeat(MAX_SCAN_CURSOR_LENGTH + 1)).is_err());
    }

    // ─── HTTP-layer integration tests ───
    // These drive the real router. A lazy pool is never actually connected, so
    // only routes that do not touch the database are exercised (auth gating,
    // health, security headers) — enough to keep the middleware wiring honest
    // without requiring a database in CI.
    use crate::sqlx::postgres::PgPoolOptions;
    use axum::body::Body;
    use tower::ServiceExt; // for `oneshot`

    const TEST_API_KEY: &str = "test-key-0123456789abcdef0123456789";

    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL via TEST_DATABASE_URL"]
    async fn postgres_guarded_deletion_is_atomic_and_accepts_partial_scans() {
        let pool = crate::db::test_pool().await;
        let id = Uuid::new_v4();
        let running_id = Uuid::new_v4();
        for (scan_id, status) in [(id, "partial"), (running_id, "running")] {
            crate::sqlx::query("INSERT INTO scans (id, target, status) VALUES ($1, 'test', $2)")
                .bind(scan_id)
                .bind(status)
                .execute(&pool)
                .await
                .unwrap();
        }
        crate::sqlx::query(
            "INSERT INTO findings (id, scan_id, plugin_name, finding_type, data, severity) \
             VALUES ($1, $2, 'test', 'test', '{}', 'info')",
        )
        .bind(Uuid::new_v4())
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();

        let app = build_router(
            pool.clone(),
            TEST_API_KEY.to_string(),
            ScanScope::unrestricted(),
            "test-key".to_string(),
        );
        for (key, confirmation, expected) in [
            ("", id.to_string(), StatusCode::UNAUTHORIZED),
            (TEST_API_KEY, "wrong".to_string(), StatusCode::BAD_REQUEST),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("DELETE")
                        .uri(format!("/api/scans/{id}"))
                        .header("x-api-key", key)
                        .header(DELETE_CONFIRMATION_HEADER, confirmation)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }

        // A deliberately invalid actor label violates the audit table's length
        // constraint. The scan and findings must survive that failed insert.
        let invalid_audit_app = build_router(
            pool.clone(),
            TEST_API_KEY.to_string(),
            ScanScope::unrestricted(),
            "x".repeat(65),
        );
        let response = invalid_audit_app
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri(format!("/api/scans/{id}"))
                    .header("x-api-key", TEST_API_KEY)
                    .header(DELETE_CONFIRMATION_HEADER, id.to_string())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let surviving_findings =
            crate::sqlx::query_scalar::<_, i64>("SELECT count(*) FROM findings WHERE scan_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(surviving_findings, 1);

        for (scan_id, expected) in [(running_id, StatusCode::CONFLICT), (id, StatusCode::OK)] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("DELETE")
                        .uri(format!("/api/scans/{scan_id}"))
                        .header("x-api-key", TEST_API_KEY)
                        .header(DELETE_CONFIRMATION_HEADER, scan_id.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected);
        }
        let remaining =
            crate::sqlx::query_scalar::<_, i64>("SELECT count(*) FROM scans WHERE id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining, 0);
        let remaining_findings =
            crate::sqlx::query_scalar::<_, i64>("SELECT count(*) FROM findings WHERE scan_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(remaining_findings, 0);
        let audit_count = crate::sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_events \
             WHERE scan_id = $1 AND event_type = 'scan.delete' AND outcome = 'accepted'",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(audit_count, 1);
        crate::sqlx::query("DELETE FROM scans WHERE id = $1")
            .bind(running_id)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    fn test_app() -> Router {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://user:pass@localhost/db")
            .expect("lazy pool construction should not connect");
        build_router(
            pool,
            TEST_API_KEY.to_string(),
            ScanScope::unrestricted(),
            "test-key".to_string(),
        )
    }

    async fn request_status(req: Request) -> Response {
        test_app()
            .oneshot(req)
            .await
            .expect("router should produce a response")
    }

    #[tokio::test]
    async fn health_is_public_and_sets_security_headers() {
        let res = request_status(
            Request::builder()
                .uri("/api/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(
            res.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow, noarchive, nosnippet"
        );
        assert!(res.headers().contains_key(REQUEST_ID_HEADER));
    }

    #[tokio::test]
    async fn request_id_is_propagated_only_when_syntactically_safe() {
        let propagated = request_status(
            Request::builder()
                .uri("/api/health")
                .header(REQUEST_ID_HEADER, "edge_0123-safe")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            propagated.headers().get(REQUEST_ID_HEADER).unwrap(),
            "edge_0123-safe"
        );

        let replaced = request_status(
            Request::builder()
                .uri("/api/health")
                .header(REQUEST_ID_HEADER, "contains spaces")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_ne!(
            replaced.headers().get(REQUEST_ID_HEADER).unwrap(),
            "contains spaces"
        );
    }

    #[tokio::test]
    async fn protected_route_rejects_missing_key() {
        let res = request_status(
            Request::builder()
                .uri("/api/auth/check")
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn protected_route_rejects_wrong_key() {
        let res = request_status(
            Request::builder()
                .uri("/api/auth/check")
                .header("x-api-key", "not-the-key")
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn protected_route_accepts_correct_key() {
        let res = request_status(
            Request::builder()
                .uri("/api/auth/check")
                .header("x-api-key", TEST_API_KEY)
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_are_protected_and_available_without_database_access() {
        let res = request_status(
            Request::builder()
                .uri("/api/metrics")
                .header("x-api-key", TEST_API_KEY)
                .body(Body::empty())
                .unwrap(),
        )
        .await;

        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn export_route_rejects_unauthenticated_and_invalid_format() {
        let scan_id = Uuid::new_v4();
        let unauth = request_status(
            Request::builder()
                .uri(format!("/api/scans/{scan_id}/export?format=csv"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let bad_format = request_status(
            Request::builder()
                .uri(format!("/api/scans/{scan_id}/export?format=invalid"))
                .header("x-api-key", TEST_API_KEY)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(bad_format.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL via TEST_DATABASE_URL"]
    async fn postgres_scan_export_supports_json_csv_and_sarif() {
        use axum::body::to_bytes;

        let pool = crate::db::test_pool().await;
        let scan_id = Uuid::new_v4();
        crate::sqlx::query(
            "INSERT INTO scans (id, target, status) VALUES ($1, 'example.com', 'completed')",
        )
        .bind(scan_id)
        .execute(&pool)
        .await
        .unwrap();
        crate::sqlx::query(
            "INSERT INTO findings (id, scan_id, plugin_name, finding_type, data, severity) \
             VALUES ($1, $2, 'security_headers', 'security_headers_audit', $3, 'high')",
        )
        .bind(Uuid::new_v4())
        .bind(scan_id)
        .bind(serde_json::json!({
            "target": "example.com",
            "score": "2/7",
            "missing_headers": [{"header": "CSP"}]
        }))
        .execute(&pool)
        .await
        .unwrap();

        let app = build_router(
            pool.clone(),
            TEST_API_KEY.to_string(),
            ScanScope::unrestricted(),
            "test-key".to_string(),
        );

        for (fmt, expected_ct, expected_ext) in [
            ("json", "application/json; charset=utf-8", ".json\""),
            ("csv", "text/csv; charset=utf-8", ".csv\""),
            (
                "sarif",
                "application/sarif+json; charset=utf-8",
                ".sarif.json\"",
            ),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/scans/{scan_id}/export?format={fmt}"))
                        .header("x-api-key", TEST_API_KEY)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers().get(CONTENT_TYPE).unwrap(), expected_ct);
            let disp = response
                .headers()
                .get(CONTENT_DISPOSITION)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                disp.ends_with(expected_ext),
                "unexpected disposition: {disp}"
            );
            assert_eq!(
                response.headers().get(RESULTS_TRUNCATED_HEADER).unwrap(),
                "false"
            );

            let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
            match fmt {
                "json" => {
                    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(v["summary"]["high"], 1);
                }
                "csv" => {
                    let text = String::from_utf8(bytes.to_vec()).unwrap();
                    assert!(text.contains("security_headers"));
                }
                "sarif" => {
                    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(v["version"], "2.1.0");
                    assert_eq!(v["runs"][0]["results"][0]["level"], "error");
                }
                _ => unreachable!(),
            }
        }

        let export_audits = crate::sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM audit_events \
             WHERE scan_id = $1 AND event_type = 'scan.export' AND outcome = 'accepted'",
        )
        .bind(scan_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(export_audits, 3);

        crate::sqlx::query("DELETE FROM scans WHERE id = $1")
            .bind(scan_id)
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    }

    #[tokio::test]
    async fn repeated_auth_failures_are_rate_limited() {
        let app = test_app();

        for _ in 0..AUTH_FAILURE_RATE_LIMIT {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/auth/check")
                        .header("x-api-key", "not-the-key")
                        .header("x-real-ip", "203.0.113.10")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        }

        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/auth/check")
                    .header("x-api-key", "not-the-key")
                    .header("x-real-ip", "203.0.113.10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}

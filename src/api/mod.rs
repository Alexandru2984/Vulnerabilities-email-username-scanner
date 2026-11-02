mod rate_limit;

use crate::core::{CancelScanError, Engine, ScanScope, StartScanError};
use crate::models::{Finding, Scan, ScanSummary};
use crate::sqlx::PgPool;
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{
            CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderName, REFERRER_POLICY,
            STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
        },
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use rate_limit::RateLimiter;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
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

struct AppState {
    engine: Arc<Engine>,
    pool: PgPool,
    api_key: String,
    scan_rate_limiter: RateLimiter,
    auth_failure_rate_limiter: RateLimiter,
    scope_mode: &'static str,
    scope_enforced: bool,
}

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
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

pub fn create_router(pool: PgPool, scan_scope: ScanScope) -> Router {
    let api_key = std::env::var("API_KEY").expect("API_KEY must be set before creating the router");
    build_router(pool, api_key, scan_scope)
}

fn build_router(pool: PgPool, api_key: String, scan_scope: ScanScope) -> Router {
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
        .merge(scan_route)
        .route("/scans", get(list_scans))
        .route("/scans/{id}", get(get_scan_status))
        .route("/scans/{id}/cancel", post(cancel_scan))
        .route("/scans/{id}/results", get(get_scan_results))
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
    Json(CapabilitiesResponse {
        scope_mode: state.scope_mode,
        scope_enforced: state.scope_enforced,
        supported_target_types: ["domain", "email", "ipv4", "username"],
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
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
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
    Json(payload): Json<ScanRequest>,
) -> Result<Json<ScanResponse>, (StatusCode, Json<ErrorResponse>)> {
    if payload.target.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Target cannot be empty.".to_string(),
            }),
        ));
    }

    match state.engine.start_scan(payload.target.clone()).await {
        Ok(scan_id) => Ok(Json(ScanResponse {
            scan_id,
            message: "Scan started successfully.".to_string(),
        })),
        Err(error) => Err(map_start_scan_error(error)),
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
    Path(id): Path<Uuid>,
) -> Result<Json<CancelScanResponse>, (StatusCode, Json<ErrorResponse>)> {
    state
        .engine
        .cancel_scan(id)
        .await
        .map_err(|error| match error {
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
        })?;

    Ok(Json(CancelScanResponse {
        status: "cancelled",
    }))
}

fn parse_scan_cursor(cursor: &str) -> Result<(DateTime<Utc>, Uuid), String> {
    if cursor.is_empty() || cursor.len() > MAX_SCAN_CURSOR_LENGTH {
        return Err("Invalid scan history cursor.".to_string());
    }
    let (timestamp, id) = cursor
        .split_once('|')
        .ok_or_else(|| "Invalid scan history cursor.".to_string())?;
    let created_at = DateTime::parse_from_rfc3339(timestamp)
        .map_err(|_| "Invalid scan history cursor.".to_string())?
        .with_timezone(&Utc);
    let id = Uuid::parse_str(id).map_err(|_| "Invalid scan history cursor.".to_string())?;
    Ok((created_at, id))
}

fn make_scan_cursor(scan: &ScanSummary) -> String {
    format!("{}|{}", scan.created_at.to_rfc3339(), scan.id)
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

/// Handler to get scan status
async fn get_scan_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<Scan>, (StatusCode, Json<ErrorResponse>)> {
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
        Some(s) => Ok(Json(s)),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Scan not found.".to_string(),
            }),
        )),
    }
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
    fn scan_history_cursor_round_trips_and_rejects_bad_input() {
        let created_at = DateTime::parse_from_rfc3339("2026-11-02T00:30:00.123Z")
            .unwrap()
            .with_timezone(&Utc);
        let id = Uuid::parse_str("8f45daf3-03a4-4ac4-ac4a-a720399df892").unwrap();
        let cursor = format!("{}|{}", created_at.to_rfc3339(), id);

        assert_eq!(parse_scan_cursor(&cursor).unwrap(), (created_at, id));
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

    fn test_app() -> Router {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://user:pass@localhost/db")
            .expect("lazy pool construction should not connect");
        build_router(pool, TEST_API_KEY.to_string(), ScanScope::unrestricted())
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

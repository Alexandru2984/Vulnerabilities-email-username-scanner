mod api;
mod core;
mod db;
mod models;
mod plugins;
mod reports;
mod sqlx;

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::info;
use tracing_subscriber::EnvFilter;

const DEFAULT_API_KEY: &str = "changeme_generate_a_secure_key";
const MIN_API_KEY_LEN: usize = 32;
const MAX_API_KEY_ID_LEN: usize = 64;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        return run_local_healthcheck().await;
    }

    // Load environment variables
    dotenvy::dotenv().ok();

    // Setup structured logging with env-filter support
    // Use RUST_LOG env var to control log levels (default: info)
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt().with_env_filter(filter).init();

    info!(
        "Starting Autonomous Bug Bounty Recon Agent v{}...",
        env!("CARGO_PKG_VERSION")
    );

    let (scan_scope, api_key_id) = validate_runtime_config()?;
    info!(scope_mode = scan_scope.mode_name(), "Scan scope configured");

    // Initialize Database
    let pool = db::init_db().await?;
    info!("Connected to PostgreSQL and ran migrations.");

    // Reconcile scans interrupted by a previous crash/redeploy.
    match core::reconcile_interrupted_scans(&pool).await {
        Ok(count) if count > 0 => {
            info!(count, "Marked interrupted scans as failed on startup");
        }
        Ok(_) => {}
        Err(e) => return Err(e.context("Failed to reconcile interrupted scans")),
    }

    // Start the background data-retention sweeper.
    core::spawn_retention_task(pool.clone())?;

    // Setup Router
    let app = api::create_router(pool, scan_scope, api_key_id);

    // Start Server
    let host = std::env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port = std::env::var("PORT").unwrap_or_else(|_| "8088".to_string());
    let port_num = parse_port(&port)?;
    let addr = format!("{}:{}", host, port_num);

    let listener = tokio::net::TcpListener::bind(&addr).await?;
    info!("Listening on {}", addr);

    // Graceful shutdown on SIGINT (Ctrl+C) and SIGTERM
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("Server shut down gracefully.");

    Ok(())
}

async fn run_local_healthcheck() -> anyhow::Result<()> {
    let port = std::env::var("PORT").unwrap_or_else(|_| "8088".to_string());
    let port = parse_port(&port)?;
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)),
    )
    .await
    .context("Healthcheck connection timed out")??;

    stream
        .write_all(b"GET /api/ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;

    let mut response = [0_u8; 128];
    let bytes_read = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read(&mut response),
    )
    .await
    .context("Healthcheck response timed out")??;

    if !health_response_is_ready(&response[..bytes_read]) {
        anyhow::bail!("Local readiness endpoint did not return HTTP 200.");
    }
    Ok(())
}

fn health_response_is_ready(response: &[u8]) -> bool {
    response.starts_with(b"HTTP/1.1 200 ") || response.starts_with(b"HTTP/1.0 200 ")
}

fn validate_api_key_config() -> anyhow::Result<()> {
    let api_key = std::env::var("API_KEY")
        .map_err(|_| anyhow::anyhow!("API_KEY must be set before starting the server."))?;
    validate_api_key_value(api_key.trim())
}

fn validate_runtime_config() -> anyhow::Result<(core::ScanScope, String)> {
    validate_api_key_config()?;
    core::configured_max_concurrent_scans()?;
    core::configured_scan_limits()?;
    core::configured_retention_days()?;
    core::configured_audit_retention_days()?;
    let scan_scope = core::configured_scan_scope()?;
    let api_key_id = std::env::var("API_KEY_ID").unwrap_or_else(|_| "primary".to_string());
    validate_api_key_id_value(&api_key_id)?;
    Ok((scan_scope, api_key_id))
}

fn validate_api_key_value(api_key: &str) -> anyhow::Result<()> {
    if api_key.is_empty() {
        anyhow::bail!("API_KEY cannot be empty.");
    }

    if api_key == DEFAULT_API_KEY {
        anyhow::bail!("Refusing to start with the default API_KEY. Generate a strong random key.");
    }

    if api_key.len() < MIN_API_KEY_LEN {
        anyhow::bail!("API_KEY must be at least {MIN_API_KEY_LEN} characters.");
    }

    Ok(())
}

fn validate_api_key_id_value(api_key_id: &str) -> anyhow::Result<()> {
    if api_key_id.is_empty() || api_key_id.len() > MAX_API_KEY_ID_LEN {
        anyhow::bail!("API_KEY_ID must contain between 1 and {MAX_API_KEY_ID_LEN} characters.");
    }
    if !api_key_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        anyhow::bail!("API_KEY_ID may contain only letters, numbers, dot, underscore, and hyphen.");
    }
    Ok(())
}

fn parse_port(port: &str) -> anyhow::Result<u16> {
    port.parse::<u16>()
        .with_context(|| format!("PORT must be a valid TCP port, got '{port}'"))
}

/// Wait for shutdown signals (SIGINT / SIGTERM)
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("Failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("Failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => { info!("Received SIGINT, shutting down..."); },
        _ = terminate => { info!("Received SIGTERM, shutting down..."); },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_validation_rejects_unsafe_values() {
        assert!(validate_api_key_value("").is_err());
        assert!(validate_api_key_value(DEFAULT_API_KEY).is_err());
        assert!(validate_api_key_value("short").is_err());
        assert!(validate_api_key_value("0123456789abcdef0123456789abcdef").is_ok());
    }

    #[test]
    fn api_key_id_validation_accepts_only_safe_log_labels() {
        assert!(validate_api_key_id_value("primary-2026.11").is_ok());
        assert!(validate_api_key_id_value("").is_err());
        assert!(validate_api_key_id_value("contains space").is_err());
        assert!(validate_api_key_id_value("../escape").is_err());
        assert!(validate_api_key_id_value(&"a".repeat(65)).is_err());
    }

    #[test]
    fn port_parser_accepts_valid_tcp_ports_only() {
        assert_eq!(parse_port("8088").unwrap(), 8088);
        assert_eq!(parse_port("65535").unwrap(), 65535);
        assert!(parse_port("0x1f90").is_err());
        assert!(parse_port("70000").is_err());
    }

    #[test]
    fn healthcheck_accepts_only_http_200_status_lines() {
        assert!(health_response_is_ready(b"HTTP/1.1 200 OK\r\n"));
        assert!(health_response_is_ready(b"HTTP/1.0 200 Ready\r\n"));
        assert!(!health_response_is_ready(b"HTTP/1.1 503 Unavailable\r\n"));
        assert!(!health_response_is_ready(b"garbage HTTP/1.1 200 OK"));
    }
}

# Autonomous Bug Bounty Recon Agent

A modular and extensible reconnaissance system built in **Rust**. It asynchronously scans a target domain, email, or username, correlates findings from various plugins, and stores results in PostgreSQL.

## Features
- **Concurrent Engine:** Built on Tokio to run multiple reconnaissance plugins simultaneously.
- **PostgreSQL Storage:** Reliable data persistence with SQLx.
- **REST API:** Axum-powered endpoints to start scans and view results.
- **Dashboard:** Clean, vanilla JavaScript dark-mode frontend with API key authentication.
- **Scan Lifecycle:** Cursor-paginated history, finding counts, reopenable results, and real worker cancellation.
- **Resource Budgets:** Startup-validated duration, finding, concurrency, response-size, port, and username-provider caps; finding-budget overruns visibly mark scans partial.
- **Recon Plugins:** Gathers DNS, subdomain, HTTP, security header, robots.txt, tech stack, port, breach, and username footprint findings.
- **Hardened Security:** SSRF protection with post-DNS IP validation, API key auth, input validation, body size limits, scan/request timeouts, per-client scan rate limiting, error sanitization, and graceful shutdown.

## Architecture
- `src/core/` - The async scheduler, worker engine, SSRF validation, and input sanitization.
- `src/plugins/` - Independent reconnaissance modules (11 plugins).
- `src/api/` - HTTP router, auth middleware, and handlers.

## Quick Start

The fastest way to run everything:
```bash
./run.sh
```

This script will:
1. Check that `docker` and `cargo` are installed
2. Create `.env` from `.env.example` if missing
3. Start PostgreSQL via Docker Compose (with readiness check)
4. Build and run the Rust application

### Manual Setup

#### Prerequisites
- Rust (Cargo)
- Docker & Docker Compose (for PostgreSQL)

#### 1. Setup the Database
```bash
docker compose up -d
```

#### 2. Configure Environment
```bash
cp .env.example .env
```
Edit `.env` to set your `DATABASE_URL` and generate a strong `API_KEY`:
```bash
openssl rand -hex 32
```
Also set distinct strong values for the bootstrap-admin `POSTGRES_PASSWORD` and the
least-privilege application `APP_DB_PASSWORD` when using Docker Compose. `MAX_CONCURRENT_SCANS`
defaults to `3`, must be between `1` and `64`, and prevents unbounded background scan workers.
`SCAN_TIMEOUT_SECS` (default `300`), `MAX_FINDINGS_PER_SCAN` (default `2500`), and
`MAX_USERNAME_SITES` (default `150`, at most two requests per provider) impose hard
per-scan work limits. Invalid or out-of-range values prevent startup.
Database pool settings are configurable with `DB_MAX_CONNECTIONS`, `DB_MIN_CONNECTIONS`,
`DB_ACQUIRE_TIMEOUT_SECS`, and `DB_IDLE_TIMEOUT_SECS`; keep the defaults unless the VPS or
PostgreSQL capacity changes. `SCAN_RETENTION_DAYS` (default `90`, range `0`-`3650`, `0`
disables) controls how long scans and their findings are kept before a background sweeper
purges them.
`SCAN_SCOPE_MODE` defaults to fail-closed `allowlist`; set `SCAN_ALLOWED_TARGETS`
to a comma-separated set of authorized exact targets, `*.domain.example`,
`@domain.example`, `username:name`, or IPv4 CIDRs. `unrestricted` requires an
explicit mode change and should not be used on an Internet-reachable deployment.

#### 3. Run the Agent
```bash
cargo run
```

Before deploying with Docker Compose, run:
```bash
./scripts/preflight.sh
```

#### 4. Access the Dashboard
Open your browser and navigate to:
```
http://localhost:8088
```
Enter your API key, then input a target (e.g., `example.com`) and start scanning!

## Plugins (11)

| Plugin | Target Type | Description |
|---|---|---|
| `subdomain_crtsh` | Domain | Subdomain enumeration via Certificate Transparency |
| `dns_info` | Domain/Email | DNS records (A, AAAA, MX, TXT) |
| `http_probe` | Domain | HTTP/HTTPS probing, WAF detection, title extraction |
| `tech_stack_detector` | Domain | Technology stack detection (CMS, frameworks, servers) |
| `sensitive_files_fuzzer` | Domain | Fuzzing for exposed sensitive files |
| `port_scanner` | Domain | Common port scanning (13 ports) |
| `ip_info` | Domain | IP geolocation and intelligence |
| `security_headers` | Domain | Security headers audit (HSTS, CSP, X-Frame-Options, etc.) |
| `robots_txt` | Domain | Robots.txt analysis for hidden paths |
| `email_breach_xon` | Email | Email breach checking via XposedOrNot |
| `username_footprint` | Username/Email | Username footprinting across hundreds of platforms (Sherlock dataset) |

## Adding New Plugins
1. Create a new file in `src/plugins/`.
2. Implement the `async_trait` `Plugin` trait (include `resolved_ip` parameter).
3. Register the plugin in `src/plugins/mod.rs` inside `get_all_plugins()`.

## Security
- **SSRF Protection:** Post-DNS-resolution IP validation, cloud metadata blocking, DNS rebinding prevention.
- **Authentication:** API key via `X-API-Key` header on all protected endpoints.
- **Input Validation:** Regex allowlists per target type, schema/path traversal blocking.
- **Target Authorization:** Fail-closed scan scope allowlist, evaluated before DNS, database, or worker activity.
- **Auditability:** Correlated request IDs, credential-labelled audit events without targets/IPs, bounded audit retention, and protected runtime counters.
- **Data lifecycle:** Terminal scans can be permanently deleted with UUID-bound confirmation; findings cascade and deletion is atomic with its audit event.
- **DoS Prevention:** Concurrency limits, per-client rate limiting on scan creation, body size limits, bounded DNS resolution, request timeouts (30s), and scan timeouts (5 min).
- **Production Guardrails:** Bounded background scan workers, readiness checks, DB constraints, and security headers.
- **Error Sanitization:** Generic messages to clients, detailed errors only in server logs.
- **Graceful Shutdown:** Handles SIGINT/SIGTERM for clean resource cleanup.

## Production Notes

- Keep the container bound to `127.0.0.1` and expose it through Nginx/Cloudflare.
- Protect the dashboard with Cloudflare Access or another edge auth layer; the API key is still stored in browser session storage.
- Keep third-party scripts out of the dashboard by default; the production CSP only allows same-origin scripts, styles, and API calls.
- Generate both `API_KEY` and `POSTGRES_PASSWORD` with strong random values.
- Use `/api/health` for liveness and `/api/ready` for readiness/DB checks.
- Keep `target/` out of deploy/build contexts; `.dockerignore` excludes Rust build artifacts and local secrets.
- See `docs/PRODUCTION.md` and `deploy/nginx-cloudflare.conf.example` for VPS deployment notes.

## Quality Gates

Local checks mirror CI:

```bash
make check
make test-postgres
make test-backup
docker compose --env-file .env.example config
```

CI additionally pins every third-party action to a commit SHA, checks dependency
advisories, yanked crates, licenses, and sources with `cargo-audit` and
`cargo-deny` (`deny.toml`), scans repository secrets/misconfiguration and
HIGH/CRITICAL runtime-image vulnerabilities with Trivy, and publishes a
CycloneDX SBOM artifact. A weekly scheduled run catches advisories that appear
without a source change. CI also starts the final runtime image against a
disposable PostgreSQL instance and checks application readiness.

`make test-postgres` starts a disposable, resource-limited PostgreSQL container
with an in-memory data directory. Synthetic plugins verify exact finding caps,
task cancellation, partial-result status, guarded deletion, and rollback when
the audit insert fails. CI runs the same tests against a dedicated test database.
Tests require `TEST_DATABASE_URL` to name local `recon_budget_test` and never
fall back to the production `DATABASE_URL`.

`make test-backup` exercises real rclone against an isolated local alias,
checking the upload allowlist, checksums, remote overwrite rejection, stale
archives, and success-marker behavior. It does not contact cloud storage.

The production stage uses a digest-pinned Chainguard glibc-dynamic non-root
image with glibc, CA certificates, and Rust's unwind library. Verify the
publisher signature and signed SBOM before changing the runtime digest. HTTPS
uses Rustls, so unused OpenSSL and compression libraries are excluded from the
runtime. Its healthcheck is
implemented by the application binary, so the runtime contains no shell, package
manager, `curl`, login tools, or other general-purpose administration utilities.

`make check` creates a temporary Cargo target directory under `/tmp` and removes it when the checks finish. For one-off Rust checks, you can still choose an explicit target directory:

```bash
CARGO_TARGET_DIR=/tmp/recon-cargo-target cargo clippy --locked --all-targets -- -D warnings
CARGO_TARGET_DIR=/tmp/recon-cargo-target cargo test --locked
```

## API Endpoints

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/health` | No | Health check |
| `GET` | `/api/ready` | No | Readiness check, including database |
| `GET` | `/api/auth/check` | Yes | Validate API key |
| `GET` | `/api/capabilities` | Yes | Get non-sensitive scope and target-type capabilities |
| `GET` | `/api/metrics` | Yes | Get non-sensitive in-process security/scan counters |
| `GET` | `/api/audit-events` | Yes | Get the latest credential-level audit events (maximum 100) |
| `POST` | `/api/scan` | Yes | Start a new scan |
| `GET` | `/api/scans` | Yes | List scan history with cursor pagination (maximum 50 rows) |
| `GET` | `/api/scans/{id}` | Yes | Get scan status and live/recent per-plugin progress |
| `DELETE` | `/api/scans/{id}` | Yes | Permanently delete a terminal scan; requires `X-Confirm-Scan-Delete: {id}` |
| `POST` | `/api/scans/{id}/cancel` | Yes | Cancel a running scan and its plugin workers |
| `GET` | `/api/scans/{id}/results` | Yes | Get latest scan findings, capped at 1000 rows |
| `GET` | `/api/scans/{id}/export` | Yes | Export scan report (`?format=json\|csv\|sarif`, capped at 1000 rows) |

Large result sets are capped to protect the API and dashboard. When the cap is hit,
the response includes `x-results-truncated: true`.

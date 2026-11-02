# Production Runbook

This project is intended to run behind a local reverse proxy on the VPS, with Cloudflare in front.

## Required Secrets

Set these in `.env` before deploying:

- `API_KEY`: random value, at least 32 characters.
- `API_KEY_ID`: non-secret stable label for the credential in audit events (default `primary`); it is not a human identity.
- `POSTGRES_PASSWORD`: random password for the PostgreSQL bootstrap/admin role.
- `APP_DB_USER`: non-superuser application login (default `recon_app`).
- `APP_DB_PASSWORD`: a separate random password for the application login.
- `DATABASE_URL`: use `APP_DB_USER`/`APP_DB_PASSWORD`; for Docker Compose, use host `postgres`; for local `cargo run`, `run.sh` rewrites it to `127.0.0.1:5454`.
- `MAX_CONCURRENT_SCANS`: optional scan worker limit, default `3`, allowed range `1`-`64`.
- `SCAN_TIMEOUT_SECS`: hard scan deadline, default `300`, range `30`-`900`.
- `MAX_FINDINGS_PER_SCAN`: hard finding-ingestion limit, default `2500`, range `1`-`10000`. Hitting it aborts remaining plugin tasks and marks the scan `partial`.
- `MAX_USERNAME_SITES`: deterministic username-provider fan-out cap, default `150`, range `1`-`500`; each selected provider can receive one baseline probe and one requested-username lookup.
- `DB_MAX_CONNECTIONS`: optional Postgres pool max, default `10`, allowed range `1`-`64`.
- `DB_MIN_CONNECTIONS`: optional Postgres pool minimum, default `2`, allowed range `0`-`64`; must be less than or equal to `DB_MAX_CONNECTIONS`.
- `DB_ACQUIRE_TIMEOUT_SECS`: optional DB acquire timeout, default `5`, allowed range `1`-`60`.
- `DB_IDLE_TIMEOUT_SECS`: optional DB idle timeout, default `300`, allowed range `30`-`3600`.
- `SCAN_RETENTION_DAYS`: optional retention window for scans and findings, default `90`, allowed range `0`-`3650`; `0` disables the background purge.
- `AUDIT_RETENTION_DAYS`: separate audit-event retention, default `365`, range `1`-`3650`; cannot be disabled.
- `SCAN_SCOPE_MODE`: keep the default `allowlist` in production. `unrestricted` is an explicit high-risk opt-out.
- `SCAN_ALLOWED_TARGETS`: required in allowlist mode. Accepts comma-separated exact targets, `*.domain.example` subdomains, `@domain.example` email domains, `username:name`, and IPv4 CIDRs. Authorization does not bypass SSRF restrictions.

Generate secrets with:

```bash
openssl rand -hex 32
```

For an existing deployment, add `APP_DB_USER` and `APP_DB_PASSWORD` to `.env`,
recreate only PostgreSQL so the new variables are present, provision the role,
then recreate the application:

```bash
docker compose up -d --no-deps postgres
./scripts/provision-app-db-role.sh
docker compose up -d --build app
```

The provisioning script transfers ownership of existing objects in the `public`
schema to the dedicated role, but does not grant cluster-level administration.

## Preflight

Run:

```bash
./scripts/preflight.sh
```

The script validates required secrets and `docker compose config` without printing secret values.

Before shipping code changes, run:

```bash
make check
```

`make check` runs formatting, clippy with warnings denied, tests, dependency audit, and Compose validation.
It uses a temporary Cargo target directory under `/tmp` and removes it on completion when `CARGO_TARGET_DIR` is not already set.

## Deploy

```bash
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8088/api/ready
```

Only `127.0.0.1:8088` should be exposed locally. Public access should go through Nginx and Cloudflare.

## Nginx

Use `deploy/nginx-cloudflare.conf.example` as a starting point. Replace:

- `scan.example.com`
- certificate paths
- local upstream port, if you change `APP_BIND_PORT`

## Cloudflare

Recommended settings:

- Enable Cloudflare Access or another edge auth layer for the dashboard.
- Add a rate limit for `/api/scan` at the edge. The app also enforces a per-client
  rate limit on scan creation as defense-in-depth, but Cloudflare should remain the
  primary limiter.
- Keep TLS mode strict.
- Keep the origin service bound to `127.0.0.1`.
- Keep analytics and other third-party browser scripts disabled unless you also update the CSP intentionally.

## Operations

Useful commands:

```bash
docker compose logs -f app
docker compose logs -f postgres
```

### Encrypted backups

Create an age identity outside the repository, keep it mode `0600`, and retain
an offline copy. The public recipient can remain alongside it:

```bash
install -d -m 0700 /home/micu/.config/recon-scanner
age-keygen -o /home/micu/.config/recon-scanner/backup-age-identity.txt
age-keygen -y /home/micu/.config/recon-scanner/backup-age-identity.txt \
  > /home/micu/.config/recon-scanner/backup-age-recipient.txt
chmod 0600 /home/micu/.config/recon-scanner/backup-age-identity.txt
```

Run and restore-test a backup:

```bash
./scripts/backup-db.sh
./scripts/verify-backup-restore.sh
```

The backup is streamed through age encryption before it reaches disk, verified
with `pg_restore --list`, checksummed, and retained for 30 days by default. The
restore drill creates an isolated temporary database, restores and checks it,
then removes that database.

Install the daily timer only after the commands above pass and the private key
has an offline copy:

```bash
sudo install -m 0644 deploy/systemd/recon-backup.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/recon-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now recon-backup.timer
```

Local encrypted backups are not sufficient disaster recovery. Synchronize the
`.dump.age` and `.sha256` files to a separately credentialed off-host location,
monitor timer failures, and record the tested RPO/RTO.

The tested rclone uploader and hardened off-host timer are documented in
`docs/OFFSITE_BACKUPS.md`. Activate them only after the actual destination passes
upload/download verification. Cloudflare Access settings for this hostname are
documented in `docs/CLOUDFLARE_ACCESS.md`.

Health endpoints:

- `/api/health`: process liveness.
- `/api/ready`: database readiness.

Result retrieval:

- `/api/scans/{id}/results` returns the latest 1000 findings and sets
  `x-results-truncated: true` when more rows exist.

Data deletion:

- `DELETE /api/scans/{id}` only deletes terminal scans and requires the exact
  scan UUID in `X-Confirm-Scan-Delete`. Findings are removed by the database
  cascade, while the deletion and its target-free audit record commit atomically.
- Running scans must be cancelled before deletion. Deletion is permanent; use
  the encrypted backup/restore process for disaster recovery, not as an
  end-user undo mechanism.

Budget behavior:

- Budget values are validated before the listener starts. A finding-budget hit
  aborts outstanding plugin tasks, increments `scan_budget_exhaustions_total`,
  and leaves already persisted results available under the `partial` status.
- Per-response body limits and the fixed 13-port list remain enforced in
  addition to these configurable scan-level limits.
- Username lookups disable redirects and automatic HTTP retries so each selected
  provider receives at most two application requests. Aggregate request/byte
  accounting across all plugins remains a separate roadmap item.
- If a rollout must be rolled back, retain support for the new `partial` status.
  Releases before the budget migration cannot decode such rows. Check for
  `partial` scans before selecting an older image; prefer reverting the
  regression while preserving the status decoder and database constraint.

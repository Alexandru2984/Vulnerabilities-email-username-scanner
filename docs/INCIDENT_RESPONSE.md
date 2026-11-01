# Incident Response Runbook

This runbook covers stolen credentials, unauthorized scans, SSRF/egress abuse,
database compromise, personal-data exposure, and vulnerable supply-chain
artifacts. Commands intentionally preserve volumes and evidence.

## Ownership and severity

- **Incident commander:** VPS/service owner until a named rotation exists.
- **Technical lead:** person responsible for application and infrastructure.
- **Privacy/legal lead:** controller/DPO/legal contact when personal data may be
  affected.
- **SEV-1:** active unauthorized access, secret/PII exfiltration, internal-network
  traffic, DB admin compromise, or material cross-service VPS impact.
- **SEV-2:** credible attempted compromise, contained credential leak, repeated
  unauthorized scans, or exploitable dependency without evidence of abuse.

## First 15 minutes

1. Record UTC discovery time, reporter, symptoms, affected hostname/image/commit,
   and who declared the incident.
2. Deny access at Cloudflare Access/WAF for `scanner.micutu.com`. If edge control
   is unavailable, stop only the app container:

   ```bash
   docker compose stop app
   ```

3. Do **not** run `docker compose down -v`, delete containers/logs, prune Docker,
   rotate all credentials blindly, or rebuild before evidence is captured.
4. Capture state into a mode-`0700` incident directory on an adequately sized
   filesystem:

   ```bash
   umask 077
   incident_dir="/home/micu/incidents/recon-$(date -u +%Y%m%dT%H%M%SZ)"
   mkdir -p "$incident_dir"
   docker compose ps >"$incident_dir/compose-ps.txt"
   docker inspect recon_app recon_db >"$incident_dir/docker-inspect.json"
   docker compose logs --no-color app >"$incident_dir/app.log" 2>&1
   docker compose logs --no-color postgres >"$incident_dir/postgres.log" 2>&1
   git rev-parse HEAD >"$incident_dir/git-head.txt"
   sha256sum "$incident_dir"/* >"$incident_dir/SHA256SUMS"
   ```

5. Snapshot/backup the database without printing credentials:

   ```bash
   umask 077
   docker compose exec -T postgres sh -c \
     'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom' \
     >"$incident_dir/recon.dump"
   ```

## Containment by scenario

### API key or browser session compromise

- Block the attacker/hostname at Access/WAF; preserve relevant edge logs.
- Generate a new key, update the secret store/`.env` without exposing it in shell
  history, recreate the app, and invalidate old sessions.
- Review every scan and result access in the suspected period. Until per-user
  audit exists, state explicitly that attribution confidence is low.

### Database credential/role compromise

- Stop the app, preserve DB logs, and revoke the application role's login.
- Confirm the application role is not superuser/createdb/createrole/bypassrls.
- Rotate both app and admin credentials if admin exposure is possible.
- Inspect role/ownership/schema changes and restore to a clean instance when
  integrity cannot be proven.

### SSRF, unexpected egress, or unauthorized scanning

- Stop workers/app and block destination ranges at host/edge egress controls.
- Preserve flow/firewall/DNS/application logs and identify scan IDs/plugins.
- Notify affected system owners where appropriate; do not continue probing.
- Patch and test against controlled fixtures before re-enabling active plugins.

### Vulnerable or malicious dependency/image

- Stop promotion, identify every running image digest, and preserve SBOM/build
  logs. Do not rely on mutable tags.
- Upgrade/remove the component, run advisory/container scans, build a signed
  replacement once, canary it, and verify the running digest.

## Eradication and recovery

- Rebuild from reviewed source and a clean builder; never patch a running
  container interactively.
- Restore data into a separate database and validate schema, row counts,
  ownership, and checksums before cutover.
- Run formatting, Clippy, unit/integration tests, dependency audit, Compose
  validation, image scan, and authenticated smoke tests.
- Re-enable Access/WAF first, then database, app, and active plugins gradually.
- Monitor auth failures, egress, RSS/CPU, DB errors, scans, and 5xx continuously
  through the agreed heightened-observation period.

## Notification and documentation

- Maintain an incident timeline, decisions, evidence custody, affected data and
  approximate subjects/records, containment, recovery, and residual risks.
- Engage privacy/legal promptly. Where GDPR Article 33 applies, supervisory
  authority notification is due without undue delay and, where feasible, within
  72 hours of awareness. Document reasons for any delay.
- Do not notify customers/regulators from an unreviewed template; pre-approve
  contacts and language before an incident.

## Closure criteria

- Root cause and affected window are documented.
- Secrets are rotated/revoked and privileges re-verified.
- Clean image/digest and database integrity are verified.
- Monitoring shows no recurrence during the observation window.
- Required notifications are completed and recorded.
- Corrective actions have owners/dates; a blameless review and tabletop update
  are complete.

Run a tabletop at least quarterly and after material architecture/auth/provider
changes. Record date, participants, scenario, gaps, and remediation owners.


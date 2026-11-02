# Security Audit — Autorecon Agent

**Date:** 2026-11-01  
**Scope:** Rust/Axum application, frontend, PostgreSQL schema, Docker Compose,
CI, live Nginx/Cloudflare path, and production runtime posture.  
**Method:** source review, STRIDE threat model, configuration inspection,
dependency advisory scan, shell linting, HTTP header checks, container/runtime
inspection, and non-destructive database privilege checks.

## Executive verdict

**Verdict: RED — major technical controls are deployed, but identity/edge access,
independent recovery-key custody, controlled egress, and alerting remain production blockers.**

The application already had useful controls: SSRF validation of all resolved
addresses, redirect blocking in target-facing HTTP plugins, a loopback-only
application port, request/body/concurrency limits, container read-only mode,
non-root execution, parameterized SQL, a strict application CSP, retention,
and rotated 64-character secrets stored in a mode `0600` untracked `.env`.

The initial audit found a PostgreSQL cluster-superuser application login,
unbounded/detached network work, vulnerable dependencies, and a publicly
reachable administrative scanner protected only by a shared bearer key. The
database, worker, dependency, container, proxy, backup, and target-scope fixes
have since been deployed and verified. Cloudflare Access/OIDC, per-human
identity, independent recovery-key custody, controlled application egress, and
automatic alerting are still open; the RED verdict therefore remains.

## Production facts observed

- `recon_app` and `recon_db` are healthy and published only on loopback.
- Nginx and `cloudflared` are active; public traffic reaches
  `scanner.micutu.com` through Cloudflare Tunnel and Nginx.
- UFW defaults to deny inbound and does not allow public TCP 80/443; the public
  route therefore depends on the tunnel.
- The scanner vhost now enforces the Cloudflare-origin guard in addition to the
  host firewall and loopback-only application bind.
- Cloudflare Access is not active for the scanner hostname: an anonymous request
  receives the dashboard rather than an Access challenge.
- Nginx owns one strict set of browser headers and one public request ID; upstream
  copies are hidden. The scanner emits noindex headers and a private robots policy.
- The application uses a dedicated non-superuser/non-BYPASSRLS database role,
  read-only/non-root container, and CPU/memory/PID limits.
- The database currently contains zero scans/findings, which lowers migration
  risk but does not lower the architectural risk.

## Findings

| ID | Severity | Finding | Status |
|---|---:|---|---|
| SEC-001 | Critical | The application DB login was a cluster superuser with `CREATEDB`, `CREATEROLE`, and `BYPASSRLS`. | Fixed and deployed: dedicated `recon_app` role has none of those flags and owns only required application objects |
| SEC-002 | High | Lockfile contained 12 current RustSec vulnerabilities, including high-severity QUIC memory/panic issues, plus yanked crates. | Fixed and deployed; `cargo audit` without exceptions is clean locally and in CI |
| SEC-003 | High | Global timeout dropped plain `JoinHandle`s, detaching plugins. | Fixed and deployed with structured `JoinSet` cancellation, global timeout, and explicit operator cancellation |
| SEC-004 | High | Username probes and third-party JSON parsing buffered entire responses before checking size; up to 50 username requests ran concurrently. | Fixed and deployed with streaming limits, bounded concurrency, deterministic provider fan-out, and startup-validated scan budgets |
| SEC-005 | High | One static bearer key protects all users and all scans; no identity, MFA, role, revocation scope, session expiry, or per-user ownership exists. | Open; Cloudflare Access is the immediate compensating control |
| SEC-006 | High | A valid key could actively scan arbitrary public targets (ports and sensitive paths). | Fixed and deployed 2026-11-02: startup is fail-closed, a typed allowlist is enforced before DNS/DB/workers, and wildcard-all requires an explicit unrestricted mode |
| SEC-007 | High | Emails/usernames/targets were logged in clear and sent to multiple external providers/sites. Disclosure, lawful basis, vendor review, and data-subject workflow are absent. | Cleartext target logging fixed in `66995b7`; governance remains open |
| SEC-008 | High | No scanner-specific scheduled backup, off-host copy, encryption policy, restore test, or RPO/RTO evidence was found. | Partially fixed: encrypted local/off-host backups are scheduled, all ten Drive objects passed download comparison, and a downloaded archive restored with seven migrations; owner-managed Drive OAuth, independent recovery secrets, alerting, and full-VPS RTO drill remain open |
| SEC-009 | High | Application egress is unrestricted. App-level SSRF checks are strong, but plugin/supply-chain compromise can still reach networks available to the container. | Partially fixed: DB is isolated on an internal network; controlled app egress proxy/firewall remains open |
| SEC-010 | High | There was no durable audit trail for sensitive scan actions. | Partially fixed 2026-11-02: target/IP-free events correlate scan start/cancel/delete to request ID and credential label; deletion is atomic with audit; human identity still requires Access/OIDC |
| SEC-011 | Medium | Application and proxy security headers conflicted. | Fixed and deployed: Nginx owns one strict public policy and hides upstream duplicates |
| SEC-012 | Medium | Logs existed, but there were no detection rules, alerts, on-call target, request IDs, or security metrics. | Partially fixed: request correlation, protected counters, bounded audit events, and runbook are deployed; alert delivery/on-call/tabletop remain open |
| SEC-013 | Medium | Base images and GitHub Actions used mutable tags; no image CVE scan or SBOM existed. | Base images/actions are pinned, Trivy gates HIGH/CRITICAL image CVEs, and CycloneDX SBOM is retained; signing/provenance remains open |
| SEC-014 | Medium | CI lacked PostgreSQL/browser tests, coverage, container and secret scanning, and dependency policy. | Secret/misconfiguration, container scans, and isolated PostgreSQL migration/budget/deletion tests added; browser tests, coverage, and license/source policy remain open |
| SEC-015 | Medium | HTTPS target requests connected to an IP URL and only changed `Host`, breaking TLS SNI. | Fixed and deployed with hostname URLs plus IP-pinned resolution |
| SEC-016 | Medium | Certificate Transparency filtering accepted suffix collisions and had no result cap. | Fixed and deployed with label-boundary matching and caps |
| SEC-017 | Low | Public health/readiness disclosed the package version and DB readiness. | Fixed and deployed: version removed and public readiness returns 404 |
| SEC-018 | Medium | Retention could be disabled indefinitely; there was no separate security-log retention. | Partially fixed: scan retention defaults to 90 days, audit retention is separately bounded/non-disableable, and terminal scans have guarded atomic deletion; legal hold remains open |
| SEC-019 | Medium | No documented encryption-at-rest or field-level protection exists for sensitive scan data. | Backups are encrypted; database/field-level protection remains open |
| SEC-020 | Medium | Username enumeration contacts hundreds of platforms, which creates privacy, abuse, rate-limit, ToS, and vendor/supply-chain exposure. | Default fan-out is deterministically capped at 150 providers (maximum two calls each) and exposed via capabilities; governance/policy remains open |
| SEC-021 | Low | Error classification used string matching. | Fixed with typed internal/public startup and scope errors |
| SEC-022 | Low | The frontend lacked several responsive accessibility controls. | Labels, live regions, focus, touch targets, reduced motion, mobile layouts, history, and cancellation are fixed; automated browser regression remains open |

## STRIDE threat model

| Category | Primary scenario | Existing control | Required next control |
|---|---|---|---|
| Spoofing | Stolen/shared API key impersonates every operator | 64-character key, constant-time compare | Cloudflare Access/OIDC, MFA, per-user sessions |
| Tampering | Compromised app modifies scanner findings/schema | Parameterized SQL, least-privilege DB role, encrypted backups | Stronger DB separation and independently protected audit sink |
| Repudiation | Shared credential cannot prove which human launched a scan | Request IDs and credential-labelled audit events | Identity-bound Access/OIDC audit events |
| Information disclosure | API key/DB/backup compromise exposes targets, emails, usernames, and breach associations | Auth, CSP, loopback bind, retention | Access, encryption, ownership isolation, export controls |
| Denial of service | Provider amplification, high fan-out, result explosion | Streaming/body limits, cancellation, semaphore, cgroups | Per-identity quotas and alerts |
| Elevation of privilege | Plugin/supply-chain compromise uses outbound network as a pivot | Non-root/cap-drop/read-only, DB least privilege | Controlled egress, seccomp/AppArmor |

### Top three risks by likelihood × impact

1. **Spoofing/repudiation — Medium × High:** one bearer key still represents every
   human operator because Cloudflare Access/OIDC is absent.
2. **Elevation/pivot — Medium × High:** application egress is not yet constrained
   at the network layer if a plugin or dependency is compromised.
3. **Recovery failure — Medium × High:** verified off-host ciphertext exists, but
   a VPS loss can still remove the only age identity/crypt configuration if
   independent recovery-secret custody is not completed. The shared Drive OAuth
   client also remains vulnerable to intermittent API throttling.

## Blast radius and FAIR inputs

Worst case: an attacker with application control can read/alter every retained
scanner target, email, username, breach association, and finding and use the
application's outbound network. The target allowlist prevents arbitrary scan
destinations through the normal API, and the DB role no longer grants cluster
administration. The current database has zero scan/finding records, but future
affected-record count remains unbounded by tenancy or per-identity quota.

A defensible annualized loss expectancy cannot be stated without business data.
Use `ALE = single-loss expectancy × annual rate of occurrence` with at least:
incident response hours, VPS downtime cost, legal counsel/DPO cost, notification
cost per data subject, contractual/vendor penalties, and expected event rate.
Inventing a currency value now would create false precision; this missing input
is itself a governance gap.

## Detection and response

- **Current MTTD:** still manual/unbounded; correlated logs, audit events, and
  counters now exist, but no alert receiver evaluates them.
- **Target MTTD:** under 15 minutes for auth attacks, abnormal scan fan-out,
  memory pressure, egress to private ranges, 5xx spikes, or DB role changes.
- **Required signals:** invalid-auth rate, scans/user/IP, plugin requests and
  bytes, task timeout/abort count, RSS/CPU, findings/scan, DB errors, role DDL,
  Cloudflare Access denials, and unexpected egress destinations.
- **Runbook:** `docs/INCIDENT_RESPONSE.md`.
- **Tabletop:** not yet performed; required before green status.

## Regulatory and vendor scope

Emails, usernames, IP addresses, breach associations, and activity logs can be
personal data. GDPR may therefore apply. Article 33 establishes a 72-hour
supervisory-authority notification window where applicable; legal/DPO review is
required for the actual role, lawful basis, and risk assessment.

External parties include Cloudflare, XposedOrNot, ipwho.is, crt.sh, GitHub,
Docker Hub, crates.io/RustSec, and hundreds of username-profile sites. No current
subprocessor inventory, DPA/status review, retention mapping, or transfer review
was found.

## Ship gates

Completed gates: advisory-free image, dedicated DB role, fail-closed target
allowlist, encrypted scheduled local/off-host backups plus cloud-download restore
drill, container cgroup limits,
consolidated proxy headers, private indexing policy, and request/audit correlation.

Open gates before a GREEN verdict:

- enable Cloudflare Access with MFA/allow policy for the entire hostname;
- establish independent age/crypt/account recovery-secret custody and a
  scanner-owned Drive OAuth profile; off-host copying and restore are verified;
- enforce/monitor controlled application egress;
- configure security alerts with an on-call receiver and complete a tabletop;
- replace the shared credential with human identity/RBAC and complete privacy/vendor governance.

## References

- OWASP SSRF Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
- Cloudflare Access applications:
  <https://developers.cloudflare.com/cloudflare-one/access-controls/applications/>
- Cloudflare Tunnel origin parameters:
  <https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/origin-parameters/>
- GDPR Article 33:
  <https://eur-lex.europa.eu/eli/reg/2016/679/oj>

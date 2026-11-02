# Security Audit — Autorecon Agent

**Date:** 2026-11-01  
**Scope:** Rust/Axum application, frontend, PostgreSQL schema, Docker Compose,
CI, live Nginx/Cloudflare path, and production runtime posture.  
**Method:** source review, STRIDE threat model, configuration inspection,
dependency advisory scan, shell linting, HTTP header checks, container/runtime
inspection, and non-destructive database privilege checks.

## Executive verdict

**Verdict: RED — mitigate P0 items before treating the service as production-safe.**

The application already had useful controls: SSRF validation of all resolved
addresses, redirect blocking in target-facing HTTP plugins, a loopback-only
application port, request/body/concurrency limits, container read-only mode,
non-root execution, parameterized SQL, a strict application CSP, retention,
and rotated 64-character secrets stored in a mode `0600` untracked `.env`.

The audit nevertheless found four immediate risks: the live application uses a
PostgreSQL cluster superuser; network responses and detached plugin tasks could
exhaust the VPS; the deployed dependency graph contains current advisories; and
the administrative scanner is publicly reachable up to a shared bearer-key
form without Cloudflare Access. The first three have repository fixes, but they
are not closed until the new image and database role are deployed and verified.

## Production facts observed

- `recon_app` and `recon_db` are healthy and published only on loopback.
- Nginx and `cloudflared` are active; public traffic reaches
  `scanner.micutu.com` through Cloudflare Tunnel and Nginx.
- UFW defaults to deny inbound and does not allow public TCP 80/443; the public
  route therefore depends on the tunnel.
- The scanner vhost itself has no origin-guard condition. The firewall currently
  provides the boundary, but the vhost lacks defense in depth.
- Cloudflare Access is not active for the scanner hostname: an anonymous request
  receives the dashboard rather than an Access challenge.
- Application and Nginx emit duplicate, conflicting CSP, frame, referrer, and
  permissions headers. Browsers generally enforce the intersection, but this is
  brittle and difficult to reason about.
- The shared `robots.txt` allows indexing and advertises an unrelated sitemap.
- The database currently contains zero scans/findings, which lowers migration
  risk but does not lower the architectural risk.

## Findings

| ID | Severity | Finding | Status |
|---|---:|---|---|
| SEC-001 | Critical | Live application DB login is `SUPERUSER`, `CREATEDB`, `CREATEROLE`, and `BYPASSRLS`. Any DB-client compromise has cluster-wide blast radius. | Fix prepared in `a02bedb`; deploy pending |
| SEC-002 | High | Lockfile contained 12 current RustSec vulnerabilities, including high-severity QUIC memory/panic issues, plus yanked crates. | Fixed in `aaba772`; deploy pending |
| SEC-003 | High | Global timeout dropped plain `JoinHandle`s, detaching plugins. Work continued after the scan slot was released, defeating concurrency and timeout controls. | Fixed in `d34eac4`; deploy pending |
| SEC-004 | High | Username probes and third-party JSON parsing buffered entire responses before checking size; up to 50 username requests ran concurrently. | Fixed in `d34eac4`; deploy pending |
| SEC-005 | High | One static bearer key protects all users and all scans; no identity, MFA, role, revocation scope, session expiry, or per-user ownership exists. | Open; Cloudflare Access is the immediate compensating control |
| SEC-006 | High | A valid key could actively scan arbitrary public targets (ports and sensitive paths). | Fixed and deployed 2026-11-02: startup is fail-closed, a typed allowlist is enforced before DNS/DB/workers, and wildcard-all requires an explicit unrestricted mode |
| SEC-007 | High | Emails/usernames/targets were logged in clear and sent to multiple external providers/sites. Disclosure, lawful basis, vendor review, and data-subject workflow are absent. | Cleartext target logging fixed in `66995b7`; governance remains open |
| SEC-008 | High | No scanner-specific scheduled backup, off-host copy, encryption policy, restore test, or RPO/RTO evidence was found. | Open |
| SEC-009 | High | Application egress is unrestricted. App-level SSRF checks are strong, but plugin/supply-chain compromise can still reach networks available to the container. | DB network isolation prepared; controlled egress proxy/firewall remains open |
| SEC-010 | High | There is no audit log linking a human identity to scan creation, result access, export, cancellation, or deletion. Repudiation is unavoidable with a shared key. | Open |
| SEC-011 | Medium | Application and proxy security headers conflict; Nginx globally permits inline/external analytics while the application CSP rejects them. | Open |
| SEC-012 | Medium | Logs exist, but there are no detection rules, alerts, on-call target, request IDs, security metrics, or tested incident workflow. | Runbook added; detection remains open |
| SEC-013 | Medium | Base images and GitHub Actions use mutable tags rather than digests/commit SHAs; no image CVE scan, SBOM attestation, signature, or provenance gate exists. | Open |
| SEC-014 | Medium | CI lacks real-PostgreSQL integration tests, browser/XSS tests, coverage threshold, container scanning, secret scanning, and dependency-policy configuration. | Open |
| SEC-015 | Medium | HTTPS target requests connected to an IP URL and only changed `Host`, breaking TLS SNI and producing inaccurate virtual-host results. | Fixed in `d34eac4`; deploy pending |
| SEC-016 | Medium | Certificate Transparency filtering accepted suffix collisions such as `notexample.com` for `example.com` and had no result cap. | Fixed in `d34eac4`; deploy pending |
| SEC-017 | Low | Public health/readiness disclosed the package version and DB readiness. | Version removed in `66995b7`; readiness exposure remains |
| SEC-018 | Medium | Retention can be disabled indefinitely; there is no per-record deletion, legal hold, or separate short retention for personal data/security logs. | Open |
| SEC-019 | Medium | No documented encryption-at-rest or field-level protection exists for emails, usernames, breach associations, exports, or backups. | Open |
| SEC-020 | Medium | Username enumeration contacts hundreds of platforms, which creates privacy, abuse, rate-limit, ToS, and vendor/supply-chain exposure. | Fan-out reduced/bounded; policy remains open |
| SEC-021 | Low | Error classification uses string matching; a future error containing a public keyword could be returned verbatim. | Open; replace with typed errors |
| SEC-022 | Low | The frontend is responsive at basic breakpoints, but lacks form labels, live-region announcements, reduced-motion support, robust focus styles, and browser regression tests. | Open |

## STRIDE threat model

| Category | Primary scenario | Existing control | Required next control |
|---|---|---|---|
| Spoofing | Stolen/shared API key impersonates every operator | 64-character key, constant-time compare | Cloudflare Access/OIDC, MFA, per-user sessions |
| Tampering | Compromised app modifies all findings/schema through DB superuser | Parameterized SQL | Dedicated non-superuser role, audit trail, backups |
| Repudiation | No way to prove who launched a scan | Container access logs only | Identity-bound immutable audit events |
| Information disclosure | API key/DB/backup compromise exposes targets, emails, usernames, and breach associations | Auth, CSP, loopback bind, retention | Access, encryption, ownership isolation, export controls |
| Denial of service | Oversized responses, detached tasks, high fan-out, result explosion | Timeouts and scan semaphore | Structured cancellation, streaming limits, quotas, cgroups, alerts |
| Elevation of privilege | App DB compromise becomes cluster admin; egress becomes a VPS pivot | Container non-root/cap-drop | DB least privilege, egress policy, seccomp/AppArmor |

### Top three risks by likelihood × impact

1. **DoS — High × High:** authenticated or provider-driven response amplification
   can exhaust memory/network and affect other workloads on the shared VPS.
2. **Elevation of privilege — Medium × Critical:** app-to-DB compromise currently
   reaches a cluster superuser.
3. **Spoofing/repudiation — Medium × High:** one bearer key represents every
   operator and produces no attributable audit trail.

## Blast radius and FAIR inputs

Worst case: an attacker with application/DB control can read every retained
target, email, username, breach association, and finding; alter/delete the
scanner database; use the scanner for unauthorized active reconnaissance; and,
while the superuser remains live, administer the PostgreSQL cluster. The current
database has zero scan records, but future affected-record count is unbounded by
tenancy or quota.

A defensible annualized loss expectancy cannot be stated without business data.
Use `ALE = single-loss expectancy × annual rate of occurrence` with at least:
incident response hours, VPS downtime cost, legal counsel/DPO cost, notification
cost per data subject, contractual/vendor penalties, and expected event rate.
Inventing a currency value now would create false precision; this missing input
is itself a governance gap.

## Detection and response

- **Current MTTD:** effectively manual/unbounded; logs are not alerts.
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

Do not call the system hardened until all P0 gates pass:

- deploy advisory-free image and verify the running binary/image;
- move the app to a dedicated non-superuser DB role and verify flags/ownership;
- enable Cloudflare Access (MFA/allow policy) for the entire hostname;
- establish target authorization/passive-only policy;
- create encrypted backup, off-host copy, and perform a restore test;
- add memory/CPU/PID limits and egress monitoring/blocking for private ranges;
- consolidate Nginx/application headers and make scanner indexing impossible;
- configure security alerts and complete one incident tabletop.

## References

- OWASP SSRF Prevention Cheat Sheet:
  <https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html>
- Cloudflare Access applications:
  <https://developers.cloudflare.com/cloudflare-one/access-controls/applications/>
- Cloudflare Tunnel origin parameters:
  <https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/origin-parameters/>
- GDPR Article 33:
  <https://eur-lex.europa.eu/eli/reg/2016/679/oj>

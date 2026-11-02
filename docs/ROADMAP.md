# Product, Security, UX, Performance, and SEO Roadmap

This roadmap prioritizes risk reduction before expanding scanner capability.
Every phase must have tests, rollback notes, and one focused commit per logical
change. Production deployment is a separate, explicitly verified step.

## P0 — Production safety

- Deploy the advisory-free lockfile and rebuild from clean base images.
- Complete DB role split; rotate app credential; verify no admin flags.
- Enable Cloudflare Access on the whole scanner hostname with MFA and a default
  deny policy; use service tokens for automation.
- Add proof-of-authorization modes: organization allowlist, DNS TXT challenge,
  or signed approval record. Default to passive plugins until approved.
- Extend the shipped hard concurrency, duration, finding, response-body, port,
  and username-provider fan-out budgets with aggregate request/byte accounting.
- Add cgroup limits (`memory`, `CPU`, `PIDs`) and alert before OOM.
- Enforce egress deny rules for loopback, RFC1918, link-local, metadata, CGNAT,
  Docker bridges, VPS public IPs, and internal DNS; allow required providers.
- Complete independent recovery-secret custody and an owner-managed Drive OAuth
  profile for the deployed encrypted local/off-host backups. Add quarterly
  replacement-VPS recovery drills and measure RTO; upload/download checks and
  a cloud-download database restore are already verified.
- Consolidate Nginx headers, add scanner-specific origin guard and rate limits,
  disable analytics on the admin surface, and return a scanner-specific
  `robots.txt` plus `X-Robots-Tag`.
- Add Prometheus/OpenTelemetry metrics, alert rules, request/scan correlation IDs,
  and perform the incident-response tabletop.

## P1 — Identity, authorization, privacy

- Replace the browser bearer key with Cloudflare Access JWT/OIDC validation.
- Add users, organizations, RBAC (`viewer`, `operator`, `admin`, `auditor`), MFA
  requirement, session expiry, revocation, and service accounts.
- Scope every scan/result to an organization and owner; prevent IDOR by design.
- Add append-only audit events for login, scan, view, export, cancel, delete,
  policy changes, key rotation, and admin actions.
- Add scan modes: passive, standard, active; active mode requires explicit scope
  and approval. Display legal authorization context in every scan.
- Add per-user/org/IP quotas and queue fairness; return `Retry-After`.
- Encrypt sensitive columns/exports; hash normalized emails when raw value is not
  required; separate short security-log retention from scan retention.
- Extend the shipped guarded per-scan deletion and scheduled retention with
  export workflows, legal hold, and data-subject request support.
- Publish privacy notice, acceptable-use policy, vendor/subprocessor list, and
  retention schedule; complete DPIA/legitimate-interest review where applicable.
- Replace string-matched errors with typed internal/public error enums.

## P2 — Core product features

- Extend the shipped cursor-paginated scan history/reopen/cancel/guarded-delete
  workflow with search, tags, notes, and ownership.
- Real progress by plugin, elapsed time, ETA range, cancel/retry, and partial
  failure state instead of the current synthetic progress animation.
- Plugin selection and policy profiles; per-plugin timeouts and budgets.
- Deduplication, normalized assets, evidence timestamps, confidence, remediation,
  references, false-positive status, and analyst comments.
- Diff scans over time: new/resolved/changed findings and asset drift.
- Scheduled scans with maintenance windows, concurrency policy, and notifications.
- Exports: JSON, CSV, SARIF, Markdown, and signed PDF executive report.
- Webhooks/email/Matrix/Slack notifications with signed delivery and retries.
- OpenAPI 3 specification, versioned API, SDK examples, idempotency keys, and
  cursor-based result pagination.
- WebSocket or Server-Sent Events for live progress with polling fallback.

## P2 — Recon plugins, passive first

- TLS certificate/chain/protocol/cipher audit and expiry alerts.
- DNSSEC, CAA, NS health, dangling records, SPF, DKIM, DMARC, MTA-STS, and TLS-RPT.
- `security.txt`, sitemap, well-known endpoints, cookie flags, CORS, CSP quality,
  HTTP methods, cache policy, compression, and redirect-chain audit.
- RDAP/ASN/netblock enrichment with caching and provider quotas.
- Certificate Transparency incremental cache and wildcard-aware enumeration.
- Safe subdomain takeover heuristics with confidence/evidence, never auto-claim.
- Technology fingerprint confidence and version evidence; CVE correlation only
  when a version is reliable, with clear false-positive warnings.
- Optional screenshot service in a disposable sandbox with network policy.
- Secrets exposure checks that store only proof/fingerprint, never secret bodies.
- IPv6 targets, IDN normalization, public-suffix validation, and multi-IP scans
  with rebinding-safe connection pinning.

## P2 — Dashboard redesign and mobile quality

- Responsive application shell tested at 320, 360, 390, 768, 1024, and desktop.
- Mobile-first scan form, sticky actions, collapsible finding details, virtualized
  long lists, safe-area support, and touch targets of at least 44×44 px.
- Semantic labels, field help/errors, ARIA live regions, keyboard navigation,
  skip link, visible focus, contrast checks, and screen-reader testing.
- `prefers-reduced-motion`, high-contrast mode, dark/light themes, and no layout
  shifts. Maintain a strict CSP without inline script/style.
- Risk summary by severity and asset, filters/search/sort, saved views, command
  palette, copy buttons, toast feedback, skeletons, and empty/error states.
- English/Romanian i18n with locale-safe dates and accessible terminology.
- Browser unit/E2E tests for XSS payloads, URLs, auth expiry, polling, filters,
  mobile layouts, and keyboard flows.

## P3 — Performance and reliability

- Reuse bounded HTTP clients; cache the parsed Sherlock dataset and provider DNS.
- Batch finding inserts with transactions/COPY and apply backpressure metrics.
- Replace fixed 1,000-row retrieval with indexed cursor pagination.
- Add provider-specific circuit breakers, exponential backoff with jitter, and
  explicit retry policies that never retry active target requests blindly.
- Queue scans durably in PostgreSQL/Redis so deploys can resume/cancel safely.
- Split API and workers; isolate active scanners from the dashboard/control plane.
- Static asset fingerprints, immutable caching, Brotli/gzip, ETags, and a small
  performance budget. Track p50/p95/p99 API and scan/plugin latency.
- Load/soak/failure tests, chaos tests for provider/DB outage, and SLO/error budget.

## P3 — Supply chain and delivery

- Upgrade Rust toolchain on a scheduled cadence and test MSRV explicitly.
- Add `deny.toml` for licenses/sources/bans/advisories and remove stale ignores.
- Pin GitHub Actions to commit SHAs and container images to reviewed digests.
- Add secret scanning, SAST, dependency review, container CVE scan, Dockerfile
  lint, SBOM (SPDX/CycloneDX), provenance, and keyless image signing.
- Add PostgreSQL-backed integration tests, coverage trend/threshold, migration
  up/down tests, and a staging smoke test.
- Build once, promote the same signed image, canary it, health-check it, and keep
  an automated rollback command/runbook.

## SEO strategy

The scanner and all findings must remain `noindex`, behind Access, and absent
from public sitemaps. SEO belongs on a separate public marketing/documentation
surface with no shared authenticated routes or sensitive runtime data.

For that public surface:

- unique title/description, canonical URL, Open Graph/Twitter metadata, favicon,
  manifest, correct language/hreflang, and structured data appropriate to the
  content (`SoftwareApplication` only when claims are accurate);
- useful landing, feature, security, privacy, acceptable-use, documentation, and
  changelog pages with crawlable server-rendered content;
- dedicated `robots.txt` and XML sitemap with accurate `lastmod`;
- semantic heading/link structure and accessible content;
- Core Web Vitals budgets (LCP, INP, CLS), optimized local images/fonts, minimal
  JavaScript, compression, cache policy, and monitored 404/redirect behavior;
- Search Console/Bing verification and privacy-reviewed first-party analytics.

Never place scan targets, finding pages, API endpoints, auth pages, or UUIDs in
metadata, analytics payloads, sitemaps, canonical URLs, or public logs.

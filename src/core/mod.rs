use crate::models::{Finding, PluginProgress, PluginRunStatus, ScanProgress};
use crate::plugins::{TargetType, get_all_plugins};
use crate::sqlx::PgPool;
use futures::StreamExt;
use ipnet::IpNet;
use regex::Regex;
use reqwest::{Client, redirect::Policy};
use serde::de::DeserializeOwned;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    Arc, LazyLock, Mutex as StdMutex,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, instrument, warn};
use uuid::Uuid;

#[derive(Debug)]
pub enum StartScanError {
    InvalidTarget(String),
    OutOfScope,
    Capacity,
    Internal(anyhow::Error),
}

impl std::fmt::Display for StartScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTarget(message) => formatter.write_str(message),
            Self::OutOfScope => {
                formatter.write_str("Target is outside the configured authorized scope.")
            }
            Self::Capacity => {
                formatter.write_str("Too many scans are already running. Try again later.")
            }
            Self::Internal(_) => formatter.write_str("Internal scan startup failure."),
        }
    }
}

impl std::error::Error for StartScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Internal(source) => Some(source.as_ref()),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum CancelScanError {
    NotFound,
    NotRunning,
    Internal(anyhow::Error),
}

impl std::fmt::Display for CancelScanError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => formatter.write_str("Scan not found."),
            Self::NotRunning => formatter.write_str("Only running scans can be cancelled."),
            Self::Internal(_) => formatter.write_str("Internal scan cancellation failure."),
        }
    }
}

impl std::error::Error for CancelScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Internal(source) => Some(source.as_ref()),
            _ => None,
        }
    }
}

/// Maximum response body size plugins are allowed to read (5 MB)
pub const MAX_BODY_SIZE: usize = 5 * 1024 * 1024;

const DEFAULT_SCAN_TIMEOUT_SECS: u64 = 300;
const MIN_SCAN_TIMEOUT_SECS: u64 = 30;
const MAX_SCAN_TIMEOUT_SECS: u64 = 900;
const SCAN_TIMEOUT_SECS_ENV: &str = "SCAN_TIMEOUT_SECS";
const DEFAULT_MAX_FINDINGS_PER_SCAN: usize = 2_500;
const MAX_ALLOWED_FINDINGS_PER_SCAN: usize = 10_000;
const MAX_FINDINGS_PER_SCAN_ENV: &str = "MAX_FINDINGS_PER_SCAN";
const DEFAULT_MAX_USERNAME_SITES: usize = 150;
const MAX_ALLOWED_USERNAME_SITES: usize = 500;
const MAX_USERNAME_SITES_ENV: &str = "MAX_USERNAME_SITES";
/// Maximum time allowed for SSRF DNS resolution before the target is rejected.
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_MAX_CONCURRENT_SCANS: usize = 3;
const MAX_ALLOWED_CONCURRENT_SCANS: usize = 64;
const MAX_CONCURRENT_SCANS_ENV: &str = "MAX_CONCURRENT_SCANS";

const DEFAULT_SCAN_RETENTION_DAYS: u64 = 90;
const MAX_SCAN_RETENTION_DAYS: u64 = 3650;
const SCAN_RETENTION_DAYS_ENV: &str = "SCAN_RETENTION_DAYS";
const AUDIT_RETENTION_DAYS_ENV: &str = "AUDIT_RETENTION_DAYS";
const DEFAULT_AUDIT_RETENTION_DAYS: u64 = 365;
const SCAN_SCOPE_MODE_ENV: &str = "SCAN_SCOPE_MODE";
const SCAN_ALLOWED_TARGETS_ENV: &str = "SCAN_ALLOWED_TARGETS";
const MAX_SCOPE_RULES: usize = 256;
const MAX_SCOPE_CONFIG_LENGTH: usize = 16 * 1024;
/// How often the background retention task sweeps for expired scans.
const RETENTION_SWEEP_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// Maximum number of recently finished scan progress snapshots kept in memory.
const MAX_RECENT_PROGRESS_ENTRIES: usize = 64;

#[derive(Clone, Copy, Debug)]
pub struct ScanLimits {
    pub timeout: Duration,
    pub max_findings: usize,
    pub max_username_sites: usize,
}

#[derive(Debug)]
pub(crate) struct ScanProgressTracker {
    started_at: Instant,
    finished_at: Option<Instant>,
    plugins: Vec<PluginProgress>,
    plugin_index: HashMap<String, usize>,
}

impl ScanProgressTracker {
    pub(crate) fn new(plugin_names: &[&str]) -> Self {
        let mut plugins = Vec::with_capacity(plugin_names.len());
        let mut plugin_index = HashMap::with_capacity(plugin_names.len());
        for (idx, name) in plugin_names.iter().enumerate() {
            plugin_index.insert((*name).to_string(), idx);
            plugins.push(PluginProgress {
                name: (*name).to_string(),
                status: PluginRunStatus::Running,
                findings_count: 0,
                elapsed_ms: None,
            });
        }
        Self {
            started_at: Instant::now(),
            finished_at: None,
            plugins,
            plugin_index,
        }
    }

    fn record_finding(&mut self, plugin_name: &str) {
        if let Some(&idx) = self.plugin_index.get(plugin_name) {
            self.plugins[idx].findings_count += 1;
        }
    }

    fn mark_plugin_finished(&mut self, plugin_name: &str, succeeded: bool, elapsed: Duration) {
        if let Some(&idx) = self.plugin_index.get(plugin_name)
            && self.plugins[idx].status == PluginRunStatus::Running
        {
            self.plugins[idx].status = if succeeded {
                PluginRunStatus::Completed
            } else {
                PluginRunStatus::Failed
            };
            self.plugins[idx].elapsed_ms =
                Some(elapsed.as_millis().min(u128::from(u64::MAX)) as u64);
        }
    }

    fn mark_remaining(&mut self, status: PluginRunStatus) {
        let now = Instant::now();
        let elapsed_ms = now
            .saturating_duration_since(self.started_at)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        for plugin in &mut self.plugins {
            if plugin.status == PluginRunStatus::Running {
                plugin.status = status;
                plugin.elapsed_ms.get_or_insert(elapsed_ms);
            }
        }
        self.finished_at.get_or_insert(now);
    }

    fn finish(&mut self) {
        self.finished_at.get_or_insert_with(Instant::now);
    }

    pub(crate) fn snapshot(&self) -> ScanProgress {
        let total_plugins = self.plugins.len();
        let mut completed_plugins = 0usize;
        let mut running_plugins = 0usize;
        let mut failed_plugins = 0usize;
        let mut finished_plugins = 0usize;

        for plugin in &self.plugins {
            match plugin.status {
                PluginRunStatus::Running => running_plugins += 1,
                PluginRunStatus::Completed => {
                    completed_plugins += 1;
                    finished_plugins += 1;
                }
                PluginRunStatus::Failed => {
                    failed_plugins += 1;
                    finished_plugins += 1;
                }
                PluginRunStatus::Cancelled => {
                    finished_plugins += 1;
                }
            }
        }

        let percent = (finished_plugins * 100)
            .checked_div(total_plugins)
            .unwrap_or(100) as u8;

        let elapsed_seconds = self
            .finished_at
            .unwrap_or_else(Instant::now)
            .saturating_duration_since(self.started_at)
            .as_secs();

        ScanProgress {
            total_plugins,
            finished_plugins,
            completed_plugins,
            running_plugins,
            failed_plugins,
            percent,
            elapsed_seconds,
            plugins: self.plugins.clone(),
        }
    }
}

struct ActiveScan {
    cancellation: CancellationToken,
    progress: Arc<StdMutex<ScanProgressTracker>>,
}

pub struct Engine {
    pool: PgPool,
    scan_slots: Arc<Semaphore>,
    scan_scope: ScanScope,
    active_scans: Arc<Mutex<HashMap<Uuid, ActiveScan>>>,
    recent_progress: Arc<StdMutex<VecDeque<(Uuid, ScanProgress)>>>,
    scan_limits: ScanLimits,
    budget_exhaustions: Arc<AtomicU64>,
}

impl Engine {
    pub fn new(pool: PgPool, scan_scope: ScanScope) -> Self {
        let max_concurrent_scans = configured_max_concurrent_scans()
            .expect("MAX_CONCURRENT_SCANS must be validated before router startup");
        let scan_limits =
            configured_scan_limits().expect("scan limits must be validated before router startup");

        Self {
            pool,
            scan_slots: Arc::new(Semaphore::new(max_concurrent_scans)),
            scan_scope,
            active_scans: Arc::new(Mutex::new(HashMap::new())),
            recent_progress: Arc::new(StdMutex::new(VecDeque::new())),
            scan_limits,
            budget_exhaustions: Arc::new(AtomicU64::new(0)),
        }
    }

    #[instrument(skip_all)]
    pub async fn start_scan(&self, target: String) -> Result<Uuid, StartScanError> {
        // Step 1: Validate input format
        let target = target.trim().to_string();
        validate_target(&target)
            .map_err(|error| StartScanError::InvalidTarget(error.to_string()))?;

        // Authorization is checked before capacity, DNS, database writes, or
        // network work. An allowlist rule never bypasses the SSRF controls below.
        if !self.scan_scope.allows(&target) {
            return Err(StartScanError::OutOfScope);
        }

        let permit = self
            .scan_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| StartScanError::Capacity)?;

        // Step 2: SSRF protection — resolve DNS and validate the resolved IP
        let resolved_ip = is_safe_target(&target)
            .await
            .map_err(|error| StartScanError::InvalidTarget(error.to_string()))?;

        let scan_id = Uuid::new_v4();

        // Step 3: Create Scan record
        crate::sqlx::query(
            r#"
            INSERT INTO scans (id, target, status, created_at)
            VALUES ($1, $2, $3, $4)
            "#,
        )
        .bind(scan_id)
        .bind(&target)
        .bind("running")
        .bind(OffsetDateTime::now_utc())
        .execute(&self.pool)
        .await
        .map_err(|error| StartScanError::Internal(error.into()))?;

        info!(scan_id = %scan_id, "Started scan");

        let target_type = classify_target(&target);
        let plugins: Vec<_> = get_all_plugins(self.scan_limits.max_username_sites)
            .into_iter()
            .filter(|plugin| plugin.supports_target(target_type))
            .collect();
        let plugin_names: Vec<&str> = plugins.iter().map(|plugin| plugin.name()).collect();
        let progress = Arc::new(StdMutex::new(ScanProgressTracker::new(&plugin_names)));

        // Step 4: Register cancellation and live progress before spawning the worker.
        let cancellation = CancellationToken::new();
        self.active_scans.lock().await.insert(
            scan_id,
            ActiveScan {
                cancellation: cancellation.clone(),
                progress: progress.clone(),
            },
        );

        // Step 5: Spawn worker with global timeout
        let pool_clone = self.pool.clone();
        let active_scans = self.active_scans.clone();
        let recent_progress = self.recent_progress.clone();
        let scan_limits = self.scan_limits;
        let budget_exhaustions = self.budget_exhaustions.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let outcome = tokio::select! {
                biased;
                () = cancellation.cancelled() => ScanWorkerOutcome::Cancelled,
                result = tokio::time::timeout(
                    scan_limits.timeout,
                    Self::run_plugins(
                        scan_id,
                        target,
                        resolved_ip,
                        pool_clone.clone(),
                        scan_limits,
                        budget_exhaustions.clone(),
                        plugins,
                        progress.clone(),
                    ),
                ) => match result {
                    Ok(PluginRunOutcome::Completed) => ScanWorkerOutcome::Completed,
                    Ok(PluginRunOutcome::FindingBudgetExhausted) => {
                        ScanWorkerOutcome::FindingBudgetExhausted
                    }
                    Err(_) => ScanWorkerOutcome::TimedOut,
                },
            };

            if outcome == ScanWorkerOutcome::TimedOut {
                budget_exhaustions.fetch_add(1, Ordering::Relaxed);
            }

            let final_snapshot = {
                let mut tracker = progress.lock().expect("progress tracker lock");
                match outcome {
                    ScanWorkerOutcome::Completed => tracker.finish(),
                    ScanWorkerOutcome::FindingBudgetExhausted | ScanWorkerOutcome::Cancelled => {
                        tracker.mark_remaining(PluginRunStatus::Cancelled);
                    }
                    ScanWorkerOutcome::TimedOut => {
                        tracker.mark_remaining(PluginRunStatus::Failed);
                    }
                }
                tracker.snapshot()
            };
            store_recent_progress(&recent_progress, scan_id, final_snapshot);

            if let Err(source) = finish_scan(&pool_clone, scan_id, outcome).await {
                error!(error = ?source, scan_id = %scan_id, "Failed to persist scan outcome");
            }

            active_scans.lock().await.remove(&scan_id);
        });

        Ok(scan_id)
    }

    pub async fn cancel_scan(&self, scan_id: Uuid) -> Result<(), CancelScanError> {
        let result = crate::sqlx::query(
            r#"
            UPDATE scans
            SET status = 'cancelled', completed_at = $1
            WHERE id = $2 AND status = 'running'
            "#,
        )
        .bind(OffsetDateTime::now_utc())
        .bind(scan_id)
        .execute(&self.pool)
        .await
        .map_err(|error| CancelScanError::Internal(error.into()))?;

        if result.rows_affected() == 0 {
            let status =
                crate::sqlx::query_scalar::<_, String>("SELECT status FROM scans WHERE id = $1")
                    .bind(scan_id)
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(|error| CancelScanError::Internal(error.into()))?;

            return match status {
                Some(_) => Err(CancelScanError::NotRunning),
                None => Err(CancelScanError::NotFound),
            };
        }

        if let Some(active) = self.active_scans.lock().await.remove(&scan_id) {
            let snapshot = {
                let mut tracker = active.progress.lock().expect("progress tracker lock");
                tracker.mark_remaining(PluginRunStatus::Cancelled);
                tracker.snapshot()
            };
            store_recent_progress(&self.recent_progress, scan_id, snapshot);
            active.cancellation.cancel();
        }

        info!(scan_id = %scan_id, "Scan cancellation accepted");
        Ok(())
    }

    pub async fn scan_progress(&self, scan_id: Uuid) -> Option<ScanProgress> {
        if let Some(active) = self.active_scans.lock().await.get(&scan_id) {
            return active
                .progress
                .lock()
                .ok()
                .map(|tracker| tracker.snapshot());
        }

        self.recent_progress.lock().ok().and_then(|entries| {
            entries
                .iter()
                .rev()
                .find(|(id, _)| *id == scan_id)
                .map(|(_, progress)| progress.clone())
        })
    }

    pub fn forget_scan_progress(&self, scan_id: Uuid) {
        if let Ok(mut entries) = self.recent_progress.lock() {
            entries.retain(|(id, _)| *id != scan_id);
        }
    }

    pub async fn active_scan_count(&self) -> usize {
        self.active_scans.lock().await.len()
    }

    pub fn scan_limits(&self) -> ScanLimits {
        self.scan_limits
    }

    pub fn budget_exhaustions(&self) -> u64 {
        self.budget_exhaustions.load(Ordering::Relaxed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_plugins(
        scan_id: Uuid,
        target: String,
        resolved_ip: Option<IpAddr>,
        pool: PgPool,
        scan_limits: ScanLimits,
        budget_exhaustions: Arc<AtomicU64>,
        plugins: Vec<Box<dyn crate::plugins::Plugin>>,
        progress: Arc<StdMutex<ScanProgressTracker>>,
    ) -> PluginRunOutcome {
        let (tx, mut rx) = mpsc::channel::<Finding>(100);

        let target_type = classify_target(&target);

        info!(scan_id = %scan_id, target_type = ?target_type, "Target classified");

        let target_arc = Arc::new(target);

        // JoinSet provides structured cancellation: dropping `run_plugins` when
        // the global timeout fires aborts every still-running plugin task. Plain
        // JoinHandles would detach here and continue consuming network/CPU after
        // the scan slot had already been released.
        let mut plugin_tasks = JoinSet::new();
        for plugin in plugins {
            let tx_clone = tx.clone();
            let target_clone = target_arc.clone();
            let scan_id_clone = scan_id;
            let ip_clone = resolved_ip;
            let progress_clone = progress.clone();
            let plugin_name = plugin.name();

            plugin_tasks.spawn(async move {
                let plugin_started = Instant::now();
                let succeeded = match plugin
                    .run(
                        scan_id_clone,
                        &target_clone,
                        ip_clone,
                        target_type,
                        tx_clone,
                    )
                    .await
                {
                    Ok(()) => true,
                    Err(e) => {
                        error!(plugin = plugin_name, "Plugin failed: {}", e);
                        false
                    }
                };
                if let Ok(mut tracker) = progress_clone.lock() {
                    tracker.mark_plugin_finished(plugin_name, succeeded, plugin_started.elapsed());
                }
            });
        }

        // Drop original tx so receiver will close when all clones are dropped
        drop(tx);

        // Process findings
        let mut finding_budget = FindingBudget::new(scan_limits.max_findings);
        while let Some(finding) = rx.recv().await {
            if !finding_budget.try_consume() {
                budget_exhaustions.fetch_add(1, Ordering::Relaxed);
                warn!(
                    scan_id = %scan_id,
                    max_findings = scan_limits.max_findings,
                    "Finding budget exhausted; aborting remaining plugin work"
                );
                plugin_tasks.abort_all();
                while plugin_tasks.join_next().await.is_some() {}
                if let Ok(mut tracker) = progress.lock() {
                    tracker.mark_remaining(PluginRunStatus::Cancelled);
                }
                return PluginRunOutcome::FindingBudgetExhausted;
            }

            if let Ok(mut tracker) = progress.lock() {
                tracker.record_finding(&finding.plugin_name);
            }

            let res = crate::sqlx::query(
                r#"
                INSERT INTO findings (id, scan_id, plugin_name, finding_type, data, severity, created_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
            )
            .bind(finding.id)
            .bind(finding.scan_id)
            .bind(&finding.plugin_name)
            .bind(&finding.finding_type)
            .bind(&finding.data)
            .bind(format!("{:?}", finding.severity).to_lowercase())
            .bind(finding.created_at)
            .execute(&pool)
            .await;

            if let Err(e) = res {
                error!("Failed to save finding: {}", e);
            }
        }

        // Tasks have released their senders before the receiver closes. Join
        // them to surface panics while retaining JoinSet's abort-on-drop safety.
        while let Some(result) = plugin_tasks.join_next().await {
            if let Err(e) = result {
                error!("Plugin task failed to join: {}", e);
            }
        }

        PluginRunOutcome::Completed
    }
}

fn store_recent_progress(
    cache: &StdMutex<VecDeque<(Uuid, ScanProgress)>>,
    scan_id: Uuid,
    progress: ScanProgress,
) {
    if let Ok(mut entries) = cache.lock() {
        entries.retain(|(id, _)| *id != scan_id);
        entries.push_back((scan_id, progress));
        while entries.len() > MAX_RECENT_PROGRESS_ENTRIES {
            entries.pop_front();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanWorkerOutcome {
    Completed,
    FindingBudgetExhausted,
    TimedOut,
    Cancelled,
}

async fn finish_scan(
    pool: &PgPool,
    scan_id: Uuid,
    outcome: ScanWorkerOutcome,
) -> anyhow::Result<()> {
    let status = match outcome {
        ScanWorkerOutcome::Completed => "completed",
        ScanWorkerOutcome::FindingBudgetExhausted => "partial",
        ScanWorkerOutcome::TimedOut => "failed",
        // The cancellation endpoint already committed the terminal status.
        ScanWorkerOutcome::Cancelled => return Ok(()),
    };

    crate::sqlx::query(
        "UPDATE scans SET status = $1, completed_at = $2 WHERE id = $3 AND status = 'running'",
    )
    .bind(status)
    .bind(OffsetDateTime::now_utc())
    .bind(scan_id)
    .execute(pool)
    .await?;
    info!(scan_id = %scan_id, status, "Scan worker finished");
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PluginRunOutcome {
    Completed,
    FindingBudgetExhausted,
}

#[derive(Debug)]
struct FindingBudget {
    limit: usize,
    consumed: usize,
}

impl FindingBudget {
    fn new(limit: usize) -> Self {
        Self { limit, consumed: 0 }
    }

    fn try_consume(&mut self) -> bool {
        if self.consumed >= self.limit {
            return false;
        }
        self.consumed += 1;
        true
    }
}

#[derive(Clone, Debug)]
pub struct ScanScope {
    mode: ScanScopeMode,
    rules: Vec<ScopeRule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanScopeMode {
    Allowlist,
    Unrestricted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ScopeRule {
    Exact(String),
    DomainSuffix(String),
    EmailDomain(String),
    IpNetwork(IpNet),
}

impl ScanScope {
    pub(crate) fn unrestricted() -> Self {
        Self {
            mode: ScanScopeMode::Unrestricted,
            rules: Vec::new(),
        }
    }

    fn allowlist(value: &str) -> anyhow::Result<Self> {
        if value.len() > MAX_SCOPE_CONFIG_LENGTH {
            anyhow::bail!(
                "{SCAN_ALLOWED_TARGETS_ENV} exceeds the {MAX_SCOPE_CONFIG_LENGTH}-byte limit."
            );
        }

        let raw_rules: Vec<_> = value.split(',').map(str::trim).collect();
        if raw_rules.is_empty() || raw_rules.iter().any(|rule| rule.is_empty()) {
            anyhow::bail!(
                "{SCAN_ALLOWED_TARGETS_ENV} must contain a non-empty comma-separated allowlist."
            );
        }
        if raw_rules.len() > MAX_SCOPE_RULES {
            anyhow::bail!(
                "{SCAN_ALLOWED_TARGETS_ENV} may contain at most {MAX_SCOPE_RULES} rules."
            );
        }

        let rules = raw_rules
            .into_iter()
            .map(parse_scope_rule)
            .collect::<anyhow::Result<Vec<_>>>()?;

        Ok(Self {
            mode: ScanScopeMode::Allowlist,
            rules,
        })
    }

    pub fn mode_name(&self) -> &'static str {
        match self.mode {
            ScanScopeMode::Allowlist => "allowlist",
            ScanScopeMode::Unrestricted => "unrestricted",
        }
    }

    pub fn is_enforced(&self) -> bool {
        self.mode == ScanScopeMode::Allowlist
    }

    fn allows(&self, target: &str) -> bool {
        if self.mode == ScanScopeMode::Unrestricted {
            return true;
        }

        let normalized = target.to_ascii_lowercase();
        let target_type = classify_target(target);

        self.rules.iter().any(|rule| match rule {
            ScopeRule::Exact(allowed) => normalized == *allowed,
            ScopeRule::DomainSuffix(suffix) => {
                target_type == TargetType::Domain
                    && normalized
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
            }
            ScopeRule::EmailDomain(domain) => {
                target_type == TargetType::Email
                    && normalized
                        .rsplit_once('@')
                        .is_some_and(|(_, target_domain)| target_domain == domain)
            }
            ScopeRule::IpNetwork(network) => normalized
                .parse::<IpAddr>()
                .is_ok_and(|address| network.contains(&address)),
        })
    }
}

fn parse_scope_rule(value: &str) -> anyhow::Result<ScopeRule> {
    let normalized = value.to_ascii_lowercase();

    if normalized == "*" || normalized == "username:*" {
        anyhow::bail!(
            "Wildcard-all scope rules are forbidden; use {SCAN_SCOPE_MODE_ENV}=unrestricted explicitly."
        );
    }

    if let Some(domain) = normalized.strip_prefix("*.") {
        validate_domain_scope_rule(domain)?;
        return Ok(ScopeRule::DomainSuffix(domain.to_string()));
    }

    if let Some(domain) = normalized.strip_prefix('@') {
        validate_domain_scope_rule(domain)?;
        return Ok(ScopeRule::EmailDomain(domain.to_string()));
    }

    if let Some(username) = normalized.strip_prefix("username:") {
        if classify_target(username) != TargetType::Username {
            anyhow::bail!("Invalid username scope rule '{value}'.");
        }
        validate_target(username)
            .map_err(|error| anyhow::anyhow!("Invalid scope rule '{value}': {error}"))?;
        return Ok(ScopeRule::Exact(username.to_string()));
    }

    if normalized.contains('/') {
        let network = normalized
            .parse::<IpNet>()
            .map_err(|_| anyhow::anyhow!("Invalid IPv4 CIDR scope rule '{value}'."))?;
        if !network.addr().is_ipv4() {
            anyhow::bail!("IPv6 scope rules are not supported yet: '{value}'.");
        }
        return Ok(ScopeRule::IpNetwork(network));
    }

    validate_target(&normalized)
        .map_err(|error| anyhow::anyhow!("Invalid scope rule '{value}': {error}"))?;
    Ok(ScopeRule::Exact(normalized))
}

fn validate_domain_scope_rule(domain: &str) -> anyhow::Result<()> {
    if classify_target(domain) != TargetType::Domain || !DOMAIN_RE.is_match(domain) {
        anyhow::bail!("Invalid domain scope rule '{domain}'.");
    }
    Ok(())
}

pub fn configured_scan_scope() -> anyhow::Result<ScanScope> {
    let mode = match std::env::var(SCAN_SCOPE_MODE_ENV) {
        Ok(value) => value.trim().to_ascii_lowercase(),
        Err(std::env::VarError::NotPresent) => "allowlist".to_string(),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("{SCAN_SCOPE_MODE_ENV} must be valid UTF-8.")
        }
    };

    match mode.as_str() {
        "allowlist" => match std::env::var(SCAN_ALLOWED_TARGETS_ENV) {
            Ok(value) => ScanScope::allowlist(&value),
            Err(std::env::VarError::NotPresent) => anyhow::bail!(
                "{SCAN_ALLOWED_TARGETS_ENV} is required when {SCAN_SCOPE_MODE_ENV}=allowlist."
            ),
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("{SCAN_ALLOWED_TARGETS_ENV} must be valid UTF-8.")
            }
        },
        "unrestricted" => Ok(ScanScope::unrestricted()),
        _ => anyhow::bail!("{SCAN_SCOPE_MODE_ENV} must be either 'allowlist' or 'unrestricted'."),
    }
}

/// Mark scans left in the `running` state by a previous process as `failed`.
///
/// Scan workers live only in memory, so a crash or redeploy while a scan is in
/// flight would otherwise leave its row stuck at `running` forever. Run this once
/// at startup, after migrations, to reconcile those orphaned rows.
pub async fn reconcile_interrupted_scans(pool: &PgPool) -> anyhow::Result<u64> {
    let result = crate::sqlx::query(
        r#"
        UPDATE scans
        SET status = 'failed', completed_at = $1
        WHERE status = 'running'
        "#,
    )
    .bind(OffsetDateTime::now_utc())
    .execute(pool)
    .await?;

    Ok(result.rows_affected())
}

/// Delete scans (and their findings, via `ON DELETE CASCADE`) older than the
/// retention window. Returns the number of scans removed.
pub async fn purge_expired_scans(pool: &PgPool, retention_days: u64) -> anyhow::Result<u64> {
    let cutoff = OffsetDateTime::now_utc() - TimeDuration::days(retention_days as i64);
    let result = crate::sqlx::query("DELETE FROM scans WHERE created_at < $1")
        .bind(cutoff)
        .execute(pool)
        .await?;

    Ok(result.rows_affected())
}

pub async fn purge_expired_audit_events(pool: &PgPool, retention_days: u64) -> anyhow::Result<u64> {
    let cutoff = OffsetDateTime::now_utc() - TimeDuration::days(retention_days as i64);
    let result = crate::sqlx::query("DELETE FROM audit_events WHERE occurred_at < $1")
        .bind(cutoff)
        .execute(pool)
        .await?;

    Ok(result.rows_affected())
}

/// Spawn a background task that periodically purges scans older than
/// `SCAN_RETENTION_DAYS`. Sweeps immediately at startup and then on a fixed
/// interval. A value of `0` disables retention entirely.
pub fn spawn_retention_task(pool: PgPool) -> anyhow::Result<()> {
    let retention_days = configured_retention_days()?;
    let audit_retention_days = configured_audit_retention_days()?;

    if retention_days == 0 {
        info!("Scan retention disabled (SCAN_RETENTION_DAYS=0)");
    } else {
        info!(retention_days, "Scan retention enabled");
    }
    info!(audit_retention_days, "Audit-event retention enabled");

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(RETENTION_SWEEP_INTERVAL);
        loop {
            // The first tick fires immediately, so the startup sweep runs here.
            ticker.tick().await;
            if retention_days > 0 {
                match purge_expired_scans(&pool, retention_days).await {
                    Ok(deleted) if deleted > 0 => {
                        info!(deleted, retention_days, "Purged expired scans");
                    }
                    Ok(_) => {}
                    Err(e) => error!("Retention purge failed: {}", e),
                }
            }
            match purge_expired_audit_events(&pool, audit_retention_days).await {
                Ok(deleted) if deleted > 0 => {
                    info!(deleted, audit_retention_days, "Purged expired audit events");
                }
                Ok(_) => {}
                Err(e) => error!("Audit retention purge failed: {}", e),
            }
        }
    });

    Ok(())
}

pub fn configured_audit_retention_days() -> anyhow::Result<u64> {
    match std::env::var(AUDIT_RETENTION_DAYS_ENV) {
        Ok(value) => parse_audit_retention_days(&value),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_AUDIT_RETENTION_DAYS),
        Err(std::env::VarError::NotUnicode(_)) => Err(anyhow::anyhow!(
            "{AUDIT_RETENTION_DAYS_ENV} must be valid UTF-8."
        )),
    }
}

fn parse_audit_retention_days(value: &str) -> anyhow::Result<u64> {
    let parsed = value.trim().parse::<u64>().map_err(|_| {
        anyhow::anyhow!(
            "{AUDIT_RETENTION_DAYS_ENV} must be an integer between 1 and {MAX_SCAN_RETENTION_DAYS}."
        )
    })?;

    if !(1..=MAX_SCAN_RETENTION_DAYS).contains(&parsed) {
        anyhow::bail!(
            "{AUDIT_RETENTION_DAYS_ENV} must be between 1 and {MAX_SCAN_RETENTION_DAYS}."
        );
    }

    Ok(parsed)
}

pub fn configured_retention_days() -> anyhow::Result<u64> {
    match std::env::var(SCAN_RETENTION_DAYS_ENV) {
        Ok(value) => parse_retention_days(&value),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_SCAN_RETENTION_DAYS),
        Err(std::env::VarError::NotUnicode(_)) => Err(anyhow::anyhow!(
            "{SCAN_RETENTION_DAYS_ENV} must be valid UTF-8."
        )),
    }
}

fn parse_retention_days(value: &str) -> anyhow::Result<u64> {
    let parsed = value.trim().parse::<u64>().map_err(|_| {
        anyhow::anyhow!(
            "{SCAN_RETENTION_DAYS_ENV} must be an integer between 0 and {MAX_SCAN_RETENTION_DAYS} (0 disables retention)."
        )
    })?;

    if parsed > MAX_SCAN_RETENTION_DAYS {
        anyhow::bail!("{SCAN_RETENTION_DAYS_ENV} must be at most {MAX_SCAN_RETENTION_DAYS}.");
    }

    Ok(parsed)
}

pub fn configured_max_concurrent_scans() -> anyhow::Result<usize> {
    match std::env::var(MAX_CONCURRENT_SCANS_ENV) {
        Ok(value) => parse_max_concurrent_scans(&value),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_MAX_CONCURRENT_SCANS),
        Err(std::env::VarError::NotUnicode(_)) => Err(anyhow::anyhow!(
            "{MAX_CONCURRENT_SCANS_ENV} must be valid UTF-8."
        )),
    }
}

fn parse_max_concurrent_scans(value: &str) -> anyhow::Result<usize> {
    let parsed = value.trim().parse::<usize>().map_err(|_| {
        anyhow::anyhow!("{MAX_CONCURRENT_SCANS_ENV} must be an integer between 1 and {MAX_ALLOWED_CONCURRENT_SCANS}.")
    })?;

    if !(1..=MAX_ALLOWED_CONCURRENT_SCANS).contains(&parsed) {
        anyhow::bail!(
            "{MAX_CONCURRENT_SCANS_ENV} must be between 1 and {MAX_ALLOWED_CONCURRENT_SCANS}."
        );
    }

    Ok(parsed)
}

pub fn configured_scan_limits() -> anyhow::Result<ScanLimits> {
    let timeout_seconds = configured_bounded_u64(
        SCAN_TIMEOUT_SECS_ENV,
        DEFAULT_SCAN_TIMEOUT_SECS,
        MIN_SCAN_TIMEOUT_SECS,
        MAX_SCAN_TIMEOUT_SECS,
    )?;
    let max_findings = configured_bounded_u64(
        MAX_FINDINGS_PER_SCAN_ENV,
        DEFAULT_MAX_FINDINGS_PER_SCAN as u64,
        1,
        MAX_ALLOWED_FINDINGS_PER_SCAN as u64,
    )? as usize;
    let max_username_sites = configured_bounded_u64(
        MAX_USERNAME_SITES_ENV,
        DEFAULT_MAX_USERNAME_SITES as u64,
        1,
        MAX_ALLOWED_USERNAME_SITES as u64,
    )? as usize;

    Ok(ScanLimits {
        timeout: Duration::from_secs(timeout_seconds),
        max_findings,
        max_username_sites,
    })
}

fn configured_bounded_u64(name: &str, default: u64, min: u64, max: u64) -> anyhow::Result<u64> {
    match std::env::var(name) {
        Ok(value) => parse_bounded_u64(&value, name, min, max),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(anyhow::anyhow!("{name} must be valid UTF-8."))
        }
    }
}

fn parse_bounded_u64(value: &str, name: &str, min: u64, max: u64) -> anyhow::Result<u64> {
    let parsed = value
        .trim()
        .parse::<u64>()
        .map_err(|_| anyhow::anyhow!("{name} must be an integer between {min} and {max}."))?;

    if !(min..=max).contains(&parsed) {
        anyhow::bail!("{name} must be between {min} and {max}.");
    }

    Ok(parsed)
}

/// Classify the target into Domain, Email, or Username
pub fn classify_target(target: &str) -> TargetType {
    if target.contains('@') {
        TargetType::Email
    } else if target.contains('.') && !target.contains(' ') {
        TargetType::Domain
    } else {
        TargetType::Username
    }
}

/// Precompiled target-validation patterns. Compiled once on first use instead
/// of on every request.
static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$",
    )
    .expect("domain validation regex is valid")
});
static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
        .expect("ipv4 validation regex is valid")
});
static EMAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$")
        .expect("email validation regex is valid")
});
static USERNAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9_.\-]{1,64}$").expect("username validation regex is valid")
});

/// Strictly validate target input format using regex allowlists.
/// Blocks control characters, schema prefixes, path traversal, and unicode abuse.
pub fn validate_target(target: &str) -> anyhow::Result<()> {
    // Enforce maximum length
    if target.len() > 255 {
        return Err(anyhow::anyhow!(
            "Target too long. Maximum length is 255 characters."
        ));
    }

    if target.is_empty() {
        return Err(anyhow::anyhow!("Target cannot be empty."));
    }

    // Block control characters, newlines, tabs, null bytes
    if target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(anyhow::anyhow!(
            "Target contains invalid control characters."
        ));
    }

    // Block schema prefixes
    let lower = target.to_lowercase();
    let blocked_schemas = [
        "://",
        "file:",
        "javascript:",
        "data:",
        "ftp:",
        "gopher:",
        "ldap:",
    ];
    for schema in blocked_schemas {
        if lower.contains(schema) {
            return Err(anyhow::anyhow!("Target contains blocked schema prefix."));
        }
    }

    // Block path traversal
    if target.contains("..") || target.contains('/') || target.contains('\\') {
        return Err(anyhow::anyhow!(
            "Target contains path traversal characters."
        ));
    }

    let target_type = classify_target(target);

    match target_type {
        TargetType::Domain => {
            // Allow either a valid domain name or an IPv4 address
            if !DOMAIN_RE.is_match(target) && !IPV4_RE.is_match(target) {
                return Err(anyhow::anyhow!(
                    "Invalid domain/IP format. Provide a valid domain name or IPv4 address."
                ));
            }
            // Extra validation for IPs: each octet must be 0-255
            if IPV4_RE.is_match(target) {
                let valid_octets = target
                    .split('.')
                    .all(|o| o.parse::<u16>().is_ok_and(|n| n <= 255));
                if !valid_octets {
                    return Err(anyhow::anyhow!("Invalid IP address: octets must be 0-255."));
                }
            }
        }
        TargetType::Email => {
            if !EMAIL_RE.is_match(target) {
                return Err(anyhow::anyhow!("Invalid email format."));
            }
        }
        TargetType::Username => {
            if !USERNAME_RE.is_match(target) {
                return Err(anyhow::anyhow!(
                    "Invalid username format. Only alphanumeric, underscore, dot, and hyphen are allowed (max 64 chars)."
                ));
            }
        }
    }

    Ok(())
}

/// Cloud metadata hostnames that must always be blocked
const BLOCKED_HOSTNAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "kubernetes.default.svc",
    "instance-data",
];

/// Check if an IPv4 address is in a dangerous/internal range
fn is_dangerous_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()            // 127.0.0.0/8
        || ip.is_private()      // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        || ip.is_link_local()   // 169.254.0.0/16 (AWS metadata lives here)
        || ip.is_broadcast()    // 255.255.255.255
        || ip.is_unspecified()  // 0.0.0.0
        || ip.is_multicast()    // 224.0.0.0/4
        || is_cgnat(ip)         // 100.64.0.0/10
        || is_documentation(ip) // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
        || is_benchmarking(ip)  // 198.18.0.0/15
        || is_reserved_ipv4(ip) // other non-global special-use ranges
}

/// Check for CGNAT range (100.64.0.0/10)
fn is_cgnat(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0xC0) == 64
}

/// Check for documentation/test ranges
fn is_documentation(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 192.0.2.0/24
    (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
    // 198.51.100.0/24
    || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
    // 203.0.113.0/24
    || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
}

/// Check for benchmarking range (198.18.0.0/15)
fn is_benchmarking(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
}

/// Check for additional special-use IPv4 ranges that should not be scanned from prod.
fn is_reserved_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 192.0.0.0/24 IETF protocol assignments, 192.88.99.0/24 6to4 relay,
    // and 240.0.0.0/4 reserved for future use.
    (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
        || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
        || octets[0] >= 240
}

/// Check if an IPv6 address is dangerous
fn is_dangerous_ipv6(ip: Ipv6Addr) -> bool {
    ip.is_loopback()         // ::1
        || ip.is_unspecified()   // ::
        || ip.is_multicast()     // ff00::/8
        || is_ipv6_ula(ip)       // fc00::/7 (Unique Local Address)
        || is_ipv6_link_local(ip) // fe80::/10
        || is_ipv6_documentation(ip) // 2001:db8::/32
        || is_ipv4_mapped_dangerous(ip) // ::ffff:127.0.0.1 etc.
}

/// Check for IPv6 ULA (fc00::/7)
fn is_ipv6_ula(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] & 0xFE00) == 0xFC00
}

/// Check for IPv6 link-local (fe80::/10)
fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    (segments[0] & 0xFFC0) == 0xFE80
}

/// Check for IPv6 documentation range (2001:db8::/32)
fn is_ipv6_documentation(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    segments[0] == 0x2001 && segments[1] == 0x0db8
}

fn validate_resolved_addrs(
    addrs: &[std::net::SocketAddr],
    blocked_message: &str,
) -> anyhow::Result<()> {
    if addrs.is_empty() {
        return Err(anyhow::anyhow!("Target did not resolve to any IP address."));
    }

    for addr in addrs {
        let ip = addr.ip();
        let is_dangerous = match ip {
            IpAddr::V4(v4) => is_dangerous_ipv4(v4),
            IpAddr::V6(v6) => is_dangerous_ipv6(v6),
        };
        if is_dangerous {
            return Err(anyhow::anyhow!(blocked_message.to_string()));
        }
    }

    Ok(())
}

/// Check if an IPv4-mapped IPv6 address (::ffff:x.x.x.x) maps to a dangerous IPv4
fn is_ipv4_mapped_dangerous(ip: Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        is_dangerous_ipv4(ipv4)
    } else {
        false
    }
}

/// SSRF protection: validates the target is safe to scan.
/// For domains and email domains: resolves DNS and validates the resolved IP is public.
/// Returns the resolved IP for use by plugins (prevents DNS rebinding TOCTOU).
///
/// Security model:
/// - Pre-resolution: block known dangerous hostnames
/// - Post-resolution: validate ALL resolved IPs are public
/// - Fail-closed: DNS resolution failure = blocked
pub async fn is_safe_target(target: &str) -> anyhow::Result<Option<IpAddr>> {
    let target_type = classify_target(target);

    let hostname = match target_type {
        TargetType::Domain => Some(target),
        TargetType::Email => target.split('@').next_back(),
        TargetType::Username => None,
    };

    let Some(hostname) = hostname else {
        // Username targets don't need DNS validation.
        return Ok(None);
    };

    let hostname_lower = hostname.to_lowercase();

    // Block known cloud metadata hostnames before DNS resolution.
    for blocked_hostname in BLOCKED_HOSTNAMES {
        if hostname_lower == *blocked_hostname
            || hostname_lower.ends_with(&format!(".{}", blocked_hostname))
        {
            return Err(anyhow::anyhow!(
                "Target hostname is blocked (cloud metadata)."
            ));
        }
    }

    // Resolve DNS (bounded) and fail closed for both domain and email-domain targets.
    let lookup = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host(format!("{}:80", hostname)),
    )
    .await;

    match lookup {
        Ok(Ok(addrs)) => {
            let all_addrs: Vec<_> = addrs.collect();
            let blocked_message = match target_type {
                TargetType::Domain => {
                    "Target resolves to a private/reserved IP address. Scanning internal targets is not allowed."
                }
                TargetType::Email => "Email domain resolves to a private/reserved IP. Not allowed.",
                TargetType::Username => unreachable!("username targets returned before DNS lookup"),
            };
            validate_resolved_addrs(&all_addrs, blocked_message)?;

            // Return the first safe IP for plugins to use (prevents TOCTOU).
            Ok(Some(all_addrs[0].ip()))
        }
        Ok(Err(_)) => {
            if target_type == TargetType::Email {
                Err(anyhow::anyhow!("DNS resolution failed for email domain."))
            } else {
                Err(anyhow::anyhow!("DNS resolution failed for target."))
            }
        }
        Err(_elapsed) => Err(anyhow::anyhow!("DNS resolution timed out for target.")),
    }
}

/// Build an HTTP client pinned to the IP that passed SSRF validation while
/// keeping the original hostname in the URL. This preserves TLS SNI and HTTP
/// virtual-host routing without a second DNS lookup (DNS-rebinding safe).
pub fn build_pinned_http_client(
    hostname: &str,
    resolved_ip: IpAddr,
    request_timeout: Duration,
    accept_invalid_certs: bool,
) -> anyhow::Result<Client> {
    let mut builder = Client::builder()
        .timeout(request_timeout)
        .connect_timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .resolve(hostname, SocketAddr::new(resolved_ip, 0));

    if accept_invalid_certs {
        builder = builder.danger_accept_invalid_certs(true);
    }

    Ok(builder.build()?)
}

/// Read response bytes with a hard post-decompression limit.
pub async fn read_bytes_limited(
    response: reqwest::Response,
    max_size: usize,
) -> anyhow::Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|length| length > max_size as u64)
    {
        return Err(anyhow::anyhow!(
            "Response body exceeds the configured {max_size}-byte limit."
        ));
    }

    let mut stream = response.bytes_stream();
    let mut body = Vec::new();

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let next_len = body
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| anyhow::anyhow!("Response body length overflow."))?;
        if next_len > max_size {
            return Err(anyhow::anyhow!(
                "Response body exceeds the configured {max_size}-byte limit."
            ));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Deserialize JSON only after enforcing a streaming response-size limit.
pub async fn read_json_limited<T: DeserializeOwned>(
    response: reqwest::Response,
    max_size: usize,
) -> anyhow::Result<T> {
    let body = read_bytes_limited(response, max_size).await?;
    serde_json::from_slice(&body).map_err(|e| anyhow::anyhow!("Invalid JSON response: {e}"))
}

/// Read response body with a size limit to prevent memory exhaustion DoS.
/// Returns the body as a string, or an error if it exceeds max_size.
pub async fn read_body_limited(
    response: reqwest::Response,
    max_size: usize,
) -> anyhow::Result<String> {
    let body = read_bytes_limited(response, max_size).await?;
    Ok(String::from_utf8_lossy(&body).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FindingSeverity;
    use crate::plugins::Plugin;
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct DropSignal(Arc<AtomicBool>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    struct SyntheticPlugin {
        dropped: Arc<AtomicBool>,
        finding_count: usize,
        wait_after_sending: bool,
    }

    #[async_trait::async_trait]
    impl Plugin for SyntheticPlugin {
        fn name(&self) -> &'static str {
            "synthetic_budget_test"
        }

        async fn run(
            &self,
            scan_id: Uuid,
            _target: &str,
            _resolved_ip: Option<IpAddr>,
            _target_type: TargetType,
            out_chan: mpsc::Sender<Finding>,
        ) -> anyhow::Result<()> {
            let _drop_signal = DropSignal(self.dropped.clone());
            for index in 0..self.finding_count {
                out_chan
                    .send(Finding {
                        id: Uuid::new_v4(),
                        scan_id,
                        plugin_name: self.name().to_string(),
                        finding_type: "test".to_string(),
                        data: serde_json::json!({ "index": index }),
                        severity: FindingSeverity::Info,
                        created_at: OffsetDateTime::now_utc(),
                    })
                    .await?;
            }
            if self.wait_after_sending {
                std::future::pending::<()>().await;
            }
            Ok(())
        }
    }

    #[tokio::test]
    #[ignore = "requires isolated PostgreSQL via TEST_DATABASE_URL"]
    async fn postgres_finding_budget_aborts_workers_and_preserves_partial_results() {
        let pool = crate::db::test_pool().await;
        let limits = ScanLimits {
            timeout: Duration::from_secs(30),
            max_findings: 2,
            max_username_sites: 1,
        };

        // The exact-limit case must complete; the overflow case must stop the
        // pending task, retain exactly two rows, and persist a partial status.
        for (finding_count, expected) in [
            (2, PluginRunOutcome::Completed),
            (3, PluginRunOutcome::FindingBudgetExhausted),
        ] {
            let id = Uuid::new_v4();
            crate::sqlx::query(
                "INSERT INTO scans (id, target, status) VALUES ($1, 'synthetic_test', 'running')",
            )
            .bind(id)
            .execute(&pool)
            .await
            .unwrap();
            let dropped = Arc::new(AtomicBool::new(false));
            let counter = Arc::new(AtomicU64::new(0));
            let plugin = SyntheticPlugin {
                dropped: dropped.clone(),
                finding_count,
                wait_after_sending: finding_count > limits.max_findings,
            };
            let tracker = Arc::new(StdMutex::new(ScanProgressTracker::new(&[
                "synthetic_budget_test",
            ])));
            let outcome = tokio::time::timeout(
                Duration::from_secs(5),
                Engine::run_plugins(
                    id,
                    "synthetic_test".to_string(),
                    None,
                    pool.clone(),
                    limits,
                    counter.clone(),
                    vec![Box::new(plugin)],
                    tracker.clone(),
                ),
            )
            .await
            .expect("finding ingestion must finish and abort pending plugin work");
            assert_eq!(outcome, expected);
            assert!(dropped.load(Ordering::SeqCst));
            let snapshot = tracker.lock().unwrap().snapshot();
            assert_eq!(snapshot.total_plugins, 1);
            assert_eq!(snapshot.finished_plugins, 1);
            assert_eq!(snapshot.percent, 100);
            assert_eq!(snapshot.plugins[0].findings_count, 2);
            assert_eq!(
                snapshot.plugins[0].status,
                if expected == PluginRunOutcome::Completed {
                    PluginRunStatus::Completed
                } else {
                    PluginRunStatus::Cancelled
                }
            );
            assert_eq!(
                counter.load(Ordering::Relaxed),
                u64::from(expected == PluginRunOutcome::FindingBudgetExhausted)
            );
            let saved = crate::sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM findings WHERE scan_id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(saved, 2);

            let worker_outcome = match outcome {
                PluginRunOutcome::Completed => ScanWorkerOutcome::Completed,
                PluginRunOutcome::FindingBudgetExhausted => {
                    ScanWorkerOutcome::FindingBudgetExhausted
                }
            };
            finish_scan(&pool, id, worker_outcome).await.unwrap();
            let scan = crate::sqlx::query_as::<_, crate::models::Scan>(
                "SELECT id, target, status, created_at, completed_at FROM scans WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert!(scan.completed_at.is_some());
            assert_eq!(
                scan.status,
                if expected == PluginRunOutcome::Completed {
                    crate::models::ScanStatus::Completed
                } else {
                    crate::models::ScanStatus::Partial
                }
            );

            crate::sqlx::query("DELETE FROM scans WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .unwrap();
        }
        pool.close().await;
    }

    async fn local_response(raw_response: &'static str) -> reqwest::Response {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0_u8; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            socket.write_all(raw_response.as_bytes()).await.unwrap();
        });

        reqwest::Client::new()
            .get(format!("http://{addr}"))
            .send()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn response_limit_rejects_chunked_body_without_content_length() {
        let response = local_response(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;

        assert!(read_body_limited(response, 4).await.is_err());
    }

    #[test]
    fn test_classify_target() {
        assert_eq!(classify_target("user@example.com"), TargetType::Email);
        assert_eq!(classify_target("example.com"), TargetType::Domain);
        assert_eq!(classify_target("john_doe"), TargetType::Username);
    }

    #[test]
    fn test_validate_target_valid() {
        assert!(validate_target("example.com").is_ok());
        assert!(validate_target("sub.example.com").is_ok());
        assert!(validate_target("user@example.com").is_ok());
        assert!(validate_target("john_doe").is_ok());
        assert!(validate_target("john.doe").is_ok());
        assert!(validate_target("john-doe").is_ok());
    }

    #[test]
    fn test_parse_max_concurrent_scans() {
        assert_eq!(parse_max_concurrent_scans("1").unwrap(), 1);
        assert_eq!(parse_max_concurrent_scans("64").unwrap(), 64);
        assert_eq!(parse_max_concurrent_scans(" 3 ").unwrap(), 3);
        assert!(parse_max_concurrent_scans("0").is_err());
        assert!(parse_max_concurrent_scans("65").is_err());
        assert!(parse_max_concurrent_scans("abc").is_err());
    }

    #[test]
    fn scan_budget_values_are_strictly_bounded() {
        assert_eq!(parse_bounded_u64(" 30 ", "TEST", 30, 900).unwrap(), 30);
        assert_eq!(parse_bounded_u64("900", "TEST", 30, 900).unwrap(), 900);
        assert!(parse_bounded_u64("29", "TEST", 30, 900).is_err());
        assert!(parse_bounded_u64("901", "TEST", 30, 900).is_err());
        assert!(parse_bounded_u64("-1", "TEST", 30, 900).is_err());
        assert!(parse_bounded_u64("forever", "TEST", 30, 900).is_err());
    }

    #[test]
    fn finding_budget_has_no_off_by_one_overrun() {
        let mut budget = FindingBudget::new(2);
        assert!(budget.try_consume());
        assert!(budget.try_consume());
        assert!(!budget.try_consume());
        assert_eq!(budget.consumed, 2);
    }

    #[test]
    fn progress_tracker_tracks_plugin_lifecycle_and_percentages() {
        let mut tracker = ScanProgressTracker::new(&["dns_info", "http_probe", "port_scanner"]);
        let initial = tracker.snapshot();
        assert_eq!(initial.total_plugins, 3);
        assert_eq!(initial.running_plugins, 3);
        assert_eq!(initial.finished_plugins, 0);
        assert_eq!(initial.percent, 0);

        tracker.record_finding("dns_info");
        tracker.record_finding("dns_info");
        tracker.mark_plugin_finished("dns_info", true, Duration::from_millis(120));
        tracker.mark_plugin_finished("http_probe", false, Duration::from_millis(250));
        let mid = tracker.snapshot();
        assert_eq!(mid.completed_plugins, 1);
        assert_eq!(mid.failed_plugins, 1);
        assert_eq!(mid.running_plugins, 1);
        assert_eq!(mid.finished_plugins, 2);
        assert_eq!(mid.percent, 66);
        assert_eq!(mid.plugins[0].findings_count, 2);
        assert_eq!(mid.plugins[0].elapsed_ms, Some(120));
        assert_eq!(mid.plugins[1].status, PluginRunStatus::Failed);

        tracker.mark_remaining(PluginRunStatus::Cancelled);
        let done = tracker.snapshot();
        assert_eq!(done.running_plugins, 0);
        assert_eq!(done.finished_plugins, 3);
        assert_eq!(done.percent, 100);
        assert_eq!(done.plugins[2].status, PluginRunStatus::Cancelled);
    }

    #[test]
    fn plugins_filter_by_target_type_accurately() {
        let plugins = get_all_plugins(10);
        let domain_count = plugins
            .iter()
            .filter(|p| p.supports_target(TargetType::Domain))
            .count();
        let email_count = plugins
            .iter()
            .filter(|p| p.supports_target(TargetType::Email))
            .count();
        let username_count = plugins
            .iter()
            .filter(|p| p.supports_target(TargetType::Username))
            .count();
        assert_eq!(domain_count, 9);
        assert_eq!(email_count, 11);
        assert_eq!(username_count, 1);
    }

    #[test]
    fn test_parse_retention_days() {
        assert_eq!(parse_retention_days("0").unwrap(), 0); // disabled
        assert_eq!(parse_retention_days("90").unwrap(), 90);
        assert_eq!(parse_retention_days(" 3650 ").unwrap(), 3650);
        assert!(parse_retention_days("3651").is_err());
        assert!(parse_retention_days("-1").is_err());
        assert!(parse_retention_days("abc").is_err());
    }

    #[test]
    fn test_parse_audit_retention_days() {
        assert_eq!(parse_audit_retention_days("1").unwrap(), 1);
        assert_eq!(parse_audit_retention_days(" 365 ").unwrap(), 365);
        assert!(parse_audit_retention_days("0").is_err());
        assert!(parse_audit_retention_days("3651").is_err());
        assert!(parse_audit_retention_days("disabled").is_err());
    }

    #[test]
    fn scan_scope_allowlist_matches_only_explicit_rule_types() {
        let scope = ScanScope::allowlist(
            "Example.COM,*.example.com,@example.com,username:alice,198.51.100.0/24",
        )
        .unwrap();

        assert!(scope.allows("example.com"));
        assert!(scope.allows("api.example.com"));
        assert!(scope.allows("deep.api.example.com"));
        assert!(scope.allows("person@example.com"));
        assert!(scope.allows("ALICE"));
        assert!(scope.allows("198.51.100.42"));

        assert!(!scope.allows("badexample.com"));
        assert!(!scope.allows("person@sub.example.com"));
        assert!(!scope.allows("bob"));
        assert!(!scope.allows("198.51.101.42"));
    }

    #[test]
    fn scan_scope_rejects_ambiguous_or_unsafe_configuration() {
        assert!(ScanScope::allowlist("").is_err());
        assert!(ScanScope::allowlist("example.com,").is_err());
        assert!(ScanScope::allowlist("*").is_err());
        assert!(ScanScope::allowlist("username:*").is_err());
        assert!(ScanScope::allowlist("*.invalid").is_err());
        assert!(ScanScope::allowlist("2001:db8::/32").is_err());
    }

    #[test]
    fn unrestricted_scope_is_an_explicit_mode() {
        let scope = ScanScope::unrestricted();
        assert_eq!(scope.mode_name(), "unrestricted");
        assert!(!scope.is_enforced());
        assert!(scope.allows("any-public-target.example"));
    }

    #[test]
    fn test_validate_target_blocked() {
        // Control characters
        assert!(validate_target("evil\x00.com").is_err());
        assert!(validate_target("evil\n.com").is_err());
        assert!(validate_target("evil\r.com").is_err());

        // Schema injection
        assert!(validate_target("file:///etc/passwd").is_err());
        assert!(validate_target("javascript:alert(1)").is_err());
        assert!(validate_target("http://evil.com").is_err());

        // Path traversal
        assert!(validate_target("../../etc/passwd").is_err());
        assert!(validate_target("evil.com/path").is_err());

        // Too long
        assert!(validate_target(&"a".repeat(256)).is_err());

        // Empty
        assert!(validate_target("").is_err());
    }

    #[test]
    fn test_dangerous_ipv4() {
        assert!(is_dangerous_ipv4(Ipv4Addr::new(127, 0, 0, 1))); // loopback
        assert!(is_dangerous_ipv4(Ipv4Addr::new(10, 0, 0, 1))); // private
        assert!(is_dangerous_ipv4(Ipv4Addr::new(172, 16, 0, 1))); // private
        assert!(is_dangerous_ipv4(Ipv4Addr::new(192, 168, 1, 1))); // private
        assert!(is_dangerous_ipv4(Ipv4Addr::new(169, 254, 169, 254))); // link-local (AWS metadata)
        assert!(is_dangerous_ipv4(Ipv4Addr::new(0, 0, 0, 0))); // unspecified
        assert!(is_dangerous_ipv4(Ipv4Addr::new(100, 64, 0, 1))); // CGNAT
        assert!(is_dangerous_ipv4(Ipv4Addr::new(100, 127, 255, 255))); // CGNAT upper bound
        assert!(is_dangerous_ipv4(Ipv4Addr::new(198, 18, 0, 1))); // benchmarking
        assert!(is_dangerous_ipv4(Ipv4Addr::new(192, 0, 0, 8))); // IETF protocol assignments
        assert!(is_dangerous_ipv4(Ipv4Addr::new(240, 0, 0, 1))); // reserved

        // Public IPs should NOT be dangerous
        assert!(!is_dangerous_ipv4(Ipv4Addr::new(8, 8, 8, 8))); // Google DNS
        assert!(!is_dangerous_ipv4(Ipv4Addr::new(1, 1, 1, 1))); // Cloudflare
        assert!(!is_dangerous_ipv4(Ipv4Addr::new(172, 1, 1, 1))); // Public (NOT in 172.16/12)
        assert!(!is_dangerous_ipv4(Ipv4Addr::new(100, 63, 255, 255))); // Below CGNAT range
    }

    #[test]
    fn test_dangerous_ipv6() {
        assert!(is_dangerous_ipv6(Ipv6Addr::LOCALHOST)); // ::1
        assert!(is_dangerous_ipv6(Ipv6Addr::UNSPECIFIED)); // ::

        // ULA
        assert!(is_dangerous_ipv6(Ipv6Addr::new(
            0xfc00, 0, 0, 0, 0, 0, 0, 1
        )));
        assert!(is_dangerous_ipv6(Ipv6Addr::new(
            0xfd00, 0, 0, 0, 0, 0, 0, 1
        )));

        // Link-local
        assert!(is_dangerous_ipv6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0, 0, 0, 1
        )));

        // Documentation
        assert!(is_dangerous_ipv6(Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
        )));

        // IPv4-mapped dangerous
        assert!(is_dangerous_ipv6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001
        ))); // ::ffff:127.0.0.1

        // Public IPv6 should NOT be dangerous
        assert!(!is_dangerous_ipv6(Ipv6Addr::new(
            0x2607, 0xf8b0, 0x4004, 0x800, 0, 0, 0, 0x200e
        ))); // Google
    }

    #[tokio::test]
    async fn test_is_safe_target_blocked_hostnames() {
        assert!(is_safe_target("metadata.google.internal").await.is_err());
        assert!(
            is_safe_target("user@metadata.google.internal")
                .await
                .is_err()
        );
        assert!(is_safe_target("kubernetes.default.svc").await.is_err());
    }

    #[tokio::test]
    async fn test_is_safe_target_username_skips_dns() {
        assert!(is_safe_target("johndoe").await.is_ok());
    }
}

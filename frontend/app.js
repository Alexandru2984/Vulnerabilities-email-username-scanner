document.addEventListener('DOMContentLoaded', () => {
    // ─── DOM Elements ───
    const $ = id => document.getElementById(id);
    const apiKeyInput        = $('api-key-input');
    const authForm           = $('auth-form');
    const authBtn            = $('auth-btn');
    const authError          = $('auth-error');
    const authSection        = $('auth-section');
    const scanSection        = $('scan-section');
    const logoutBtn          = $('logout-btn');
    const targetInput        = $('target');
    const scanForm           = $('scan-form');
    const targetError        = $('target-error');
    const targetIcon         = $('target-icon');
    const scopeStatus        = $('scope-status');
    const scanBtn            = $('scan-btn');
    const cancelScanBtn      = $('cancel-scan-btn');
    const deleteScanBtn      = $('delete-scan-btn');
    const historyList        = $('history-list');
    const historyMessage     = $('history-message');
    const historyRefresh     = $('history-refresh');
    const historyMore        = $('history-more');
    const statusContainer    = $('status-container');
    const statusText         = $('scan-status');
    const statusBadge        = $('status-badge');
    const scanTargetDisplay  = $('scan-target-display');
    const scanProgress       = $('scan-progress');
    const progressSummary    = $('progress-summary');
    const progressElapsed    = $('progress-elapsed');
    const pluginProgressList = $('plugin-progress-list');
    const resultsContainer   = $('results-container');
    const resultsGrid        = $('results-grid');
    const resultsNote        = $('results-note');
    const resultsCount       = $('results-count');
    const resultsEmpty       = $('results-empty');
    const filterSearch       = $('filter-search');
    const filterSeverity     = $('filter-severity');
    const filterPlugin       = $('filter-plugin');
    const sortFindings       = $('sort-findings');
    const clearFiltersBtn    = $('clear-filters-btn');
    const exportButtons      = [...document.querySelectorAll('.export-btn')];
    const statTotal          = $('stat-total');
    const statCritical       = $('stat-critical');
    const statHigh           = $('stat-high');
    const statMedium         = $('stat-medium');
    const statInfo           = $('stat-info');

    let currentScanId = null;
    let pollTimer = null;
    let elapsedTimer = null;
    let scanStartedAtMs = null;
    let allFindings = [];
    let historyCursor = null;
    let historyLoading = false;

    const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

    // ─── Plugin Icons ───
    const pluginIcons = {
        dns_info: '🔍', subdomain_crtsh: '🌐', http_probe: '📡', email_breach_xon: '💀',
        username_footprint: '👤', port_scanner: '🔌', ip_info: '📍', tech_stack_detector: '⚙️',
        sensitive_files_fuzzer: '📂', security_headers: '🛡️', robots_txt: '🤖',
    };

    // ─── Check existing session ───
    const storedApiKey = sessionStorage.getItem('api_key');
    if (storedApiKey) validateStoredSession(storedApiKey);

    // ─── Target type icon detection ───
    targetInput.addEventListener('input', () => {
        const val = targetInput.value.trim();
        targetInput.removeAttribute('aria-invalid');
        targetError.classList.add('hidden');
        if (val.includes('@')) targetIcon.textContent = '📧';
        else if (/^\d+\.\d+\.\d+\.\d+$/.test(val)) targetIcon.textContent = '🔗';
        else if (val.includes('.')) targetIcon.textContent = '🌐';
        else targetIcon.textContent = '👤';
    });

    apiKeyInput.addEventListener('input', () => {
        apiKeyInput.removeAttribute('aria-invalid');
        authError.classList.add('hidden');
    });

    // ─── Auth ───
    authForm.addEventListener('submit', async event => {
        event.preventDefault();
        const key = apiKeyInput.value.trim();
        if (!key) {
            apiKeyInput.focus();
            return showAuthError('Please enter an API key.');
        }

        authBtn.disabled = true;
        authForm.setAttribute('aria-busy', 'true');
        apiKeyInput.removeAttribute('aria-invalid');
        authError.classList.add('hidden');
        authBtn.querySelector('span').textContent = 'Verifying...';

        try {
            const res = await fetch('/api/auth/check', {
                headers: { 'X-API-Key': key }
            });
            if (res.status === 401) return showAuthError('Invalid API key.');
            if (!res.ok) return showAuthError('Authentication check failed.');
            sessionStorage.setItem('api_key', key);
            showScanUI();
        } catch {
            showAuthError('Connection failed.');
        } finally {
            authBtn.disabled = false;
            authForm.removeAttribute('aria-busy');
            authBtn.querySelector('span').textContent = 'Authenticate';
        }
    });

    logoutBtn.addEventListener('click', () => {
        sessionStorage.removeItem('api_key');
        stopPolling();
        stopElapsedTicker();
        currentScanId = null;
        historyCursor = null;
        allFindings = [];
        historyList.replaceChildren();
        pluginProgressList.replaceChildren();
        pluginProgressList.classList.add('hidden');
        cancelScanBtn.classList.add('hidden');
        deleteScanBtn.classList.add('hidden');
        authSection.classList.remove('hidden');
        scanSection.classList.add('hidden');
        apiKeyInput.value = '';
        authError.classList.add('hidden');
        apiKeyInput.focus();
    });

    function showAuthError(msg) {
        authError.textContent = msg;
        authError.classList.remove('hidden');
        apiKeyInput.setAttribute('aria-invalid', 'true');
    }

    function showScanUI() {
        authSection.classList.add('hidden');
        scanSection.classList.remove('hidden');
        void loadCapabilities();
        void loadHistory(true);
        requestAnimationFrame(() => targetInput.focus());
    }

    async function loadCapabilities() {
        try {
            const res = await fetch('/api/capabilities', {
                headers: { 'X-API-Key': sessionStorage.getItem('api_key') || '' }
            });
            if (!res.ok) throw new Error('Capabilities unavailable');
            const capabilities = await res.json();
            const scopeText = capabilities.scope_enforced
                ? 'The server allowlist is enforced.'
                : 'Warning: server scope is unrestricted.';
            scopeStatus.textContent = `${scopeText} Limits: ${capabilities.max_findings_per_scan} findings, ${capabilities.scan_timeout_seconds}s, ${capabilities.max_username_sites} username providers.`;
        } catch {
            scopeStatus.textContent = 'Scope status unavailable; the server remains authoritative.';
        }
    }

    async function validateStoredSession(key) {
        try {
            const res = await fetch('/api/auth/check', {
                headers: { 'X-API-Key': key }
            });
            if (res.ok) {
                showScanUI();
                return;
            }
        } catch {
            // Keep the login screen visible on connection errors.
        }
        sessionStorage.removeItem('api_key');
    }

    function headers() {
        return { 'X-API-Key': sessionStorage.getItem('api_key') || '', 'Content-Type': 'application/json' };
    }

    function resetFilters() {
        filterSearch.value = '';
        filterSeverity.value = 'all';
        filterPlugin.value = 'all';
        sortFindings.value = 'newest';
        clearFiltersBtn.classList.add('hidden');
    }

    function formatElapsed(totalSeconds) {
        const secs = Math.max(0, Math.floor(Number(totalSeconds) || 0));
        const mins = Math.floor(secs / 60);
        const rem = secs % 60;
        return `${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
    }

    function formatPluginDuration(ms) {
        if (typeof ms !== 'number' || Number.isNaN(ms)) return '';
        if (ms < 1000) return `${Math.round(ms)}ms`;
        return `${(ms / 1000).toFixed(1)}s`;
    }

    function startElapsedTicker(startedAtMs) {
        stopElapsedTicker();
        scanStartedAtMs = startedAtMs;
        const tick = () => {
            if (scanStartedAtMs == null) return;
            const secs = Math.max(0, Math.floor((Date.now() - scanStartedAtMs) / 1000));
            progressElapsed.textContent = `Elapsed ${formatElapsed(secs)}`;
        };
        tick();
        elapsedTimer = setInterval(tick, 1000);
    }

    function stopElapsedTicker() {
        if (elapsedTimer) clearInterval(elapsedTimer);
        elapsedTimer = null;
        scanStartedAtMs = null;
    }

    // ─── Scan ───
    scanForm.addEventListener('submit', async event => {
        event.preventDefault();
        const target = targetInput.value.trim();
        if (!target) {
            targetInput.setAttribute('aria-invalid', 'true');
            targetError.textContent = 'Enter a target before starting the scan.';
            targetError.classList.remove('hidden');
            targetInput.focus();
            return;
        }

        stopPolling();
        stopElapsedTicker();
        currentScanId = null;
        targetInput.removeAttribute('aria-invalid');
        targetError.classList.add('hidden');
        resetFilters();

        scanBtn.disabled = true;
        scanForm.setAttribute('aria-busy', 'true');
        scanBtn.querySelector('.btn-text').textContent = 'Scanning...';
        scanBtn.querySelector('.btn-loader').classList.remove('hidden');
        allFindings = [];
        resultsGrid.replaceChildren();
        resultsEmpty.classList.add('hidden');
        resultsNote.classList.add('hidden');
        resultsCount.textContent = '';
        resultsContainer.classList.add('hidden');
        deleteScanBtn.classList.add('hidden');
        statusContainer.classList.remove('hidden');
        statusText.textContent = 'Initializing...';
        statusBadge.querySelector('.pulse-dot').className = 'pulse-dot';
        scanTargetDisplay.textContent = target;
        scanProgress.className = 'scan-progress';
        scanProgress.value = 0;
        scanProgress.setAttribute('aria-valuetext', 'Scan is initializing');
        progressSummary.textContent = 'Starting scan plugins…';
        progressElapsed.textContent = 'Elapsed 00:00';
        pluginProgressList.replaceChildren();
        pluginProgressList.classList.add('hidden');
        statTotal.textContent = statCritical.textContent = statHigh.textContent = statMedium.textContent = statInfo.textContent = '0';

        try {
            const res = await fetch('/api/scan', { method: 'POST', headers: headers(), body: JSON.stringify({ target }) });
            if (res.status === 401) return location.reload();
            if (!res.ok) {
                const err = await res.json().catch(() => ({ error: 'Scan failed' }));
                throw new Error(err.error);
            }
            const data = await res.json();
            currentScanId = data.scan_id;
            cancelScanBtn.classList.remove('hidden');
            startElapsedTicker(Date.now());
            void loadHistory(true);
            schedulePoll(0);
        } catch (error) {
            statusText.textContent = error.message;
            statusBadge.querySelector('.pulse-dot').className = 'pulse-dot failed';
            scanProgress.className = 'scan-progress failed';
            scanProgress.value = 0;
            scanProgress.setAttribute('aria-valuetext', `Scan failed: ${error.message}`);
            progressSummary.textContent = 'Scan could not start.';
            cancelScanBtn.classList.add('hidden');
            resetScanBtn();
        }
    });

    function resetScanBtn() {
        scanBtn.disabled = false;
        scanForm.removeAttribute('aria-busy');
        scanBtn.querySelector('.btn-text').textContent = 'Start Scan';
        scanBtn.querySelector('.btn-loader').classList.add('hidden');
    }

    function stopPolling() {
        if (pollTimer) clearTimeout(pollTimer);
        pollTimer = null;
    }

    function schedulePoll(delay = 2000) {
        stopPolling();
        pollTimer = setTimeout(pollStatus, delay);
    }

    function renderProgress(scanData, status) {
        const progress = scanData.progress || null;
        const createdMs = Date.parse(scanData.created_at);
        const completedMs = scanData.completed_at ? Date.parse(scanData.completed_at) : NaN;

        if (status === 'running') {
            if (elapsedTimer == null) {
                const startMs = Number.isNaN(createdMs)
                    ? Date.now() - ((progress && progress.elapsed_seconds ? progress.elapsed_seconds : 0) * 1000)
                    : createdMs;
                startElapsedTicker(startMs);
            }
        } else {
            stopElapsedTicker();
            if (progress && typeof progress.elapsed_seconds === 'number') {
                progressElapsed.textContent = `Duration ${formatElapsed(progress.elapsed_seconds)}`;
            } else if (!Number.isNaN(createdMs) && !Number.isNaN(completedMs)) {
                const secs = Math.max(0, Math.round((completedMs - createdMs) / 1000));
                progressElapsed.textContent = `Duration ${formatElapsed(secs)}`;
            } else {
                progressElapsed.textContent = '';
            }
        }

        if (status === 'failed') {
            scanProgress.className = 'scan-progress failed';
        } else if (status === 'partial' || status === 'cancelled') {
            scanProgress.className = 'scan-progress stopped';
        } else {
            scanProgress.className = 'scan-progress';
        }

        if (progress && Array.isArray(progress.plugins)) {
            const total = Number(progress.total_plugins) || 0;
            const finished = Number(progress.finished_plugins) || 0;
            const failed = Number(progress.failed_plugins) || 0;
            const pct = status === 'completed'
                ? 100
                : Math.min(100, Math.max(0, Number(progress.percent) || 0));

            scanProgress.value = pct;
            const failNote = failed > 0 ? ` · ${failed} failed` : '';
            const summaryText = `${finished} / ${total} plugins finished (${pct}%)${failNote}`;
            progressSummary.textContent = summaryText;
            scanProgress.setAttribute('aria-valuetext', `${status}: ${summaryText}`);

            pluginProgressList.replaceChildren();
            progress.plugins.forEach(plugin => {
                const chip = document.createElement('div');
                const safePluginStatus = ['running', 'completed', 'failed', 'cancelled'].includes(plugin.status)
                    ? plugin.status
                    : 'running';
                chip.className = `plugin-chip plugin-chip-${safePluginStatus}`;

                const main = document.createElement('span');
                main.className = 'plugin-chip-main';

                const dot = document.createElement('span');
                dot.className = 'plugin-chip-dot';
                dot.setAttribute('aria-hidden', 'true');

                const name = document.createElement('span');
                name.className = 'plugin-chip-name';
                name.textContent = plugin.name || 'plugin';
                name.title = `${plugin.name} (${safePluginStatus})`;

                main.append(dot, name);

                const meta = document.createElement('span');
                meta.className = 'plugin-chip-meta';
                const parts = [];
                if (Number(plugin.findings_count) > 0) parts.push(`${plugin.findings_count}f`);
                const dur = formatPluginDuration(plugin.elapsed_ms);
                if (dur) parts.push(dur);
                if (parts.length === 0) parts.push(safePluginStatus);
                meta.textContent = parts.join(' · ');

                chip.append(main, meta);
                pluginProgressList.appendChild(chip);
            });
            pluginProgressList.classList.toggle('hidden', progress.plugins.length === 0);
        } else {
            pluginProgressList.replaceChildren();
            pluginProgressList.classList.add('hidden');
            scanProgress.value = status === 'running' ? 0 : 100;
            progressSummary.textContent = status === 'running'
                ? 'Scan running…'
                : `Status: ${status || 'unknown'}`;
            scanProgress.setAttribute('aria-valuetext', `Scan status: ${status || 'unknown'}`);
        }
    }

    async function pollStatus() {
        if (!currentScanId) return;
        let shouldContinue = true;
        try {
            const sRes = await fetch(`/api/scans/${currentScanId}`, { headers: { 'X-API-Key': sessionStorage.getItem('api_key') } });
            if (sRes.status === 401) {
                shouldContinue = false;
                return location.reload();
            }
            if (sRes.status === 404) {
                shouldContinue = false;
                stopPolling();
                stopElapsedTicker();
                cancelScanBtn.classList.add('hidden');
                deleteScanBtn.classList.add('hidden');
                statusText.textContent = 'not found';
                progressSummary.textContent = 'Scan no longer exists.';
                scanProgress.setAttribute('aria-valuetext', 'Scan no longer exists');
                void loadHistory(true);
                return;
            }
            if (!sRes.ok) return;
            const sData = await sRes.json();
            const status = (sData.status || '').toLowerCase();
            statusText.textContent = status === 'partial' ? 'partial — finding limit reached' : status;
            statusBadge.querySelector('.pulse-dot').className = status === 'running'
                ? 'pulse-dot'
                : `pulse-dot ${status}`;

            renderProgress(sData, status);

            cancelScanBtn.classList.toggle('hidden', status !== 'running');
            deleteScanBtn.classList.toggle('hidden', !['completed', 'partial', 'failed', 'cancelled'].includes(status));

            if (['completed', 'partial', 'failed', 'cancelled'].includes(status)) {
                shouldContinue = false;
                stopPolling();
                resetScanBtn();
                void loadHistory(true);
            }

            const rRes = await fetch(`/api/scans/${currentScanId}/results`, { headers: { 'X-API-Key': sessionStorage.getItem('api_key') } });
            if (rRes.ok) {
                allFindings = await rRes.json();
                if (rRes.headers.get('x-results-truncated') === 'true') {
                    resultsNote.textContent = 'Showing the latest 1000 findings.';
                    resultsNote.classList.remove('hidden');
                } else {
                    resultsNote.classList.add('hidden');
                }
                updateStats();
                updatePluginFilter();
                renderFindings();
            }
        } catch (e) {
            statusText.textContent = 'Connection interrupted — retrying';
            scanProgress.setAttribute('aria-valuetext', 'Connection interrupted; retrying');
            console.error(e);
        } finally {
            if (shouldContinue && currentScanId) schedulePoll();
        }
    }

    cancelScanBtn.addEventListener('click', async () => {
        if (!currentScanId || cancelScanBtn.disabled) return;
        cancelScanBtn.disabled = true;
        cancelScanBtn.textContent = 'Cancelling…';

        try {
            const res = await fetch(`/api/scans/${currentScanId}/cancel`, {
                method: 'POST',
                headers: { 'X-API-Key': sessionStorage.getItem('api_key') || '' }
            });
            if (res.status === 401) return location.reload();
            if (!res.ok) {
                const body = await res.json().catch(() => ({ error: 'Cancellation failed.' }));
                throw new Error(body.error || 'Cancellation failed.');
            }
            stopPolling();
            stopElapsedTicker();
            statusText.textContent = 'cancelled';
            scanProgress.className = 'scan-progress stopped';
            scanProgress.setAttribute('aria-valuetext', 'Scan status: cancelled');
            statusBadge.querySelector('.pulse-dot').className = 'pulse-dot cancelled';
            cancelScanBtn.classList.add('hidden');
            deleteScanBtn.classList.remove('hidden');
            resetScanBtn();
            void loadHistory(true);
            schedulePoll(0);
        } catch (error) {
            statusText.textContent = error.message;
        } finally {
            cancelScanBtn.disabled = false;
            cancelScanBtn.textContent = 'Cancel scan';
        }
    });

    deleteScanBtn.addEventListener('click', async () => {
        if (!currentScanId || deleteScanBtn.disabled) return;
        const scanId = currentScanId;
        const confirmed = window.confirm(
            'Permanently delete this scan and all of its findings? This action cannot be undone.'
        );
        if (!confirmed) return;

        deleteScanBtn.disabled = true;
        deleteScanBtn.textContent = 'Deleting…';
        try {
            const res = await fetch(`/api/scans/${scanId}`, {
                method: 'DELETE',
                headers: {
                    'X-API-Key': sessionStorage.getItem('api_key') || '',
                    'X-Confirm-Scan-Delete': scanId
                }
            });
            if (res.status === 401) return location.reload();
            if (!res.ok) {
                const body = await res.json().catch(() => ({ error: 'Deletion failed.' }));
                throw new Error(body.error || 'Deletion failed.');
            }

            if (currentScanId === scanId) {
                stopPolling();
                stopElapsedTicker();
                currentScanId = null;
                allFindings = [];
                statusContainer.classList.add('hidden');
                resultsContainer.classList.add('hidden');
                resultsGrid.replaceChildren();
                pluginProgressList.replaceChildren();
                pluginProgressList.classList.add('hidden');
                cancelScanBtn.classList.add('hidden');
                deleteScanBtn.classList.add('hidden');
                scanTargetDisplay.textContent = '';
            }
            await loadHistory(true);
            historyMessage.textContent = 'Scan data permanently deleted.';
            historyMessage.classList.remove('hidden');
        } catch (error) {
            statusText.textContent = error.message;
        } finally {
            deleteScanBtn.disabled = false;
            deleteScanBtn.textContent = 'Delete scan data';
        }
    });

    // ─── Exports ───
    exportButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            const fmt = btn.dataset.exportFormat;
            if (fmt) void exportReport(fmt, btn);
        });
    });

    async function exportReport(format, button) {
        if (!currentScanId || button.disabled) return;
        const originalLabel = button.textContent;
        exportButtons.forEach(b => { b.disabled = true; });
        button.textContent = 'Exporting…';

        try {
            const url = `/api/scans/${encodeURIComponent(currentScanId)}/export?format=${encodeURIComponent(format)}`;
            const res = await fetch(url, {
                headers: { 'X-API-Key': sessionStorage.getItem('api_key') || '' }
            });
            if (res.status === 401) return location.reload();
            if (!res.ok) {
                const err = await res.json().catch(() => ({ error: 'Export failed.' }));
                throw new Error(err.error || 'Export failed.');
            }

            const blob = await res.blob();
            const ext = format === 'sarif' ? 'sarif.json' : format;
            const filename = `recon-scan-${currentScanId}.${ext}`;
            const objectUrl = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            anchor.href = objectUrl;
            anchor.download = filename;
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
        } catch (error) {
            resultsNote.textContent = error.message;
            resultsNote.classList.remove('hidden');
        } finally {
            button.textContent = originalLabel;
            exportButtons.forEach(b => { b.disabled = false; });
        }
    }

    historyRefresh.addEventListener('click', () => void loadHistory(true));
    historyMore.addEventListener('click', () => void loadHistory(false));

    async function loadHistory(reset) {
        if (historyLoading) return;
        historyLoading = true;
        historyRefresh.disabled = true;
        historyMore.disabled = true;

        if (reset) {
            historyCursor = null;
            historyList.replaceChildren();
            historyMessage.textContent = 'Loading scan history…';
            historyMessage.classList.remove('hidden');
        }

        try {
            const params = new URLSearchParams({ limit: '10' });
            if (historyCursor) params.set('cursor', historyCursor);
            const res = await fetch(`/api/scans?${params}`, {
                headers: { 'X-API-Key': sessionStorage.getItem('api_key') || '' }
            });
            if (res.status === 401) return location.reload();
            if (!res.ok) throw new Error('Could not load scan history.');
            const data = await res.json();
            (data.scans || []).forEach(scan => historyList.appendChild(createHistoryItem(scan)));
            historyCursor = data.next_cursor || null;
            historyMore.classList.toggle('hidden', !historyCursor);

            if (historyList.childElementCount === 0) {
                historyMessage.textContent = 'No scans yet.';
                historyMessage.classList.remove('hidden');
            } else {
                historyMessage.classList.add('hidden');
            }
        } catch (error) {
            historyMessage.textContent = error.message;
            historyMessage.classList.remove('hidden');
        } finally {
            historyLoading = false;
            historyRefresh.disabled = false;
            historyMore.disabled = false;
        }
    }

    function createHistoryItem(scan) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'history-item';
        const content = document.createElement('span');
        content.className = 'history-item-content';
        const target = document.createElement('span');
        target.className = 'history-target';
        target.textContent = scan.target || 'Unknown target';
        const meta = document.createElement('span');
        meta.className = 'history-meta';
        const created = new Date(scan.created_at);
        meta.textContent = `${Number(scan.finding_count) || 0} findings · ${Number.isNaN(created.getTime()) ? 'Unknown date' : created.toLocaleString()}`;
        content.append(target, meta);

        const status = document.createElement('span');
        const safeStatus = ['running', 'completed', 'partial', 'failed', 'cancelled'].includes(scan.status)
            ? scan.status
            : 'unknown';
        status.className = `history-status history-status-${safeStatus}`;
        status.textContent = safeStatus;
        button.append(content, status);
        button.addEventListener('click', () => openHistoricalScan(scan));
        return button;
    }

    function openHistoricalScan(scan) {
        stopPolling();
        stopElapsedTicker();
        currentScanId = scan.id;
        allFindings = [];
        resetFilters();
        resultsGrid.replaceChildren();
        resultsContainer.classList.add('hidden');
        statusContainer.classList.remove('hidden');
        scanTargetDisplay.textContent = scan.target || '';
        const status = String(scan.status || '').toLowerCase();
        statusText.textContent = status === 'partial' ? 'partial — finding limit reached' : status || 'loading';
        statusBadge.querySelector('.pulse-dot').className = status === 'running'
            ? 'pulse-dot'
            : `pulse-dot ${status}`;
        renderProgress(scan, status);
        cancelScanBtn.classList.toggle('hidden', status !== 'running');
        deleteScanBtn.classList.toggle('hidden', !['completed', 'partial', 'failed', 'cancelled'].includes(status));
        resetScanBtn();
        schedulePoll(0);
        statusContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    // ─── Stats ───
    function updateStats() {
        statTotal.textContent = allFindings.length;
        statCritical.textContent = allFindings.filter(f => sev(f) === 'critical').length;
        statHigh.textContent = allFindings.filter(f => sev(f) === 'high').length;
        statMedium.textContent = allFindings.filter(f => sev(f) === 'medium').length;
        statInfo.textContent = allFindings.filter(f => sev(f) === 'info' || sev(f) === 'low').length;
    }

    function sev(f) {
        const severity = (typeof f.severity === 'string' ? f.severity : 'info').toLowerCase();
        return ['critical', 'high', 'medium', 'low', 'info'].includes(severity) ? severity : 'info';
    }

    // ─── Filters, Search & Sort ───
    function updatePluginFilter() {
        const plugins = [...new Set(allFindings.map(f => f.plugin_name))].sort();
        const current = filterPlugin.value;
        filterPlugin.replaceChildren();
        const allOpt = document.createElement('option');
        allOpt.value = 'all';
        allOpt.textContent = 'All Plugins';
        filterPlugin.appendChild(allOpt);
        plugins.forEach(p => {
            const opt = document.createElement('option');
            opt.value = p;
            opt.textContent = p;
            filterPlugin.appendChild(opt);
        });
        filterPlugin.value = plugins.includes(current) ? current : 'all';
    }

    filterSearch.addEventListener('input', renderFindings);
    filterSeverity.addEventListener('change', renderFindings);
    filterPlugin.addEventListener('change', renderFindings);
    sortFindings.addEventListener('change', renderFindings);
    clearFiltersBtn.addEventListener('click', () => {
        resetFilters();
        renderFindings();
    });

    function findingMatchesQuery(finding, needle) {
        if (!needle) return true;
        const haystack = [
            finding.plugin_name || '',
            finding.finding_type || '',
            sev(finding),
            JSON.stringify(finding.data || {}),
        ].join(' ').toLowerCase();
        return haystack.includes(needle);
    }

    // ─── Render Findings ───
    function renderFindings() {
        resultsContainer.classList.remove('hidden');
        resultsGrid.replaceChildren();

        const query = filterSearch.value.trim().toLowerCase();
        const sevFilter = filterSeverity.value;
        const plugFilter = filterPlugin.value;
        const sortBy = sortFindings.value;

        const hasActiveFilter = query !== '' || sevFilter !== 'all' || plugFilter !== 'all';
        clearFiltersBtn.classList.toggle('hidden', !hasActiveFilter);

        const filtered = allFindings.filter(f => {
            if (sevFilter !== 'all' && sev(f) !== sevFilter) return false;
            if (plugFilter !== 'all' && f.plugin_name !== plugFilter) return false;
            if (!findingMatchesQuery(f, query)) return false;
            return true;
        });

        filtered.sort((a, b) => {
            if (sortBy === 'severity') {
                const diff = (SEVERITY_RANK[sev(a)] ?? 4) - (SEVERITY_RANK[sev(b)] ?? 4);
                if (diff !== 0) return diff;
            } else if (sortBy === 'plugin') {
                const cmp = String(a.plugin_name || '').localeCompare(String(b.plugin_name || ''));
                if (cmp !== 0) return cmp;
                const diff = (SEVERITY_RANK[sev(a)] ?? 4) - (SEVERITY_RANK[sev(b)] ?? 4);
                if (diff !== 0) return diff;
            }
            return Date.parse(b.created_at || 0) - Date.parse(a.created_at || 0);
        });

        if (allFindings.length === 0) {
            resultsCount.textContent = '0 findings';
        } else if (hasActiveFilter) {
            resultsCount.textContent = `Showing ${filtered.length} of ${allFindings.length} findings`;
        } else {
            resultsCount.textContent = `${allFindings.length} finding${allFindings.length === 1 ? '' : 's'}`;
        }

        resultsEmpty.textContent = allFindings.length === 0
            ? 'No findings have been reported yet.'
            : 'No findings match the selected filters.';
        resultsEmpty.classList.toggle('hidden', filtered.length !== 0);
        filtered.forEach(f => resultsGrid.appendChild(createFindingCard(f)));
    }

    function createFindingCard(f) {
        const card = document.createElement('article');
        card.className = 'finding-card';
        const severity = sev(f);
        const icon = pluginIcons[f.plugin_name] || '📋';
        const time = new Date(f.created_at).toLocaleTimeString();
        const pluginName = esc(f.plugin_name || 'unknown');
        const findingType = esc(formatType(f.finding_type || 'unknown'));
        const safeSeverity = esc(severity);
        const safeTime = esc(time);

        card.innerHTML = `
            <div class="finding-top">
                <div class="finding-plugin">${icon} ${pluginName}</div>
                <div class="finding-meta">
                    <span class="finding-time">${safeTime}</span>
                    <span class="severity-badge severity-${severity}">${safeSeverity}</span>
                </div>
            </div>
                <h3 class="finding-type">${findingType}</h3>
            <div class="finding-body">${renderData(f)}</div>
        `;
        return card;
    }

    function formatType(t) {
        return String(t).replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
    }

    // ─── Smart Data Rendering ───
    function renderData(f) {
        const d = f.data;
        if (!d || typeof d !== 'object') return `<pre>${esc(JSON.stringify(d, null, 2))}</pre>`;

        // Social profiles — clickable links
        if (f.finding_type === 'social_profile') {
            const url = d.profile_url || '';
            const href = safeHttpUrl(url);
            return `
                <div class="finding-row"><span class="finding-key">Platform</span><span class="finding-value">${esc(d.platform || '')}</span></div>
                <div class="finding-row"><span class="finding-key">Username</span><span class="finding-value">${esc(d.username || '')}</span></div>
                <div class="finding-row"><span class="finding-key">Profile</span><span class="finding-value">${href ? `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(url)}</a>` : esc(url)}</span></div>
            `;
        }

        // HTTP response
        if (f.finding_type === 'http_response') {
            const href = safeHttpUrl(d.url || '');
            return `
                <div class="finding-row"><span class="finding-key">URL</span><span class="finding-value">${href ? `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(d.url || '')}</a>` : esc(d.url || '')}</span></div>
                <div class="finding-row"><span class="finding-key">Status</span><span class="finding-value">${esc(String(d.status || ''))}</span></div>
                <div class="finding-row"><span class="finding-key">Server</span><span class="finding-value">${esc(d.server || '')}</span></div>
                <div class="finding-row"><span class="finding-key">WAF</span><span class="finding-value">${esc(d.waf || 'none')}</span></div>
                ${d.title ? `<div class="finding-row"><span class="finding-key">Title</span><span class="finding-value">${esc(d.title)}</span></div>` : ''}
            `;
        }

        // Open ports
        if (f.finding_type === 'open_ports') {
            const ports = (d.open_ports || []).join(', ');
            return `
                <div class="finding-row"><span class="finding-key">Target</span><span class="finding-value">${esc(d.target || '')}</span></div>
                <div class="finding-row"><span class="finding-key">IP</span><span class="finding-value">${esc(d.ip || '')}</span></div>
                <div class="finding-row"><span class="finding-key">Open Ports</span><span class="finding-value">${esc(ports)}</span></div>
            `;
        }

        // Subdomains
        if (f.finding_type === 'subdomain') {
            const sub = d.subdomain || '';
            const href = safeHttpUrl(`https://${sub}`);
            const value = href
                ? `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(sub)}</a>`
                : esc(sub);
            return `<div class="finding-row"><span class="finding-key">Subdomain</span><span class="finding-value">${value}</span></div>`;
        }

        // Data breach
        if (f.finding_type === 'data_breach') {
            const breaches = (d.breaches || []).slice(0, 20);
            return `
                <div class="finding-row"><span class="finding-key">Email</span><span class="finding-value">${esc(d.email || '')}</span></div>
                <div class="finding-row"><span class="finding-key">Breaches</span><span class="finding-value">${breaches.length} found</span></div>
                <ul class="finding-list">${breaches.map(b => `<li>💀 ${esc(b)}</li>`).join('')}</ul>
                ${d.breaches && d.breaches.length > 20 ? `<div class="finding-note">...and ${d.breaches.length - 20} more</div>` : ''}
            `;
        }

        // Security headers
        if (f.finding_type === 'security_headers_audit') {
            let html = `<div class="finding-row"><span class="finding-key">Score</span><span class="finding-value">${esc(d.score || '')}</span></div>`;
            if (d.missing_headers && d.missing_headers.length > 0) {
                html += `<ul class="finding-list">${d.missing_headers.map(h => `<li>❌ ${esc(h.header)} — ${esc(h.description)}</li>`).join('')}</ul>`;
            }
            if (d.present_headers && d.present_headers.length > 0) {
                html += `<ul class="finding-list">${d.present_headers.map(h => `<li>✅ ${esc(h.header)}</li>`).join('')}</ul>`;
            }
            return html;
        }

        // Robots.txt
        if (f.finding_type === 'robots_txt_analysis') {
            let html = `<div class="finding-row"><span class="finding-key">Rules</span><span class="finding-value">${d.total_rules || 0}</span></div>`;
            if (d.interesting_paths && d.interesting_paths.length > 0) {
                html += `<ul class="finding-list">${d.interesting_paths.map(p => `<li>⚠️ ${esc(p)}</li>`).join('')}</ul>`;
            }
            if (d.sitemaps && d.sitemaps.length > 0) {
                html += `<ul class="finding-list">${d.sitemaps.map(s => {
                    const href = safeHttpUrl(s);
                    return `<li>🗺️ ${href ? `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(s)}</a>` : esc(s)}</li>`;
                }).join('')}</ul>`;
            }
            return html;
        }

        // Tech stack
        if (f.finding_type === 'tech_stack') {
            const href = safeHttpUrl(d.url || '');
            return `
                <div class="finding-row"><span class="finding-key">URL</span><span class="finding-value">${href ? `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(d.url || '')}</a>` : esc(d.url || '')}</span></div>
                <ul class="finding-list">${(d.technologies || []).map(t => `<li>⚙️ ${esc(t)}</li>`).join('')}</ul>
            `;
        }

        // Exposed files
        if (f.finding_type === 'exposed_files') {
            return `<ul class="finding-list">${(d.exposed_paths || []).map(p => {
                const href = safeHttpUrl(`http://${d.target || ''}${p}`);
                return `<li>📂 ${href ? `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(p)}</a>` : esc(p)}</li>`;
            }).join('')}</ul>`;
        }

        // DNS records
        if (f.finding_type && f.finding_type.endsWith('_record')) {
            const values = d.ips || d.exchanges || d.texts || [];
            return `<ul class="finding-list">${values.map(v => `<li>${esc(v)}</li>`).join('')}</ul>`;
        }

        // IP intelligence
        if (f.finding_type === 'ip_intelligence') {
            return ['country', 'regionName', 'city', 'isp', 'org', 'as', 'query']
                .filter(k => d[k])
                .map(k => `<div class="finding-row"><span class="finding-key">${formatType(k)}</span><span class="finding-value">${esc(String(d[k]))}</span></div>`)
                .join('');
        }

        // Fallback: render all key-value pairs
        return Object.entries(d)
            .map(([k, v]) => {
                const val = typeof v === 'object' ? JSON.stringify(v) : String(v);
                const href = typeof v === 'string' ? safeHttpUrl(v) : '';
                const display = href
                    ? `<a href="${esc(href)}" target="_blank" rel="noopener">${esc(v)}</a>`
                    : esc(val);
                return `<div class="finding-row"><span class="finding-key">${esc(k)}</span><span class="finding-value">${display}</span></div>`;
            }).join('');
    }

    // ─── XSS-safe escape ───
    // Escapes both element-text and attribute contexts. The DOM textContent
    // trick does not escape quotes, so values interpolated into an attribute
    // (e.g. href="...") could break out; escape all five characters explicitly.
    function esc(s) {
        return String(s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function safeHttpUrl(value) {
        try {
            const url = new URL(String(value));
            return ['http:', 'https:'].includes(url.protocol) ? url.href : '';
        } catch {
            return '';
        }
    }
});

document.addEventListener('DOMContentLoaded', () => {
    // ─── DOM Elements ───
    const $ = id => document.getElementById(id);
    const apiKeyInput   = $('api-key-input');
    const authForm      = $('auth-form');
    const authBtn       = $('auth-btn');
    const authError     = $('auth-error');
    const authSection   = $('auth-section');
    const scanSection   = $('scan-section');
    const logoutBtn     = $('logout-btn');
    const targetInput   = $('target');
    const scanForm      = $('scan-form');
    const targetError   = $('target-error');
    const targetIcon    = $('target-icon');
    const scopeStatus   = $('scope-status');
    const scanBtn       = $('scan-btn');
    const cancelScanBtn = $('cancel-scan-btn');
    const deleteScanBtn = $('delete-scan-btn');
    const historyList   = $('history-list');
    const historyMessage = $('history-message');
    const historyRefresh = $('history-refresh');
    const historyMore   = $('history-more');
    const statusContainer = $('status-container');
    const statusText    = $('scan-status');
    const statusBadge   = $('status-badge');
    const scanTargetDisplay = $('scan-target-display');
    const progressFill  = $('progress-fill');
    const progressBar   = $('progress-bar');
    const resultsContainer = $('results-container');
    const resultsGrid   = $('results-grid');
    const resultsNote   = $('results-note');
    const resultsEmpty  = $('results-empty');
    const filterSeverity = $('filter-severity');
    const filterPlugin  = $('filter-plugin');
    const statTotal     = $('stat-total');
    const statCritical  = $('stat-critical');
    const statHigh      = $('stat-high');
    const statMedium    = $('stat-medium');
    const statInfo      = $('stat-info');

    let currentScanId = null;
    let pollTimer = null;
    let allFindings = [];
    let historyCursor = null;
    let historyLoading = false;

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
        currentScanId = null;
        historyCursor = null;
        historyList.replaceChildren();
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
        currentScanId = null;
        targetInput.removeAttribute('aria-invalid');
        targetError.classList.add('hidden');

        scanBtn.disabled = true;
        scanForm.setAttribute('aria-busy', 'true');
        scanBtn.querySelector('.btn-text').textContent = 'Scanning...';
        scanBtn.querySelector('.btn-loader').classList.remove('hidden');
        allFindings = [];
        resultsGrid.innerHTML = '';
        resultsEmpty.classList.add('hidden');
        resultsNote.classList.add('hidden');
        resultsContainer.classList.add('hidden');
        deleteScanBtn.classList.add('hidden');
        statusContainer.classList.remove('hidden');
        statusText.textContent = 'Initializing...';
        statusBadge.querySelector('.pulse-dot').className = 'pulse-dot';
        scanTargetDisplay.textContent = target;
        progressFill.className = 'progress-fill active';
        progressBar.setAttribute('aria-valuetext', 'Scan is initializing');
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
            void loadHistory(true);
            schedulePoll(0);
        } catch (error) {
            statusText.textContent = error.message;
            statusBadge.querySelector('.pulse-dot').className = 'pulse-dot failed';
            progressFill.className = 'progress-fill';
            progressBar.setAttribute('aria-valuetext', `Scan failed: ${error.message}`);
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
                cancelScanBtn.classList.add('hidden');
                deleteScanBtn.classList.add('hidden');
                statusText.textContent = 'not found';
                progressBar.setAttribute('aria-valuetext', 'Scan no longer exists');
                void loadHistory(true);
                return;
            }
            if (!sRes.ok) return;
            const sData = await sRes.json();
            const status = (sData.status || '').toLowerCase();
            statusText.textContent = status === 'partial' ? 'partial — finding limit reached' : status;
            progressBar.setAttribute('aria-valuetext', `Scan status: ${status || 'unknown'}`);

            cancelScanBtn.classList.toggle('hidden', status !== 'running');
            deleteScanBtn.classList.toggle('hidden', !['completed', 'partial', 'failed', 'cancelled'].includes(status));

            if (['completed', 'partial', 'failed', 'cancelled'].includes(status)) {
                shouldContinue = false;
                stopPolling();
                progressFill.className = status === 'completed'
                    ? 'progress-fill done'
                    : 'progress-fill stopped';
                statusBadge.querySelector('.pulse-dot').className = `pulse-dot ${status}`;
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
            progressBar.setAttribute('aria-valuetext', 'Connection interrupted; retrying');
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
            statusText.textContent = 'cancelled';
            progressFill.className = 'progress-fill stopped';
            progressBar.setAttribute('aria-valuetext', 'Scan status: cancelled');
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
                currentScanId = null;
                allFindings = [];
                statusContainer.classList.add('hidden');
                resultsContainer.classList.add('hidden');
                resultsGrid.replaceChildren();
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
        currentScanId = scan.id;
        allFindings = [];
        resultsGrid.replaceChildren();
        resultsContainer.classList.add('hidden');
        statusContainer.classList.remove('hidden');
        scanTargetDisplay.textContent = scan.target || '';
        const status = String(scan.status || '').toLowerCase();
        statusText.textContent = status === 'partial' ? 'partial — finding limit reached' : status || 'loading';
        statusBadge.querySelector('.pulse-dot').className = `pulse-dot ${status}`;
        progressFill.className = status === 'completed'
            ? 'progress-fill done'
            : status === 'running'
                ? 'progress-fill active'
                : 'progress-fill stopped';
        progressBar.setAttribute('aria-valuetext', `Scan status: ${status || 'loading'}`);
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

    // ─── Filters ───
    function updatePluginFilter() {
        const plugins = [...new Set(allFindings.map(f => f.plugin_name))].sort();
        const current = filterPlugin.value;
        filterPlugin.innerHTML = '<option value="all">All Plugins</option>';
        plugins.forEach(p => {
            const opt = document.createElement('option');
            opt.value = p;
            opt.textContent = p;
            filterPlugin.appendChild(opt);
        });
        filterPlugin.value = current;
    }

    filterSeverity.addEventListener('change', renderFindings);
    filterPlugin.addEventListener('change', renderFindings);

    // ─── Render Findings ───
    function renderFindings() {
        resultsContainer.classList.remove('hidden');
        resultsGrid.innerHTML = '';

        const sevFilter = filterSeverity.value;
        const plugFilter = filterPlugin.value;

        const filtered = allFindings.filter(f => {
            if (sevFilter !== 'all' && sev(f) !== sevFilter) return false;
            if (plugFilter !== 'all' && f.plugin_name !== plugFilter) return false;
            return true;
        });

        resultsEmpty.textContent = allFindings.length === 0
            ? 'No findings have been reported yet.'
            : 'No findings match the selected filters.';
        resultsEmpty.classList.toggle('hidden', filtered.length !== 0);
        filtered.forEach(f => resultsGrid.appendChild(createFindingCard(f)));
    }

    // ─── Plugin Icons ───
    const pluginIcons = {
        dns_info: '🔍', subdomain_crtsh: '🌐', http_probe: '📡', email_breach_xon: '💀',
        username_footprint: '👤', port_scanner: '🔌', ip_info: '📍', tech_stack_detector: '⚙️',
        sensitive_files_fuzzer: '📂', security_headers: '🛡️', robots_txt: '🤖',
    };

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

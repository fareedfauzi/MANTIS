/**
 * MANTIS Unified AI Provider Settings Component
 * Shared by MANTIS AI Settings and Binary Analysis Lab (Engine Settings & Run Overrides).
 *
 * Guarantees:
 * - Single source of truth driven by backend provider metadata (4 categories: api_key, local, cli, account).
 * - Displays ONLY fields relevant to the selected provider.
 * - Keeps per-provider configurations and unsaved edits independently; switching categories/providers
 *   or settings tabs never wipes saved configs or leaks credentials across providers.
 * - Never writes API keys or AI settings to localStorage/sessionStorage.
 * - Strictly separates Save Settings, Test Connection, Discover Models, Connect Account,
 *   Disconnect Account, and Clear Key (testing or connecting never silently mutates saved config).
 * - Clearly separates Account Auth Status, Executable Availability, and Verified Inference Status.
 */
(function () {
    'use strict';

    const MASK = '********';
    const DEFAULT_CATEGORIES = [
        { id: 'api_key', label: 'API Key Based' },
        { id: 'local', label: 'Local-Hosted LLM' },
        { id: 'cli', label: 'CLI Tools' },
        { id: 'account', label: 'Account / OAuth' },
    ];

    function esc(value) {
        return String(value == null ? '' : value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function shortUrlHost(url) {
        try {
            return new URL(url).hostname.replace(/^www\./, '');
        } catch {
            return url || '';
        }
    }

    async function apiJson(url, options) {
        const res = await fetch(url, options);
        const text = await res.text();
        let data = {};
        try {
            data = text ? JSON.parse(text) : {};
        } catch {
            data = { detail: text || `HTTP ${res.status}` };
        }
        if (!res.ok) {
            throw new Error(data.detail || data.error || data.message || `Request failed (HTTP ${res.status})`);
        }
        return data;
    }

    function createController(options) {
        const profile = options.profile || 'mantis_ai'; // 'mantis_ai' | 'binary_lab'
        const prefix = options.prefix || (profile === 'mantis_ai' ? 'ai' : 'bl-set');
        const showSaveButton = options.showSaveButton !== false;
        const showInheritToggle = Boolean(options.showInheritToggle);
        const showAdvancedLimits = options.showAdvancedLimits !== false;
        const endpoints = options.endpoints || (
            profile === 'binary_lab'
                ? {
                    settings: '/api/binary-lab/settings',
                    test: '/api/binary-lab/test-provider',
                    discover: '/api/binary-lab/models/discover',
                    clearKey: '/api/binary-lab/credentials/clear',
                    oauthStatus: '/api/ai/oauth/status',
                    oauthConnect: '/api/ai/oauth/connect',
                    oauthDisconnect: '/api/ai/oauth/disconnect',
                    detectExe: '/api/ai/detect-exe',
                }
                : {
                    settings: '/api/ai/settings',
                    test: '/api/ai/test',
                    discover: '/api/ai/models/discover',
                    clearKey: '/api/ai/credentials/clear',
                    oauthStatus: '/api/ai/oauth/status',
                    oauthConnect: '/api/ai/oauth/connect',
                    oauthDisconnect: '/api/ai/oauth/disconnect',
                    detectExe: '/api/ai/detect-exe',
                }
        );

        let container = null;
        let serverState = null;
        let activeCategory = 'api_key';
        let selectedProvider = 'openai';
        let useMantisAi = showInheritToggle ? true : false;
        let dirty = false;
        let exeProbeTimer = null;

        // Per-provider independent in-memory drafts (never touches localStorage)
        const drafts = {};
        // Live discovered models cached per provider for current session
        const discoveredModels = {};
        // Last transient action feedback (test/save/error) scoped per provider
        const lastActionFeedback = {};

        function getProviders() {
            return (serverState && Array.isArray(serverState.providers)) ? serverState.providers : [];
        }

        function getCategories() {
            return (serverState && Array.isArray(serverState.categories) && serverState.categories.length)
                ? serverState.categories
                : DEFAULT_CATEGORIES;
        }

        function getProviderMeta(pid) {
            return getProviders().find((p) => p.id === pid) || getProviders()[0] || null;
        }

        function getSavedConfig(pid) {
            const configs = (serverState && serverState.provider_configs) || {};
            const saved = configs[pid];
            if (saved) return saved;
            return {
                provider: pid,
                endpoint: '',
                model: '',
                executable_path: '',
                timeout_seconds: 30,
                max_output_tokens: 2200,
                api_key_set: false,
                api_key: '',
                saved: false,
                verification: { status: 'unverified', verified_at: '', verified_model: '', error: '', latency_ms: 0 },
            };
        }

        function getProviderDraft(pid) {
            if (!drafts[pid]) {
                const saved = getSavedConfig(pid);
                drafts[pid] = {
                    endpoint: saved.endpoint || '',
                    model: saved.model || '',
                    executable_path: saved.executable_path || '',
                    timeout_seconds: saved.timeout_seconds || 30,
                    max_output_tokens: saved.max_output_tokens || 2200,
                    api_key: saved.api_key_set ? MASK : '',
                    api_key_dirty: false,
                };
            }
            return drafts[pid];
        }

        function captureCurrentDomIntoDraft() {
            if (!container || !selectedProvider) return;
            const d = getProviderDraft(selectedProvider);
            const epEl = container.querySelector(`#${prefix}-endpoint`);
            const modelEl = container.querySelector(`#${prefix}-model`);
            const exeEl = container.querySelector(`#${prefix}-exe-path`);
            const keyEl = container.querySelector(`#${prefix}-key`);
            const timeoutEl = container.querySelector(`#${prefix}-timeout`);
            const maxTokEl = container.querySelector(`#${prefix}-max-tokens`);
            if (epEl) d.endpoint = epEl.value;
            if (modelEl) d.model = modelEl.value;
            if (exeEl) d.executable_path = exeEl.value;
            if (keyEl) {
                d.api_key = keyEl.value;
            }
            if (timeoutEl) d.timeout_seconds = Number(timeoutEl.value) || 30;
            if (maxTokEl) d.max_output_tokens = Number(maxTokEl.value) || 2200;
        }

        function syncFromServer(data, opts) {
            const forceReset = Boolean(opts && opts.forceReset);
            serverState = data || {};
            if (showInheritToggle && typeof serverState.use_mantis_ai === 'boolean') {
                if (!dirty || forceReset) {
                    useMantisAi = Boolean(serverState.use_mantis_ai);
                }
            }
            if (!dirty || forceReset) {
                Object.keys(drafts).forEach((k) => delete drafts[k]);
                const activePid = serverState.provider || 'openai';
                const meta = getProviderMeta(activePid);
                selectedProvider = meta ? meta.id : activePid;
                activeCategory = meta ? meta.category : 'api_key';
                dirty = false;
            } else {
                // Refresh non-dirty saved configs without overwriting the active provider's unsaved draft
                Object.keys(drafts).forEach((pid) => {
                    if (pid !== selectedProvider) {
                        delete drafts[pid];
                    }
                });
            }
            if (container) {
                render();
            }
        }

        function renderVerificationBadge(ver, savedCfg) {
            const status = (ver && ver.status) || 'unverified';
            if (status === 'verified') {
                const ms = ver.latency_ms ? ` · ${ver.latency_ms}ms` : '';
                const mod = ver.verified_model ? ` (${esc(ver.verified_model)})` : '';
                return `<span class="ai-state-chip verified" data-status="verified">Inference: Verified${mod}${ms}</span>`;
            }
            if (status === 'failed') {
                const err = ver.error ? ` — ${esc(ver.error.slice(0, 120))}` : '';
                return `<span class="ai-state-chip failed" data-status="failed">Inference: Verification Failed${err}</span>`;
            }
            if (savedCfg && savedCfg.saved) {
                return `<span class="ai-state-chip neutral" data-status="unverified">Inference: Saved (Not Verified)</span>`;
            }
            return `<span class="ai-state-chip neutral" data-status="unconfigured">Inference: Not Verified</span>`;
        }

        function renderInheritedBanner() {
            const summary = (serverState && serverState.mantis_ai_summary) || {};
            const avail = Boolean(summary.available);
            const ver = summary.verification || {};
            const providerLabel = summary.provider_label || summary.provider || 'Not configured';
            const modelText = summary.model ? `<code>${esc(summary.model)}</code>` : '<em>No model configured</em>';
            const detailLine = summary.category === 'cli'
                ? `Executable: <code>${esc(summary.executable_path || 'Auto-detect')}</code>`
                : (summary.category === 'account'
                    ? `Account: <strong>${summary.account_status?.connected ? esc(summary.account_status.email || 'Connected') : 'Not connected'}</strong>`
                    : `Endpoint: <code>${esc(summary.endpoint || 'Not set')}</code>`);

            return `
                <div class="bl-mantis-ai-banner" id="${prefix}-mantis-banner">
                    <div class="bl-mantis-ai-banner-content" style="width:100%">
                        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">
                            <strong>Inheriting MANTIS AI Profile: ${esc(providerLabel)}</strong>
                            <span class="ai-state-chip ${avail ? 'verified' : 'failed'}">${avail ? 'Ready' : 'Incomplete'}</span>
                        </div>
                        <div style="font-size:12px;color:var(--text-muted);display:flex;flex-wrap:wrap;gap:14px;align-items:center">
                            <span>Model: ${modelText}</span>
                            <span>${detailLine}</span>
                            ${renderVerificationBadge(ver, { saved: avail })}
                        </div>
                        ${!avail && summary.unavailable_reason ? `<div style="margin-top:6px;font-size:12px;color:#f87171">${esc(summary.unavailable_reason)}</div>` : ''}
                    </div>
                </div>
            `;
        }

        function renderExecutableStatus(meta, draft) {
            const st = meta.executable_status || {};
            const customVal = (draft.executable_path || '').trim();
            // If user edited custom path and hasn't re-validated yet, show current validation state
            const found = Boolean(st.executable_found);
            const pathStr = st.path || st.detected_path || '';
            const verStr = st.version ? ` (${esc(st.version)})` : '';
            if (found) {
                return `<div id="${prefix}-exe-status" class="ai-path-status-badge valid" data-exe-valid="true">Executable Found: <code>${esc(pathStr)}</code>${verStr}</div>`;
            }
            const errMsg = st.error || (customVal ? `Executable not found: ${customVal}` : `${meta.label} executable not found on this host.`);
            return `<div id="${prefix}-exe-status" class="ai-path-status-badge invalid" data-exe-valid="false">${esc(errMsg)}</div>`;
        }

        function renderOAuthSection(meta) {
            const acct = meta.account_status || {};
            const connected = Boolean(acct.connected);
            const expired = Boolean(acct.expired);
            const canRefresh = Boolean(acct.can_refresh);
            const hasSavedEmail = Boolean(acct.email);
            const canSignin = acct.interactive_signin_supported !== false;
            const badgeClass = connected && !expired ? 'signed-in' : 'not-signed-in';
            let badgeText = 'Account Not Connected';
            if (connected && !expired) {
                badgeText = `Account Connected: ${esc(acct.email || 'ChatGPT Account')}`;
            } else if (expired && canRefresh) {
                badgeText = `Session Expired (${esc(acct.email || 'ChatGPT Account')}) — reconnect or test to refresh`;
            } else if (expired || hasSavedEmail) {
                badgeText = `Session Expired (${esc(acct.email || 'ChatGPT Account')}) — click Reconnect Account to sign in again`;
            }

            const unavailable = (serverState && serverState.account_unavailable) || [];
            const unavailHtml = unavailable.length
                ? `<div class="ai-account-unavailable" id="${prefix}-account-unavailable">
                    <div class="ai-account-unavailable-head">Other consumer OAuth logins are not directly supported:</div>
                    <ul>
                        ${unavailable.map((item) => `
                            <li>
                                <strong>${esc(item.label)}:</strong> ${esc(item.reason)}
                                <span class="ai-account-alt">${esc(item.alternative)}</span>
                            </li>
                        `).join('')}
                    </ul>
                </div>`
                : '';

            return `
                <div class="ai-field" id="${prefix}-oauth-row">
                    <label>Account Authentication</label>
                    <div class="ai-sso-card">
                        <div class="ai-sso-status">
                            <span id="${prefix}-oauth-badge" class="ai-sso-badge ${badgeClass}" data-connected="${connected ? 'true' : 'false'}">${badgeText}</span>
                            ${!canSignin && acct.interactive_signin_reason ? `<div class="ai-capability-note">${esc(acct.interactive_signin_reason)}</div>` : ''}
                        </div>
                        <div class="ai-sso-actions">
                            <button type="button" id="${prefix}-btn-oauth-connect" class="btn-primary" ${!canSignin ? 'disabled title="' + esc(acct.interactive_signin_reason || 'Unavailable') + '"' : ''}>
                                ${(connected || hasSavedEmail) ? 'Reconnect Account' : 'Connect Account'}
                            </button>
                            <button type="button" id="${prefix}-btn-oauth-disconnect" class="btn-secondary" ${!(connected || hasSavedEmail) ? 'disabled' : ''}>
                                Disconnect Account
                            </button>
                        </div>
                    </div>
                    ${unavailHtml}
                </div>
            `;
        }

        function render() {
            if (!container || !serverState) return;
            const categories = getCategories();
            const providersInCat = getProviders().filter((p) => p.category === activeCategory);
            let meta = providersInCat.find((p) => p.id === selectedProvider) || providersInCat[0] || getProviderMeta(selectedProvider);
            if (!meta) return;
            selectedProvider = meta.id;

            const savedCfg = getSavedConfig(meta.id);
            const draft = getProviderDraft(meta.id);
            const cap = meta.capability || { supported: true, reason: '' };
            const isRestricted = cap.supported === false;
            const deployment = serverState.deployment || {};
            const isDesktopWorkstation = !deployment.is_server_mode && (deployment.platform === 'windows' || deployment.platform === 'macos');
            const modelsList = discoveredModels[meta.id] || [];
            const feedback = lastActionFeedback[meta.id] || null;
            const activeServerPid = serverState.provider || '';
            const isActiveSavedProvider = activeServerPid === meta.id && savedCfg.saved;

            const inheritToggleHtml = showInheritToggle
                ? `<div class="bl-inherit-row" style="margin-bottom:14px">
                    <label class="bl-toggle">
                        <input type="checkbox" id="${prefix}-use-mantis-ai" ${useMantisAi ? 'checked' : ''}>
                        <span class="bl-switch" aria-hidden="true"><i></i></span>
                        <span class="bl-toggle-copy">
                            <strong>Use MANTIS AI Settings</strong>
                            <small>Inherit the active MANTIS AI provider, model, endpoint, and credentials without duplicating configuration.</small>
                        </span>
                    </label>
                </div>`
                : '';

            const independentHtml = `
                <div class="ai-config-sections" id="${prefix}-independent-panel" ${useMantisAi ? 'style="display:none"' : ''}>
                    <div class="ai-field">
                        <label>Provider Category</label>
                        <div class="ai-category-pills" role="tablist">
                            ${categories.map((cat) => `
                                <button type="button" class="ai-category-pill ${cat.id === activeCategory ? 'active' : ''}" data-category="${esc(cat.id)}" role="tab" aria-selected="${cat.id === activeCategory ? 'true' : 'false'}">
                                    ${esc(cat.label)}
                                </button>
                            `).join('')}
                        </div>
                    </div>

                    <div class="ai-field-group">
                        <div class="ai-field">
                            <label for="${prefix}-provider">AI Provider</label>
                            <select id="${prefix}-provider">
                                ${providersInCat.map((p) => {
                                    const pSaved = getSavedConfig(p.id);
                                    const tag = p.id === activeServerPid && pSaved.saved ? ' (Active)' : (pSaved.saved ? ' (Saved)' : '');
                                    return `<option value="${esc(p.id)}" ${p.id === meta.id ? 'selected' : ''}>${esc(p.label)}${tag}</option>`;
                                }).join('')}
                            </select>
                        </div>

                        <div class="ai-field">
                            <label for="${prefix}-model">
                                Model Identifier
                                ${meta.supports_model_discovery ? `<button type="button" id="${prefix}-btn-discover-models" class="ai-inline-link-btn">Discover Models</button>` : ''}
                            </label>
                            <div class="ai-model-wrapper">
                                <input id="${prefix}-model" class="ai-mono-input" type="text" value="${esc(draft.model)}" placeholder="${meta.supports_model_discovery ? 'Enter model ID manually or click Discover Models' : 'Enter model ID manually (or leave blank for default)'}" autocomplete="off">
                                ${modelsList.length ? `
                                    <select id="${prefix}-discovered-select" class="ai-discovered-select" aria-label="Discovered models">
                                        <option value="">Select from ${modelsList.length} discovered model(s)…</option>
                                        ${modelsList.map((m) => `<option value="${esc(m)}" ${m === draft.model ? 'selected' : ''}>${esc(m)}</option>`).join('')}
                                    </select>
                                ` : ''}
                                ${meta.models_url ? `
                                    <div class="ai-model-list-hint">
                                        Official models catalogue: <a href="${esc(meta.models_url)}" target="_blank" rel="noopener noreferrer">${esc(shortUrlHost(meta.models_url))}</a>
                                    </div>
                                ` : `<div class="ai-model-list-hint">Enter the exact model ID exposed by your custom endpoint.</div>`}
                            </div>
                        </div>
                    </div>

                    ${isRestricted ? `<div class="ai-capability-banner">${esc(cap.reason || 'This provider is restricted in the current deployment mode.')}</div>` : ''}

                    ${meta.requires_endpoint ? `
                        <div class="ai-field" id="${prefix}-endpoint-row">
                            <label for="${prefix}-endpoint">
                                Endpoint URL
                                ${meta.default_endpoint ? `<button type="button" id="${prefix}-btn-default-endpoint" class="ai-inline-link-btn">Use Official Default</button>` : ''}
                            </label>
                            <input id="${prefix}-endpoint" class="ai-mono-input" type="text" value="${esc(draft.endpoint)}" placeholder="${esc(meta.default_endpoint || 'https://api.example.com/v1/chat/completions')}" autocomplete="off">
                        </div>
                    ` : ''}

                    ${meta.accepts_api_key ? `
                        <div class="ai-field" id="${prefix}-key-row">
                            <label for="${prefix}-key">
                                API Key ${meta.api_key_required ? '' : '<span class="ai-optional-tag">(Optional)</span>'}
                            </label>
                            <div class="api-input-wrapper">
                                <input id="${prefix}-key" class="ai-mono-input" type="password" value="${esc(draft.api_key)}" placeholder="${savedCfg.api_key_set ? 'Encrypted key stored server-side' : (meta.api_key_required ? 'Enter provider API key (encrypted server-side)' : 'Optional bearer key for authenticated proxy')}" autocomplete="new-password" data-mantis-ai-key="true">
                                <button type="button" id="${prefix}-btn-toggle-key" class="btn-toggle-key-mask" title="Show/Hide key" aria-label="Toggle API key visibility">👁</button>
                                ${savedCfg.api_key_set ? `<button type="button" id="${prefix}-btn-clear-key" class="btn-secondary ai-clear-key-btn">Clear Key</button>` : ''}
                            </div>
                        </div>
                    ` : ''}

                    ${meta.requires_executable ? `
                        <div class="ai-field" id="${prefix}-cli-row">
                            <label for="${prefix}-exe-path">
                                CLI Executable Path
                                <button type="button" id="${prefix}-btn-detect-exe" class="ai-inline-link-btn">Auto-Detect</button>
                            </label>
                            <div class="ai-path-wrapper">
                                <input id="${prefix}-exe-path" class="ai-mono-input" type="text" value="${esc(draft.executable_path)}" placeholder="${esc(meta.detected_executable_path || 'Leave blank to use detected executable on PATH')}" autocomplete="off">
                                ${isDesktopWorkstation ? `<button type="button" id="${prefix}-btn-browse-exe" class="btn-secondary ai-path-btn">Browse…</button>` : ''}
                            </div>
                            ${renderExecutableStatus(meta, draft)}
                        </div>
                    ` : ''}

                    ${meta.requires_oauth ? renderOAuthSection(meta) : ''}

                    ${showAdvancedLimits ? `
                        <div class="ai-field-group ai-field-group-narrow">
                            <div class="ai-field">
                                <label for="${prefix}-timeout">Timeout (seconds)</label>
                                <input id="${prefix}-timeout" type="number" min="5" max="300" value="${esc(draft.timeout_seconds)}">
                            </div>
                            <div class="ai-field">
                                <label for="${prefix}-max-tokens">Max Output Tokens</label>
                                <input id="${prefix}-max-tokens" type="number" min="128" max="32768" value="${esc(draft.max_output_tokens)}">
                            </div>
                        </div>
                    ` : ''}

                    <div class="ai-status-strip">
                        ${isActiveSavedProvider ? '<span class="ai-state-chip active">Active Profile</span>' : (savedCfg.saved ? '<span class="ai-state-chip neutral">Saved (Inactive)</span>' : '<span class="ai-state-chip neutral">Unsaved</span>')}
                        ${renderVerificationBadge(savedCfg.verification, savedCfg)}
                    </div>
                </div>
            `;

            const actionsHtml = `
                <div class="ai-settings-actions" style="margin-top:14px">
                    ${showSaveButton ? `<button type="button" id="${prefix}-btn-save" class="btn-primary" ${(!useMantisAi && isRestricted) ? 'disabled' : ''}>Save Settings</button>` : ''}
                    <button type="button" id="${prefix}-btn-test" class="btn-secondary" ${(!useMantisAi && isRestricted) ? 'disabled' : ''}>Test Connection</button>
                </div>
                <div id="${prefix}-action-status" class="ai-status-container ${feedback ? esc(feedback.kind) : ''}" style="${feedback ? '' : 'display:none'}">
                    ${feedback ? esc(feedback.message) : ''}
                </div>
            `;

            container.innerHTML = `
                ${inheritToggleHtml}
                ${showInheritToggle && useMantisAi ? renderInheritedBanner() : ''}
                ${independentHtml}
                ${actionsHtml}
            `;
            bindEvents(meta);
        }

        function setFeedback(kind, message) {
            const pid = useMantisAi ? '__inherited__' : selectedProvider;
            lastActionFeedback[pid] = { kind, message };
            if (!container) return;
            const box = container.querySelector(`#${prefix}-action-status`);
            if (!box) return;
            box.className = `ai-status-container ${kind}`;
            box.style.display = 'block';
            box.textContent = message;
        }

        function buildCurrentPayload() {
            captureCurrentDomIntoDraft();
            if (showInheritToggle && useMantisAi) {
                return { use_mantis_ai: true };
            }
            const meta = getProviderMeta(selectedProvider);
            const draft = getProviderDraft(selectedProvider);
            const payload = {
                provider: selectedProvider,
                enabled: true,
                model: (draft.model || '').trim(),
                timeout_seconds: Number(draft.timeout_seconds) || 30,
                max_output_tokens: Number(draft.max_output_tokens) || 2200,
            };
            if (showInheritToggle) {
                payload.use_mantis_ai = false;
            }
            if (meta && meta.requires_endpoint) {
                payload.endpoint = (draft.endpoint || '').trim();
                if (profile === 'binary_lab') payload.api_url = payload.endpoint;
            }
            if (meta && meta.requires_executable) {
                payload.executable_path = (draft.executable_path || '').trim();
                if (profile === 'binary_lab') payload.executable = payload.executable_path;
            }
            if (meta && meta.accepts_api_key) {
                const rawKey = (draft.api_key || '').trim();
                if (draft.api_key_dirty && rawKey !== MASK) {
                    payload.api_key = rawKey;
                }
            }
            return payload;
        }

        async function runExeValidation(pid, customPath) {
            try {
                const url = `${endpoints.detectExe}?provider=${encodeURIComponent(pid)}&path=${encodeURIComponent(customPath || '')}&include_version=true`;
                const res = await apiJson(url);
                const meta = getProviderMeta(pid);
                if (meta) {
                    meta.executable_status = {
                        provider: pid,
                        executable_found: Boolean(res.executable_found),
                        path: res.path || '',
                        detected_path: res.detected_path || '',
                        source: res.source || '',
                        version: res.version || '',
                        error: res.error || '',
                    };
                    if (res.detected_path) meta.detected_executable_path = res.detected_path;
                }
                if (container && selectedProvider === pid) {
                    const badge = container.querySelector(`#${prefix}-exe-status`);
                    if (badge && meta) {
                        const tmp = document.createElement('div');
                        tmp.innerHTML = renderExecutableStatus(meta, getProviderDraft(pid));
                        badge.replaceWith(tmp.firstElementChild);
                    }
                }
            } catch (err) {
                if (container && selectedProvider === pid) {
                    const badge = container.querySelector(`#${prefix}-exe-status`);
                    if (badge) {
                        badge.className = 'ai-path-status-badge invalid';
                        badge.dataset.exeValid = 'false';
                        badge.textContent = err.message || 'Executable validation failed.';
                    }
                }
            }
        }

        async function handleSave() {
            const payload = buildCurrentPayload();
            setFeedback('testing', 'Saving settings…');
            try {
                let updated;
                if (typeof options.onSave === 'function') {
                    updated = await options.onSave(payload);
                } else {
                    updated = await apiJson(endpoints.settings, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(payload),
                    });
                }
                dirty = false;
                delete drafts[selectedProvider];
                syncFromServer(updated, { forceReset: false });
                setFeedback('success', 'Settings saved.');
                if (typeof options.onChange === 'function') options.onChange(updated);
            } catch (err) {
                setFeedback('error', err.message || 'Failed to save settings.');
            }
        }

        async function handleTest() {
            const payload = buildCurrentPayload();
            setFeedback('testing', 'Running live inference probe…');
            try {
                const res = await apiJson(endpoints.test, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload),
                });
                const ms = res.latency_ms ? ` in ${res.latency_ms}ms` : '';
                // Refresh verification metadata from backend WITHOUT overwriting unsaved form drafts!
                if (res.saved_verification_updated) {
                    try {
                        const fresh = await apiJson(endpoints.settings);
                        const wasDirty = dirty;
                        dirty = true;
                        syncFromServer(fresh, { forceReset: false });
                        dirty = wasDirty;
                    } catch { /* ignore refresh error */ }
                }
                setFeedback('success', `Connection verified (${res.provider_label || res.provider} · ${res.model}${ms}). Settings were not modified.`);
                if (typeof options.onTestComplete === 'function') options.onTestComplete(res);
            } catch (err) {
                const meta = getProviderMeta(selectedProvider);
                if (meta && meta.requires_oauth) {
                    try {
                        const fresh = await apiJson(endpoints.settings);
                        const wasDirty = dirty;
                        dirty = true;
                        syncFromServer(fresh, { forceReset: false });
                        dirty = wasDirty;
                    } catch { /* ignore refresh error */ }
                }
                setFeedback('error', `Connection test failed: ${err.message}`);
            }
        }

        async function handleDiscoverModels() {
            const payload = buildCurrentPayload();
            const btn = container && container.querySelector(`#${prefix}-btn-discover-models`);
            if (btn) {
                btn.disabled = true;
                btn.textContent = 'Discovering…';
            }
            setFeedback('testing', 'Discovering models from provider…');
            try {
                const res = await apiJson(endpoints.discover, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload),
                });
                const list = Array.isArray(res.models) ? res.models : [];
                discoveredModels[selectedProvider] = list;
                render();
                setFeedback('success', list.length
                    ? `Discovered ${list.length} model(s). Select one or enter a model ID manually.`
                    : 'Provider returned an empty model list. Enter a model ID manually.');
            } catch (err) {
                const meta = getProviderMeta(selectedProvider);
                if (meta && meta.requires_oauth) {
                    try {
                        const fresh = await apiJson(endpoints.settings);
                        const wasDirty = dirty;
                        dirty = true;
                        syncFromServer(fresh, { forceReset: false });
                        dirty = wasDirty;
                    } catch { /* ignore refresh error */ }
                }
                setFeedback('error', `Model discovery failed: ${err.message}`);
            } finally {
                const b = container && container.querySelector(`#${prefix}-btn-discover-models`);
                if (b) {
                    b.disabled = false;
                    b.textContent = 'Discover Models';
                }
            }
        }

        async function handleClearKey() {
            const pid = selectedProvider;
            setFeedback('testing', 'Clearing stored API key…');
            try {
                const updated = await apiJson(endpoints.clearKey, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ provider: pid, profile }),
                });
                delete drafts[pid];
                syncFromServer(updated, { forceReset: false });
                setFeedback('success', 'Stored API key cleared for this provider.');
                if (typeof options.onChange === 'function') options.onChange(updated);
            } catch (err) {
                setFeedback('error', `Failed to clear key: ${err.message}`);
            }
        }

        async function handleOAuthConnect() {
            const btn = container && container.querySelector(`#${prefix}-btn-oauth-connect`);
            if (btn) {
                btn.disabled = true;
                btn.textContent = 'Waiting for browser sign-in…';
            }
            setFeedback('testing', 'Complete ChatGPT sign-in in the browser window. Saved provider settings will not be modified.');
            try {
                const res = await apiJson(endpoints.oauthConnect, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ provider: selectedProvider, profile }),
                });
                const fresh = await apiJson(endpoints.settings);
                const wasDirty = dirty;
                dirty = true;
                syncFromServer(fresh, { forceReset: false });
                dirty = wasDirty;
                const email = (res.data && res.data.email) || '';
                setFeedback('success', `Account connected${email ? ` (${email})` : ''}. Click Save Settings to activate this provider.`);
                if (typeof options.onChange === 'function') options.onChange(fresh);
            } catch (err) {
                setFeedback('error', `Account sign-in failed: ${err.message}`);
            } finally {
                render();
            }
        }

        async function handleOAuthDisconnect() {
            setFeedback('testing', 'Disconnecting account and revoking local tokens…');
            try {
                await apiJson(endpoints.oauthDisconnect, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ provider: selectedProvider, profile }),
                });
                const fresh = await apiJson(endpoints.settings);
                const wasDirty = dirty;
                dirty = true;
                syncFromServer(fresh, { forceReset: false });
                dirty = wasDirty;
                setFeedback('success', 'Account disconnected.');
                if (typeof options.onChange === 'function') options.onChange(fresh);
            } catch (err) {
                setFeedback('error', `Failed to disconnect account: ${err.message}`);
            }
        }

        function bindEvents(meta) {
            if (!container) return;

            const inheritEl = container.querySelector(`#${prefix}-use-mantis-ai`);
            if (inheritEl) {
                inheritEl.addEventListener('change', () => {
                    captureCurrentDomIntoDraft();
                    useMantisAi = Boolean(inheritEl.checked);
                    dirty = true;
                    render();
                });
            }

            container.querySelectorAll('.ai-category-pill').forEach((btn) => {
                btn.addEventListener('click', () => {
                    captureCurrentDomIntoDraft();
                    const cat = btn.getAttribute('data-category');
                    if (!cat || cat === activeCategory) return;
                    activeCategory = cat;
                    const inCat = getProviders().filter((p) => p.category === cat);
                    const activeSaved = serverState && serverState.provider;
                    const preferred = inCat.find((p) => p.id === activeSaved)
                        || inCat.find((p) => getSavedConfig(p.id).saved)
                        || inCat[0];
                    if (preferred) selectedProvider = preferred.id;
                    render();
                });
            });

            const provSelect = container.querySelector(`#${prefix}-provider`);
            if (provSelect) {
                provSelect.addEventListener('change', () => {
                    captureCurrentDomIntoDraft();
                    selectedProvider = provSelect.value;
                    render();
                });
            }

            const trackField = (sel, field, isKey) => {
                const el = container.querySelector(sel);
                if (!el) return;
                el.addEventListener('input', () => {
                    const d = getProviderDraft(selectedProvider);
                    d[field] = el.value;
                    if (isKey) d.api_key_dirty = true;
                    dirty = true;
                });
            };
            trackField(`#${prefix}-endpoint`, 'endpoint', false);
            trackField(`#${prefix}-model`, 'model', false);
            trackField(`#${prefix}-key`, 'api_key', true);
            trackField(`#${prefix}-timeout`, 'timeout_seconds', false);
            trackField(`#${prefix}-max-tokens`, 'max_output_tokens', false);

            const exeInput = container.querySelector(`#${prefix}-exe-path`);
            if (exeInput) {
                exeInput.addEventListener('input', () => {
                    const d = getProviderDraft(selectedProvider);
                    d.executable_path = exeInput.value;
                    dirty = true;
                    clearTimeout(exeProbeTimer);
                    const pidNow = selectedProvider;
                    exeProbeTimer = setTimeout(() => runExeValidation(pidNow, exeInput.value.trim()), 350);
                });
            }

            const discoveredSel = container.querySelector(`#${prefix}-discovered-select`);
            if (discoveredSel) {
                discoveredSel.addEventListener('change', () => {
                    if (!discoveredSel.value) return;
                    const d = getProviderDraft(selectedProvider);
                    d.model = discoveredSel.value;
                    dirty = true;
                    const modelEl = container.querySelector(`#${prefix}-model`);
                    if (modelEl) modelEl.value = discoveredSel.value;
                });
            }

            const defEpBtn = container.querySelector(`#${prefix}-btn-default-endpoint`);
            if (defEpBtn && meta.default_endpoint) {
                defEpBtn.addEventListener('click', () => {
                    const d = getProviderDraft(selectedProvider);
                    d.endpoint = meta.default_endpoint;
                    dirty = true;
                    const epEl = container.querySelector(`#${prefix}-endpoint`);
                    if (epEl) epEl.value = meta.default_endpoint;
                });
            }

            const toggleKeyBtn = container.querySelector(`#${prefix}-btn-toggle-key`);
            if (toggleKeyBtn) {
                toggleKeyBtn.addEventListener('click', () => {
                    const keyEl = container.querySelector(`#${prefix}-key`);
                    if (!keyEl) return;
                    keyEl.type = keyEl.type === 'password' ? 'text' : 'password';
                });
            }

            const clearKeyBtn = container.querySelector(`#${prefix}-btn-clear-key`);
            if (clearKeyBtn) {
                clearKeyBtn.addEventListener('click', handleClearKey);
            }

            const discoverBtn = container.querySelector(`#${prefix}-btn-discover-models`);
            if (discoverBtn) {
                discoverBtn.addEventListener('click', handleDiscoverModels);
            }

            const detectExeBtn = container.querySelector(`#${prefix}-btn-detect-exe`);
            if (detectExeBtn) {
                detectExeBtn.addEventListener('click', async () => {
                    const pid = selectedProvider;
                    await runExeValidation(pid, '');
                    const m = getProviderMeta(pid);
                    if (m && m.detected_executable_path) {
                        const d = getProviderDraft(pid);
                        d.executable_path = m.detected_executable_path;
                        dirty = true;
                        const el = container.querySelector(`#${prefix}-exe-path`);
                        if (el) el.value = m.detected_executable_path;
                    }
                });
            }

            const browseExeBtn = container.querySelector(`#${prefix}-btn-browse-exe`);
            if (browseExeBtn) {
                browseExeBtn.addEventListener('click', async () => {
                    try {
                        const res = await apiJson('/api/binary-lab/select-executable');
                        if (res && res.path && !res.cancelled) {
                            const d = getProviderDraft(selectedProvider);
                            d.executable_path = res.path;
                            dirty = true;
                            const el = container.querySelector(`#${prefix}-exe-path`);
                            if (el) el.value = res.path;
                            runExeValidation(selectedProvider, res.path);
                        }
                    } catch (err) {
                        setFeedback('error', err.message || 'File picker unavailable.');
                    }
                });
            }

            const connectBtn = container.querySelector(`#${prefix}-btn-oauth-connect`);
            if (connectBtn) connectBtn.addEventListener('click', handleOAuthConnect);

            const disconnectBtn = container.querySelector(`#${prefix}-btn-oauth-disconnect`);
            if (disconnectBtn) disconnectBtn.addEventListener('click', handleOAuthDisconnect);

            const saveBtn = container.querySelector(`#${prefix}-btn-save`);
            if (saveBtn) saveBtn.addEventListener('click', handleSave);

            const testBtn = container.querySelector(`#${prefix}-btn-test`);
            if (testBtn) testBtn.addEventListener('click', handleTest);
        }

        return {
            mount(el, initialData) {
                container = el;
                if (initialData) {
                    syncFromServer(initialData, { forceReset: true });
                }
            },
            update(data, opts) {
                syncFromServer(data, opts || {});
            },
            getPayload() {
                return buildCurrentPayload();
            },
            isDirty() {
                return dirty;
            },
            save: handleSave,
            test: handleTest,
            getSelectedProvider() {
                return selectedProvider;
            },
            getActiveCategory() {
                return activeCategory;
            },
        };
    }

    window.MantisAIProviderUI = { createController };
})();

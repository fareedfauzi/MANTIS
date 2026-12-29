/**
 * MANTIS Unified AI Provider Settings Component
 * Shared by MANTIS AI Settings and Binary Analysis Lab (Engine Settings & Run Overrides).
 *
 * Guarantees:
 * - Single source of truth driven by backend provider metadata (4 categories: api_key, local, cli, account).
 * - Progressive disclosure: shows only fields relevant to the selected provider; collapses advanced parameters
 *   and OAuth explanations by default.
 * - Logical configuration flow: Category -> Provider -> Connection -> Model -> Advanced -> Actions.
 * - Keeps per-provider configurations and unsaved edits independently in memory (never touches localStorage).
 * - Preserves focus and input state via targeted in-place DOM updates; prevents duplicate async submissions.
 * - Strictly separates Save Settings, Test Connection, Discover Models, Connect/Disconnect, Discard, and
 *   two-step confirmed Clear Key.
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
    const CATEGORY_ICONS = {
        api_key: 'key',
        local: 'dns',
        cli: 'terminal',
        account: 'admin_panel_settings',
    };
    const AI_LOGO_BASE = 'assets/provider-logos/';
    const AI_PROVIDER_LOGOS = {
        openai: 'openai.png',
        anthropic: 'anthropic.svg',
        gemini: 'gemini.svg',
        deepseek: 'deepseek.svg',
        openrouter: 'openrouter.svg',
        groq: 'groq.png',
        together: 'together.png',
        mistral: 'mistral.svg',
        xai: 'xai.svg',
        azure_openai: 'azure.png',
        openai_compatible: null,
        ollama: 'ollama.svg',
        lmstudio: 'lmstudio.png',
        litellm: 'litellm.png',
        claude_code: 'claude.svg',
        codex_cli: 'openai.png',
        antigravity: null,
        copilot_cli: 'githubcopilot.svg',
        opencode: null,
        chatgpt_oauth: 'openai.png',
    };

    function renderAiProviderLogo(pid, label, imgId) {
        const file = AI_PROVIDER_LOGOS[pid];
        if (!file) {
            return `<span class="ak-logo-box ak-logo-fallback ai-provider-logo-box" id="${esc(imgId)}" aria-hidden="true"><span class="material-symbols-outlined">psychology</span></span>`;
        }
        const src = `${AI_LOGO_BASE}${file}`;
        return `<span class="ak-logo-box ai-provider-logo-box"><img class="ak-logo-img" id="${esc(imgId)}" src="${esc(src)}" alt="${esc(label)} logo" loading="lazy" decoding="async" onerror="window.MantisFallbackLogo ? window.MantisFallbackLogo(this,'psychology') : (this.style.display='none')"></span>`;
    }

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
        let busyAction = null; // 'save' | 'test' | 'discover' | 'clear_key' | 'oauth' | null
        let keyRevealed = false;
        let confirmingClearKey = false;
        let advancedOpen = false;
        let modelFilterQuery = '';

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

        function isCurrentProviderModified() {
            if (showInheritToggle && serverState && typeof serverState.use_mantis_ai === 'boolean') {
                if (useMantisAi !== Boolean(serverState.use_mantis_ai)) return true;
                if (useMantisAi) return false;
            }
            const meta = getProviderMeta(selectedProvider);
            const saved = getSavedConfig(selectedProvider);
            const draft = getProviderDraft(selectedProvider);
            if ((serverState && serverState.provider) !== selectedProvider && saved.saved) {
                return true;
            }
            if ((draft.model || '').trim() !== (saved.model || '').trim()) return true;
            if (meta && meta.requires_endpoint && (draft.endpoint || '').trim() !== (saved.endpoint || '').trim()) return true;
            if (meta && meta.requires_executable && (draft.executable_path || '').trim() !== (saved.executable_path || '').trim()) return true;
            if (meta && meta.accepts_api_key && draft.api_key_dirty && (draft.api_key || '').trim() !== (saved.api_key_set ? MASK : '')) return true;
            if (showAdvancedLimits) {
                if ((Number(draft.timeout_seconds) || 30) !== (Number(saved.timeout_seconds) || 30)) return true;
                if ((Number(draft.max_output_tokens) || 2200) !== (Number(saved.max_output_tokens) || 2200)) return true;
            }
            return dirty;
        }

        function canDiscoverModels(meta, draft, savedCfg) {
            if (!meta || !meta.supports_model_discovery) return { ok: false, reason: 'Model discovery is not supported for this provider.' };
            if (meta.requires_endpoint && !(draft.endpoint || '').trim()) {
                return { ok: false, reason: 'Enter an Endpoint URL in Connection Configuration first.' };
            }
            if (meta.accepts_api_key && meta.api_key_required) {
                const rawKey = (draft.api_key || '').trim();
                const hasKey = Boolean(savedCfg.api_key_set && !draft.api_key_dirty) || Boolean(rawKey && rawKey !== MASK);
                if (!hasKey) {
                    return { ok: false, reason: 'Enter an API Key in Connection Configuration first.' };
                }
            }
            if (meta.requires_oauth && !(meta.account_status && meta.account_status.connected)) {
                return { ok: false, reason: 'Connect your account first to discover models.' };
            }
            return { ok: true, reason: '' };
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
            if (keyEl) d.api_key = keyEl.value;
            if (timeoutEl) d.timeout_seconds = Number(timeoutEl.value) || 30;
            if (maxTokEl) d.max_output_tokens = Number(maxTokEl.value) || 2200;
        }

        function syncFromServer(data, opts) {
            const forceReset = Boolean(opts && opts.forceReset);
            const skipRender = Boolean(opts && opts.skipRender);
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
                confirmingClearKey = false;
            } else {
                Object.keys(drafts).forEach((pid) => {
                    if (pid !== selectedProvider) delete drafts[pid];
                });
            }
            if (container && !skipRender) {
                render();
            } else if (container && skipRender) {
                updateDynamicStates();
            }
        }

        function renderVerificationChip(ver, savedCfg, modified) {
            if (modified) {
                return `<span class="ai-state-chip modified" data-status="modified"><span class="material-symbols-outlined" aria-hidden="true">edit_square</span> Unsaved edits — save or re-test</span>`;
            }
            const status = (ver && ver.status) || 'unverified';
            if (status === 'verified') {
                const ms = ver.latency_ms ? ` · ${ver.latency_ms}ms` : '';
                const mod = ver.verified_model ? ` (${esc(ver.verified_model)})` : '';
                return `<span class="ai-state-chip verified" data-status="verified"><span class="material-symbols-outlined" aria-hidden="true">check_circle</span> Verified${mod}${ms}</span>`;
            }
            if (status === 'failed') {
                const err = ver.error ? ` — ${esc(ver.error.slice(0, 100))}` : '';
                return `<span class="ai-state-chip failed" data-status="failed"><span class="material-symbols-outlined" aria-hidden="true">cancel</span> Verification Failed${err}</span>`;
            }
            if (savedCfg && savedCfg.saved) {
                return `<span class="ai-state-chip neutral" data-status="unverified"><span class="material-symbols-outlined" aria-hidden="true">radio_button_checked</span> Saved (Not Verified)</span>`;
            }
            return `<span class="ai-state-chip neutral" data-status="unconfigured"><span class="material-symbols-outlined" aria-hidden="true">fiber_manual_record</span> Not Configured</span>`;
        }

        function renderInheritedBanner() {
            const summary = (serverState && serverState.mantis_ai_summary) || {};
            const availability = summary.availability || { available: Boolean(summary.available), message: summary.unavailable_reason };
            const avail = Boolean(availability.available);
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
                    <div class="bl-mantis-ai-banner-content">
                        <div class="ai-inherit-head">
                            <strong>Inheriting MANTIS AI Profile: ${esc(providerLabel)}</strong>
                            <span class="ai-state-chip ${avail ? 'verified' : 'failed'}">${avail ? 'Ready' : (availability.state === 'disconnected' ? 'Disconnected' : 'Incomplete')}</span>
                        </div>
                        <div class="ai-inherit-meta">
                            <span>Model: ${modelText}</span>
                            <span>${detailLine}</span>
                            ${renderVerificationChip(ver, { saved: avail }, false)}
                        </div>
                    </div>
                </div>
            `;
        }

        function renderExecutableStatus(meta, draft) {
            const st = meta.executable_status || {};
            const customVal = (draft.executable_path || '').trim();
            const found = Boolean(st.executable_found);
            const pathStr = st.path || st.detected_path || '';
            const verStr = st.version ? ` · ${esc(st.version)}` : '';
            if (found) {
                return `<div id="${prefix}-exe-status" class="ai-path-status-badge valid" data-exe-valid="true"><span class="material-symbols-outlined" aria-hidden="true">check_circle</span><span>Found: <code>${esc(pathStr)}</code>${verStr}</span></div>`;
            }
            const errMsg = st.error || (customVal ? `Executable not found: ${customVal}` : `${meta.label} executable not found on this host.`);
            return `<div id="${prefix}-exe-status" class="ai-path-status-badge invalid" data-exe-valid="false"><span class="material-symbols-outlined" aria-hidden="true">warning</span><span>${esc(errMsg)}</span></div>`;
        }

        function renderOAuthSection(meta) {
            const acct = meta.account_status || {};
            const connected = Boolean(acct.connected);
            const expired = Boolean(acct.expired);
            const canRefresh = Boolean(acct.can_refresh);
            const hasSavedEmail = Boolean(acct.email);
            const canSignin = acct.interactive_signin_supported !== false;
            const badgeClass = connected && !expired ? 'signed-in' : 'not-signed-in';
            const badgeIcon = connected && !expired ? 'check_circle' : 'error';
            let badgeText = 'Not Connected';
            if (connected && !expired) {
                badgeText = `Connected as ${esc(acct.email || 'ChatGPT Account')}`;
            } else if (expired && canRefresh) {
                badgeText = `Session expired (${esc(acct.email || 'ChatGPT Account')}) — reconnect or test to refresh`;
            } else if (expired || hasSavedEmail) {
                badgeText = `Session expired (${esc(acct.email || 'ChatGPT Account')}) — sign in again`;
            }

            const unavailable = (serverState && serverState.account_unavailable) || [];
            const unavailHtml = unavailable.length
                ? `<details class="ai-disclosure" id="${prefix}-account-unavailable">
                    <summary><span class="material-symbols-outlined" aria-hidden="true">info</span> Why aren't Claude, Qwen, MiniMax, or Grok listed here?</summary>
                    <ul class="ai-disclosure-list">
                        ${unavailable.map((item) => `
                            <li>
                                <strong>${esc(item.label)}:</strong> ${esc(item.reason)}
                                <span class="ai-account-alt">${esc(item.alternative)}</span>
                            </li>
                        `).join('')}
                    </ul>
                </details>`
                : '';

            return `
                <div class="ai-field" id="${prefix}-oauth-row">
                    <label>Account Authentication</label>
                    <div class="ai-sso-card">
                        <div class="ai-sso-status">
                            <span id="${prefix}-oauth-badge" class="ai-sso-badge ${badgeClass}" data-connected="${connected ? 'true' : 'false'}">
                                <span class="material-symbols-outlined" aria-hidden="true">${badgeIcon}</span> ${badgeText}
                            </span>
                            ${!canSignin && acct.interactive_signin_reason ? `<div class="ai-capability-note">${esc(acct.interactive_signin_reason)}</div>` : ''}
                        </div>
                        <div class="ai-sso-actions">
                            <button type="button" id="${prefix}-btn-oauth-connect" class="ai-btn ai-btn-primary" ${(!canSignin || busyAction === 'oauth') ? 'disabled' : ''} ${!canSignin ? 'title="' + esc(acct.interactive_signin_reason || 'Unavailable') + '"' : ''}>
                                <span class="material-symbols-outlined ${busyAction === 'oauth' ? "ms-spin" : ""}" aria-hidden="true">${busyAction === 'oauth' ? 'progress_activity' : 'open_in_new'}</span>
                                ${(connected || hasSavedEmail) ? 'Reconnect Account' : 'Connect Account'}
                            </button>
                            <button type="button" id="${prefix}-btn-oauth-disconnect" class="ai-btn ai-btn-ghost" ${!(connected || hasSavedEmail) || busyAction === 'oauth' ? 'disabled' : ''}>
                                Disconnect
                            </button>
                        </div>
                    </div>
                    ${unavailHtml}
                </div>
            `;
        }

        function renderDiscoveredModelsHtml(modelsList, currentModel) {
            if (!modelsList.length) return '';
            const q = modelFilterQuery.trim().toLowerCase();
            const filtered = q ? modelsList.filter((m) => m.toLowerCase().includes(q)) : modelsList;
            const searchHtml = modelsList.length > 6
                ? `<div class="ai-discovered-search">
                    <span class="material-symbols-outlined" aria-hidden="true">search</span>
                    <input type="text" id="${prefix}-discovered-filter" class="ai-mono-input" value="${esc(modelFilterQuery)}" placeholder="Filter ${modelsList.length} discovered models…" autocomplete="off">
                   </div>`
                : '';
            return `
                <div class="ai-discovered-wrap" id="${prefix}-discovered-wrap">
                    ${searchHtml}
                    <select id="${prefix}-discovered-select" class="ai-select ai-mono-input ai-discovered-select" aria-label="Discovered models">
                        <option value="">Select from ${filtered.length}${q ? ` of ${modelsList.length}` : ''} discovered model(s)…</option>
                        ${filtered.map((m) => `<option value="${esc(m)}" ${m === currentModel ? 'selected' : ''}>${esc(m)}</option>`).join('')}
                    </select>
                </div>
            `;
        }

        function renderClearKeyControls(savedCfg) {
            if (!savedCfg.api_key_set) return '';
            if (confirmingClearKey) {
                return `
                    <div class="ai-confirm-inline" id="${prefix}-clear-key-confirm">
                        <button type="button" id="${prefix}-btn-clear-key-confirm" class="ai-btn ai-btn-danger" ${busyAction === 'clear_key' ? 'disabled' : ''}>
                            <span class="material-symbols-outlined ${busyAction === 'clear_key' ? "ms-spin" : ""}" aria-hidden="true">${busyAction === 'clear_key' ? 'progress_activity' : 'delete'}</span> Confirm Clear
                        </button>
                        <button type="button" id="${prefix}-btn-clear-key-cancel" class="ai-btn ai-btn-ghost" ${busyAction === 'clear_key' ? 'disabled' : ''}>Cancel</button>
                    </div>
                `;
            }
            return `<button type="button" id="${prefix}-btn-clear-key" class="ai-btn ai-btn-ghost ai-clear-key-btn" title="Remove stored encrypted API key for this provider">Clear Key</button>`;
        }

        function updateDynamicStates() {
            if (!container || !serverState) return;
            const meta = getProviderMeta(selectedProvider);
            if (!meta) return;
            const savedCfg = getSavedConfig(meta.id);
            const draft = getProviderDraft(meta.id);
            const cap = meta.capability || { supported: true, reason: '' };
            const isRestricted = cap.supported === false;
            const modified = isCurrentProviderModified();

            // 1. Update footer status strip
            const statusSlot = container.querySelector(`#${prefix}-footer-status`);
            if (statusSlot) {
                const activeServerPid = serverState.provider || '';
                const isActive = activeServerPid === meta.id && savedCfg.saved;
                const profileChip = isActive
                    ? '<span class="ai-state-chip active"><span class="material-symbols-outlined" aria-hidden="true">bolt</span> Active Profile</span>'
                    : (savedCfg.saved
                        ? '<span class="ai-state-chip neutral">Saved Profile</span>'
                        : '<span class="ai-state-chip neutral">New Profile</span>');
                // The inherited banner already states the profile in use.
                statusSlot.innerHTML = useMantisAi ? '' : `${profileChip}${renderVerificationChip(savedCfg.verification, savedCfg, modified)}`;
            }

            // 2. Update Discover Models button gating
            const discBtn = container.querySelector(`#${prefix}-btn-discover-models`);
            if (discBtn) {
                const gate = canDiscoverModels(meta, draft, savedCfg);
                const isDiscovering = busyAction === 'discover';
                discBtn.disabled = isDiscovering || !gate.ok;
                discBtn.title = gate.ok ? 'Fetch available models from this provider' : gate.reason;
                discBtn.innerHTML = isDiscovering
                    ? '<span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span> Discovering…'
                    : '<span class="material-symbols-outlined" aria-hidden="true">sync</span> Discover Models';
            }

            // 3. Update Save / Test / Discard buttons
            const saveBtn = container.querySelector(`#${prefix}-btn-save`);
            if (saveBtn) {
                const isSaving = busyAction === 'save';
                saveBtn.disabled = Boolean(busyAction) || (!useMantisAi && isRestricted);
                saveBtn.classList.toggle('is-dirty', modified && !isSaving);
                saveBtn.innerHTML = isSaving
                    ? '<span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span> Saving…'
                    : (modified ? '<span class="material-symbols-outlined" aria-hidden="true">save</span> Save Changes' : '<span class="material-symbols-outlined" aria-hidden="true">save</span> Save Settings');
            }
            const testBtn = container.querySelector(`#${prefix}-btn-test`);
            if (testBtn) {
                const isTesting = busyAction === 'test';
                testBtn.disabled = Boolean(busyAction) || (!useMantisAi && isRestricted);
                testBtn.innerHTML = isTesting
                    ? '<span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span> Testing…'
                    : '<span class="material-symbols-outlined" aria-hidden="true">power</span> Test Connection';
            }
            const discardBtn = container.querySelector(`#${prefix}-btn-discard`);
            if (discardBtn) {
                discardBtn.style.display = modified ? 'inline-flex' : 'none';
                discardBtn.disabled = Boolean(busyAction);
            }

            // 4. Update Advanced summary preview
            const advSummaryMeta = container.querySelector(`#${prefix}-adv-meta`);
            if (advSummaryMeta) {
                const t = Number(draft.timeout_seconds) || 30;
                const m = Number(draft.max_output_tokens) || 2200;
                advSummaryMeta.textContent = `Timeout ${t}s · Max ${m.toLocaleString()} tokens`;
            }
        }

        function refreshClearKeySlot() {
            if (!container) return;
            const slot = container.querySelector(`#${prefix}-clear-key-slot`);
            if (!slot) return;
            const savedCfg = getSavedConfig(selectedProvider);
            slot.innerHTML = renderClearKeyControls(savedCfg);
            bindClearKeyEvents();
        }

        function refreshDiscoveredModelsSlot() {
            if (!container) return;
            const slot = container.querySelector(`#${prefix}-discovered-slot`);
            if (!slot) return;
            const modelsList = discoveredModels[selectedProvider] || [];
            const draft = getProviderDraft(selectedProvider);
            slot.innerHTML = renderDiscoveredModelsHtml(modelsList, draft.model);
            bindDiscoveredModelEvents();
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
            const feedback = lastActionFeedback[useMantisAi ? '__inherited__' : meta.id] || null;
            const activeServerPid = serverState.provider || '';
            const modified = isCurrentProviderModified();
            const discGate = canDiscoverModels(meta, draft, savedCfg);
            const hasConnectionSection = Boolean(meta.requires_endpoint || meta.accepts_api_key || meta.requires_executable || meta.requires_oauth);

            const inheritToggleHtml = showInheritToggle
                ? `<div class="bl-inherit-row">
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
                    <!-- 1. Provider Configuration -->
                    <div class="ai-section-block">
                        <div class="ai-section-heading">
                            <span class="ai-section-title">Provider</span>
                            <span class="ai-section-desc">Choose an inference category and provider profile.</span>
                        </div>

                        <div class="mantis-tabs ai-category-pills" role="tablist" aria-label="Provider Category">
                            ${categories.map((cat) => {
                                const icon = CATEGORY_ICONS[cat.id] || 'memory';
                                return `
                                    <button type="button" class="ai-category-pill ${cat.id === activeCategory ? 'active' : ''}" data-category="${esc(cat.id)}" role="tab" aria-selected="${cat.id === activeCategory ? 'true' : 'false'}">
                                        <span class="material-symbols-outlined" aria-hidden="true">${icon}</span>
                                        <span>${esc(cat.label)}</span>
                                    </button>
                                `;
                            }).join('')}
                        </div>

                        <div class="ai-field">
                            <label for="${prefix}-provider">AI Provider</label>
                            <div class="ai-provider-select-row">
                                ${renderAiProviderLogo(meta.id, meta.label, `${prefix}-provider-logo`)}
                                <select id="${prefix}-provider" class="ai-select">
                                    ${providersInCat.map((p) => {
                                        const pSaved = getSavedConfig(p.id);
                                        const tag = p.id === activeServerPid && pSaved.saved ? ' · Active' : (pSaved.saved ? ' · Saved' : '');
                                        return `<option value="${esc(p.id)}" ${p.id === meta.id ? 'selected' : ''}>${esc(p.label)}${tag}</option>`;
                                    }).join('')}
                                </select>
                            </div>
                        </div>

                        ${isRestricted ? `<div class="ai-capability-banner"><span class="material-symbols-outlined" aria-hidden="true">security</span><span>${esc(cap.reason || 'This provider is restricted in the current deployment mode.')}</span></div>` : ''}
                    </div>

                    <!-- 2. Connection Configuration -->
                    ${hasConnectionSection ? `
                        <div class="ai-section-block">
                            <div class="ai-section-heading">
                                <span class="ai-section-title">Connection</span>
                                <span class="ai-section-desc">Configure endpoint, credentials, or local runtime before selecting a model.</span>
                            </div>

                            ${meta.requires_endpoint ? `
                                <div class="ai-field" id="${prefix}-endpoint-row">
                                    <div class="ai-label-row">
                                        <label for="${prefix}-endpoint">Endpoint URL</label>
                                        ${meta.default_endpoint ? `<button type="button" id="${prefix}-btn-default-endpoint" class="ai-inline-action-btn"><span class="material-symbols-outlined" aria-hidden="true">auto_awesome</span> Use Official Default</button>` : ''}
                                    </div>
                                    <input id="${prefix}-endpoint" class="ai-input ai-mono-input" type="text" value="${esc(draft.endpoint)}" placeholder="${esc(meta.default_endpoint || 'https://api.example.com/v1/chat/completions')}" autocomplete="off">
                                </div>
                            ` : ''}

                            ${meta.accepts_api_key ? `
                                <div class="ai-field" id="${prefix}-key-row">
                                    <div class="ai-label-row">
                                        <label for="${prefix}-key">
                                            API Key ${meta.api_key_required ? '' : '<span class="ai-optional-tag">(Optional)</span>'}
                                        </label>
                                        ${savedCfg.api_key_set ? '<span class="ai-inline-meta"><span class="material-symbols-outlined" aria-hidden="true">lock</span> Encrypted on server</span>' : ''}
                                    </div>
                                    <div class="api-input-wrapper">
                                        <div class="ai-input-with-icon">
                                            <input id="${prefix}-key" class="ai-input ai-mono-input" type="${keyRevealed ? 'text' : 'password'}" value="${esc(draft.api_key)}" placeholder="${savedCfg.api_key_set ? 'Encrypted key stored server-side' : (meta.api_key_required ? 'Enter provider API key (encrypted server-side)' : 'Optional bearer token for authenticated proxy')}" autocomplete="new-password" data-mantis-ai-key="true">
                                            <button type="button" id="${prefix}-btn-toggle-key" class="ai-eye-btn" title="${keyRevealed ? 'Hide API key' : 'Show API key'}" aria-label="Toggle API key visibility" aria-pressed="${keyRevealed ? 'true' : 'false'}">
                                                <span class="material-symbols-outlined" aria-hidden="true">${keyRevealed ? 'visibility_off' : 'visibility'}</span>
                                            </button>
                                        </div>
                                        <span id="${prefix}-clear-key-slot">${renderClearKeyControls(savedCfg)}</span>
                                    </div>
                                </div>
                            ` : ''}

                            ${meta.requires_executable ? `
                                <div class="ai-field" id="${prefix}-cli-row">
                                    <div class="ai-label-row">
                                        <label for="${prefix}-exe-path">CLI Executable Path</label>
                                        <button type="button" id="${prefix}-btn-detect-exe" class="ai-inline-action-btn"><span class="material-symbols-outlined" aria-hidden="true">search</span> Auto-Detect</button>
                                    </div>
                                    <div class="ai-path-wrapper">
                                        <input id="${prefix}-exe-path" class="ai-input ai-mono-input" type="text" value="${esc(draft.executable_path)}" placeholder="${esc(meta.detected_executable_path || 'Leave blank to use detected executable on PATH')}" autocomplete="off">
                                        ${isDesktopWorkstation ? `<button type="button" id="${prefix}-btn-browse-exe" class="ai-btn ai-btn-ghost ai-path-btn"><span class="material-symbols-outlined" aria-hidden="true">folder_open</span> Browse…</button>` : ''}
                                    </div>
                                    ${renderExecutableStatus(meta, draft)}
                                </div>
                            ` : ''}

                            ${meta.requires_oauth ? renderOAuthSection(meta) : ''}
                        </div>
                    ` : ''}

                    <!-- 3. Model Configuration -->
                    <div class="ai-section-block">
                        <div class="ai-section-heading">
                            <span class="ai-section-title">Model</span>
                            <span class="ai-section-desc">Enter an exact model ID or discover available models from the configured connection.</span>
                        </div>

                        <div class="ai-field">
                            <div class="ai-label-row">
                                <label for="${prefix}-model">Model Identifier</label>
                                ${meta.supports_model_discovery ? `<button type="button" id="${prefix}-btn-discover-models" class="ai-inline-action-btn" ${!discGate.ok ? 'disabled' : ''} title="${esc(discGate.ok ? 'Fetch available models from this provider' : discGate.reason)}"><span class="material-symbols-outlined" aria-hidden="true">sync</span> Discover Models</button>` : ''}
                            </div>
                            <div class="ai-model-wrapper">
                                <input id="${prefix}-model" class="ai-input ai-mono-input" type="text" value="${esc(draft.model)}" placeholder="${meta.supports_model_discovery ? 'Enter model ID or click Discover Models' : 'Enter model ID (or leave blank for provider default)'}" autocomplete="off">
                                <div id="${prefix}-discovered-slot">${renderDiscoveredModelsHtml(modelsList, draft.model)}</div>
                                ${meta.models_url ? `
                                    <div class="ai-model-list-hint">
                                        Official models catalogue: <a href="${esc(meta.models_url)}" target="_blank" rel="noopener noreferrer">${esc(shortUrlHost(meta.models_url))} <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span></a>
                                    </div>
                                ` : `<div class="ai-model-list-hint">Enter the exact model ID exposed by your endpoint.</div>`}
                            </div>
                        </div>
                    </div>

                    <!-- 4. Advanced Parameters (Collapsible) -->
                    ${showAdvancedLimits ? `
                        <details class="ai-advanced-details" id="${prefix}-advanced-details" ${advancedOpen ? 'open' : ''}>
                            <summary>
                                <span class="ai-adv-title"><span class="material-symbols-outlined" aria-hidden="true">tune</span> Advanced Parameters</span>
                                <span class="ai-adv-meta" id="${prefix}-adv-meta">Timeout ${Number(draft.timeout_seconds) || 30}s · Max ${(Number(draft.max_output_tokens) || 2200).toLocaleString()} tokens</span>
                            </summary>
                            <div class="ai-field-group ai-field-group-narrow ai-adv-body">
                                <div class="ai-field">
                                    <label for="${prefix}-timeout">Request Timeout (seconds)</label>
                                    <input id="${prefix}-timeout" class="ai-input ai-mono-input" type="number" min="5" max="300" value="${esc(draft.timeout_seconds)}">
                                </div>
                                <div class="ai-field">
                                    <label for="${prefix}-max-tokens">Max Output Tokens</label>
                                    <input id="${prefix}-max-tokens" class="ai-input ai-mono-input" type="number" min="128" max="32768" value="${esc(draft.max_output_tokens)}">
                                </div>
                            </div>
                        </details>
                    ` : ''}
                </div>
            `;

            const feedbackIcon = feedback
                ? (feedback.kind === 'success' ? 'check_circle' : (feedback.kind === 'error' ? 'cancel' : 'progress_activity'))
                : '';

            const actionsHtml = `
                <div class="ai-actions-footer">
                    <div class="ai-footer-status" id="${prefix}-footer-status"></div>
                    <div class="ai-settings-actions">
                        <button type="button" id="${prefix}-btn-discard" class="ai-btn ai-btn-ghost" style="display:${modified ? 'inline-flex' : 'none'}">
                            <span class="material-symbols-outlined" aria-hidden="true">undo</span> Discard Changes
                        </button>
                        <button type="button" id="${prefix}-btn-test" class="ai-btn ai-btn-secondary" ${(!useMantisAi && isRestricted) ? 'disabled' : ''}>
                            <span class="material-symbols-outlined" aria-hidden="true">power</span> Test Connection
                        </button>
                        ${showSaveButton ? `<button type="button" id="${prefix}-btn-save" class="ai-btn ai-btn-primary ${modified ? 'is-dirty' : ''}" ${(!useMantisAi && isRestricted) ? 'disabled' : ''}>
                            <span class="material-symbols-outlined" aria-hidden="true">save</span> ${modified ? 'Save Changes' : 'Save Settings'}
                        </button>` : ''}
                    </div>
                </div>
                <div id="${prefix}-action-status" class="ai-status-container ${feedback ? esc(feedback.kind) : ''}" role="status" aria-live="polite" style="${feedback ? '' : 'display:none'}">
                    ${feedback ? `<span class="material-symbols-outlined${feedbackIcon === 'progress_activity' ? ' ms-spin' : ''}" aria-hidden="true">${feedbackIcon}</span><span>${esc(feedback.message)}</span>` : ''}
                </div>
            `;

            container.innerHTML = `
                ${inheritToggleHtml}
                ${showInheritToggle && useMantisAi ? renderInheritedBanner() : ''}
                ${independentHtml}
                ${actionsHtml}
            `;
            updateDynamicStates();
            bindEvents(meta);
        }

        function setFeedback(kind, message) {
            const pid = useMantisAi ? '__inherited__' : selectedProvider;
            lastActionFeedback[pid] = { kind, message };
            if (!container) return;
            const box = container.querySelector(`#${prefix}-action-status`);
            if (!box) return;
            const icon = kind === 'success' ? 'check_circle' : (kind === 'error' ? 'cancel' : 'progress_activity');
            box.className = `ai-status-container ${kind}`;
            box.style.display = 'flex';
            box.innerHTML = `<span class="material-symbols-outlined${icon === 'progress_activity' ? ' ms-spin' : ''}" aria-hidden="true">${icon}</span><span>${esc(message)}</span>`;
        }

        function clearFeedback() {
            const pid = useMantisAi ? '__inherited__' : selectedProvider;
            delete lastActionFeedback[pid];
            if (!container) return;
            const box = container.querySelector(`#${prefix}-action-status`);
            if (box) {
                box.style.display = 'none';
                box.innerHTML = '';
            }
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

        function validateAdvancedBounds(payload) {
            if (!showAdvancedLimits || payload.use_mantis_ai) return true;
            const t = Number(payload.timeout_seconds);
            const m = Number(payload.max_output_tokens);
            if (t < 5 || t > 300 || m < 128 || m > 32768) {
                advancedOpen = true;
                const adv = container && container.querySelector(`#${prefix}-advanced-details`);
                if (adv) adv.open = true;
                setFeedback('error', 'Advanced parameters out of range: timeout must be 5–300s and max output tokens 128–32768.');
                return false;
            }
            return true;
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
            if (busyAction) return;
            const payload = buildCurrentPayload();
            if (!validateAdvancedBounds(payload)) return;
            busyAction = 'save';
            updateDynamicStates();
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
                confirmingClearKey = false;
                delete drafts[selectedProvider];
                busyAction = null;
                syncFromServer(updated, { forceReset: false });
                setFeedback('success', 'Settings saved.');
                if (typeof options.onChange === 'function') options.onChange(updated);
            } catch (err) {
                busyAction = null;
                updateDynamicStates();
                setFeedback('error', err.message || 'Failed to save settings.');
            }
        }

        async function handleTest() {
            if (busyAction) return;
            const payload = buildCurrentPayload();
            if (!validateAdvancedBounds(payload)) return;
            busyAction = 'test';
            updateDynamicStates();
            setFeedback('testing', 'Running live inference probe…');
            try {
                const res = await apiJson(endpoints.test, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload),
                });
                const ms = res.latency_ms ? ` in ${res.latency_ms}ms` : '';
                if (res.saved_verification_updated) {
                    try {
                        const fresh = await apiJson(endpoints.settings);
                        const wasDirty = dirty;
                        dirty = true;
                        syncFromServer(fresh, { forceReset: false, skipRender: true });
                        dirty = wasDirty;
                    } catch { /* ignore refresh error */ }
                }
                busyAction = null;
                updateDynamicStates();
                setFeedback('success', `Connection verified (${res.provider_label || res.provider} · ${res.model}${ms}). Settings were not modified.`);
                if (typeof options.onTestComplete === 'function') options.onTestComplete(res);
            } catch (err) {
                const meta = getProviderMeta(selectedProvider);
                if (meta && meta.requires_oauth) {
                    try {
                        const fresh = await apiJson(endpoints.settings);
                        const wasDirty = dirty;
                        dirty = true;
                        syncFromServer(fresh, { forceReset: false, skipRender: true });
                        dirty = wasDirty;
                    } catch { /* ignore refresh error */ }
                }
                busyAction = null;
                updateDynamicStates();
                setFeedback('error', `Connection test failed: ${err.message}`);
                window.MantisAIGate?.refresh();
            }
        }

        async function handleDiscoverModels() {
            if (busyAction) return;
            const payload = buildCurrentPayload();
            busyAction = 'discover';
            updateDynamicStates();
            setFeedback('testing', 'Discovering models from provider…');
            try {
                const res = await apiJson(endpoints.discover, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload),
                });
                const list = Array.isArray(res.models) ? res.models : [];
                discoveredModels[selectedProvider] = list;
                modelFilterQuery = '';
                busyAction = null;
                refreshDiscoveredModelsSlot();
                updateDynamicStates();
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
                        syncFromServer(fresh, { forceReset: false, skipRender: true });
                        dirty = wasDirty;
                    } catch { /* ignore refresh error */ }
                }
                busyAction = null;
                updateDynamicStates();
                setFeedback('error', `Model discovery failed: ${err.message}`);
            }
        }

        async function handleClearKeyConfirmed() {
            if (busyAction) return;
            const pid = selectedProvider;
            busyAction = 'clear_key';
            refreshClearKeySlot();
            setFeedback('testing', 'Clearing stored API key…');
            try {
                const updated = await apiJson(endpoints.clearKey, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ provider: pid, profile }),
                });
                confirmingClearKey = false;
                keyRevealed = false;
                delete drafts[pid];
                busyAction = null;
                syncFromServer(updated, { forceReset: false });
                setFeedback('success', 'Stored API key cleared for this provider.');
                if (typeof options.onChange === 'function') options.onChange(updated);
            } catch (err) {
                busyAction = null;
                confirmingClearKey = false;
                refreshClearKeySlot();
                setFeedback('error', `Failed to clear key: ${err.message}`);
            }
        }

        function handleDiscard() {
            if (busyAction) return;
            confirmingClearKey = false;
            delete drafts[selectedProvider];
            dirty = false;
            if (showInheritToggle && serverState && typeof serverState.use_mantis_ai === 'boolean') {
                useMantisAi = Boolean(serverState.use_mantis_ai);
            }
            clearFeedback();
            render();
        }

        async function handleOAuthConnect() {
            if (busyAction) return;
            busyAction = 'oauth';
            render();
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
                syncFromServer(fresh, { forceReset: false, skipRender: true });
                dirty = wasDirty;
                busyAction = null;
                render();
                const email = (res.data && res.data.email) || '';
                setFeedback('success', `Account connected${email ? ` (${email})` : ''}. Click Save Settings to activate this provider.`);
                if (typeof options.onChange === 'function') options.onChange(fresh);
            } catch (err) {
                busyAction = null;
                render();
                setFeedback('error', `Account sign-in failed: ${err.message}`);
            }
        }

        async function handleOAuthDisconnect() {
            if (busyAction) return;
            busyAction = 'oauth';
            render();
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
                syncFromServer(fresh, { forceReset: false, skipRender: true });
                dirty = wasDirty;
                busyAction = null;
                render();
                setFeedback('success', 'Account disconnected.');
                if (typeof options.onChange === 'function') options.onChange(fresh);
            } catch (err) {
                busyAction = null;
                render();
                setFeedback('error', `Failed to disconnect account: ${err.message}`);
            }
        }

        function bindClearKeyEvents() {
            if (!container) return;
            const clearKeyBtn = container.querySelector(`#${prefix}-btn-clear-key`);
            if (clearKeyBtn) {
                clearKeyBtn.addEventListener('click', () => {
                    confirmingClearKey = true;
                    refreshClearKeySlot();
                });
            }
            const confirmBtn = container.querySelector(`#${prefix}-btn-clear-key-confirm`);
            if (confirmBtn) {
                confirmBtn.addEventListener('click', handleClearKeyConfirmed);
            }
            const cancelBtn = container.querySelector(`#${prefix}-btn-clear-key-cancel`);
            if (cancelBtn) {
                cancelBtn.addEventListener('click', () => {
                    confirmingClearKey = false;
                    refreshClearKeySlot();
                });
            }
        }

        function bindDiscoveredModelEvents() {
            if (!container) return;
            const filterEl = container.querySelector(`#${prefix}-discovered-filter`);
            if (filterEl) {
                filterEl.addEventListener('input', () => {
                    modelFilterQuery = filterEl.value || '';
                    const sel = container.querySelector(`#${prefix}-discovered-select`);
                    if (sel) {
                        const modelsList = discoveredModels[selectedProvider] || [];
                        const q = modelFilterQuery.trim().toLowerCase();
                        const filtered = q ? modelsList.filter((m) => m.toLowerCase().includes(q)) : modelsList;
                        const currentModel = getProviderDraft(selectedProvider).model;
                        sel.innerHTML = `<option value="">Select from ${filtered.length}${q ? ` of ${modelsList.length}` : ''} discovered model(s)…</option>` +
                            filtered.map((m) => `<option value="${esc(m)}" ${m === currentModel ? 'selected' : ''}>${esc(m)}</option>`).join('');
                    }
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
                    updateDynamicStates();
                });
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
                    confirmingClearKey = false;
                    keyRevealed = false;
                    modelFilterQuery = '';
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
                    confirmingClearKey = false;
                    keyRevealed = false;
                    modelFilterQuery = '';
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
                    updateDynamicStates();
                });
            };
            trackField(`#${prefix}-endpoint`, 'endpoint', false);
            trackField(`#${prefix}-model`, 'model', false);
            trackField(`#${prefix}-key`, 'api_key', true);
            trackField(`#${prefix}-timeout`, 'timeout_seconds', false);
            trackField(`#${prefix}-max-tokens`, 'max_output_tokens', false);

            const advDetails = container.querySelector(`#${prefix}-advanced-details`);
            if (advDetails) {
                advDetails.addEventListener('toggle', () => {
                    advancedOpen = Boolean(advDetails.open);
                });
            }

            const exeInput = container.querySelector(`#${prefix}-exe-path`);
            if (exeInput) {
                exeInput.addEventListener('input', () => {
                    const d = getProviderDraft(selectedProvider);
                    d.executable_path = exeInput.value;
                    dirty = true;
                    updateDynamicStates();
                    clearTimeout(exeProbeTimer);
                    const pidNow = selectedProvider;
                    exeProbeTimer = setTimeout(() => runExeValidation(pidNow, exeInput.value.trim()), 350);
                });
            }

            bindDiscoveredModelEvents();
            bindClearKeyEvents();

            const defEpBtn = container.querySelector(`#${prefix}-btn-default-endpoint`);
            if (defEpBtn && meta.default_endpoint) {
                defEpBtn.addEventListener('click', () => {
                    const d = getProviderDraft(selectedProvider);
                    d.endpoint = meta.default_endpoint;
                    dirty = true;
                    const epEl = container.querySelector(`#${prefix}-endpoint`);
                    if (epEl) {
                        epEl.value = meta.default_endpoint;
                        epEl.focus();
                    }
                    updateDynamicStates();
                });
            }

            const toggleKeyBtn = container.querySelector(`#${prefix}-btn-toggle-key`);
            if (toggleKeyBtn) {
                toggleKeyBtn.addEventListener('click', () => {
                    const keyEl = container.querySelector(`#${prefix}-key`);
                    if (!keyEl) return;
                    keyRevealed = !keyRevealed;
                    keyEl.type = keyRevealed ? 'text' : 'password';
                    toggleKeyBtn.setAttribute('aria-pressed', keyRevealed ? 'true' : 'false');
                    toggleKeyBtn.title = keyRevealed ? 'Hide API key' : 'Show API key';
                    const icon = toggleKeyBtn.querySelector('.material-symbols-outlined');
                    if (icon) icon.textContent = keyRevealed ? 'visibility_off' : 'visibility';
                });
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
                        updateDynamicStates();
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
                            updateDynamicStates();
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

            const discardBtn = container.querySelector(`#${prefix}-btn-discard`);
            if (discardBtn) discardBtn.addEventListener('click', handleDiscard);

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
                return isCurrentProviderModified();
            },
            save: handleSave,
            test: handleTest,
            discard: handleDiscard,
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

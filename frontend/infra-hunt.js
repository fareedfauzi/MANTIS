(() => {
    'use strict';

    const BASE = location.protocol === 'file:' ? 'http://127.0.0.1:9999' : location.origin;
    const KEY_NAMES = ['vt', 'silentpush', 'driftnet', 'urlscan', 'ha', 'shodan', 'censys', 'etugen', 'zoomeye', 'pulsedive', 'fofa', 'validin', 'netlas', 'abuseipdb', 'dnsdumpster', 'greynoise'];
    const SEED_SOURCES = ['virustotal', 'silentpush', 'driftnet', 'shodan', 'censys', 'fofa', 'validin', 'etugen', 'urlscan', 'greynoise', 'ripe', 'crtsh', 'netlas'];
    
    const state = {
        preview: null,
        result: null,
        seed: '',
        request: null,
        playbooks: {
            q: '',
            engine: 'all',
            category: 'all',
            items: [],
            total: 0,
            aggregates: {},
            loading: false,
            page: 1,
            pageSize: 25
        }
    };

    const id = value => document.getElementById(value);
    const esc = value => String(value ?? '').replace(/[&<>"']/g, char => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]));
    const { safeUrl, progressHtml, stateHtml } = window.MantisUtils, results = window.InfraResults;
    const number = value => Number.isFinite(Number(value)) ? Number(value) : 0;
    const canEdit = () => { const user = window.MantisAuth?.getUser?.(); return !user || window.MantisAuth.isAdmin(); };
    let savedKeys = {};
    // The newest catalog request wins. `catalogUser` changes with the signed-in person, so that late answers of the editor are dropped.
    let catalogRequest = 0, catalogUser = 0, catalogSearchTimer = 0;
    const keys = () => Object.fromEntries(KEY_NAMES.map(name => [`${name}_key`, localStorage.getItem(`ioc_${name}_key`) || '']));
    const providers = () => [...document.querySelectorAll('.infra-provider-check:checked:not(:disabled)')].map(node => node.value);
    const seed = () => (id('ioc-input')?.value || '').trim();

    async function api(path, options = {}) {
        const response = await fetch(BASE + path, { headers: { 'Content-Type': 'application/json' }, ...options });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(body.detail || body.error || `HTTP ${response.status}`);
        return body;
    }

    function status(message, type = '') {
        const node = id('infra-hunt-status');
        if (node) {
            node.className = `infra-hunt-status ${type}`.trim();
            node.textContent = message;
            node.style.display = message ? 'block' : 'none';
        }
    }

    function updateButtons() {
        const isBusy = Boolean(state.request), kept = state.result || state.preview;
        const runButton = id('infra-hunt-run');
        runButton.hidden = !state.preview || state.seed !== seed();
        runButton.disabled = isBusy || runButton.hidden;
        const calls = state.result ? null : state.preview?.estimated_calls;
        runButton.classList.toggle('primary', !state.result);
        document.querySelector('.search-container')?.classList.toggle('has-infra-result', Boolean(kept || isBusy));
        runButton.innerHTML = `<span class="material-symbols-outlined" aria-hidden="true">manage_search</span> ${state.result ? 'Search related hosts again' : 'Search related hosts'}${Number.isFinite(calls) ? ` <small>up to ${calls} ${calls === 1 ? 'request' : 'requests'}</small>` : ''}`;
        const root = id('infra-hunt-workspace');
        root.classList.toggle('is-loading', isBusy && Boolean(kept));
        root.setAttribute('aria-busy', String(isBusy));
        const searchBtn = id('btn-search');
        if (searchBtn && document.body.classList.contains('infra-hunt-mode')) {
            searchBtn.disabled = isBusy;
            searchBtn.dataset.infraBusy = String(isBusy);
            searchBtn.innerHTML = isBusy
                ? '<span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span> Working&hellip;'
                : '<span class="material-symbols-outlined" aria-hidden="true">search</span> Investigate';
        }
    }

    function payload(value) {
        return {
            indicator: value || seed(),
            providers: providers(),
            max_signals: Number(id('infra-hunt-signal-count')?.value || 3),
            source_ids: SEED_SOURCES,
            ...keys(),
        };
    }

    /** Keys that are saved on the server count too. The answer holds only yes or no for each engine. */
    async function loadSavedKeys() {
        try {
            const data = await api('/api/infra-hunts/providers');
            savedKeys = Object.fromEntries((data.providers || []).map(item => [item.id, item.configured === true]));
        } catch (_) {
            savedKeys = {};
        }
        refreshProviderBadges();
    }

    function refreshProviderBadges() {
        const localKeys = keys();
        document.querySelectorAll('.infra-hunt-provider[data-provider]').forEach(label => {
            const provider = label.dataset.provider;
            const badge = label.querySelector('em');
            const check = label.querySelector('.infra-provider-check');
            const configured = Boolean(localKeys[`${provider}_key`]) || savedKeys[provider] === true;
            label.classList.toggle('missing-key', !configured);
            if (check) {
                if (!configured) {
                    check.checked = false;
                    check.disabled = true;
                } else {
                    check.disabled = false;
                    if (check.dataset.userUnchecked !== 'true') {
                        check.checked = true;
                    }
                }
            }
            if (badge) {
                const row = configured && ((state.result || state.preview)?.coverage || []).find(item => item.phase === 'expansion' && item.provider === provider && item.status === 'no_query');
                badge.textContent = !configured ? 'Key required' : row ? row.reason === 'legacy_fields' ? 'Outdated fields, not sent' : 'No search for this seed' : check?.checked ? 'Selected' : 'Not selected';
                badge.title = configured ? '' : 'Add the API key in Settings to use this engine.';
            }
        });
        const names = [...document.querySelectorAll('.infra-hunt-provider[data-provider]')].filter(label => providers().includes(label.dataset.provider)).map(label => label.querySelector('.infra-provider-name')?.textContent || label.dataset.provider);
        const all = document.querySelectorAll('.infra-hunt-provider[data-provider]').length, missing = document.querySelectorAll('.infra-hunt-provider.missing-key').length;
        id('infra-engine-count').textContent = `${names.length} of ${all} engines${missing ? `, ${missing} without a key` : ''}. ${number(id('infra-hunt-signal-count')?.value || 3)} values per search`;
        id('infra-engine-count').title = names.join(', ');
    }

    /** Draws the newest answer. The highest number of requests of the first lookup stays part of the total. */
    function show(data, run, tab) {
        const settings = id('infra-engine-count')?.closest?.('details');
        if (settings) settings.open = false;
        results.render(id('infra-hunt-workspace'), data, { seed: state.seed, run, tab, at: data.persistence?.searched_at || new Date().toISOString(),
            before: run ? number((data.requests?.preview || state.preview?.requests)?.seed_max) : 0, earlier: run ? (data.requests?.preview || state.preview?.requests)?.actual : null });
        refreshProviderBadges();
    }

    /** Looks up the seed. An earlier result of the same seed stays visible until the new one is there. */
    async function preview() {
        const value = seed();
        if (!value) return status('Enter an infrastructure indicator to investigate.', 'error');
        if (!providers().length) {
            id('infra-engine-count').closest('details').open = true;
            return status('Select at least one engine in Search settings.', 'error');
        }

        state.request?.abort();
        const request = new AbortController(), earlier = state.seed === value && Boolean(state.preview);
        state.request = request;
        if (!earlier) {
            state.preview = state.result = null;
            state.seed = value;
            id('infra-hunt-workspace').innerHTML = `<div class="infra-loading">${progressHtml({ label: `Looking up ${results.shown(value)}`, detail: 'Asking the sources what they already know about this indicator.' })}</div>`;
        }
        updateButtons();
        status(earlier ? 'Looking up the seed again. The earlier result stays visible until then.' : '', 'running');

        try {
            const data = await api('/api/infra-hunts/preview', { method: 'POST', body: JSON.stringify(payload(value)), signal: request.signal });
            if (state.request !== request) return;
            state.preview = data;
            state.result = null;
            show(data, false, earlier ? '' : 'overview');
            status('');
        } catch (error) {
            if (state.request !== request) return;
            if (earlier) status(`The lookup failed: ${error.message} The earlier result is still shown.`, 'error');
            else {
                id('infra-hunt-workspace').innerHTML = `<div class="infra-empty">${stateHtml('error', 'The lookup failed', `${error.message} This says nothing about the seed. Use Investigate to try again.`)}</div>`;
                status('');
            }
        } finally {
            finishRequest(request);
        }
    }

    /** Searches the engines. The seed lookup stays visible until the answer is there, and also when the search fails. */
    async function run() {
        const value = seed();
        if (state.request || !state.preview || state.seed !== value) return;
        if (!providers().length) return status('Select at least one engine in Search settings.', 'error');

        const request = new AbortController();
        state.request = request;
        updateButtons();
        status('Searching the engines and comparing their records with the seed. The current result stays visible until then.', 'running');

        try {
            const data = await api('/api/infra-hunts/run', { method: 'POST', body: JSON.stringify(payload(value)), signal: request.signal });
            if (state.request !== request) return;
            state.result = data;
            show(data, true, 'relationships');
            status('');
        } catch (error) {
            if (state.request === request) status(`The search for related hosts failed: ${error.message} The earlier result is still shown.`, 'error');
        } finally {
            finishRequest(request);
        }
    }

    function finishRequest(request) {
        if (state.request !== request) return;
        state.request = null;
        updateButtons();
    }

    function renderSingleQueryCard(item) {
        const provider = (item.engine || item.provider || '').toLowerCase();
        const isOpenDir = provider === 'etugen' && (
            item.focus === 'open_directory' || 
            (item.query || '').includes('Index of') || 
            (item.query || '').includes('Trashpile') || 
            (item.query || '').includes('.git') || 
            (item.query || '').includes('.bash_history') || 
            item.category === 'Exposed OpenDir / Secrets' ||
            (item.technique || '').toLowerCase().includes('open directory')
        );
        const providerName = isOpenDir ? 'ETUGEN (OPEN-DIR)' : provider.toUpperCase();
        const extUrl = safeUrl(item.external_url), sourceUrl = safeUrl(item.source_url);
        const notes = item.notes || '';
        const technique = item.technique || '';
        const family = item.family || '';

        return `
        <article class="infra-query-card catalog-query-card" data-engine="${esc(provider)}">
            <header>
                <div class="infra-engine-info">
                    <span class="infra-engine-badge is-${esc(provider)}">${esc(providerName)}</span>
                    ${isOpenDir ? `<span class="infra-opendir-badge"><span class="material-symbols-outlined" aria-hidden="true">folder_open</span> Open-Directory</span>` : ''}
                    ${family ? `<span class="infra-family-badge">${esc(family)}</span>` : ''}
                    ${technique ? `<span class="infra-mode-badge">${esc(technique)}</span>` : (!isOpenDir ? `<span class="infra-mode-badge">${esc((item.mode || 'Search').replaceAll('_', ' '))}</span>` : '')}
                </div>
                ${notes ? `<small class="infra-notes">${esc(notes)}</small>` : ''}
                <small class="infra-notes">${sourceUrl ? 'Curated source linked' : 'Source not recorded'} · Passive reference query; matches require corroboration and do not confirm malicious infrastructure.</small>
            </header>
            <div class="infra-query-body">
                <pre class="infra-query-code"><code>${esc(item.query)}</code></pre>
            </div>
            <div class="infra-query-actions">
                <button type="button" class="infra-hunt-btn query-copy-btn" data-copy-text="${esc(item.query)}" data-icon-only aria-label="Copy query" title="Copy query">
                    <span class="material-symbols-outlined" aria-hidden="true">content_copy</span>
                </button>
                ${extUrl ? `
                <a href="${esc(extUrl)}" target="_blank" rel="noopener noreferrer" class="infra-hunt-btn external-link" aria-label="Open query in ${esc(providerName)} (new tab)" title="Open in ${esc(providerName)} (new tab)">
                    <span class="material-symbols-outlined" aria-hidden="true">open_in_new</span>
                </a>` : ''}
                ${sourceUrl ? `<a href="${esc(sourceUrl)}" target="_blank" rel="noopener noreferrer" class="infra-hunt-btn external-link" aria-label="View fingerprint source (new tab)" title="Fingerprint source"><span class="material-symbols-outlined" aria-hidden="true">menu_book</span></a>` : ''}
                ${item.id ? `<button type="button" class="infra-hunt-btn" data-pb-case="${esc(item.id)}" aria-label="Add reference query to case" title="Add to Case"><span class="material-symbols-outlined" aria-hidden="true">add</span></button>` : ''}
                ${item.id && canEdit() ? `<button type="button" class="infra-hunt-btn" data-pb-edit="${esc(item.id)}" aria-label="Edit query" title="Edit query"><span class="material-symbols-outlined" aria-hidden="true">edit</span></button>` : ''}
            </div>
        </article>`;
    }

    function getPageNumbers(current, total) {
        if (total <= 7) {
            return Array.from({ length: total }, (_, i) => i + 1);
        }
        const pages = [];
        if (current <= 4) {
            for (let i = 1; i <= 5; i++) pages.push(i);
            pages.push('...');
            pages.push(total);
        } else if (current >= total - 3) {
            pages.push(1);
            pages.push('...');
            for (let i = total - 4; i <= total; i++) pages.push(i);
        } else {
            pages.push(1);
            pages.push('...');
            pages.push(current - 1);
            pages.push(current);
            pages.push(current + 1);
            pages.push('...');
            pages.push(total);
        }
        return pages;
    }

    async function loadPlaybooks() {
        const request = ++catalogRequest;
        state.playbooks.loading = true;
        const container = id('infra-playbooks-content');
        // While somebody types in the search field, the field stays in the page.
        const typing = document.activeElement?.id === 'infra-playbook-search-input';
        if (container && !typing) {
            container.innerHTML = '<div class="infra-hunt-empty"><span class="material-symbols-outlined ms-spin" style="font-size:2rem;color:var(--accent);" aria-hidden="true">progress_activity</span><div style="margin-top:10px;">Loading curated C2 threat playbooks…</div></div>';
        }

        try {
            const limit = state.playbooks.pageSize || 25;
            const page = Math.max(1, state.playbooks.page || 1);
            const offset = (page - 1) * limit;

            const params = new URLSearchParams({
                q: state.playbooks.q,
                engine: state.playbooks.engine,
                category: state.playbooks.category,
                limit: limit,
                offset: offset
            });
            const data = await api(`/api/infra-hunts/playbooks?${params.toString()}`);
            if (request !== catalogRequest || container !== id('infra-playbooks-content')) return;
            state.playbooks.items = data.items || [];
            state.playbooks.total = data.total || 0;
            state.playbooks.aggregates = data.aggregates || {};
            const field = document.activeElement?.id === 'infra-playbook-search-input' ? document.activeElement : null;
            const typed = field && { value: field.value, start: field.selectionStart, end: field.selectionEnd };
            renderPlaybooksView();
            const next = typed && id('infra-playbook-search-input');
            if (next) {
                next.value = typed.value;
                next.focus();
                next.setSelectionRange(typed.start, typed.end);
            }
        } catch (err) {
            if (request !== catalogRequest) return;
            if (container) {
                container.innerHTML = `<div class="infra-hunt-empty"><span style="color:#ff8f8f;">Failed to load playbooks: ${esc(err.message)}</span></div>`;
            }
        } finally {
            if (request === catalogRequest) state.playbooks.loading = false;
        }
    }

    /** Filters, records and the editor of one person are not left for the next. */
    function resetCatalog() {
        catalogRequest += 1;
        catalogUser += 1;
        clearTimeout(catalogSearchTimer);
        Object.assign(state.playbooks, { q: '', engine: 'all', category: 'all', items: [], total: 0, aggregates: {}, loading: false, page: 1, pageSize: 25 });
        const dialog = id('pb-query-dialog');
        if (dialog) {
            dialog.close?.();
            dialog.innerHTML = '';
        }
        const container = id('infra-playbooks-content');
        if (!container) return;
        container.innerHTML = '';
        if (!container.hidden && id('c2-hunting-catalog-pane')?.style.display === 'block' && window.MantisAuth?.getUser?.() !== null) loadPlaybooks();
    }

    function renderPlaybooksView() {
        const container = id('infra-playbooks-content');
        if (!container) return;

        const { items, total, q, engine, category, aggregates } = state.playbooks;
        const page = Math.max(1, state.playbooks.page || 1);
        const pageSize = state.playbooks.pageSize || 25;
        const totalPages = Math.max(1, Math.ceil(total / pageSize));
        const startItem = total === 0 ? 0 : (page - 1) * pageSize + 1;
        const endItem = Math.min(page * pageSize, total);
        const enginesAgg = aggregates.engines || {};
        const categoriesAgg = aggregates.categories || {};

        const engineOptions = ['all', 'shodan', 'censys', 'netlas', 'urlscan', 'fofa', 'zoomeye', 'validin', 'etugen', 'silentpush'];
        const catOptions = ['all', 'AI Red Team', 'C2 Framework', 'Exposed OpenDir / Secrets', 'Webshell', 'Hacktool', 'Info Stealer', 'RAT', 'Favicon Fingerprint', 'Phishing Framework', 'Banking Trojan', 'APT Infrastructure', 'Ransomware', 'Botnet', 'Tunnel / Proxy'];
        const etugenLabels = [
            'open-dir', 'c2', 'exposed-secrets', 'git-exposure', 'webshell', 'ransomware',
            'botnet', 'rat', 'tunnel', 'phishing', 'exfil', 'history', 'exposed-backup',
            'exposed-database', 'hacktool', 'loader', 'malware', 'miner', 'mitm',
            'active-directory', 'credential-access', 'enumeration', 'exploit',
            'password-cracking', 'privilege-escalation', 'reconnaissance', 'scanner', 'sql-injection'
        ];

        // Engine-specific contextual preset hub
        let enginePresetHubHtml = '';
        if (engine === 'etugen') {
            const highSignalEtugen = [
                { label: 'Open Dirs (port 8000)', query: 'title LIKE "Index of%" AND port:8000', icon: 'folder_open' },
                { label: 'Cobalt Strike', query: 'label:"C2:CobaltStrike"', icon: 'dangerous' },
                { label: 'C2 Teamservers', query: 'label:c2', icon: 'dns' },
                { label: 'Exposed Secrets', query: 'label:exposed-secrets', icon: 'key' },
                { label: 'Git Configs', query: 'path LIKE %/.git/config%', icon: 'account_tree' },
                { label: 'Shell History', query: 'filename:.bash_history', icon: 'terminal' },
                { label: 'Supershell C2', query: 'malware:Supershell', icon: 'coronavirus' },
                { label: 'Web Shells', query: 'label:webshell', icon: 'code' }
            ];
            const currentSelectedLabel = q.startsWith('label:') ? q.replace('label:', '').replace(/"/g, '') : '';
            enginePresetHubHtml = `
                <div class="engine-preset-hub is-etugen">
                    <div class="preset-hub-header">
                        <div class="preset-hub-title">
                            <span class="hub-pill etugen-pill"><span class="material-symbols-outlined" aria-hidden="true">rule_folder</span> ETUGEN OPEN-DIR & TRASHPILE HUB</span>
                            <span class="hub-subtitle">Quick pivots into exposed open directories, leaked configs & labeled C2 infrastructure</span>
                        </div>
                        ${q ? `<button type="button" class="preset-reset-btn" id="pb-reset-filter"><span class="material-symbols-outlined" aria-hidden="true">close</span> Clear Query</button>` : ''}
                    </div>
                    <div class="preset-hub-actions">
                        <div class="preset-hub-quick-chips">
                            ${highSignalEtugen.map(p => `
                                <button type="button" class="preset-chip ${q === p.query ? 'active' : ''}" data-pb-set-q="${esc(p.query)}">
                                    <span class="material-symbols-outlined" aria-hidden="true">${p.icon}</span> ${p.label}
                                </button>
                            `).join('')}
                        </div>
                        <div class="preset-hub-dropdown-row">
                            <span class="dropdown-label"><span class="material-symbols-outlined" aria-hidden="true">label</span> Filter by Threat Label (27 classes):</span>
                            <select id="pb-etugen-label-select" class="preset-select">
                                <option value="">-- Jump to an Etugen Classifier Label --</option>
                                ${etugenLabels.map(l => `<option value="${l}" ${currentSelectedLabel === l ? 'selected' : ''}>${l}</option>`).join('')}
                            </select>
                        </div>
                    </div>
                </div>
            `;
        } else if (engine === 'zoomeye') {
            const zoomeyePresets = [
                { label: 'Open Directories', query: 'title="Index of /"', icon: 'folder_open' },
                { label: 'Cobalt Strike Body', query: 'http.body="Cobalt Strike"', icon: 'dangerous' },
                { label: 'Sliver C2 OpenDir', query: 'http.body="sliver" && title="Index of /"', icon: 'visibility_off' },
                { label: 'Mythic C2 Portal', query: 'title="Mythic" && http.body="login"', icon: 'security' },
                { label: 'Havoc C2 OpenDir', query: 'http.body="Havoc" && title="Index of /"', icon: 'shield' },
                { label: 'Metasploit OpenDir', query: 'title="Index of /" && http.body="metasploit"', icon: 'track_changes' },
                { label: 'Git Config Leaks', query: 'title="Index of /.git"', icon: 'account_tree' }
            ];
            enginePresetHubHtml = `
                <div class="engine-preset-hub is-zoomeye">
                    <div class="preset-hub-header">
                        <div class="preset-hub-title">
                            <span class="hub-pill zoomeye-pill"><span class="material-symbols-outlined" aria-hidden="true">visibility</span> ZOOMEYE THREAT HUNTING PRESETS</span>
                            <span class="hub-subtitle">Source-derived & EmbeeResearch signatures (C2 frameworks, TLS, Open-Dirs)</span>
                        </div>
                        ${q ? `<button type="button" class="preset-reset-btn" id="pb-reset-filter"><span class="material-symbols-outlined" aria-hidden="true">close</span> Clear Query</button>` : ''}
                    </div>
                    <div class="preset-hub-actions">
                        <div class="preset-hub-quick-chips">
                            ${zoomeyePresets.map(p => `
                                <button type="button" class="preset-chip ${q === p.query ? 'active' : ''}" data-pb-set-q="${esc(p.query)}">
                                    <span class="material-symbols-outlined" aria-hidden="true">${p.icon}</span> ${p.label}
                                </button>
                            `).join('')}
                        </div>
                    </div>
                </div>
            `;
        } else if (engine === 'validin') {
            const validinPresets = [
                { label: 'All Validin Pivots', query: '', icon: 'schema' },
                { label: 'Latrodectus DNS', query: 'latrodectus', icon: 'pest_control' },
                { label: 'Qakbot TLS Certs', query: 'qakbot', icon: 'workspace_premium' },
                { label: 'Cobalt Strike Infra', query: 'cobalt strike', icon: 'dangerous' },
                { label: 'JA4+ Fingerprints', query: 'ja4', icon: 'fingerprint' },
                { label: 'PrivateLoader DNS', query: 'privateloader', icon: 'download' }
            ];
            enginePresetHubHtml = `
                <div class="engine-preset-hub is-validin">
                    <div class="preset-hub-header">
                        <div class="preset-hub-title">
                            <span class="hub-pill validin-pill"><span class="material-symbols-outlined" aria-hidden="true">lan</span> VALIDIN DNS & JA4+ PIVOT LIBRARY</span>
                            <span class="hub-subtitle">Advanced Passive DNS graph pivots and JA4 TLS clustering</span>
                        </div>
                        ${q ? `<button type="button" class="preset-reset-btn" id="pb-reset-filter"><span class="material-symbols-outlined" aria-hidden="true">close</span> Clear Query</button>` : ''}
                    </div>
                    <div class="preset-hub-actions">
                        <div class="preset-hub-quick-chips">
                            ${validinPresets.map(p => `
                                <button type="button" class="preset-chip ${q === p.query ? 'active' : ''}" data-pb-set-q="${esc(p.query)}">
                                    <span class="material-symbols-outlined" aria-hidden="true">${p.icon}</span> ${p.label}
                                </button>
                            `).join('')}
                        </div>
                    </div>
                </div>
            `;
        } else if (engine === 'silentpush') {
            const spPresets = [
                { label: 'All Silent Push Dorks', query: '', icon: 'shield' },
                { label: 'Active Phishing Hubs', query: 'phishing', icon: 'phishing' },
                { label: 'Lumma Stealer Feed', query: 'lumma', icon: 'bug_report' },
                { label: 'Subdomain Takeover', query: 'subdomain', icon: 'swap_horiz' },
                { label: 'Age < 7 Days', query: 'age', icon: 'schedule' }
            ];
            enginePresetHubHtml = `
                <div class="engine-preset-hub is-silentpush">
                    <div class="preset-hub-header">
                        <div class="preset-hub-title">
                            <span class="hub-pill silentpush-pill"><span class="material-symbols-outlined" aria-hidden="true">radar</span> SILENT PUSH PRE-ATTACK QUERIES</span>
                            <span class="hub-subtitle">Domain age, ASN reputation, Bulletproof hosters & phishing infrastructure</span>
                        </div>
                        ${q ? `<button type="button" class="preset-reset-btn" id="pb-reset-filter"><span class="material-symbols-outlined" aria-hidden="true">close</span> Clear Query</button>` : ''}
                    </div>
                    <div class="preset-hub-actions">
                        <div class="preset-hub-quick-chips">
                            ${spPresets.map(p => `
                                <button type="button" class="preset-chip ${q === p.query ? 'active' : ''}" data-pb-set-q="${esc(p.query)}">
                                    <span class="material-symbols-outlined" aria-hidden="true">${p.icon}</span> ${p.label}
                                </button>
                            `).join('')}
                        </div>
                    </div>
                </div>
            `;
        }

        let paginationHtml = '';
        if (totalPages > 1 || total > 25) {
            const pageNums = getPageNumbers(page, totalPages);
            paginationHtml = `
            <div class="infra-playbook-pagination-bar" id="infra-playbook-pagination">
                <div class="infra-playbook-pagination-info">
                    Showing <strong>${startItem}&ndash;${endItem}</strong> of <strong>${total}</strong> playbooks (Page <strong>${page}</strong> of <strong>${totalPages}</strong>)
                </div>
                <div class="infra-playbook-pagination-controls">
                    <button type="button" class="infra-page-btn" ${page <= 1 ? 'disabled' : ''} data-pb-page="1" title="First page">
                        <span class="material-symbols-outlined" aria-hidden="true">keyboard_double_arrow_left</span>
                    </button>
                    <button type="button" class="infra-page-btn" ${page <= 1 ? 'disabled' : ''} data-pb-page="${page - 1}" title="Previous page">
                        <span class="material-symbols-outlined" aria-hidden="true">chevron_left</span> Prev
                    </button>
                    ${pageNums.map(p => {
                        if (p === '...') {
                            return `<span class="infra-page-ellipsis">&hellip;</span>`;
                        }
                        return `<button type="button" class="infra-page-btn ${p === page ? 'active' : ''}" data-pb-page="${p}">${p}</button>`;
                    }).join('')}
                    <button type="button" class="infra-page-btn" ${page >= totalPages ? 'disabled' : ''} data-pb-page="${page + 1}" title="Next page">
                        Next <span class="material-symbols-outlined" aria-hidden="true">chevron_right</span>
                    </button>
                    <button type="button" class="infra-page-btn" ${page >= totalPages ? 'disabled' : ''} data-pb-page="${totalPages}" title="Last page">
                        <span class="material-symbols-outlined" aria-hidden="true">keyboard_double_arrow_right</span>
                    </button>
                </div>
                <div class="infra-playbook-pagesize-select">
                    <span>Per page:</span>
                    <select id="infra-playbook-pagesize">
                        <option value="25" ${pageSize === 25 ? 'selected' : ''}>25</option>
                        <option value="50" ${pageSize === 50 ? 'selected' : ''}>50</option>
                        <option value="100" ${pageSize === 100 ? 'selected' : ''}>100</option>
                    </select>
                </div>
            </div>`;
        }

        container.innerHTML = `
        <div class="infra-playbooks-wrap">
            <div class="infra-playbook-toolbar">
                <div class="infra-playbook-search-row">
                    <div class="search-input-wrapper">
                        <span class="material-symbols-outlined search-icon" aria-hidden="true">search</span>
                        <input type="text" id="infra-playbook-search-input" placeholder="Search by malware (Cobalt Strike, Havoc, Supershell, Gophish) or query syntax..." aria-label="Search reference queries" value="${esc(q)}" autocomplete="off">
                    </div>
                    <span class="infra-playbook-count-badge"><strong>${total}</strong> queries ${totalPages > 1 ? `&bull; Page ${page} of ${totalPages}` : ''}</span>
                    ${canEdit() ? '<button type="button" class="infra-hunt-btn pb-add-query" id="pb-add-query"><span class="material-symbols-outlined" aria-hidden="true">add</span> Add query</button>' : ''}
                </div>

                <div class="infra-playbook-filters">
                    <div class="filter-group">
                        <span class="filter-caption">TARGET ENGINE</span>
                        <div class="filter-chips" id="infra-playbook-engine-chips">
                            ${engineOptions.map(e => `
                                <button type="button" class="filter-chip ${engine === e ? 'active' : ''}" data-pb-engine="${e}">
                                     ${e === 'all' ? 'All Engines' : e.toUpperCase()} ${e !== 'all' && enginesAgg[e] ? `(${number(enginesAgg[e])})` : ''}
                                </button>
                            `).join('')}
                        </div>
                    </div>

                    <div class="filter-group pb-category-row">
                        <label class="filter-caption" for="pb-category-select">THREAT CATEGORY</label>
                        <select id="pb-category-select">${[...new Set([...catOptions, ...Object.keys(categoriesAgg)])].map(c => `<option value="${esc(c)}" ${category === c ? 'selected' : ''}>${c === 'all' ? 'All categories' : esc(c)}${c !== 'all' && categoriesAgg[c] ? ` (${number(categoriesAgg[c])})` : ''}</option>`).join('')}</select>
                    </div>

                    ${enginePresetHubHtml}
                </div>
            </div>

            <div class="infra-playbook-cards-grid">
                ${items.length ? items.map(item => renderSingleQueryCard(item)).join('') : '<div class="infra-hunt-empty">No C2 playbooks matched this filter. Try a different keyword or category.</div>'}
            </div>

            ${paginationHtml}
        </div>`;

        // Bind filter events
        const searchInput = id('infra-playbook-search-input');
        if (searchInput) {
            searchInput.oninput = () => {
                clearTimeout(catalogSearchTimer);
                catalogSearchTimer = setTimeout(() => {
                    state.playbooks.q = searchInput.value.trim();
                    state.playbooks.page = 1;
                    loadPlaybooks();
                }, 300);
            };
            searchInput.onkeydown = e => {
                if (e.key === 'Enter') {
                    clearTimeout(catalogSearchTimer);
                    state.playbooks.q = searchInput.value.trim();
                    state.playbooks.page = 1;
                    loadPlaybooks();
                }
            };
        }

        container.querySelectorAll('[data-pb-engine]').forEach(btn => {
            btn.onclick = () => {
                state.playbooks.engine = btn.dataset.pbEngine;
                state.playbooks.page = 1;
                // If switching engine, clear query if it's engine-specific label:
                if (state.playbooks.q.startsWith('label:') || state.playbooks.q.startsWith('title LIKE')) {
                    state.playbooks.q = '';
                }
                loadPlaybooks();
            };
        });

        container.querySelectorAll('[data-pb-category]').forEach(btn => {
            btn.onclick = () => {
                state.playbooks.category = btn.dataset.pbCategory;
                state.playbooks.page = 1;
                loadPlaybooks();
            };
        });
        container.querySelector('#pb-category-select')?.addEventListener('change', event => {
            state.playbooks.category = event.target.value;
            state.playbooks.page = 1;
            loadPlaybooks();
        });

        container.querySelectorAll('[data-pb-set-q]').forEach(btn => {
            btn.onclick = () => {
                state.playbooks.q = btn.dataset.pbSetQ;
                state.playbooks.page = 1;
                loadPlaybooks();
            };
        });

        const resetBtn = id('pb-reset-filter');
        if (resetBtn) {
            resetBtn.onclick = () => {
                state.playbooks.q = '';
                state.playbooks.page = 1;
                loadPlaybooks();
            };
        }

        const etugenSelect = id('pb-etugen-label-select');
        if (etugenSelect) {
            etugenSelect.onchange = () => {
                state.playbooks.q = etugenSelect.value ? `label:${etugenSelect.value}` : '';
                state.playbooks.page = 1;
                loadPlaybooks();
            };
        }

        // Bind pagination events
        container.querySelectorAll('[data-pb-page]').forEach(btn => {
            btn.onclick = () => {
                const target = parseInt(btn.dataset.pbPage, 10);
                if (target && target !== state.playbooks.page && target >= 1 && target <= totalPages) {
                    state.playbooks.page = target;
                    loadPlaybooks();
                    const wrap = container.querySelector('.infra-playbooks-wrap');
                    if (wrap) wrap.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }
            };
        });

        const pageSizeSelect = id('infra-playbook-pagesize');
        if (pageSizeSelect) {
            pageSizeSelect.onchange = () => {
                state.playbooks.pageSize = parseInt(pageSizeSelect.value, 10) || 25;
                state.playbooks.page = 1;
                loadPlaybooks();
            };
        }

        bindInteractive(container);
        container.querySelector('#pb-add-query')?.addEventListener('click', () => openQueryEditor());
        container.querySelectorAll('[data-pb-edit]').forEach(button => button.addEventListener('click', () => {
            openQueryEditor(state.playbooks.items.find(item => item.id === button.dataset.pbEdit));
        }));
        container.querySelectorAll('[data-pb-case]').forEach(button => button.addEventListener('click', () => {
            const item = state.playbooks.items.find(entry => entry.id === button.dataset.pbCase);
            if (!item || !window.CaseTools) return;
            const sourceUrl = safeUrl(item.source_url);
            window.CaseTools.addToCase({
                title: 'Add reference query to case',
                open: 'evidence',
                notice: 'Passive reference query only. Matching banners or hashes require corroboration and do not confirm malicious infrastructure.',
                items: [window.CaseTools.evidenceItem({
                    kind: 'reference',
                    title: `${item.family || 'Reference query'} (${String(item.engine || '').toUpperCase()})`,
                    source: 'Reference Queries',
                    record_id: String(item.id),
                    url: sourceUrl || '',
                    snapshot: {
                        family: item.family || '',
                        engine: item.engine || '',
                        category: item.category || '',
                        technique: item.technique || '',
                        query: item.query || '',
                        notes: item.notes || '',
                        origin: item.origin || 'curated',
                        provenance_status: item.provenance_status || (sourceUrl ? 'source_linked' : 'source_not_recorded'),
                        verification: 'unverified passive reference query',
                    },
                })],
            });
        }));
    }

    function openQueryEditor(item = null) {
        let dialog = id('pb-query-dialog');
        if (!dialog) {
            dialog = document.createElement('dialog');
            dialog.id = 'pb-query-dialog';
            dialog.className = 'pb-query-dialog';
            document.body.appendChild(dialog);
        }
        dialog.innerHTML = `<form id="pb-query-form">
            <div class="pb-dialog-head"><div><small>REFERENCE QUERIES</small><h3>${item ? 'Edit reference query' : 'Add reference query'}</h3></div><button type="button" data-pb-close aria-label="Close editor"><span class="material-symbols-outlined" aria-hidden="true">close</span></button></div>
            <div class="pb-dialog-fields"><label>Family or tool<input name="family" maxlength="200" required value="${esc(item?.family || '')}"></label>
            <label>Engine<select name="engine" required>${['shodan','censys','netlas','urlscan','fofa','zoomeye','validin','etugen','silentpush'].map(engine => `<option value="${engine}" ${item?.engine === engine ? 'selected' : ''}>${engine.toUpperCase()}</option>`).join('')}</select></label>
            <label>Category<input name="category" maxlength="200" value="${esc(item?.category || '')}" placeholder="C2 Framework"></label>
            <label>Technique<input name="technique" maxlength="200" value="${esc(item?.technique || '')}" placeholder="HTTP fingerprint"></label>
            <label class="pb-full">Query<textarea name="query" maxlength="4000" rows="4" required>${esc(item?.query || '')}</textarea></label>
            <label class="pb-full">Notes<input name="notes" maxlength="200" value="${esc(item?.notes || '')}" placeholder="Optional context"></label></div>
            <p id="pb-dialog-feedback" role="status"></p>
            <div class="pb-dialog-actions">${item ? '<button type="button" data-pb-delete>Delete</button>' : ''}<span></span><button type="button" data-pb-close>Cancel</button><button type="submit">Save query</button></div>
        </form>`;
        dialog.querySelectorAll('[data-pb-close]').forEach(button => button.onclick = () => dialog.close());
        dialog.querySelector('[data-pb-delete]')?.addEventListener('click', async () => {
            if (!confirm('Delete this hunting query?')) return;
            const owner = catalogUser;
            try {
                await api(`/api/infra-hunts/playbooks/${encodeURIComponent(item.id)}`, {method: 'DELETE'});
                if (owner !== catalogUser) return;
                dialog.close(); await loadPlaybooks();
            } catch (error) { if (owner === catalogUser) id('pb-dialog-feedback').textContent = error.message; }
        });
        dialog.querySelector('form').onsubmit = async event => {
            event.preventDefault();
            const form = event.target;
            const payload = Object.fromEntries(new FormData(form));
            const owner = catalogUser;
            try {
                await api(`/api/infra-hunts/playbooks${item ? '/' + encodeURIComponent(item.id) : ''}`, {method: item ? 'PUT' : 'POST', body: JSON.stringify(payload)});
                if (owner !== catalogUser) return;
                dialog.close(); state.playbooks.page = 1; await loadPlaybooks();
            } catch (error) { if (owner === catalogUser) id('pb-dialog-feedback').textContent = error.message; }
        };
        dialog.showModal();
        dialog.querySelector('input[name="family"]').focus();
    }

    function openC2HuntingCatalog(query = '') {
        if (!id('infra-playbooks-content')) return;
        if (typeof query === 'string' && query.trim()) {
            state.playbooks.q = query.trim();
            state.playbooks.engine = 'all';
            state.playbooks.category = 'all';
            state.playbooks.page = 1;
        }
        loadPlaybooks();
    }

    async function copyToClipboard(text) {
        if (!text) return false;
        try {
            if (navigator.clipboard && window.isSecureContext) {
                await navigator.clipboard.writeText(text);
                return true;
            }
        } catch (_) {}
        try {
            const textarea = document.createElement('textarea');
            textarea.value = text;
            textarea.style.position = 'fixed';
            textarea.style.left = '-9999px';
            textarea.style.top = '-9999px';
            textarea.setAttribute('readonly', '');
            document.body.appendChild(textarea);
            textarea.select();
            const success = document.execCommand('copy');
            document.body.removeChild(textarea);
            return success;
        } catch (e) {
            return false;
        }
    }

    function bindInteractive(root) {
        root.querySelectorAll('[data-copy-text]').forEach(button => {
            button.onclick = async () => {
                const text = button.dataset.copyText;
                if (!text) return;
                if (!await copyToClipboard(text)) return;
                const originalHtml = button.innerHTML;
                button.innerHTML = button.hasAttribute('data-icon-only')
                    ? '<span class="material-symbols-outlined" aria-hidden="true">check</span>'
                    : '<span class="material-symbols-outlined" aria-hidden="true">check</span> Copied!';
                button.setAttribute('aria-label', 'Copied query');
                button.title = 'Copied query';
                button.classList.add('copied');
                setTimeout(() => {
                    button.innerHTML = originalHtml;
                    button.setAttribute('aria-label', 'Copy query');
                    button.title = 'Copy query';
                    button.classList.remove('copied');
                }, 1500);
            };
        });

    }

    /** Opens a saved investigation in the result view. Only MANTIS itself is asked, no provider. */
    async function restore(investigation) {
        clearHunt();
        const request = new AbortController();
        state.request = request;
        id('infra-hunt-workspace').innerHTML = `<div class="infra-loading">${progressHtml({ label: 'Opening the investigation', detail: 'No provider is asked.' })}</div>`;
        try {
            const data = await api(`/api/infra-hunts/investigations/${Number(investigation)}`, { signal: request.signal });
            if (state.request !== request) return;
            id('ioc-input').value = state.seed = data.seed;
            state[data.preview ? 'preview' : 'result'] = data;  // a lookup can continue with the search for related hosts
            show(data, !data.preview, 'overview');
        } catch (error) {
            if (state.request === request) id('infra-hunt-workspace').innerHTML = `<div class="infra-empty">${stateHtml('error', 'The investigation could not be opened', error.message)}</div>`;
        } finally {
            finishRequest(request);
        }
    }

    /** `done` gets the saved title and notes. Infra History uses the same dialog. */
    function editInvestigation({ id: investigation, seed: value, title, notes, saved_at, missing = 0 }, done) {
        const { openModal, icon } = window.MantisUtils, C = window.CaseTools;
        const modal = openModal({ title: saved_at ? 'Edit Title and Notes' : 'Save Investigation', body: `<form class="cm-form" novalidate>
            <label class="cm-field"><span class="cm-label">Title</span><input type="text" class="hd-input" name="title" maxlength="160" value="${esc(title || value)}" autofocus></label>
            <label class="cm-field"><span class="cm-label">Notes <small>Optional, only for you</small></span><textarea class="hd-input" name="notes" rows="5" maxlength="5000">${esc(notes || '')}</textarea></label>
            ${missing ? `<p class="hd-alert">${icon('info')} <span>${missing === 1 ? '1 record is' : `${missing} records are`} not saved, because the terms of a source do not clearly allow it.</span></p>` : ''}
            <p class="hd-alert error cm-error" role="alert" hidden></p></form>`, footer: `${C.button('Cancel', '', 'data-modal-close')}${C.button('Save', 'save', 'data-save', 'primary')}` });
        const save = modal.querySelector('[data-save]'), form = modal.querySelector('form');
        save.addEventListener('click', () => C.submit(modal, save, async () => {
            const answer = await api(`/api/infra-hunts/investigations/${investigation}`, { method: 'PATCH', body: JSON.stringify({ title: form.elements.title.value, notes: form.elements.notes.value }) });
            modal.mantisClose(true);
            window.showNotification('Investigation saved. Infra History lists it.');
            done(answer);
        }));
        form.addEventListener('submit', event => { event.preventDefault(); save.click(); });
    }

    function addToCase({ infraCase, kind, value }) {
        const investigation = (state.result || state.preview)?.persistence?.id;
        if (!investigation) return;
        window.CaseTools.addToCase({ open: 'evidence', items: [{ part: 'items', label: results.shown(value), detail: state.seed === value ? '' : `Seed ${results.shown(state.seed)}`, data: { list: infraCase, kind, value } }],
            notice: 'MANTIS adds the source, the times and the limitations. The record stays unverified until an analyst confirms it in the case.',
            send: body => api(`/api/infra-hunts/investigations/${investigation}/case`, { method: 'POST', body: JSON.stringify(body) }) });
    }

    function clearHunt() {
        state.request?.abort();
        state.request = null;
        state.preview = null;
        state.result = null;
        state.seed = '';
        const root = id('infra-hunt-workspace');
        root.replaceChildren(id('infra-hunt-empty').content.cloneNode(true));
        updateButtons();
        refreshProviderBadges();
        status('');
    }

    /** Another indicator in the search field stops a running request. The result keeps the name of its own seed. */
    function seedChanged() {
        if (state.request) {
            state.request.abort();
            state.request = null;
            if (!state.preview) return clearHunt();
            status('The running request was stopped, because the indicator changed.');
        }
        updateButtons();
    }

    /** New settings send nothing by themselves. */
    function settingsChanged() {
        if (state.preview && !state.request) status('The settings changed. They apply when you search for related hosts. Use Investigate to update the listed searches and the number of requests first.');
    }

    function isIocSearchActive() {
        const sc = document.querySelector('.search-container');
        if (!sc || sc.style.display === 'none') return false;
        const sv = id('settings-view');
        if (sv && sv.style.display === 'block') return false;
        const hp = id('mantis-home-pane');
        if (hp && hp.style.display === 'flex') return false;
        return true;
    }

    function visible() {
        const searchActive = isIocSearchActive();
        const active = searchActive && Boolean(document.querySelector('.nav-item[data-tab="infra"].active'));
        if (active) {
            if (!document.body.classList.contains('infra-hunt-mode')) loadSavedKeys();
            // The search field is shared with IOC Search. Coming back, it names the result on the page again.
            if (state.seed && !seed()) { id('ioc-input').value = state.seed; updateButtons(); }
            refreshProviderBadges();
        }
        const panel = id('infra-hunt-panel');
        if (panel) {
            panel.classList.toggle('active', active);
            if (!active) {
                panel.style.display = 'none';
            } else {
                panel.style.display = 'block';
            }
        }
        document.body.classList.toggle('infra-hunt-mode', active);
        const searchBtn = id('btn-search');
        const input = id('ioc-input');
        if (active) {
            input.placeholder = 'IP, domain, ASN, CIDR, fingerprint, or provider query';
            input.setAttribute('aria-label', 'Infrastructure indicator or provider query');
            if (!searchBtn.dataset.origHtml) searchBtn.dataset.origHtml = searchBtn.innerHTML;
            searchBtn.title = 'Look up this indicator at the sources';
            updateButtons();
        } else if (searchBtn?.dataset.origHtml) {
            if (searchBtn.dataset.infraBusy === 'true') searchBtn.disabled = false;
            delete searchBtn.dataset.infraBusy;
            searchBtn.innerHTML = searchBtn.dataset.origHtml;
            searchBtn.title = '';
            input.setAttribute('aria-label', 'Indicator or keyword');
        }
    }

    function init() {
        id('infra-hunt-run')?.addEventListener('click', run);
        id('ioc-input')?.addEventListener('input', seedChanged);

        id('btn-search')?.addEventListener('click', event => {
            if (document.body.classList.contains('infra-hunt-mode')) {
                event.preventDefault();
                event.stopImmediatePropagation();
                preview();
            }
        }, true);

        id('ioc-input')?.addEventListener('keydown', event => {
            if (event.key === 'Enter' && !event.isComposing && document.body.classList.contains('infra-hunt-mode')) {
                event.preventDefault();
                event.stopImmediatePropagation();
                if (!state.request) preview();
            }
        }, true);

        id('btn-reset')?.addEventListener('click', () => {
            if (document.body.classList.contains('infra-hunt-mode')) clearHunt();
        });

        document.querySelectorAll('[data-infra-example]').forEach(button => {
            button.addEventListener('click', () => {
                const input = id('ioc-input');
                input.value = button.dataset.infraExample;
                input.dispatchEvent(new Event('input', { bubbles: true }));
                input.focus();
            });
        });

        id('infra-hunt-signal-count')?.addEventListener('change', () => { refreshProviderBadges(); settingsChanged(); });

        document.querySelectorAll('.infra-provider-check').forEach(check => {
            check.addEventListener('change', () => {
                if (!check.checked) {
                    check.dataset.userUnchecked = 'true';
                } else {
                    delete check.dataset.userUnchecked;
                }
                refreshProviderBadges();
                settingsChanged();
            });
        });

        document.addEventListener('click', event => {
            const button = event.target.closest?.('[data-infra-tab], [data-infra-export], [data-infra-pivot], [data-infra-save], [data-infra-case], [data-infra-cat], [data-infra-cve], [data-infra-opendir]');
            if (!button) return;
            const { infraTab, infraExport, infraList, infraPivot } = button.dataset;
            if (infraTab) return results.open(id('infra-hunt-workspace'), infraTab, button.dataset.infraPart);
            if (button.dataset.infraCat) return results.category(id('infra-hunt-workspace'), button.dataset.infraCat);
            if (button.dataset.infraCve) { document.querySelector('.nav-item[data-tab="poc-index"]')?.click(); return window.openPocIndexPane?.(button.dataset.infraCve); }
            if (button.dataset.infraOpendir) return window.openOpenDirRecord(button.dataset.infraOpendir);
            if (button.dataset.infraCase) return addToCase(button.dataset);
            if ('infraSave' in button.dataset) {
                const result = state.result || state.preview, p = result.persistence;
                return editInvestigation({ ...p, seed: state.seed, missing: Object.values(p.withheld || {}).reduce((sum, n) => sum + number(n), 0) }, answer => { if ((state.result || state.preview) === result) results.saved(id('infra-hunt-workspace'), answer); });
            }
            if (infraExport) {
                const [message, failed] = results.save(infraList, infraExport);
                return status(message, failed ? 'error' : '');
            }
            id('ioc-input').value = infraPivot;
            preview();
        });

        document.querySelectorAll('.ioc-tab').forEach(tab => tab.addEventListener('click', () => setTimeout(visible)));
        new MutationObserver(visible).observe(document.body, { subtree: false, attributes: true, attributeFilter: ['class'] });
        const searchBox = document.querySelector('.search-container');
        if (searchBox) {
            new MutationObserver(visible).observe(searchBox, { attributes: true, attributeFilter: ['style', 'class'] });
        }
        if (id('settings-view')) {
            new MutationObserver(visible).observe(id('settings-view'), { attributes: true, attributeFilter: ['style', 'class'] });
        }
        const infraNav = document.querySelector('.nav-item[data-tab="infra"]');
        if (infraNav) {
            new MutationObserver(visible).observe(infraNav, { attributes: true, attributeFilter: ['class'] });
        }
        document.querySelectorAll('.infra-provider-logo').forEach(node => { node.innerHTML = window.MantisProviderLogo?.(node.dataset.name) || ''; });
        clearHunt();
        visible();
        window.syncInfraHuntVisibility = visible;
        window.runInfraHuntPreview = preview;
        window.InfraInvestigations = { restore, edit: editInvestigation, api };
        document.addEventListener('mantis:user-changed', () => { document.querySelector('.mantis-modal')?.mantisClose(true); savedKeys = {}; clearHunt(); id('ioc-input').value = ''; refreshProviderBadges(); resetCatalog(); });
    }

    // Available before app.js restores a saved navigation tab on DOMContentLoaded.
    window.openC2HuntingCatalog = openC2HuntingCatalog;
    document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', init) : init();
})();

/* ==========================================================================
   MANTIS — API Endpoints Directory (External Service Integration Reference)
   ========================================================================== */
(function () {
    'use strict';

    const esc = (v) => (window.MantisUtils && window.MantisUtils.escapeHtml)
        ? window.MantisUtils.escapeHtml(v)
        : String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

    const state = {
        loaded: false,
        loading: false,
        data: null,
        search: '',
        method: 'ALL',
        category: 'ALL',
        auth: 'ALL',
    };

    const AUTH_LABELS = {
        public: 'Public',
        session: 'Bearer / Session',
        admin: 'Admin Only',
        agent_token: 'Agent Token',
    };

    function buildCurlSnippet(ep, baseUrl) {
        const origin = (baseUrl || window.location.origin).replace(/\/$/, '');
        let path = ep.path || '';
        const queryParams = (ep.parameters || []).filter((p) => p.in === 'query');
        if (queryParams.length > 0 && ep.method === 'GET') {
            const qs = queryParams.slice(0, 3).map((p) => `${encodeURIComponent(p.name)}=<value>`).join('&');
            path += `?${qs}`;
        }
        const lines = [`curl -X ${ep.method} "${origin}${path}"`];
        if (ep.auth === 'agent_token') {
            lines.push(`  -H "X-MANTIS-Agent-Token: $MANTIS_AGENT_TOKEN"`);
        } else if (ep.auth === 'session' || ep.auth === 'admin') {
            lines.push(`  -H "Authorization: Bearer $MANTIS_TOKEN"`);
        }
        if (ep.request_body && ep.request_body.content_type === 'application/json') {
            lines.push(`  -H "Content-Type: application/json"`);
            const bodyJson = JSON.stringify(ep.request_body.example || {});
            lines.push(`  -d '${bodyJson}'`);
        } else if (ep.request_body && ep.request_body.content_type === 'multipart/form-data') {
            lines.push(`  -F "file=@sample.bin"`);
        }
        return lines.join(' \\\n');
    }

    async function copyText(text, btn) {
        try {
            await navigator.clipboard.writeText(text);
        } catch (_) {
            const ta = document.createElement('textarea');
            ta.value = text;
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            ta.remove();
        }
        if (btn) {
            const orig = btn.textContent;
            btn.textContent = 'Copied!';
            setTimeout(() => { btn.textContent = orig; }, 1200);
        }
    }

    function filteredEndpoints() {
        const eps = (state.data && state.data.endpoints) || [];
        const q = state.search.trim().toLowerCase();
        return eps.filter((ep) => {
            if (state.method !== 'ALL' && ep.method !== state.method) return false;
            if (state.category !== 'ALL' && ep.category !== state.category) return false;
            if (state.auth !== 'ALL' && ep.auth !== state.auth) return false;
            if (q) {
                const hay = `${ep.method} ${ep.path} ${ep.category} ${ep.summary} ${ep.description}`.toLowerCase();
                if (!hay.includes(q)) return false;
            }
            return true;
        });
    }

    function renderEndpointList() {
        const listEl = document.getElementById('apic-list');
        const countEl = document.getElementById('apic-showing-count');
        if (!listEl) return;

        const items = filteredEndpoints();
        const total = (state.data && state.data.total) || 0;
        if (countEl) {
            countEl.textContent = `Showing ${items.length} of ${total} endpoints`;
        }

        if (!items.length) {
            listEl.innerHTML = `<div class="apic-empty">No API endpoints match the current filter.</div>`;
            return;
        }

        const baseUrl = (state.data && state.data.base_url) || window.location.origin;
        const grouped = new Map();
        items.forEach((ep) => {
            if (!grouped.has(ep.category)) grouped.set(ep.category, []);
            grouped.get(ep.category).push(ep);
        });

        let html = '';
        let idx = 0;
        grouped.forEach((groupEps, category) => {
            html += `<div class="apic-group">
                <div class="apic-group-header">
                    <span>${esc(category)}</span>
                    <span class="apic-group-count">${groupEps.length} endpoint${groupEps.length === 1 ? '' : 's'}</span>
                </div>`;
            groupEps.forEach((ep) => {
                const id = `apic-ep-${idx++}`;
                const authLabel = AUTH_LABELS[ep.auth] || ep.auth;
                const curl = buildCurlSnippet(ep, baseUrl);
                const paramsHtml = (ep.parameters && ep.parameters.length)
                    ? `<div class="apic-sub-heading">Parameters</div>
                       <table class="apic-params-table">
                         <thead><tr><th>Name</th><th>In</th><th>Type</th><th>Required</th></tr></thead>
                         <tbody>${ep.parameters.map((p) => `<tr>
                           <td><code>${esc(p.name)}</code></td>
                           <td>${esc(p.in)}</td>
                           <td><code>${esc(p.type)}</code></td>
                           <td>${p.required ? 'Yes' : 'No'}</td>
                         </tr>`).join('')}</tbody>
                       </table>`
                    : '';
                const bodyHtml = ep.request_body
                    ? `<div class="apic-sub-heading">Request Body (${esc(ep.request_body.content_type)})</div>
                       <pre class="apic-code">${esc(JSON.stringify(ep.request_body.example || {}, null, 2))}</pre>`
                    : '';

                html += `<div class="apic-card" id="${id}">
                    <div class="apic-card-row" data-toggle="${id}">
                        <span class="apic-method apic-method-${esc(ep.method)}">${esc(ep.method)}</span>
                        <span class="apic-path">${esc(ep.path)}</span>
                        <span class="apic-summary" title="${esc(ep.summary)}">${esc(ep.summary)}</span>
                        <span class="apic-auth-badge apic-auth-${esc(ep.auth)}">${esc(authLabel)}</span>
                        <div class="apic-row-actions">
                            <button type="button" class="apic-mini-btn" data-copy-path="${esc(ep.path)}">Copy Path</button>
                            <button type="button" class="apic-mini-btn" data-copy-curl="${esc(curl)}">Copy cURL</button>
                        </div>
                    </div>
                    <div class="apic-card-body">
                        ${ep.description ? `<div class="apic-desc">${esc(ep.description)}</div>` : ''}
                        ${paramsHtml}
                        ${bodyHtml}
                        <div class="apic-sub-heading">Example cURL</div>
                        <pre class="apic-code">${esc(curl)}</pre>
                    </div>
                </div>`;
            });
            html += `</div>`;
        });

        listEl.innerHTML = html;

        listEl.querySelectorAll('[data-toggle]').forEach((row) => {
            row.addEventListener('click', (e) => {
                if (e.target.closest('button')) return;
                const card = document.getElementById(row.dataset.toggle);
                if (card) card.classList.toggle('open');
            });
        });

        listEl.querySelectorAll('[data-copy-path]').forEach((btn) => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                copyText(btn.dataset.copyPath || '', btn);
            });
        });

        listEl.querySelectorAll('[data-copy-curl]').forEach((btn) => {
            btn.addEventListener('click', (e) => {
                e.stopPropagation();
                copyText(btn.dataset.copyCurl || '', btn);
            });
        });
    }

    function renderShell(pane) {
        const d = state.data || { base_url: window.location.origin, total: 0, server_mode: false, categories: [], methods: {} };
        const methods = ['ALL', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
        const authModeText = d.server_mode
            ? 'Team Server — send Authorization: Bearer <token> (or X-MANTIS-Agent-Token for /api/agent/*)'
            : 'Workstation — local API access enabled (use X-MANTIS-Agent-Token for /api/agent/*)';

        pane.innerHTML = `
            <div class="apic-header">
                <div class="apic-title-wrap">
                    <h2><i class="fa-solid fa-plug"></i> API Endpoints</h2>
                    <div class="apic-subtitle">
                        Live catalog of all HTTP API endpoints exposed by this MANTIS instance for external services, SOAR playbooks, automation scripts, and AI agents.
                    </div>
                </div>
                <div class="apic-header-actions">
                    <a class="apic-link-btn" href="/docs" target="_blank" rel="noopener noreferrer">
                        <i class="fa-solid fa-book-open"></i> Swagger UI (/docs)
                    </a>
                    <a class="apic-link-btn" href="/openapi.json" target="_blank" rel="noopener noreferrer">
                        <i class="fa-solid fa-file-code"></i> OpenAPI JSON
                    </a>
                    <button type="button" class="apic-link-btn" id="apic-export-json">
                        <i class="fa-solid fa-download"></i> Export Catalog
                    </button>
                    <button type="button" class="apic-link-btn" id="apic-refresh">
                        <i class="fa-solid fa-rotate"></i> Refresh
                    </button>
                </div>
            </div>

            <div class="apic-info-strip">
                <div class="apic-stat-card">
                    <div class="apic-stat-label">Base URL</div>
                    <div class="apic-stat-value">${esc(d.base_url || window.location.origin)}</div>
                    <div class="apic-stat-note">Prefix for all /api/* requests</div>
                </div>
                <div class="apic-stat-card">
                    <div class="apic-stat-label">Available Endpoints</div>
                    <div class="apic-stat-value">${esc(d.total)} endpoints across ${esc((d.categories || []).length)} categories</div>
                    <div class="apic-stat-note">Auto-discovered from live FastAPI routes</div>
                </div>
                <div class="apic-stat-card">
                    <div class="apic-stat-label">Authentication</div>
                    <div class="apic-stat-value" style="font-family: var(--font-ui); font-size: 13px;">${esc(authModeText)}</div>
                </div>
            </div>

            <div class="apic-toolbar">
                <div class="apic-search-box">
                    <i class="fa-solid fa-magnifying-glass"></i>
                    <input type="text" id="apic-search" class="apic-search-input"
                           placeholder="Filter by path, summary, method, or category (e.g. /api/sigma, /api/agent, search)..."
                           value="${esc(state.search)}">
                </div>
                <select id="apic-category" class="apic-select" aria-label="Filter by category">
                    <option value="ALL">All Categories (${esc(d.total)})</option>
                    ${(d.categories || []).map((c) => `<option value="${esc(c.name)}" ${state.category === c.name ? 'selected' : ''}>${esc(c.name)} (${esc(c.count)})</option>`).join('')}
                </select>
                <select id="apic-auth" class="apic-select" aria-label="Filter by auth mode">
                    <option value="ALL">All Auth Types</option>
                    <option value="session" ${state.auth === 'session' ? 'selected' : ''}>Bearer / Session</option>
                    <option value="agent_token" ${state.auth === 'agent_token' ? 'selected' : ''}>Agent Token</option>
                    <option value="admin" ${state.auth === 'admin' ? 'selected' : ''}>Admin Only</option>
                    <option value="public" ${state.auth === 'public' ? 'selected' : ''}>Public</option>
                </select>
                <div class="apic-method-pills">
                    ${methods.map((m) => `<button type="button" class="apic-pill ${state.method === m ? 'active' : ''}" data-method="${m}">${m}</button>`).join('')}
                </div>
            </div>

            <div class="apic-count-bar">
                <span id="apic-showing-count"></span>
                <span>Click any row to view parameters, JSON payload schema, and cURL example.</span>
            </div>
            <div id="apic-list"></div>
        `;

        document.getElementById('apic-search')?.addEventListener('input', (e) => {
            state.search = e.target.value || '';
            renderEndpointList();
        });
        document.getElementById('apic-category')?.addEventListener('change', (e) => {
            state.category = e.target.value || 'ALL';
            renderEndpointList();
        });
        document.getElementById('apic-auth')?.addEventListener('change', (e) => {
            state.auth = e.target.value || 'ALL';
            renderEndpointList();
        });
        pane.querySelectorAll('.apic-pill[data-method]').forEach((btn) => {
            btn.addEventListener('click', () => {
                state.method = btn.dataset.method || 'ALL';
                pane.querySelectorAll('.apic-pill[data-method]').forEach((b) => b.classList.toggle('active', b === btn));
                renderEndpointList();
            });
        });
        document.getElementById('apic-refresh')?.addEventListener('click', () => loadCatalog(true));
        document.getElementById('apic-export-json')?.addEventListener('click', () => {
            if (!state.data) return;
            const blob = new Blob([JSON.stringify(state.data, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'mantis-api-endpoints.json';
            a.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        });

        renderEndpointList();
    }

    async function loadCatalog(force = false) {
        const pane = document.getElementById('api-endpoints-pane');
        if (!pane) return;
        if (state.loading) return;
        if (state.loaded && !force) {
            if (!pane.innerHTML.trim()) renderShell(pane);
            return;
        }
        state.loading = true;
        pane.innerHTML = `<div class="apic-empty"><i class="fa-solid fa-spinner fa-spin"></i> Loading MANTIS API endpoints...</div>`;
        try {
            const resp = await fetch('/api/catalog/endpoints', { credentials: 'same-origin' });
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
            state.data = await resp.json();
            state.loaded = true;
            renderShell(pane);
        } catch (err) {
            pane.innerHTML = `<div class="apic-empty">Failed to load API catalog: ${esc(err.message || err)}</div>`;
        } finally {
            state.loading = false;
        }
    }

    window.initApiEndpoints = function () {
        loadCatalog(false);
    };
})();

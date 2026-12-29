/* ==========================================================================
   MANTIS — API Reference (Developer Documentation Workbench)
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
        openapi: null,
        openapiPromise: null,
        search: '',
        method: 'ALL',
        category: 'ALL',
        auth: 'ALL',
        collapsedGroups: new Set(),
        expandedOps: new Set(),
        searchTimer: null,
    };

    const AUTH_LABELS = {
        public: 'Public',
        session: 'Bearer / Session',
        admin: 'Admin Only',
        agent_token: 'Agent Token',
    };

    const CATEGORY_ICONS = [
        [/agent|hermes|mcp/i, 'smart_toy'],
        [/ai|llm|provider/i, 'auto_awesome'],
        [/auth|user|session|team|deploy/i, 'admin_panel_settings'],
        [/binary|reverse|malware|sample|mwdb|similarity/i, 'science'],
        [/sigma|yara|hunt|detect/i, 'verified_user'],
        [/infra|pivot|opendir|c2|exposure|netapi/i, 'lan'],
        [/ioc|search|intel|cti|feed|report|today/i, 'radar'],
        [/ransom|breach|stealer|cred|vuln|poc|cve|osv/i, 'security'],
        [/case/i, 'folder_managed'],
        [/telegram|discord|x\b|twitter|monitor/i, 'monitoring'],
        [/draw|diagram|chart|mermaid|markdown|mindmap/i, 'schema'],
        [/setting|key|config|github|tool/i, 'settings'],
        [/catalog|system|health/i, 'api'],
    ];

    function categoryIcon(name) {
        const s = String(name || '');
        for (const [re, icon] of CATEGORY_ICONS) {
            if (re.test(s)) return icon;
        }
        return 'api';
    }

    function opKey(ep) {
        return `${ep.method}::${ep.path}`;
    }

    function hasActiveFilters() {
        return Boolean(
            state.search.trim()
            || state.method !== 'ALL'
            || state.category !== 'ALL'
            || state.auth !== 'ALL'
        );
    }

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
            ta.style.position = 'fixed';
            ta.style.opacity = '0';
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            ta.remove();
        }
        if (!btn) return;
        const iconEl = btn.querySelector('.material-symbols-outlined');
        const origTitle = btn.getAttribute('title') || '';
        btn.classList.add('is-copied');
        btn.setAttribute('title', 'Copied');
        if (iconEl) {
            const origGlyph = iconEl.dataset.origGlyph || iconEl.textContent;
            iconEl.dataset.origGlyph = origGlyph;
            iconEl.textContent = 'check';
            clearTimeout(btn._copyTimer);
            btn._copyTimer = setTimeout(() => {
                iconEl.textContent = origGlyph;
                btn.classList.remove('is-copied');
                btn.setAttribute('title', origTitle);
            }, 1300);
        } else {
            const origText = btn.textContent;
            btn.textContent = 'Copied';
            clearTimeout(btn._copyTimer);
            btn._copyTimer = setTimeout(() => {
                btn.textContent = origText;
                btn.classList.remove('is-copied');
                btn.setAttribute('title', origTitle);
            }, 1300);
        }
    }

    function ensureOpenApiLoaded() {
        if (state.openapi) return Promise.resolve(state.openapi);
        if (state.openapiPromise) return state.openapiPromise;
        const url = (state.data && state.data.openapi_url) || '/openapi.json';
        state.openapiPromise = fetch(url, { credentials: 'same-origin' })
            .then((r) => (r.ok ? r.json() : null))
            .then((doc) => {
                state.openapi = doc;
                return doc;
            })
            .catch(() => null);
        return state.openapiPromise;
    }

    function resolveSchemaRef(schema, openapi, depth = 0) {
        if (!schema || depth > 3) return schema || null;
        if (schema.$ref && openapi && openapi.components && openapi.components.schemas) {
            const name = schema.$ref.replace('#/components/schemas/', '');
            return resolveSchemaRef(openapi.components.schemas[name], openapi, depth + 1);
        }
        return schema;
    }

    function schemaSummary(schema, openapi) {
        if (!schema) return '';
        if (schema.$ref) {
            return schema.$ref.replace('#/components/schemas/', '');
        }
        const resolved = resolveSchemaRef(schema, openapi);
        if (!resolved) return '';
        if (resolved.type === 'array' && resolved.items) {
            return `array<${schemaSummary(resolved.items, openapi) || 'any'}>`;
        }
        if (resolved.anyOf || resolved.oneOf) {
            const list = (resolved.anyOf || resolved.oneOf).map((s) => schemaSummary(s, openapi)).filter(Boolean);
            return list.join(' | ');
        }
        return resolved.title || resolved.type || 'object';
    }

    function renderOpenApiResponses(ep) {
        if (!state.openapi || !state.openapi.paths) return '';
        const pathObj = state.openapi.paths[ep.path];
        const opObj = pathObj && pathObj[String(ep.method || '').toLowerCase()];
        if (!opObj || !opObj.responses) return '';
        const entries = Object.entries(opObj.responses);
        if (!entries.length) return '';

        const rows = entries.map(([code, res]) => {
            const desc = (res && res.description) || '';
            const content = (res && res.content) || {};
            const ct = Object.keys(content)[0] || '';
            const schema = ct && content[ct] ? content[ct].schema : null;
            const sName = schemaSummary(schema, state.openapi);
            const codeNum = parseInt(code, 10);
            const codeCls = codeNum >= 200 && codeNum < 300
                ? 'is-2xx'
                : (codeNum >= 400 && codeNum < 500 ? 'is-4xx' : (codeNum >= 500 ? 'is-5xx' : ''));
            return `<tr>
                <td><span class="apic-status-code ${codeCls}">${esc(code)}</span></td>
                <td>${esc(desc || '—')}</td>
                <td>${ct ? `<code>${esc(ct)}</code>` : '<span class="apic-muted">—</span>'}</td>
                <td>${sName ? `<code>${esc(sName)}</code>` : '<span class="apic-muted">—</span>'}</td>
            </tr>`;
        }).join('');

        return `
            <div class="apic-detail-section">
                <div class="apic-detail-heading">Responses</div>
                <table class="apic-table">
                    <thead><tr><th>Status</th><th>Description</th><th>Content Type</th><th>Schema</th></tr></thead>
                    <tbody>${rows}</tbody>
                </table>
            </div>`;
    }

    function authRequirementNote(ep) {
        const isServer = Boolean(state.data && state.data.server_mode);
        if (ep.auth === 'public') {
            return 'No authentication required. Accessible without credentials.';
        }
        if (ep.auth === 'agent_token') {
            return 'Requires X-MANTIS-Agent-Token header configured for external agent integrations.';
        }
        if (ep.auth === 'admin') {
            return isServer
                ? 'Restricted to administrator accounts. Send Authorization: Bearer <token> or an authenticated admin session.'
                : 'Administrator-scoped operation (enforced when running in Team Server mode).';
        }
        return isServer
            ? 'Requires an authenticated session or Authorization: Bearer <token> header.'
            : 'Requires session/Bearer authentication in Team Server mode; accessible locally in Workstation mode.';
    }

    function renderParamsTable(title, params) {
        if (!params || !params.length) return '';
        return `
            <div class="apic-detail-section">
                <div class="apic-detail-heading">${esc(title)}</div>
                <table class="apic-table">
                    <thead><tr><th>Name</th><th>Type</th><th>Required</th></tr></thead>
                    <tbody>${params.map((p) => `<tr>
                        <td><code>${esc(p.name)}</code></td>
                        <td><code>${esc(p.type || 'string')}</code></td>
                        <td>${p.required ? '<span class="apic-req-yes">Required</span>' : '<span class="apic-muted">Optional</span>'}</td>
                    </tr>`).join('')}</tbody>
                </table>
            </div>`;
    }

    function renderDetailHtml(ep) {
        const baseUrl = (state.data && state.data.base_url) || window.location.origin;
        const curl = buildCurlSnippet(ep, baseUrl);
        const allParams = ep.parameters || [];
        const pathParams = allParams.filter((p) => p.in === 'path');
        const queryParams = allParams.filter((p) => p.in === 'query');
        const otherParams = allParams.filter((p) => p.in !== 'path' && p.in !== 'query');

        const bodyJson = ep.request_body
            ? JSON.stringify(ep.request_body.example || {}, null, 2)
            : '';

        const bodyHtml = ep.request_body
            ? `<div class="apic-detail-section">
                   <div class="apic-detail-heading-row">
                       <span class="apic-detail-heading">Request Body <span class="apic-ct-tag">${esc(ep.request_body.content_type)}</span></span>
                       <button type="button" class="apic-icon-btn apic-icon-btn-sm" data-copy-text="${esc(bodyJson)}" title="Copy JSON payload" aria-label="Copy JSON payload">
                           <span class="material-symbols-outlined ms-sm" aria-hidden="true">content_copy</span>
                       </button>
                   </div>
                   <pre class="apic-code">${esc(bodyJson)}</pre>
               </div>`
            : '';

        const responsesHtml = renderOpenApiResponses(ep);

        return `
            <div class="apic-detail-inner">
                ${ep.description ? `<p class="apic-desc">${esc(ep.description)}</p>` : ''}
                <div class="apic-detail-section">
                    <div class="apic-detail-heading">Authentication</div>
                    <p class="apic-auth-note">${esc(authRequirementNote(ep))}</p>
                </div>
                ${renderParamsTable('Path Parameters', pathParams)}
                ${renderParamsTable('Query Parameters', queryParams)}
                ${renderParamsTable('Header / Other Parameters', otherParams)}
                ${bodyHtml}
                <div class="apic-responses-slot">${responsesHtml}</div>
                <div class="apic-detail-section">
                    <div class="apic-detail-heading-row">
                        <span class="apic-detail-heading">Example cURL</span>
                        <button type="button" class="apic-icon-btn apic-icon-btn-sm" data-copy-text="${esc(curl)}" title="Copy cURL command" aria-label="Copy cURL command">
                            <span class="material-symbols-outlined ms-sm" aria-hidden="true">content_copy</span>
                        </button>
                    </div>
                    <pre class="apic-code">${esc(curl)}</pre>
                </div>
            </div>`;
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

    function clearAllFilters() {
        state.search = '';
        state.method = 'ALL';
        state.category = 'ALL';
        state.auth = 'ALL';
        const searchEl = document.getElementById('apic-search');
        const catEl = document.getElementById('apic-category');
        const authEl = document.getElementById('apic-auth');
        if (searchEl) searchEl.value = '';
        if (catEl) catEl.value = 'ALL';
        if (authEl) authEl.value = 'ALL';
        document.querySelectorAll('#api-endpoints-pane .apic-seg-btn[data-method]').forEach((b) => {
            b.classList.toggle('active', b.dataset.method === 'ALL');
            b.setAttribute('aria-pressed', b.dataset.method === 'ALL' ? 'true' : 'false');
        });
        renderEndpointList();
    }

    function updateFilterControlsUi() {
        const active = hasActiveFilters();
        const clearBtn = document.getElementById('apic-clear-filters');
        if (clearBtn) clearBtn.hidden = !active;
        const searchClear = document.getElementById('apic-search-clear');
        if (searchClear) searchClear.hidden = !state.search.trim();
    }

    function updateToggleAllButton(visibleCategories) {
        const toggleAllBtn = document.getElementById('apic-toggle-all');
        if (!toggleAllBtn) return;
        const cats = visibleCategories || Array.from(document.querySelectorAll('#apic-list .apic-group')).map((g) => g.dataset.category);
        if (!cats.length) {
            toggleAllBtn.hidden = true;
            return;
        }
        toggleAllBtn.hidden = false;
        const allCollapsed = cats.every((c) => state.collapsedGroups.has(c));
        const mode = allCollapsed ? 'expand' : 'collapse';
        toggleAllBtn.dataset.mode = mode;
        toggleAllBtn.setAttribute('aria-pressed', allCollapsed ? 'true' : 'false');
        toggleAllBtn.innerHTML = allCollapsed
            ? '<span class="material-symbols-outlined ms-sm" aria-hidden="true">keyboard_arrow_down</span> Expand all categories'
            : '<span class="material-symbols-outlined ms-sm" aria-hidden="true">keyboard_arrow_up</span> Collapse all categories';
    }

    function renderEndpointList() {
        const listEl = document.getElementById('apic-list');
        const countEl = document.getElementById('apic-showing-count');
        if (!listEl) return;

        updateFilterControlsUi();

        const items = filteredEndpoints();
        const total = (state.data && state.data.total) || 0;

        const grouped = new Map();
        items.forEach((ep) => {
            if (!grouped.has(ep.category)) grouped.set(ep.category, []);
            grouped.get(ep.category).push(ep);
        });

        if (countEl) {
            countEl.textContent = `Showing ${items.length} of ${total} operations · ${grouped.size} ${grouped.size === 1 ? 'category' : 'categories'}`;
        }

        updateToggleAllButton(Array.from(grouped.keys()));

        if (!items.length) {
            listEl.innerHTML = `
                <div class="apic-empty">
                    <span class="material-symbols-outlined ms-empty" aria-hidden="true">filter_list_off</span>
                    <div class="apic-empty-title">No matching API operations</div>
                    <p class="apic-empty-sub">Adjust your search query or reset active category, authentication, and HTTP method filters.</p>
                    <button type="button" class="apic-btn apic-btn-secondary" id="apic-empty-clear">
                        <span class="material-symbols-outlined ms-md" aria-hidden="true">close</span> Clear filters
                    </button>
                </div>`;
            document.getElementById('apic-empty-clear')?.addEventListener('click', clearAllFilters);
            return;
        }

        const baseUrl = (state.data && state.data.base_url) || window.location.origin;
        const epLookup = new Map();
        const chunks = [];

        grouped.forEach((groupEps, category) => {
            const isCollapsed = !state.search.trim() && state.collapsedGroups.has(category);
            const iconName = categoryIcon(category);

            chunks.push(`
                <section class="apic-group ${isCollapsed ? 'is-collapsed' : ''}" data-category="${esc(category)}">
                    <button type="button" class="apic-group-header" data-group-toggle="${esc(category)}" aria-expanded="${isCollapsed ? 'false' : 'true'}">
                        <span class="apic-group-left">
                            <span class="material-symbols-outlined apic-group-chevron" aria-hidden="true">${isCollapsed ? 'chevron_right' : 'keyboard_arrow_down'}</span>
                            <span class="material-symbols-outlined apic-group-icon" aria-hidden="true">${esc(iconName)}</span>
                            <span class="apic-group-name">${esc(category)}</span>
                        </span>
                        <span class="apic-group-count">${groupEps.length} ${groupEps.length === 1 ? 'operation' : 'operations'}</span>
                    </button>
                    <div class="apic-group-list"${isCollapsed ? ' hidden' : ''}>`);

            groupEps.forEach((ep) => {
                const key = opKey(ep);
                epLookup.set(key, ep);
                const isOpen = state.expandedOps.has(key);
                const authLabel = AUTH_LABELS[ep.auth] || ep.auth;
                const curl = buildCurlSnippet(ep, baseUrl);

                chunks.push(`
                        <div class="apic-item ${isOpen ? 'is-open' : ''}" data-op-key="${esc(key)}">
                            <div class="apic-row" role="button" tabindex="0" aria-expanded="${isOpen ? 'true' : 'false'}" data-toggle-op="${esc(key)}">
                                <span class="material-symbols-outlined apic-row-chevron" aria-hidden="true">${isOpen ? 'keyboard_arrow_down' : 'chevron_right'}</span>
                                <span class="apic-method apic-method-${esc(ep.method)}">${esc(ep.method)}</span>
                                <code class="apic-path" title="${esc(ep.path)}">${esc(ep.path)}</code>
                                <span class="apic-summary" title="${esc(ep.summary)}">${esc(ep.summary)}</span>
                                <span class="apic-auth apic-auth-${esc(ep.auth)}">${esc(authLabel)}</span>
                                <div class="apic-row-actions">
                                    <button type="button" class="apic-icon-btn" data-copy-path="${esc(ep.path)}" title="Copy endpoint path" aria-label="Copy endpoint path ${esc(ep.path)}">
                                        <span class="material-symbols-outlined ms-sm" aria-hidden="true">content_copy</span>
                                    </button>
                                    <button type="button" class="apic-icon-btn" data-copy-curl="${esc(curl)}" title="Copy cURL command" aria-label="Copy cURL command for ${esc(ep.method)} ${esc(ep.path)}">
                                        <span class="material-symbols-outlined ms-sm" aria-hidden="true">terminal</span>
                                    </button>
                                </div>
                            </div>
                            <div class="apic-detail"${isOpen ? '' : ' hidden'}>${isOpen ? renderDetailHtml(ep) : ''}</div>
                        </div>`);
            });

            chunks.push(`</div></section>`);
        });

        listEl.innerHTML = chunks.join('');
        listEl._epLookup = epLookup;
    }

    function bindListDelegation(listEl) {
        if (!listEl || listEl._delegated) return;
        listEl._delegated = true;

        function toggleOp(row) {
            const key = row.dataset.toggleOp;
            const item = row.closest('.apic-item');
            const detail = item && item.querySelector('.apic-detail');
            const chevron = row.querySelector('.apic-row-chevron');
            if (!item || !detail || !key) return;

            const willOpen = !item.classList.contains('is-open');
            item.classList.toggle('is-open', willOpen);
            row.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
            if (chevron) chevron.textContent = willOpen ? 'keyboard_arrow_down' : 'chevron_right';

            if (willOpen) {
                state.expandedOps.add(key);
                const ep = listEl._epLookup && listEl._epLookup.get(key);
                if (ep && !detail.dataset.rendered) {
                    detail.innerHTML = renderDetailHtml(ep);
                    detail.dataset.rendered = '1';
                    if (!state.openapi) {
                        ensureOpenApiLoaded().then((doc) => {
                            if (!doc || !detail.isConnected) return;
                            const slot = detail.querySelector('.apic-responses-slot');
                            if (slot && !slot.innerHTML) {
                                slot.innerHTML = renderOpenApiResponses(ep);
                            }
                        });
                    }
                }
                detail.hidden = false;
            } else {
                state.expandedOps.delete(key);
                detail.hidden = true;
            }
        }

        listEl.addEventListener('click', (e) => {
            const copyPathBtn = e.target.closest('[data-copy-path]');
            if (copyPathBtn) {
                e.stopPropagation();
                copyText(copyPathBtn.dataset.copyPath || '', copyPathBtn);
                return;
            }
            const copyCurlBtn = e.target.closest('[data-copy-curl]');
            if (copyCurlBtn) {
                e.stopPropagation();
                copyText(copyCurlBtn.dataset.copyCurl || '', copyCurlBtn);
                return;
            }
            const copyTextBtn = e.target.closest('[data-copy-text]');
            if (copyTextBtn) {
                e.stopPropagation();
                copyText(copyTextBtn.dataset.copyText || '', copyTextBtn);
                return;
            }
            const groupBtn = e.target.closest('[data-group-toggle]');
            if (groupBtn) {
                const cat = groupBtn.dataset.groupToggle;
                const section = groupBtn.closest('.apic-group');
                const body = section && section.querySelector('.apic-group-list');
                const chev = groupBtn.querySelector('.apic-group-chevron');
                if (!section || !body) return;
                const willCollapse = !section.classList.contains('is-collapsed');
                section.classList.toggle('is-collapsed', willCollapse);
                body.hidden = willCollapse;
                groupBtn.setAttribute('aria-expanded', willCollapse ? 'false' : 'true');
                if (chev) chev.textContent = willCollapse ? 'chevron_right' : 'keyboard_arrow_down';
                if (willCollapse) state.collapsedGroups.add(cat);
                else state.collapsedGroups.delete(cat);
                updateToggleAllButton();
                return;
            }
            const row = e.target.closest('[data-toggle-op]');
            if (row && !e.target.closest('button')) {
                toggleOp(row);
            }
        });

        listEl.addEventListener('keydown', (e) => {
            if (e.key !== 'Enter' && e.key !== ' ') return;
            const row = e.target.closest('[data-toggle-op]');
            if (row && !e.target.closest('button')) {
                e.preventDefault();
                toggleOp(row);
            }
        });
    }

    function renderShell(pane) {
        const d = state.data || {
            base_url: window.location.origin,
            total: 0,
            server_mode: false,
            categories: [],
            methods: {},
            docs_url: '/docs',
            openapi_url: '/openapi.json',
        };
        const baseUrl = d.base_url || window.location.origin;
        const catCount = (d.categories || []).length;
        const methods = ['ALL', 'GET', 'POST', 'PUT', 'PATCH', 'DELETE'];
        const modeTitle = d.server_mode ? 'Team Server' : 'Workstation';
        const modeSummary = d.server_mode
            ? 'Bearer token or authenticated session required'
            : 'Local API access enabled';
        const authHelpDetails = d.server_mode
            ? 'Send Authorization: Bearer <token> for user/admin routes, or X-MANTIS-Agent-Token for /api/agent/* integrations.'
            : 'Workstation mode permits local requests without login. Send X-MANTIS-Agent-Token when calling /api/agent/* endpoints.';

        pane.innerHTML = `
            <div class="apic-shell">
                <header class="page-header">
                    <div class="page-header-main">
                        <div class="page-header-title-row">
                            ${window.MantisNavIcons ? window.MantisNavIcons.renderHeaderIcon(window.MantisNavIcons.forTab('api-endpoints')) : '<span class="material-symbols-outlined page-header-icon" data-nav-icon-tab="api-endpoints" aria-hidden="true">api</span>'}
                            <h1 class="page-header-title">API Reference</h1>
                        </div>
                        <p class="page-header-description">Browse live HTTP API endpoints for SOAR playbooks, automation, and AI agents.</p>
                    </div>
                    <div class="page-header-actions apic-header-actions">
                        <a class="apic-btn" href="${esc(d.docs_url || '/docs')}" target="_blank" rel="noopener noreferrer" title="Open interactive Swagger UI">
                            <span class="material-symbols-outlined ms-md" aria-hidden="true">menu_book</span> Swagger UI
                        </a>
                        <a class="apic-btn" href="${esc(d.openapi_url || '/openapi.json')}" target="_blank" rel="noopener noreferrer" title="View raw OpenAPI 3 JSON specification">
                            <span class="material-symbols-outlined ms-md" aria-hidden="true">code</span> OpenAPI JSON
                        </a>
                        <button type="button" class="apic-btn" id="apic-export-json" title="Download catalog as JSON">
                            <span class="material-symbols-outlined ms-md" aria-hidden="true">download</span> Export
                        </button>
                        <button type="button" class="apic-btn" id="apic-refresh" title="Refresh live endpoint catalog">
                            <span class="material-symbols-outlined ms-md" aria-hidden="true">refresh</span> Refresh
                        </button>
                    </div>
                </header>

                <details class="apic-overview"><summary>API overview and base URL</summary><div class="apic-summary-grid">
                    <div class="apic-summary-card">
                        <div class="apic-summary-label">Base URL</div>
                        <div class="apic-summary-value-row">
                            <code class="apic-base-url" title="${esc(baseUrl)}">${esc(baseUrl)}</code>
                            <button type="button" class="apic-icon-btn apic-icon-btn-sm" id="apic-copy-base" title="Copy base URL" aria-label="Copy base URL">
                                <span class="material-symbols-outlined ms-sm" aria-hidden="true">content_copy</span>
                            </button>
                        </div>
                        <div class="apic-summary-note">Prefix for all <code>/api/*</code> requests</div>
                    </div>

                    <div class="apic-summary-card">
                        <div class="apic-summary-label">Available Operations</div>
                        <div class="apic-summary-metric">
                            <span class="apic-metric-num">${esc(d.total)}</span>
                            <span class="apic-metric-sub">across ${esc(catCount)} ${catCount === 1 ? 'category' : 'categories'}</span>
                        </div>
                        <div class="apic-summary-note">Auto-discovered from live FastAPI routes</div>
                    </div>

                    <div class="apic-summary-card">
                        <div class="apic-summary-label">Deployment &amp; Authentication</div>
                        <div class="apic-summary-mode">
                            <span class="apic-mode-name">${esc(modeTitle)}</span>
                            <span class="apic-mode-sep" aria-hidden="true">·</span>
                            <span class="apic-mode-brief">${esc(modeSummary)}</span>
                        </div>
                        <details class="apic-auth-help">
                            <summary>Authentication headers</summary>
                            <p>${esc(authHelpDetails)}</p>
                        </details>
                    </div>
                </div></details>

                <div class="apic-toolbar" role="search" aria-label="Filter API operations">
                    <div class="apic-search-wrap">
                        <span class="material-symbols-outlined apic-search-icon" aria-hidden="true">search</span>
                        <input type="text" id="apic-search" class="apic-search-input"
                               placeholder="Search by path, summary, method, or category (e.g. /api/sigma, /api/agent)..." aria-label="Search operations"
                               value="${esc(state.search)}"
                               autocomplete="off" spellcheck="false">
                        <button type="button" class="apic-search-clear" id="apic-search-clear" title="Clear search" aria-label="Clear search" ${state.search ? '' : 'hidden'}>
                            <span class="material-symbols-outlined ms-sm" aria-hidden="true">close</span>
                        </button>
                    </div>

                    <select id="apic-category" class="apic-select" aria-label="Filter by category">
                        <option value="ALL">All Categories (${esc(d.total)})</option>
                        ${(d.categories || []).map((c) => `<option value="${esc(c.name)}" ${state.category === c.name ? 'selected' : ''}>${esc(c.name)} (${esc(c.count)})</option>`).join('')}
                    </select>

                    <select id="apic-auth" class="apic-select" aria-label="Filter by authentication">
                        <option value="ALL">All Auth Types</option>
                        <option value="session" ${state.auth === 'session' ? 'selected' : ''}>Bearer / Session</option>
                        <option value="agent_token" ${state.auth === 'agent_token' ? 'selected' : ''}>Agent Token</option>
                        <option value="admin" ${state.auth === 'admin' ? 'selected' : ''}>Admin Only</option>
                        <option value="public" ${state.auth === 'public' ? 'selected' : ''}>Public</option>
                    </select>

                    <div class="apic-method-seg" role="group" aria-label="Filter by HTTP method">
                        ${methods.map((m) => `<button type="button" class="apic-seg-btn ${state.method === m ? 'active' : ''}" data-method="${m}" aria-pressed="${state.method === m ? 'true' : 'false'}">${m}</button>`).join('')}
                    </div>

                    <button type="button" class="apic-btn apic-btn-ghost" id="apic-clear-filters" ${hasActiveFilters() ? '' : 'hidden'}>
                        <span class="material-symbols-outlined ms-sm" aria-hidden="true">close</span> Clear
                    </button>
                </div>

                <div class="apic-results-bar">
                    <div class="apic-results-count" id="apic-showing-count"></div>
                    <div class="apic-results-right">
                        <span class="apic-results-hint">Click any operation to inspect parameters, schemas, and cURL.</span>
                        <button type="button" class="apic-btn apic-btn-compact" id="apic-toggle-all">
                            <span class="material-symbols-outlined ms-sm" aria-hidden="true">keyboard_arrow_up</span> Collapse all categories
                        </button>
                    </div>
                </div>

                <div id="apic-list" class="apic-catalog"></div>
            </div>
        `;

        document.getElementById('apic-copy-base')?.addEventListener('click', (e) => {
            copyText(baseUrl, e.currentTarget);
        });

        document.getElementById('apic-search')?.addEventListener('input', (e) => {
            state.search = e.target.value || '';
            clearTimeout(state.searchTimer);
            state.searchTimer = setTimeout(renderEndpointList, 100);
        });

        document.getElementById('apic-search-clear')?.addEventListener('click', () => {
            state.search = '';
            const inp = document.getElementById('apic-search');
            if (inp) {
                inp.value = '';
                inp.focus();
            }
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

        pane.querySelectorAll('.apic-seg-btn[data-method]').forEach((btn) => {
            btn.addEventListener('click', () => {
                state.method = btn.dataset.method || 'ALL';
                pane.querySelectorAll('.apic-seg-btn[data-method]').forEach((b) => {
                    const active = b === btn;
                    b.classList.toggle('active', active);
                    b.setAttribute('aria-pressed', active ? 'true' : 'false');
                });
                renderEndpointList();
            });
        });

        document.getElementById('apic-clear-filters')?.addEventListener('click', clearAllFilters);

        document.getElementById('apic-toggle-all')?.addEventListener('click', (e) => {
            const btn = e.currentTarget;
            const mode = btn.dataset.mode || 'collapse';
            const visibleCats = Array.from(document.querySelectorAll('#apic-list .apic-group')).map((g) => g.dataset.category);
            if (mode === 'collapse') {
                visibleCats.forEach((c) => state.collapsedGroups.add(c));
            } else {
                visibleCats.forEach((c) => state.collapsedGroups.delete(c));
            }
            renderEndpointList();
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

        const listEl = document.getElementById('apic-list');
        bindListDelegation(listEl);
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
        if (force) {
            state.openapi = null;
            state.openapiPromise = null;
        }
        pane.innerHTML = `<div class="apic-empty"><span class="material-symbols-outlined ms-spin" aria-hidden="true">progress_activity</span><div class="apic-empty-title">Loading API Reference...</div></div>`;
        try {
            const resp = await fetch('/api/catalog/endpoints', { credentials: 'same-origin' });
            if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
            state.data = await resp.json();
            state.loaded = true;
            renderShell(pane);
        } catch (err) {
            pane.innerHTML = `
                <div class="apic-empty">
                    <span class="material-symbols-outlined ms-empty" aria-hidden="true">error</span>
                    <div class="apic-empty-title">Failed to load API catalog</div>
                    <p class="apic-empty-sub">${esc(err.message || err)}</p>
                    <button type="button" class="apic-btn" id="apic-retry">
                        <span class="material-symbols-outlined ms-md" aria-hidden="true">refresh</span> Retry
                    </button>
                </div>`;
            document.getElementById('apic-retry')?.addEventListener('click', () => loadCatalog(true));
        } finally {
            state.loading = false;
        }
    }

    window.initApiEndpoints = function () {
        loadCatalog(false);
    };
})();
